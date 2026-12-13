//! Logging in: the authorization code flow with `state`, PKCE, and a `nonce`, run by the package
//! itself so it can check the ID token the way OpenID Connect Core 3.1.3.7 asks.

use std::fmt;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use laravel::auth::social::{self, Provider, Token};
use laravel::config::social::Credentials;
use laravel::http::{Redirect, Request};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use url::Url;

use crate::IssuerValidator;
use crate::discovery::{Issuer, Metadata, issuer};
use crate::driver::now;
use crate::jwt::{self, ClaimsCheck, Jws};

/// The parameters the login sets on the authorization URL itself.
const RESERVED: [&str; 8] = [
    "client_id",
    "redirect_uri",
    "response_type",
    "scope",
    "state",
    "code_challenge",
    "code_challenge_method",
    "nonce",
];

/// Where the session keeps the ID token and `sid` of the last login, for logout.
pub(crate) const LOGIN_KEY: &str = "openid-connect.login";

/// Claims that describe the ID token rather than the user. The user info endpoint never replaces
/// them, since only the ID token's are checked.
const TOKEN_CLAIMS: [&str; 15] = [
    "iss",
    "sub",
    "aud",
    "azp",
    "exp",
    "iat",
    "nbf",
    "nonce",
    "auth_time",
    "sid",
    "at_hash",
    "c_hash",
    "acr",
    "amr",
    "jti",
];

/// A connection to an OpenID Connect provider, to log users in with it.
///
/// ```ignore
/// use laravel::prelude::*;
///
/// pub async fn redirect(request: Request) -> laravel::Result<Redirect> {
///     laravel_openid_connect::connection("acme")
///         .scopes(["offline_access"])
///         .with([("prompt", "login")])
///         .redirect(&request)
///         .await
/// }
/// ```
pub fn connection(provider: impl Into<Provider>) -> Connection {
    Connection {
        provider: provider.into(),
        scopes: Vec::new(),
        parameters: Vec::new(),
        stateless: false,
        pkce: true,
        nonce: true,
        issuer_validator: None,
    }
}

/// Sends the user to the provider to log in, as [`Connection::redirect`] does.
///
/// # Errors
///
/// Fails like [`Connection::redirect`].
pub async fn redirect(request: &Request, provider: impl Into<Provider>) -> laravel::Result<Redirect> {
    connection(provider).redirect(request).await
}

/// Completes the login on the callback route, as [`Connection::user`] does.
///
/// # Errors
///
/// Fails like [`Connection::user`].
pub async fn user(request: &Request, provider: impl Into<Provider>) -> Result<User, social::Error> {
    connection(provider).user(request).await
}

/// A connection to one provider, with the scopes and parameters of the login it starts.
/// [`connection`] returns one.
#[derive(Debug, Clone)]
#[must_use]
pub struct Connection {
    provider: Provider,
    scopes: Vec<String>,
    parameters: Vec<(String, String)>,
    stateless: bool,
    pkce: bool,
    nonce: bool,
    issuer_validator: Option<Arc<dyn IssuerValidator>>,
}

impl Connection {
    /// Asks for these scopes besides the provider's, such as `offline_access` for a refresh token.
    pub fn scopes<S: Into<String>>(mut self, scopes: impl IntoIterator<Item = S>) -> Self {
        self.scopes.extend(scopes.into_iter().map(Into::into));
        self
    }

    /// Adds parameters to the authorization URL, such as `prompt`, `login_hint`, or `max_age`.
    ///
    /// # Panics
    ///
    /// Panics when the login sets the parameter itself: `client_id`, `redirect_uri`,
    /// `response_type`, `scope`, `state`, `code_challenge`, `code_challenge_method`, or `nonce`.
    #[track_caller]
    pub fn with<K: Into<String>, V: Into<String>>(mut self, parameters: impl IntoIterator<Item = (K, V)>) -> Self {
        for (name, value) in parameters {
            let name = name.into();
            assert!(
                !RESERVED.contains(&name.as_str()),
                "the OpenID Connect login sets the `{name}` parameter itself"
            );
            self.parameters.push((name, value.into()));
        }
        self
    }

    /// Skips the `state` check and the `nonce`, for a login without a session to keep them in. The
    /// code flow stays safe, since PKCE binds the code to this client and the code is exchanged
    /// over the back channel; OpenID Connect Core 3.1.2.1 only requires a `nonce` for the implicit
    /// and hybrid flows. PKCE still keeps its verifier in the session, so without one, add
    /// [`without_pkce`](Self::without_pkce) too. Call it on both the redirect and the callback.
    pub fn stateless(mut self) -> Self {
        self.stateless = true;
        self
    }

    /// Compares the ID token's `iss` with the expected issuer this way for this login, instead of
    /// the provider's [`issuer_validator`](crate::ProviderConfig::issuer_validator). Closures work:
    ///
    /// ```ignore
    /// laravel_openid_connect::connection("acme")
    ///     .validate_issuer_using(|expected: &str, claims: &serde_json::Value| claims["iss"] == expected)
    ///     .user(&request)
    ///     .await?;
    /// ```
    pub fn validate_issuer_using(mut self, validator: impl IssuerValidator) -> Self {
        self.issuer_validator = Some(Arc::new(validator));
        self
    }

    /// Sends no PKCE challenge, for a login without a session to keep the verifier in.
    pub fn without_pkce(mut self) -> Self {
        self.pkce = false;
        self
    }

    /// Sends and checks no `nonce`, as `{PROVIDER}_USE_NONCE=false` does for every login.
    pub fn without_nonce(mut self) -> Self {
        self.nonce = false;
        self
    }

    /// Gets fresh tokens with a refresh token, and returns the token endpoint's response, such as
    /// `{"access_token": .., "refresh_token": .., "expires_in": ..}`. Ask for the `offline_access`
    /// scope to get a refresh token from most providers.
    ///
    /// # Errors
    ///
    /// Fails with a `404` when no OpenID Connect provider is registered under the name or its
    /// client isn't configured, and a `502` when the provider can't be reached or refuses.
    pub async fn refresh_token(&self, refresh_token: &str) -> Result<Value, social::Error> {
        let issuer = self.issuer().await?;
        refresh(&issuer, configured(&issuer)?, refresh_token).await
    }

    /// Revokes an access or refresh token at the provider's revocation endpoint (RFC 7009), such
    /// as the user's refresh token when they log out, so it dies now rather than when it expires.
    /// `hint` is `refresh_token`, `access_token`, or empty. Returns whether the provider answered
    /// `200` or `204`, which it does even for a token already revoked, so `false` means it refused,
    /// such as the client's credentials. Treat it as best effort, and don't fail a logout over it.
    ///
    /// # Errors
    ///
    /// Fails with a `404` when no OpenID Connect provider is registered under the name or its
    /// client isn't configured, and a `502` when the provider has no revocation endpoint or can't
    /// be reached.
    pub async fn revoke(&self, token: &str, hint: &str) -> Result<bool, social::Error> {
        let issuer = self.issuer().await?;
        revoke(&issuer, configured(&issuer)?, token, hint).await
    }

    async fn issuer(&self) -> Result<Arc<Issuer>, social::Error> {
        issuer(self.provider.clone())
            .await
            .map_err(|_| social::Error::UnknownProvider(self.provider.clone()))
    }

    fn uses_nonce(&self, issuer: &Issuer) -> bool {
        !self.stateless && self.nonce && issuer.settings().use_nonce.unwrap_or(true)
    }

    /// Sends the user to the provider's authorization endpoint to log in, keeping the login's
    /// `state`, PKCE verifier, and `nonce` in the session for [`user`](Self::user). An Inertia visit
    /// gets a `409` with `X-Inertia-Location`, so the browser leaves with a full page load.
    ///
    /// # Errors
    ///
    /// Fails with a `404` when no OpenID Connect provider is registered under the name or its
    /// client isn't configured, a `502` when the provider can't be discovered, and a `500` when
    /// the request has no session, unless the login is [`stateless`](Self::stateless) and
    /// [`without_pkce`](Self::without_pkce). Only routes in the `web` group start one.
    pub async fn redirect(&self, request: &Request) -> laravel::Result<Redirect> {
        let issuer = issuer(self.provider.clone()).await?;
        let client = configured(&issuer)?;
        let metadata = issuer.ensure().await?;

        let login = PendingLogin {
            state: (!self.stateless).then(|| laravel::str::random(40)),
            verifier: self.pkce.then(|| laravel::str::random(64)),
            nonce: self.uses_nonce(&issuer).then(|| laravel::str::random(40)),
        };
        let url = self.authorize_url(&issuer, &metadata, client, &login)?;
        if login.state.is_some() || login.verifier.is_some() || login.nonce.is_some() {
            // Without a session, this fails with a `500`, since a login can't work from here...
            let session = request.session().inspect_err(|_| {
                tracing::error!(
                    "the OpenID Connect login keeps its state, PKCE verifier, and nonce in the session: use it in \
                     routes of the `web` group, or call `stateless()` and `without_pkce()`"
                );
            })?;
            session.put(&pending_key(&self.provider), &login);
        }

        Ok(crate::leave_for(request, url))
    }

    fn authorize_url(
        &self,
        issuer: &Issuer,
        metadata: &Metadata,
        client: &Credentials,
        login: &PendingLogin,
    ) -> Result<String, social::Error> {
        let mut scopes = issuer.scopes();
        for scope in &self.scopes {
            if !scopes.contains(scope) {
                scopes.push(scope.clone());
            }
        }
        // The endpoint may carry a query of its own, such as `?realm=prod`, which the login's
        // parameters join...
        let mut url = Url::parse(&metadata.authorization_endpoint)
            .map_err(|error| issuer.error(format!("the authorization endpoint is invalid: {error}")))?;
        {
            let mut query = url.query_pairs_mut();
            query
                .append_pair("client_id", &client.client_id)
                .append_pair("redirect_uri", &callback_url(&self.provider, client))
                .append_pair("response_type", "code")
                .append_pair("scope", &scopes.join(" "));
            if let Some(state) = &login.state {
                query.append_pair("state", state);
            }
            if let Some(verifier) = &login.verifier {
                let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
                query
                    .append_pair("code_challenge", &challenge)
                    .append_pair("code_challenge_method", "S256");
            }
            if let Some(nonce) = &login.nonce {
                query.append_pair("nonce", nonce);
            }
            query.extend_pairs(&self.parameters);
        }

        Ok(url.into())
    }

    /// Completes the login that [`redirect`](Self::redirect) started, on the callback route, and
    /// returns the user. Each login's callback works once.
    ///
    /// Before it returns, the callback's `state` is checked against the session, the code is
    /// exchanged with the PKCE verifier, and the ID token is verified: its signature against the
    /// provider's keys, `iss`, `aud`, `azp`, `exp`, `nbf`, `iat`, the login's `nonce`, `at_hash`,
    /// and `sub`. The user info endpoint's claims are merged in when their `sub` matches. The
    /// session then keeps the ID token, for [`logout`](crate::logout)'s `id_token_hint`.
    ///
    /// # Errors
    ///
    /// Fails with [`social::Error::Denied`] when the user cancelled at the provider,
    /// [`social::Error::InvalidState`] when the callback doesn't match a login this session
    /// started, [`social::Error::UnknownProvider`] or [`social::Error::NotConfigured`] (`404`s),
    /// and [`social::Error::Provider`] (a `502`) when the provider reports an error or anything it
    /// sent fails a check.
    pub async fn user(&self, request: &Request) -> Result<User, social::Error> {
        let issuer = self.issuer().await?;
        let client = configured(&issuer)?;
        let metadata = issuer.ensure().await?;
        let session = request.session().ok();
        if session.is_none() && (!self.stateless || self.pkce) {
            return Err(issuer.error(
                "the login needs a session: use it in routes of the `web` group, or call `stateless()` and \
                 `without_pkce()`",
            ));
        }

        let pending: Option<PendingLogin> = session.and_then(|session| session.pull(&pending_key(&self.provider)));
        let query = crate::query(request);
        if let Some(error) = query.get("error") {
            if error == "access_denied" {
                return Err(social::Error::Denied);
            }
            let description = query
                .get("error_description")
                .map(|description| format!(": {description}"))
                .unwrap_or_default();
            return Err(issuer.error(format!("returned `{error}` to the callback{description}")));
        }
        let login = pending.unwrap_or_default();
        if !self.stateless {
            let matches = |expected: &String| {
                query
                    .get("state")
                    .is_some_and(|state| bool::from(state.as_bytes().ct_eq(expected.as_bytes())))
            };
            if !login.state.as_ref().is_some_and(matches) {
                return Err(social::Error::InvalidState);
            }
        }
        if self.pkce && login.verifier.is_none() {
            return Err(social::Error::InvalidState);
        }
        let code = query.get("code").ok_or(social::Error::InvalidState)?;

        let callback_url = callback_url(&self.provider, client);
        let response = exchange(&issuer, &metadata, client, &login, &callback_url, code).await?;
        let id_token = response.id_token.clone().unwrap_or_default();
        let access_token = response.access_token.clone().unwrap_or_default();
        let nonce = if self.uses_nonce(&issuer) {
            Some(login.nonce.as_deref().unwrap_or_default())
        } else {
            None
        };
        let validator = self
            .issuer_validator
            .as_deref()
            .unwrap_or_else(|| issuer.issuer_validator());
        let claims = verify_id_token(&issuer, &metadata, client, &id_token, &access_token, nonce, validator)
            .await
            .map_err(|problem| issuer.error(format!("the ID token {problem}")))?;

        let mut raw = claims.clone();
        if issuer.wants_user_info(&claims)
            && let Some(endpoint) = &metadata.userinfo_endpoint
            && !access_token.is_empty()
        {
            let info = user_info(&issuer, endpoint, &access_token).await?;
            if info.get("sub") != claims.get("sub") {
                return Err(issuer.error("the user info is for another user than the ID token"));
            }
            merge_user_info(&mut raw, info);
        }
        let email = issuer.email(&raw);
        if email.is_none() && issuer.requires_email() {
            return Err(issuer.error("sent no email for the user"));
        }

        let mut user = User::map(self.provider.clone(), raw, email, &response, id_token);
        issuer
            .kind()
            .map_user(&mut user)
            .map_err(|problem| issuer.error(format!("the ID token {problem}")))?;
        if let Ok(session) = request.session() {
            session.put(
                LOGIN_KEY,
                SessionLogin {
                    provider: user.provider.clone(),
                    subject: user.id.clone(),
                    sid: user.sid.clone(),
                    id_token: user.id_token.clone(),
                },
            );
        }

        Ok(user)
    }
}

/// A login waiting for its callback, kept in the session: its `state`, PKCE verifier, and `nonce`,
/// each unless the login opted out.
#[derive(Default, Serialize, Deserialize)]
struct PendingLogin {
    state: Option<String>,
    verifier: Option<String>,
    nonce: Option<String>,
}

fn pending_key(provider: &Provider) -> String {
    format!("openid-connect.pending.{provider}")
}

/// The last login, kept in the session for logout.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct SessionLogin {
    pub provider: Provider,
    pub subject: String,
    pub sid: Option<String>,
    pub id_token: String,
}

/// The provider's client, or [`social::Error::NotConfigured`] with a warning naming the variables.
fn configured(issuer: &Issuer) -> Result<&Credentials, social::Error> {
    issuer.client().ok_or_else(|| {
        let prefix = laravel::config::social::Social::env_prefix(issuer.provider().as_str());
        tracing::warn!(
            "set {prefix}_CLIENT_ID and {prefix}_CLIENT_SECRET to log in with the `{}` OpenID Connect provider",
            issuer.provider()
        );
        social::Error::NotConfigured(issuer.provider().clone())
    })
}

fn callback_url(provider: &Provider, client: &Credentials) -> String {
    match &client.redirect {
        Some(redirect) => laravel::url::to(redirect),
        None => laravel::url::to(&format!("/auth/{provider}/callback")),
    }
}

/// The token endpoint's response.
#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct TokenResponse {
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub expires_in: Option<Value>,
    pub scope: Option<String>,
    pub id_token: Option<String>,
    #[serde(skip)]
    pub body: Value,
}

impl TokenResponse {
    fn token(&self) -> Token {
        // Some providers send the lifetime as a string...
        let seconds = match &self.expires_in {
            Some(Value::Number(seconds)) => seconds.as_i64(),
            Some(Value::String(seconds)) => seconds.parse().ok(),
            _ => None,
        };
        let expires_at = seconds.and_then(|seconds| {
            laravel::now()
                .timestamp()
                .checked_add(laravel::time::SignedDuration::from_secs(seconds))
                .ok()
        });

        Token {
            access: self.access_token.clone().unwrap_or_default(),
            refresh: self.refresh_token.clone(),
            expires_at,
            scopes: self
                .scope
                .as_deref()
                .unwrap_or_default()
                .split(' ')
                .filter(|scope| !scope.is_empty())
                .map(str::to_owned)
                .collect(),
        }
    }
}

/// Exchanges the callback's code for the provider's tokens.
async fn exchange(
    issuer: &Issuer,
    metadata: &Metadata,
    client: &Credentials,
    login: &PendingLogin,
    callback_url: &str,
    code: &str,
) -> Result<TokenResponse, social::Error> {
    let mut form = vec![
        ("grant_type", "authorization_code".to_owned()),
        ("code", code.to_owned()),
        ("redirect_uri", callback_url.to_owned()),
    ];
    if let Some(verifier) = &login.verifier {
        form.push(("code_verifier", verifier.clone()));
    }
    let body = token_request(
        issuer,
        metadata,
        client,
        &metadata.token_endpoint,
        form,
        "token exchange",
    )
    .await?;
    let mut response: TokenResponse = serde_json::from_value(body.clone())
        .map_err(|error| issuer.error(format!("the token response is invalid: {error}")))?;
    if response.id_token.as_deref().is_none_or(str::is_empty) {
        return Err(issuer.error("the token response has no ID token: ask for the `openid` scope"));
    }
    response.body = body;

    Ok(response)
}

/// Posts a form to one of the provider's token endpoints with the client's credentials, and
/// returns the JSON response, refusing an OAuth error response.
pub(crate) async fn token_request(
    issuer: &Issuer,
    metadata: &Metadata,
    client: &Credentials,
    endpoint: &str,
    form: Vec<(&'static str, String)>,
    action: &str,
) -> Result<Value, social::Error> {
    let response = client_request(issuer, metadata, client, endpoint, form).await?;

    let body: Value = response.json().unwrap_or_default();
    // Some providers answer an error with a `200`...
    if let Some(error) = body.get("error").and_then(Value::as_str) {
        let description = body
            .get("error_description")
            .and_then(Value::as_str)
            .map(|description| format!(": {description}"))
            .unwrap_or_default();
        return Err(issuer.error(format!(
            "refused the {action} with HTTP {} and `{error}`{description}",
            response.status().as_u16()
        )));
    }
    if !response.successful() {
        return Err(issuer.error(format!(
            "refused the {action} with HTTP {}: {}",
            response.status().as_u16(),
            response.text()
        )));
    }
    if !body.is_object() {
        return Err(issuer.error(format!("answered the {action} with a response that isn't JSON")));
    }

    Ok(body)
}

/// Posts a form to one of the provider's endpoints with the client's credentials.
async fn client_request(
    issuer: &Issuer,
    metadata: &Metadata,
    client: &Credentials,
    endpoint: &str,
    mut form: Vec<(&'static str, String)>,
) -> Result<laravel::http::client::Response, social::Error> {
    let mut request = issuer.http().post(endpoint).accept_json();
    match token_auth_method(issuer, metadata, client) {
        TokenAuthMethod::None => form.push(("client_id", client.client_id.clone())),
        TokenAuthMethod::ClientSecretPost => {
            form.push(("client_id", client.client_id.clone()));
            form.push(("client_secret", client.client_secret.clone()));
        }
        TokenAuthMethod::ClientSecretBasic => {
            request = request.header("authorization", basic_auth(client));
        }
    }

    request
        .form(&form)
        .send()
        .await
        .map_err(|error| issuer.error(format!("couldn't reach {endpoint}: {error}")))
}

/// Refreshes the user's tokens at the token endpoint, as [`Connection::refresh_token`] does.
async fn refresh(issuer: &Issuer, client: &Credentials, refresh_token: &str) -> Result<Value, social::Error> {
    let metadata = issuer.ensure().await?;
    let form = vec![
        ("grant_type", "refresh_token".to_owned()),
        ("refresh_token", refresh_token.to_owned()),
    ];

    token_request(issuer, &metadata, client, &metadata.token_endpoint, form, "refresh").await
}

/// Revokes a token at the revocation endpoint, as [`Connection::revoke`] does.
async fn revoke(issuer: &Issuer, client: &Credentials, token: &str, hint: &str) -> Result<bool, social::Error> {
    let metadata = issuer.ensure().await?;
    let Some(endpoint) = &metadata.revocation_endpoint else {
        return Err(issuer.error("has no revocation endpoint"));
    };
    let mut form = vec![("token", token.to_owned())];
    if !hint.is_empty() {
        form.push(("token_type_hint", hint.to_owned()));
    }
    let response = client_request(issuer, &metadata, client, endpoint, form).await?;

    Ok(matches!(response.status().as_u16(), 200 | 204))
}

/// How the client authenticates at the token endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenAuthMethod {
    /// A public client, which has no secret and relies on PKCE.
    None,
    ClientSecretBasic,
    ClientSecretPost,
}

/// The configured method, else `client_secret_basic` when the provider advertises it, and otherwise
/// `client_secret_post`. A client without a secret is public.
fn token_auth_method(issuer: &Issuer, metadata: &Metadata, client: &Credentials) -> TokenAuthMethod {
    if client.client_secret.is_empty() {
        return TokenAuthMethod::None;
    }
    match issuer.settings().token_auth_method {
        Some(crate::TokenAuthMethod::ClientSecretBasic) => return TokenAuthMethod::ClientSecretBasic,
        Some(crate::TokenAuthMethod::ClientSecretPost) => return TokenAuthMethod::ClientSecretPost,
        None => {}
    }
    if metadata
        .token_endpoint_auth_methods_supported
        .iter()
        .any(|method| method == "client_secret_basic")
    {
        TokenAuthMethod::ClientSecretBasic
    } else {
        TokenAuthMethod::ClientSecretPost
    }
}

/// HTTP Basic credentials, each half form-encoded first, as RFC 6749 2.3.1 asks, so a secret with
/// `+`, `/`, `=`, or a space works.
fn basic_auth(client: &Credentials) -> String {
    let encode = |value: &str| url::form_urlencoded::byte_serialize(value.as_bytes()).collect::<String>();
    let pair = format!("{}:{}", encode(&client.client_id), encode(&client.client_secret));

    format!("Basic {}", STANDARD.encode(pair))
}

/// Checks the ID token as OpenID Connect Core 3.1.3.7 requires, and returns its claims. With
/// `{PROVIDER}_VERIFY_JWT=false`, the signature isn't checked, leaning on Core 3.1.3.7's step 6:
/// the token answers this client's own request over TLS, bound to the login by PKCE and the
/// `nonce`. Every claim is still checked.
async fn verify_id_token(
    issuer: &Issuer,
    metadata: &Metadata,
    client: &Credentials,
    id_token: &str,
    access_token: &str,
    expected_nonce: Option<&str>,
    validator: &dyn IssuerValidator,
) -> Result<Value, String> {
    let jws = if issuer.settings().verify_jwt.unwrap_or(true) {
        issuer.verify(id_token).await?
    } else {
        Jws::decode(id_token)?
    };
    let claims = jws.claims;

    if let Some(expected) = expected_nonce {
        let nonce = claims.get("nonce").and_then(Value::as_str).unwrap_or_default();
        if nonce.is_empty() || !bool::from(nonce.as_bytes().ct_eq(expected.as_bytes())) {
            return Err("has another nonce than the login's".into());
        }
    }
    ClaimsCheck {
        issuer: issuer.expected_issuer(metadata),
        validator,
        client_id: &client.client_id,
        now: now(),
        leeway: issuer.clock_skew(),
        require_iat: false,
    }
    .check(&claims)?;
    if let Some(at_hash) = claims.get("at_hash").and_then(Value::as_str)
        && !access_token.is_empty()
        && !jwt::at_hash_matches(&jws.header.alg, access_token, at_hash)
    {
        return Err("has an `at_hash` that doesn't match the access token".into());
    }
    if claims.get("sub").and_then(Value::as_str).is_none_or(str::is_empty) {
        return Err("has no `sub`".into());
    }

    Ok(claims)
}

/// The user info endpoint's claims, read with the access token in the `Authorization` header.
async fn user_info(issuer: &Issuer, endpoint: &str, access_token: &str) -> Result<Value, social::Error> {
    let response = issuer
        .http()
        .get(endpoint)
        .accept_json()
        .token(access_token)
        .send()
        .await
        .map_err(|error| issuer.error(format!("couldn't reach the user info endpoint: {error}")))?;
    if !response.successful() {
        return Err(issuer.error(format!(
            "the user info endpoint answered with HTTP {}",
            response.status().as_u16()
        )));
    }

    response
        .json::<Value>()
        .ok()
        .filter(Value::is_object)
        .ok_or_else(|| issuer.error("the user info isn't a JSON object"))
}

/// Adds the user info's claims to the ID token's, where they're fresher, keeping the ID token's own.
pub(crate) fn merge_user_info(claims: &mut Value, info: Value) {
    let (Some(claims), Value::Object(info)) = (claims.as_object_mut(), info) else {
        return;
    };
    for (name, value) in info {
        if !value.is_null() && !TOKEN_CLAIMS.contains(&name.as_str()) {
            claims.insert(name, value);
        }
    }
}

/// A user who logged in with an OpenID Connect provider.
///
/// Debug output never includes the tokens, but serialized `token`s do, so
/// [encrypt](laravel::crypt::encrypt) one before you store it.
#[derive(Clone)]
#[non_exhaustive]
pub struct User {
    /// The provider the user logged in with.
    pub provider: Provider,
    /// The user's `sub`, which never changes. Look users up by this ID together with `provider`.
    pub id: String,
    /// The user's email, from the first of the provider's email claims that holds one, `email`
    /// unless configured. It may be missing when the provider didn't grant the `email` scope.
    pub email: Option<String>,
    /// Whether the email came from the `email` claim with `email_verified: true`.
    pub email_verified: bool,
    /// The `name` claim.
    pub name: Option<String>,
    /// The `nickname` claim.
    pub nickname: Option<String>,
    /// The `given_name` claim.
    pub given_name: Option<String>,
    /// The `family_name` claim.
    pub family_name: Option<String>,
    /// The `picture` claim.
    pub avatar: Option<String>,
    /// The `idp` claim, the identity provider behind a broker such as Keycloak or Entra.
    pub idp: Option<String>,
    /// The `role` claim, a string or a list.
    pub role: Option<Value>,
    /// The `groups` claim, usually a list.
    pub groups: Option<Value>,
    /// Every claim: the ID token's, with the user info endpoint's merged in.
    pub raw: Value,
    /// The access and refresh tokens, and the scopes the provider granted.
    pub token: Token,
    /// The ID token as the provider issued it. The session keeps it for
    /// [`logout`](crate::logout)'s `id_token_hint`; store it yourself to log out from elsewhere.
    pub id_token: String,
    /// The provider's session ID, the ID token's `sid`, which a back-channel logout names.
    pub sid: Option<String>,
    /// The token endpoint's whole response.
    pub token_response: Value,
}

impl User {
    pub(crate) fn map(
        provider: Provider,
        raw: Value,
        email: Option<(String, bool)>,
        response: &TokenResponse,
        id_token: String,
    ) -> Self {
        let string = |name: &str| raw.get(name).and_then(Value::as_str).map(str::to_owned);
        let value = |name: &str| raw.get(name).filter(|value| !value.is_null()).cloned();

        Self {
            id: string("sub").unwrap_or_default(),
            email_verified: email.as_ref().is_some_and(|(_, verified)| *verified),
            email: email.map(|(address, _)| address),
            name: string("name"),
            nickname: string("nickname"),
            given_name: string("given_name"),
            family_name: string("family_name"),
            avatar: string("picture"),
            idp: string("idp"),
            role: value("role"),
            groups: value("groups"),
            sid: string("sid"),
            token: response.token(),
            token_response: response.body.clone(),
            id_token,
            provider,
            raw,
        }
    }

    /// The user's email address, or `None` unless the provider sent `email_verified: true`. Link
    /// existing accounts only by this address.
    #[must_use]
    pub fn verified_email(&self) -> Option<&str> {
        self.email.as_deref().filter(|_| self.email_verified)
    }

    /// The scopes the provider granted, from the token response's `scope`.
    #[must_use]
    pub fn approved_scopes(&self) -> &[String] {
        &self.token.scopes
    }
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User")
            .field("provider", &self.provider)
            .field("id", &self.id)
            .field("email", &self.email)
            .field("email_verified", &self.email_verified)
            .field("name", &self.name)
            .field("nickname", &self.nickname)
            .field("sid", &self.sid)
            .field("token", &self.token)
            .field("id_token", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl From<User> for social::User {
    fn from(user: User) -> Self {
        Self {
            email: user.email.map(|address| social::Email {
                address,
                verified: user.email_verified,
            }),
            provider: user.provider,
            id: user.id,
            name: user.name,
            nickname: user.nickname,
            avatar: user.avatar,
            token: user.token,
            raw: user.raw,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn user_info_adds_claims_without_replacing_the_tokens_own() {
        let mut claims = json!({ "sub": "1", "iss": "https://id.test", "email": "old@example.com" });

        merge_user_info(
            &mut claims,
            json!({ "sub": "2", "iss": "https://evil.test", "email": "new@example.com", "roles": ["admin"], "name": null }),
        );

        assert_eq!(
            claims,
            json!({ "sub": "1", "iss": "https://id.test", "email": "new@example.com", "roles": ["admin"] })
        );
    }

    #[test]
    fn basic_credentials_are_form_encoded_first() {
        let client = Credentials {
            client_id: "client id".into(),
            client_secret: "s+cr/t=".into(),
            redirect: None,
        };

        let decoded = STANDARD
            .decode(basic_auth(&client).strip_prefix("Basic ").unwrap())
            .unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "client+id:s%2Bcr%2Ft%3D");
    }
}
