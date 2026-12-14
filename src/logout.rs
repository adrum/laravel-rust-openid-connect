//! Logging out at the provider: RP-initiated logout, which sends the browser to the provider's
//! end session endpoint, and back-channel logout, where the provider tells this application that a
//! user's session there ended.

use laravel::auth::social::Provider;
use laravel::event::Event;
use laravel::http::{Redirect, Request};
use laravel::prelude::*;
use serde_json::{Value, json};
use subtle::ConstantTimeEq as _;
use url::Url;

use crate::discovery::issuer;
use crate::driver::now;
use crate::jwt::ClaimsCheck;
use crate::login::{LOGIN_KEY, SessionLogin};

/// The event a logout token must carry (Back-Channel Logout 2.4).
const LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// Starts a logout at the provider. The session's login sends its ID token as `id_token_hint`, so
/// build the redirect before logging the user out of the application, which empties the session.
///
/// ```ignore
/// use laravel::auth::Auth;
/// use laravel::prelude::*;
///
/// use crate::models::User;
///
/// pub async fn destroy(auth: Auth<User>, request: Request) -> laravel::Result<Redirect> {
///     let redirect = laravel_openid_connect::logout("acme").return_to("/").redirect(&request).await?;
///     auth.logout().await?;
///
///     Ok(redirect)
/// }
/// ```
pub fn logout(provider: impl Into<Provider>) -> PendingLogout {
    PendingLogout {
        provider: provider.into(),
        return_to: None,
        id_token_hint: None,
        state: None,
        parameters: Vec::new(),
    }
}

/// Where the session keeps the `state` of the last logout, for [`validate_logout_state`].
const STATE_KEY: &str = "openid-connect.logout_state";

/// Whether the request, on the route the provider sends the browser to after a [`logout`], carries
/// the `state` that logout sent. The session forgets the state, so it works once and a replayed
/// redirect fails:
///
/// ```ignore
/// pub async fn logged_out(auth: Auth<User>, request: Request) -> laravel::Result<Redirect> {
///     laravel::abort_unless(laravel_openid_connect::validate_logout_state(&request), 403)?;
///     auth.logout().await?;
///
///     Ok(Redirect::to("/"))
/// }
/// ```
#[must_use]
pub fn validate_logout_state(request: &Request) -> bool {
    let Ok(session) = request.session() else {
        return false;
    };
    let expected: Option<String> = session.pull(STATE_KEY);
    let returned = crate::query(request).remove("state");

    match (expected, returned) {
        (Some(expected), Some(returned)) if !expected.is_empty() => {
            expected.as_bytes().ct_eq(returned.as_bytes()).into()
        }
        _ => false,
    }
}

/// A pending logout at a provider. [`logout`] returns one.
#[derive(Debug, Clone)]
#[must_use = "a pending logout does nothing until `redirect()` builds it"]
pub struct PendingLogout {
    provider: Provider,
    return_to: Option<String>,
    id_token_hint: Option<String>,
    state: Option<String>,
    parameters: Vec<(String, String)>,
}

impl PendingLogout {
    /// Where the provider sends the browser afterward, instead of the provider's
    /// `{PROVIDER}_POST_LOGOUT_REDIRECT_URI`. A path is relative to the application's URL, and the
    /// URL must be registered with the provider.
    pub fn return_to(mut self, url: impl Into<String>) -> Self {
        self.return_to = Some(url.into());
        self
    }

    /// The ID token the provider issued at login, which proves to it which client and user the
    /// logout is for, instead of the one the session kept from [`user`](crate::user). Without one,
    /// a provider may ask the user to confirm and ignore `return_to`.
    pub fn id_token_hint(mut self, id_token: impl Into<String>) -> Self {
        self.id_token_hint = Some(id_token.into());
        self
    }

    /// The `state` the provider passes back to the `return_to` URL, instead of a random one.
    pub fn state(mut self, state: impl Into<String>) -> Self {
        self.state = Some(state.into());
        self
    }

    /// Adds parameters to the end session URL, such as `logout_hint` or `ui_locales`.
    pub fn with<K: Into<String>, V: Into<String>>(mut self, parameters: impl IntoIterator<Item = (K, V)>) -> Self {
        self.parameters
            .extend(parameters.into_iter().map(|(name, value)| (name.into(), value.into())));
        self
    }

    /// Sends the browser to the provider's end session endpoint. An Inertia visit gets a `409`
    /// with `X-Inertia-Location`, so the browser leaves with a full page load.
    ///
    /// # Errors
    ///
    /// Fails with a `404` when no OpenID Connect provider is registered under the name, and with a
    /// `502` when the provider can't be discovered or has no end session endpoint, such as Google.
    pub async fn redirect(self, request: &Request) -> laravel::Result<Redirect> {
        let issuer = issuer(self.provider.clone()).await?;
        let metadata = issuer.ensure().await?;
        let hint = self.id_token_hint.or_else(|| session_id_token(request, &self.provider));
        // The state is sent only when the session can keep it for `validate_logout_state`...
        let state = request.session().ok().map(|session| {
            let state = self.state.clone().unwrap_or_else(|| laravel::str::random(40));
            session.put(STATE_KEY, &state);
            state
        });
        let return_to = self
            .return_to
            .or_else(|| issuer.settings().post_logout_redirect_uri.clone())
            .map(|url| laravel::url::to(&url));

        // As socialiteproviders/openidconnect does, a provider without an end session endpoint,
        // such as Google, can't log the user out.
        let Some(endpoint) = &metadata.end_session_endpoint else {
            return Err(issuer
                .error("it has no end session endpoint, so it can't log the user out")
                .into());
        };
        let mut url =
            Url::parse(endpoint).map_err(|error| issuer.error(format!("invalid end session endpoint: {error}")))?;
        {
            let mut query = url.query_pairs_mut();
            if let Some(client) = issuer.client() {
                query.append_pair("client_id", &client.client_id);
            }
            if let Some(hint) = &hint {
                query.append_pair("id_token_hint", hint);
            }
            if let Some(return_to) = &return_to {
                query.append_pair("post_logout_redirect_uri", return_to);
            }
            if let Some(state) = state.as_ref().or(self.state.as_ref()) {
                query.append_pair("state", state);
            }
            query.extend_pairs(&self.parameters);
        }

        Ok(crate::leave_for(request, url.into()))
    }
}

/// The ID token of the session's login with the provider, which the session then forgets.
fn session_id_token(request: &Request, provider: &Provider) -> Option<String> {
    let session = request.session().ok()?;
    let login: SessionLogin = session.get(LOGIN_KEY)?;
    if login.provider != *provider {
        return None;
    }
    session.forget(LOGIN_KEY);

    Some(login.id_token)
}

/// A provider ended a user's session there, and told this application with a verified logout
/// token (OpenID Connect Back-Channel Logout). Listen for it to end the matching local sessions:
/// the user whose `provider_id` is `subject`, or the sessions that logged in with `session`.
#[derive(Debug, Clone, Event)]
pub struct BackchannelLogout {
    pub provider: Provider,
    /// The user's ID at the provider, the `sub` that social login returned as the profile's `id`.
    pub subject: Option<String>,
    /// The provider's session that ended, the `sid` claim of the ID token at login.
    pub session: Option<String>,
}

#[laravel::input]
pub struct LogoutTokenForm {
    logout_token: Option<String>,
}

/// `POST /auth/{provider}/backchannel-logout`: receives a logout token from the provider, verifies
/// it, and dispatches [`BackchannelLogout`]. Register the URL with the provider as the client's
/// back-channel logout URI.
pub async fn backchannel(Params(provider): Params<Provider>, request: Request) -> laravel::Result<Response> {
    let form: LogoutTokenForm = request.parse().unwrap_or(LogoutTokenForm { logout_token: None });
    let Some(token) = form.logout_token else {
        return Ok(refuse("The request has no logout_token."));
    };

    let event = match verify(&provider, &token).await {
        Ok(claims) => BackchannelLogout {
            provider: provider.clone(),
            subject: string(&claims, "sub"),
            session: string(&claims, "sid"),
        },
        Err(InvalidLogoutToken(problem)) => {
            tracing::warn!("refused a back-channel logout from {provider}: the logout token {problem}");
            return Ok(refuse(&format!("The logout token {problem}.")));
        }
    };
    if let Err(error) = event.dispatch().await {
        laravel::report(error);
        return Ok(refuse("The logout failed."));
    }

    Ok((StatusCode::OK, [("cache-control", "no-store")]).into_response())
}

/// Why a logout token was refused, such as `has an invalid signature`. It reads after "The logout
/// token".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidLogoutToken(pub String);

impl std::fmt::Display for InvalidLogoutToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the logout token {}", self.0)
    }
}

impl std::error::Error for InvalidLogoutToken {}

/// Checks a back-channel logout token as Back-Channel Logout 2.6 requires, and returns its claims,
/// for an application that receives logout tokens at an endpoint of its own. The package's
/// `POST /auth/{provider}/backchannel-logout` route uses it too.
///
/// The token's signature is always verified, even with `{PROVIDER}_VERIFY_JWT=false`, since it
/// arrives unsolicited at an endpoint anyone can reach. Then its `iss`, `aud`, `iat`, `exp`, the
/// back-channel logout event, a `sub` or `sid`, and no `nonce`. Its `jti` is remembered, so a
/// replayed token is refused.
///
/// # Errors
///
/// Fails with why the token was refused. Answer the provider with a `400`.
pub async fn verify_logout_token(provider: impl Into<Provider>, token: &str) -> Result<Value, InvalidLogoutToken> {
    verify(&provider.into(), token).await
}

async fn verify(provider: &Provider, token: &str) -> Result<Value, InvalidLogoutToken> {
    verify_claims(provider, token).await.map_err(InvalidLogoutToken)
}

async fn verify_claims(provider: &Provider, token: &str) -> Result<Value, String> {
    let issuer = issuer(provider.clone())
        .await
        .map_err(|_| "is for an unknown provider".to_owned())?;
    let metadata = issuer.ensure().await.map_err(|error| error.to_string())?;
    let client_id = issuer
        .client()
        .map(|client| client.client_id.clone())
        .ok_or("is for a provider without a client ID")?;

    let jws = issuer.verify(token).await?;
    if jws
        .header
        .typ
        .as_deref()
        .is_some_and(|typ| !typ.eq_ignore_ascii_case("logout+jwt") && !typ.eq_ignore_ascii_case("jwt"))
    {
        return Err("isn't a logout token".into());
    }

    let claims = &jws.claims;
    ClaimsCheck {
        issuer: issuer.expected_issuer(&metadata),
        validator: issuer.issuer_validator(),
        client_id: &client_id,
        now: now(),
        leeway: issuer.clock_skew(),
        require_iat: true,
    }
    .check(claims)?;
    if !claims
        .get("events")
        .and_then(|events| events.get(LOGOUT_EVENT))
        .is_some_and(Value::is_object)
    {
        return Err("has no back-channel logout event".into());
    }
    if claims.get("nonce").is_some() {
        return Err("has a nonce".into());
    }
    if string(claims, "sub").is_none() && string(claims, "sid").is_none() {
        return Err("names neither a user nor a session".into());
    }
    let jti = string(claims, "jti").ok_or("has no `jti`")?;

    // The `jti` is claimed last, once the token is known to be genuine, so a forged token can't
    // use up a real one's...
    let ttl = replay_ttl(
        issuer.settings().logout_token_replay_ttl,
        claims,
        now(),
        issuer.clock_skew(),
    );
    if ttl > 0 {
        let key = format!("openid-connect:jti:{provider}:{}", digest(&jti));
        let first_use = laravel::cache::add(&key, true, ttl.seconds())
            .await
            .map_err(|error| format!("couldn't be checked for replays: {error}"))?;
        if !first_use {
            return Err("was already used".into());
        }
    }

    Ok(jws.claims)
}

/// How many seconds a logout token's `jti` is remembered: as configured, where `0` turns the replay
/// check off, or else until the token expires, plus the clock skew and a minute.
fn replay_ttl(configured: Option<u64>, claims: &Value, now: i64, leeway: i64) -> i64 {
    if let Some(ttl) = configured {
        return i64::try_from(ttl).unwrap_or(i64::MAX);
    }
    match claims.get("exp").and_then(Value::as_i64) {
        Some(expires) => (expires - now + leeway + 60).max(60),
        None => 900,
    }
}

/// A short digest of a value the provider chose, for a cache key.
fn digest(value: &str) -> String {
    use sha2::Digest as _;

    let hash = sha2::Sha256::digest(value.as_bytes());
    hash[..16].iter().map(|byte| format!("{byte:02x}")).collect()
}

fn string(claims: &Value, name: &str) -> Option<String> {
    claims
        .get(name)?
        .as_str()
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn refuse(description: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        [("cache-control", "no-store")],
        Json(json!({ "error": "invalid_request", "error_description": description })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_jti_is_remembered_until_its_token_expires_unless_configured() {
        let claims = json!({ "exp": 1_300 });

        assert_eq!(replay_ttl(None, &claims, 1_000, 0), 360);
        assert_eq!(replay_ttl(None, &claims, 1_000, 30), 390);
        assert_eq!(replay_ttl(None, &claims, 1_299, 0), 61);
        assert_eq!(replay_ttl(None, &json!({ "exp": 900 }), 1_000, 0), 60);
        assert_eq!(replay_ttl(None, &json!({}), 1_000, 0), 900);
        assert_eq!(replay_ttl(Some(120), &claims, 1_000, 0), 120);
        assert_eq!(replay_ttl(Some(0), &claims, 1_000, 0), 0);
    }
}
