//! Accepting Identity Assertion JWT Authorization Grants (ID-JAGs) through the JWT bearer grant,
//! the receiving side of MCP Enterprise-Managed Authorization (Cross App Access).
//!
//! An IdP the user signed in with issues an ID-JAG for this application, and the client trades it
//! at this application's token endpoint for an access token, without the user signing in again.
//! The application keeps its own token endpoint: it authenticates the client, calls [`verify`],
//! and issues an access token restricted to the [`Grant`]'s resource.
//!
//! ```ignore
//! use laravel_openid_connect::id_jag::{self, Subject, SubjectResolver, TokenRequest};
//!
//! struct Users;
//!
//! impl SubjectResolver for Users {
//!     type User = User;
//!
//!     async fn resolve(&self, subject: Subject<'_>) -> laravel::Result<Option<User>> {
//!         if let Some(user) = User::by_issuer_subject(subject.issuer, subject.subject).await? {
//!             return Ok(Some(user));
//!         }
//!         match subject.email_fallback() {
//!             Some(email) => User::by_email(email).await,
//!             None => Ok(None),
//!         }
//!     }
//! }
//!
//! // In the token endpoint, for grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer, after
//! // authenticating the client:
//! let grant = match id_jag::verify(&TokenRequest::new(&assertion, &client.id, client.confidential)
//!     .scope(form.scope.as_deref())
//!     .resource(form.resource.as_deref()), &Users).await
//! {
//!     Ok(grant) => grant,
//!     Err(error) => return Ok(error.into_response()),
//! };
//! ```
//!
//! See draft-ietf-oauth-identity-assertion-authz-grant and
//! <https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization>.

mod config;
mod keys;

use std::fmt;
use std::future::Future;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::prelude::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub use config::{IdJagConfig, TrustedIssuer};
pub use keys::IdJagKeys;

use crate::driver::now;
use crate::jwt::Jws;

/// The JWT bearer grant type (RFC 7523), which the token endpoint's `grant_type` names.
pub const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// The ID-JAG authorization grant profile, for `authorization_grant_profiles_supported`.
pub const GRANT_PROFILE: &str = "urn:ietf:params:oauth:grant-profile:id-jag";

/// The `typ` an ID-JAG's header must have.
pub const JWT_TYPE: &str = "oauth-id-jag+jwt";

/// What the authorization server's metadata (RFC 8414) adds when ID-JAGs are accepted: the JWT
/// bearer grant type, to merge into `grant_types_supported`, and the ID-JAG grant profile.
#[must_use]
pub fn metadata() -> Value {
    json!({
        "grant_types_supported": [GRANT_TYPE],
        "authorization_grant_profiles_supported": [GRANT_PROFILE],
    })
}

/// A token request presenting an ID-JAG, from a client the application has authenticated.
#[derive(Debug, Clone, Copy)]
pub struct TokenRequest<'a> {
    /// The `assertion` parameter, the ID-JAG.
    pub assertion: &'a str,
    /// The authenticated client's ID.
    pub client_id: &'a str,
    /// Whether the client authenticated with a secret or a key, rather than being public.
    pub confidential: bool,
    /// The `scope` parameter, if the request has one.
    pub scope: Option<&'a str>,
    /// The `resource` parameter (RFC 8707), if the request has one.
    pub resource: Option<&'a str>,
}

impl<'a> TokenRequest<'a> {
    #[must_use]
    pub fn new(assertion: &'a str, client_id: &'a str, confidential: bool) -> Self {
        Self {
            assertion,
            client_id,
            confidential,
            scope: None,
            resource: None,
        }
    }

    /// The `scope` parameter.
    #[must_use]
    pub fn scope(mut self, scope: Option<&'a str>) -> Self {
        self.scope = scope.filter(|scope| !scope.is_empty());
        self
    }

    /// The `resource` parameter.
    #[must_use]
    pub fn resource(mut self, resource: Option<&'a str>) -> Self {
        self.resource = resource.filter(|resource| !resource.is_empty());
        self
    }
}

/// Finds the local user an ID-JAG is for. Match on the issuer and the subject claim first, and by
/// email only through [`Subject::email_fallback`].
///
/// A user may be created here, but the same ID-JAG can reach the resolver more than once when it's
/// replayed at the same moment, since its `jti` is spent only after the resolver returns. Look the
/// user up before creating one.
pub trait SubjectResolver: Send + Sync {
    type User: Send;

    /// The user, or `None` when the ID-JAG is for nobody this application serves, which refuses
    /// the request with `access_denied`.
    fn resolve(&self, subject: Subject<'_>) -> impl Future<Output = laravel::Result<Option<Self::User>>> + Send;
}

/// Who a verified ID-JAG is for.
#[derive(Debug, Clone, Copy)]
pub struct Subject<'a> {
    /// The trusted issuer's name, as configured.
    pub name: &'a str,
    /// The trusted issuer.
    pub issuer: &'a TrustedIssuer,
    /// The value of the issuer's subject claim, such as `sub`, or `None` when the ID-JAG lacks it.
    pub subject: Option<&'a str>,
    /// The `email` claim.
    pub email: Option<&'a str>,
    /// Whether the user may be matched by email: the issuer allows it, and the email is verified
    /// by `email_verified: true` or the issuer's `trust_unverified_email`.
    pub email_fallback_allowed: bool,
    /// The client the ID-JAG is for.
    pub client_id: &'a str,
    /// All of the ID-JAG's claims.
    pub claims: &'a Value,
}

impl<'a> Subject<'a> {
    /// The email to match the user by, when matching by email is allowed.
    #[must_use]
    pub fn email_fallback(&self) -> Option<&'a str> {
        self.email.filter(|_| self.email_fallback_allowed)
    }
}

/// An accepted ID-JAG: issue an access token to `client_id` for `user`, restricted to `resource`,
/// with `scopes`, narrowed further to what the client may have.
#[derive(Debug, Clone)]
pub struct Grant<U> {
    pub user: U,
    pub client_id: String,
    /// The trusted issuer's identifier.
    pub issuer: String,
    /// The ID-JAG's `sub`.
    pub subject: String,
    /// The one resource the access token is for, which its audience must name.
    pub resource: String,
    /// The requested scopes, or the ID-JAG's when the request asks for none.
    pub scopes: Vec<String>,
    /// Whether to issue a refresh token too, from `issue_refresh_token`.
    pub refresh_token: bool,
    /// All of the ID-JAG's claims.
    pub claims: Value,
}

/// Why a token request presenting an ID-JAG was refused. Respond with it as it renders, an OAuth
/// error that never says which check an assertion failed: the reason is only logged.
#[derive(Debug)]
pub enum Error {
    /// ID-JAGs aren't accepted here.
    UnsupportedGrantType,
    /// The request has no assertion.
    InvalidRequest,
    /// The client is public, and only confidential clients may present an ID-JAG.
    UnauthorizedClient,
    /// The assertion is malformed, untrusted, expired, replayed, or otherwise invalid. It holds
    /// the reason code that was logged, such as `aud` or `replay`, which the response never shows.
    InvalidGrant(&'static str),
    /// The assertion is valid, but its client or user isn't served here.
    AccessDenied,
    /// The resource isn't one this server serves, or the request and assertion disagree on it.
    InvalidTarget,
    /// The request asks for scopes the ID-JAG doesn't grant.
    InvalidScope,
    /// The server failed, such as the resolver or the replay check.
    Server(laravel::Error),
}

impl Error {
    /// The OAuth error code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedGrantType => "unsupported_grant_type",
            Self::InvalidRequest => "invalid_request",
            Self::UnauthorizedClient => "unauthorized_client",
            Self::InvalidGrant(_) => "invalid_grant",
            Self::AccessDenied => "access_denied",
            Self::InvalidTarget => "invalid_target",
            Self::InvalidScope => "invalid_scope",
            Self::Server(_) => "server_error",
        }
    }

    fn description(&self) -> &'static str {
        match self {
            Self::UnsupportedGrantType => "The grant type is not supported.",
            Self::InvalidRequest => "The request has no assertion.",
            Self::UnauthorizedClient => "Only confidential clients may present an ID-JAG.",
            Self::InvalidGrant(_) => "The assertion is invalid.",
            Self::AccessDenied => "The resource owner or authorization server denied the request.",
            Self::InvalidTarget => "The requested resource is invalid, unknown, or malformed.",
            Self::InvalidScope => "The requested scope is invalid.",
            Self::Server(_) => "The server could not complete the request.",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.description())
    }
}

impl std::error::Error for Error {}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let body = json!({ "error": self.code(), "error_description": self.description() });
        let status = if let Self::Server(error) = self {
            laravel::report(error);
            StatusCode::INTERNAL_SERVER_ERROR
        } else {
            StatusCode::BAD_REQUEST
        };

        (status, [("cache-control", "no-store")], Json(body)).into_response()
    }
}

/// Why an assertion was refused, logged and never told to the client.
#[derive(Debug)]
struct Refusal {
    reason: &'static str,
    detail: String,
}

fn refuse(reason: &'static str, detail: impl Into<String>) -> Refusal {
    Refusal {
        reason,
        detail: detail.into(),
    }
}

/// Verifies the ID-JAG a token request presents, and finds its user with `resolver`.
///
/// The checks follow draft-ietf-oauth-identity-assertion-authz-grant 4.4: the header's `typ` and
/// `alg`, a trusted `iss`, no `cnf`, the issuer's key and signature, an `aud` of exactly this
/// server, the required claims, the times, and the `client_id`. Then the client, resource, scopes,
/// and user, and last the `jti`, so a request refused for its scope or resource leaves the ID-JAG
/// usable.
///
/// # Errors
///
/// Fails with the [`Error`] to respond with.
pub async fn verify<R: SubjectResolver>(request: &TokenRequest<'_>, resolver: &R) -> Result<Grant<R::User>, Error> {
    let config = laravel::config().section::<IdJagConfig>().clone();
    if !config.enabled {
        return Err(Error::UnsupportedGrantType);
    }
    if request.assertion.is_empty() {
        return Err(Error::InvalidRequest);
    }
    if config.require_confidential_client && !request.confidential {
        return Err(Error::UnauthorizedClient);
    }

    let keys = laravel::resolve::<IdJagKeys>().await.map_err(Error::Server)?;
    let assertion = match check_assertion(request, &config, &keys).await {
        Ok(assertion) => assertion,
        Err(refusal) => {
            tracing::info!(
                reason = refusal.reason,
                client_id = request.client_id,
                "refused an ID-JAG: {}",
                refusal.detail
            );
            return Err(Error::InvalidGrant(refusal.reason));
        }
    };
    let (name, trusted) = config
        .trusted_issuer(&assertion.issuer)
        .expect("the assertion's issuer is trusted");

    if !trusted.allows_client(request.client_id) {
        tracing::info!(
            client_id = request.client_id,
            "refused an ID-JAG: the client may not use {name}'s ID-JAGs"
        );
        return Err(Error::AccessDenied);
    }
    let resource = resource(&assertion, request, &config)?;
    let scopes = scopes(&assertion, request)?;

    let claims = &assertion.claims;
    let email = string(claims, "email");
    let subject = Subject {
        name,
        issuer: trusted,
        subject: claims.get(&trusted.subject_claim).and_then(|value| match value {
            Value::String(value) if !value.is_empty() => Some(value.as_str()),
            _ => None,
        }),
        email,
        email_fallback_allowed: trusted.allow_email_fallback
            && email.is_some()
            && (claims.get("email_verified") == Some(&Value::Bool(true)) || trusted.trust_unverified_email),
        client_id: request.client_id,
        claims,
    };
    let Some(user) = resolver.resolve(subject).await.map_err(Error::Server)? else {
        tracing::info!(
            client_id = request.client_id,
            "refused an ID-JAG from {name}: the user isn't known here"
        );
        return Err(Error::AccessDenied);
    };

    spend(&assertion, config.leeway).await?;

    Ok(Grant {
        user,
        client_id: request.client_id.to_owned(),
        issuer: assertion.issuer,
        subject: assertion.subject,
        resource,
        scopes,
        refresh_token: config.issue_refresh_token,
        claims: assertion.claims,
    })
}

/// An assertion that passed every check.
struct Assertion {
    issuer: String,
    subject: String,
    jti: String,
    expires: i64,
    resources: Vec<String>,
    scopes: Vec<String>,
    claims: Value,
}

async fn check_assertion(
    request: &TokenRequest<'_>,
    config: &IdJagConfig,
    keys: &IdJagKeys,
) -> Result<Assertion, Refusal> {
    let jws =
        Jws::decode(request.assertion).map_err(|problem| refuse("malformed", format!("the assertion {problem}")))?;
    let header = &jws.header;
    if header.typ.as_deref() != Some(JWT_TYPE) {
        return Err(refuse("typ", format!("the typ isn't {JWT_TYPE}")));
    }
    if !config.algorithms.contains(&header.alg) {
        return Err(refuse("alg", format!("`{}` isn't an allowed algorithm", header.alg)));
    }

    let claims = &jws.claims;
    let iss = string(claims, "iss").unwrap_or_default();
    let Some((_, trusted)) = config.trusted_issuer(iss) else {
        return Err(refuse("iss", format!("the issuer `{iss}` isn't trusted")));
    };
    if claims.get("cnf").is_some() {
        return Err(refuse("cnf", "sender-constrained ID-JAGs aren't supported"));
    }

    let key = keys
        .key(trusted, header.kid.as_deref(), config)
        .await
        .map_err(|problem| match problem {
            keys::KeyProblem::Jwks(detail) => refuse("jwks", detail),
            keys::KeyProblem::Kid(detail) => refuse("kid", detail),
        })?;
    keys::check_key(&key, &header.alg).map_err(|problem| refuse("jwk", problem))?;
    jws.verify(&key)
        .map_err(|problem| refuse("signature", format!("the assertion {problem}")))?;

    for claim in ["iss", "sub", "aud", "client_id", "jti", "exp", "iat"] {
        if claims.get(claim).is_none() {
            return Err(refuse("claims", format!("the assertion has no `{claim}`")));
        }
    }

    let audience = match claims.get("aud") {
        Some(Value::String(audience)) => Some(audience.as_str()),
        Some(Value::Array(audiences)) if audiences.len() == 1 => audiences[0].as_str(),
        _ => None,
    };
    if audience.is_none() || audience != config.audience.as_deref() {
        return Err(refuse("aud", "the audience isn't this authorization server"));
    }

    check_times(claims, config)?;

    if string(claims, "client_id") != Some(request.client_id) {
        return Err(refuse("client_id", "the assertion was issued for another client"));
    }
    let (Some(subject), Some(jti)) = (string(claims, "sub"), string(claims, "jti")) else {
        return Err(refuse("claims", "the assertion's sub or jti is empty"));
    };

    let resources = match claims.get("resource") {
        None => Vec::new(),
        Some(Value::String(resource)) if !resource.is_empty() => vec![resource.clone()],
        Some(Value::Array(values))
            if values
                .iter()
                .all(|value| value.as_str().is_some_and(|value| !value.is_empty())) =>
        {
            values.iter().filter_map(Value::as_str).map(str::to_owned).collect()
        }
        Some(_) => return Err(refuse("resource", "the resource claim is malformed")),
    };
    let scopes = match claims.get("scope") {
        None => Vec::new(),
        Some(Value::String(scope)) => split_scopes(scope),
        Some(_) => return Err(refuse("scope", "the scope claim isn't a string")),
    };

    Ok(Assertion {
        issuer: iss.to_owned(),
        subject: subject.to_owned(),
        jti: jti.to_owned(),
        expires: claims["exp"].as_i64().unwrap_or_default(),
        resources,
        scopes,
        claims: jws.claims.clone(),
    })
}

fn check_times(claims: &Value, config: &IdJagConfig) -> Result<(), Refusal> {
    let (Some(issued), Some(expires)) = (
        claims.get("iat").and_then(Value::as_i64),
        claims.get("exp").and_then(Value::as_i64),
    ) else {
        return Err(refuse("claims", "the assertion's iat or exp isn't a time"));
    };
    let now = now();
    let leeway = i64::try_from(config.leeway).unwrap_or(i64::MAX);

    if expires <= now.saturating_sub(leeway) {
        return Err(refuse("exp", "the assertion has expired"));
    }
    if issued > now.saturating_add(leeway) {
        return Err(refuse("iat", "the assertion was issued in the future"));
    }
    match claims.get("nbf") {
        None => {}
        Some(nbf) if nbf.as_i64().is_some_and(|nbf| nbf <= now.saturating_add(leeway)) => {}
        Some(_) => return Err(refuse("nbf", "the assertion isn't valid yet")),
    }
    if expires.saturating_sub(issued) > i64::try_from(config.max_lifetime).unwrap_or(i64::MAX) {
        return Err(refuse("lifetime", "the assertion is valid for longer than allowed"));
    }

    Ok(())
}

/// The one resource the access token is for.
fn resource(assertion: &Assertion, request: &TokenRequest<'_>, config: &IdJagConfig) -> Result<String, Error> {
    let target = |detail: &str| {
        tracing::info!(client_id = request.client_id, "refused an ID-JAG: {detail}");
        Error::InvalidTarget
    };
    if assertion.resources.len() > 1 {
        return Err(target("the assertion names more than one resource"));
    }
    let asserted = assertion.resources.first().map(String::as_str);
    if let (Some(asserted), Some(requested)) = (asserted, request.resource)
        && asserted != requested
    {
        return Err(target("the requested resource isn't the assertion's"));
    }

    match asserted.or(request.resource).or(config.default_resource.as_deref()) {
        Some(resource) if config.resources.iter().any(|served| served == resource) => Ok(resource.to_owned()),
        _ => Err(target("the resource isn't one this server serves")),
    }
}

/// The requested scopes, which the ID-JAG must all grant, or the ID-JAG's when none are requested.
fn scopes(assertion: &Assertion, request: &TokenRequest<'_>) -> Result<Vec<String>, Error> {
    let requested = split_scopes(request.scope.unwrap_or_default());
    if requested.is_empty() {
        return Ok(assertion.scopes.clone());
    }
    if requested.iter().any(|scope| !assertion.scopes.contains(scope)) {
        tracing::info!(
            client_id = request.client_id,
            "refused an ID-JAG: it doesn't grant the requested scopes"
        );
        return Err(Error::InvalidScope);
    }

    Ok(requested)
}

/// Spends the assertion's `jti`, refusing one that was already spent, until it expires.
async fn spend(assertion: &Assertion, leeway: u64) -> Result<(), Error> {
    let digest = Sha256::digest(format!("{}\0{}", assertion.issuer, assertion.jti));
    let key = format!("openid-connect:id-jag:jti:{}", URL_SAFE_NO_PAD.encode(digest));
    let until = assertion
        .expires
        .saturating_add(i64::try_from(leeway).unwrap_or(i64::MAX));
    let ttl = until.saturating_sub(now()).max(1);

    let first_use = laravel::cache::add(&key, true, ttl.seconds())
        .await
        .map_err(Error::Server)?;
    if !first_use {
        tracing::warn!(
            reason = "replay",
            issuer = assertion.issuer,
            "refused an ID-JAG: its jti was already used"
        );
        return Err(Error::InvalidGrant("replay"));
    }

    Ok(())
}

fn split_scopes(scopes: &str) -> Vec<String> {
    let mut unique: Vec<String> = Vec::new();
    for scope in scopes.split(' ').filter(|scope| !scope.is_empty()) {
        if !unique.iter().any(|seen| seen == scope) {
            unique.push(scope.to_owned());
        }
    }
    unique
}

fn string<'a>(claims: &'a Value, name: &str) -> Option<&'a str> {
    claims.get(name)?.as_str().filter(|value| !value.is_empty())
}
