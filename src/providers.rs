//! The kinds of provider a connection can be, which know their identity provider's URL shape and
//! quirks, and the issuer validators that compare a token's `iss` with the expected issuer.
//!
//! A connection names its kind with `{PROVIDER}_PROVIDER`: `entra`, `keycloak`, `auth0`, `okta`,
//! `google`, or `telegram`, or one the application registers with
//! [`OpenIdConnectConfig::identity_provider`](crate::OpenIdConnectConfig::identity_provider).

use std::fmt;
use std::sync::Arc;

use serde_json::Value;

use crate::User;
use crate::config::{DEFAULT_SCOPES, ProviderConfig, TokenAuthMethod};

/// Compares a token's `iss` claim with the issuer the application expects. It gets every claim, so
/// others, such as Entra's `tid`, may inform the decision. Closures work too:
///
/// ```
/// use laravel_openid_connect::{IssuerValidator, ProviderConfig};
/// use serde_json::Value;
/// use std::sync::Arc;
///
/// let mut acme = ProviderConfig::new("https://sso.acme.example");
/// acme.issuer_validator = Some(Arc::new(|_expected: &str, claims: &Value| {
///     claims["iss"].as_str().is_some_and(|iss| iss.starts_with("https://sso.acme.example/"))
/// }));
/// ```
pub trait IssuerValidator: Send + Sync + 'static {
    /// Whether the token's claims name the expected issuer.
    fn validate(&self, expected_issuer: &str, claims: &Value) -> bool;
}

impl<F> IssuerValidator for F
where
    F: Fn(&str, &Value) -> bool + Send + Sync + 'static,
{
    fn validate(&self, expected_issuer: &str, claims: &Value) -> bool {
        self(expected_issuer, claims)
    }
}

impl fmt::Debug for dyn IssuerValidator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuerValidator")
    }
}

/// Strict equality, as OpenID Connect Core 3.1.3.7 asks. The default.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultIssuerValidator;

impl IssuerValidator for DefaultIssuerValidator {
    fn validate(&self, expected_issuer: &str, claims: &Value) -> bool {
        claims
            .get("iss")
            .and_then(Value::as_str)
            .is_some_and(|iss| !iss.is_empty() && iss == expected_issuer)
    }
}

/// Entra ID's multi-tenant discovery document names its issuer as the template
/// `https://login.microsoftonline.com/{tenantid}/v2.0`. This validator puts the token's `tid` in the
/// placeholder, in any case, before comparing strictly, and refuses a token without a `tid`.
/// Without a placeholder, it's strict equality.
#[derive(Debug, Clone, Copy, Default)]
pub struct EntraIssuerValidator;

impl IssuerValidator for EntraIssuerValidator {
    fn validate(&self, expected_issuer: &str, claims: &Value) -> bool {
        let expected = match claims.get("tid").and_then(Value::as_str) {
            Some(tid) if !tid.is_empty() => replace_ignoring_case(expected_issuer, "{tenantid}", tid),
            _ => expected_issuer.to_owned(),
        };

        // A template left unfilled, for a token without a `tid`, names no issuer...
        !expected.to_ascii_lowercase().contains("{tenantid}") && DefaultIssuerValidator.validate(&expected, claims)
    }
}

fn replace_ignoring_case(text: &str, pattern: &str, with: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut result = String::with_capacity(text.len());
    let mut rest = 0;
    for (start, _) in lower.match_indices(pattern) {
        result.push_str(&text[rest..start]);
        result.push_str(with);
        rest = start + pattern.len();
    }
    result.push_str(&text[rest..]);
    result
}

/// A kind of provider: an identity provider's URL shape and quirks. Built-in kinds cover Entra ID,
/// Keycloak, Auth0, Okta, Google, and Telegram; implement this trait for another, and register it
/// with [`OpenIdConnectConfig::identity_provider`](crate::OpenIdConnectConfig::identity_provider):
///
/// ```
/// use laravel_openid_connect::{IdentityProvider, ProviderConfig};
///
/// struct MyCorp;
///
/// impl IdentityProvider for MyCorp {
///     fn config_defaults(&self, config: &ProviderConfig) -> ProviderConfig {
///         let tenant = config.tenant.as_deref().unwrap_or("default");
///
///         ProviderConfig {
///             scopes: vec!["email".into(), "mycorp:roles".into()],
///             require_email: Some(true),
///             ..ProviderConfig::new(format!("https://sso.mycorp.example/tenants/{tenant}"))
///         }
///     }
/// }
/// ```
pub trait IdentityProvider: Send + Sync + 'static {
    /// Settings derived from the connection's own, such as a `base_url` built from its `tenant`.
    /// They apply where the connection sets nothing: explicit settings win.
    fn config_defaults(&self, config: &ProviderConfig) -> ProviderConfig {
        let _ = config;
        ProviderConfig::default()
    }

    /// The scopes a login asks for when the connection names none. `openid` is added first.
    fn default_scopes(&self) -> Vec<String> {
        DEFAULT_SCOPES.map(str::to_owned).to_vec()
    }

    /// The scopes a login finally asks for, from the connection's or the defaults.
    fn scopes(&self, scopes: Vec<String>) -> Vec<String> {
        scopes
    }

    /// Whether a value from one of the email claims may be the user's email. Every value may, since
    /// the claims are the application's choice, unless a kind knows a claim has no fixed format.
    fn acceptable_email(&self, value: &str) -> bool {
        let _ = value;
        true
    }

    /// Whether the provider has a user info endpoint worth reading.
    fn has_user_info(&self) -> bool {
        true
    }

    /// Changes the user mapped from the claims, such as which claim is its ID.
    ///
    /// # Errors
    ///
    /// Returns why the claims can't be a user, which fails the login.
    fn map_user(&self, user: &mut User) -> Result<(), String> {
        let _ = user;
        Ok(())
    }
}

impl fmt::Debug for dyn IdentityProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdentityProvider")
    }
}

/// Any OpenID Connect provider, configured with its `base_url`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Generic;

impl IdentityProvider for Generic {}

/// Entra ID (Azure AD). `tenant` is a tenant ID, a verified domain, or one of `common` (the
/// default), `organizations`, or `consumers`. Its multi-tenant issuer is checked with
/// [`EntraIssuerValidator`], and the email comes from `preferred_username` only.
#[derive(Debug, Clone, Copy, Default)]
pub struct Entra;

impl IdentityProvider for Entra {
    fn config_defaults(&self, config: &ProviderConfig) -> ProviderConfig {
        let tenant = config.tenant.as_deref().unwrap_or("common");

        ProviderConfig {
            issuer_validator: Some(Arc::new(EntraIssuerValidator)),
            // Deliberately not `email` too: any tenant's admin can set that directory attribute
            // to any address (nOAuth), while a `preferred_username` UPN's domain is verified...
            email_claims: vec!["preferred_username".into()],
            ..ProviderConfig::new(format!("https://login.microsoftonline.com/{tenant}/v2.0"))
        }
    }

    /// `preferred_username` may be a phone number or any username, so only email-shaped values
    /// count.
    fn acceptable_email(&self, value: &str) -> bool {
        value.contains('@')
    }
}

/// Keycloak, whose issuer is `{server_url}/realms/{realm}`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Keycloak;

impl IdentityProvider for Keycloak {
    fn config_defaults(&self, config: &ProviderConfig) -> ProviderConfig {
        match (&config.server_url, &config.realm) {
            (Some(server), Some(realm)) => {
                ProviderConfig::new(format!("{}/realms/{realm}", server.trim_end_matches('/')))
            }
            _ => ProviderConfig::default(),
        }
    }
}

/// Auth0, whose tenant `domain` is the issuer. Regular web applications authenticate at the token
/// endpoint with `client_secret_post`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Auth0;

impl IdentityProvider for Auth0 {
    fn config_defaults(&self, config: &ProviderConfig) -> ProviderConfig {
        ProviderConfig {
            base_url: config.domain.as_deref().map(https),
            token_auth_method: Some(TokenAuthMethod::ClientSecretPost),
            ..ProviderConfig::default()
        }
    }
}

/// Okta. A custom authorization server, `auth_server`, lives under `/oauth2/{auth_server}`;
/// without one, the org authorization server at `domain` is the issuer.
#[derive(Debug, Clone, Copy, Default)]
pub struct Okta;

impl IdentityProvider for Okta {
    fn config_defaults(&self, config: &ProviderConfig) -> ProviderConfig {
        let Some(domain) = &config.domain else {
            return ProviderConfig::default();
        };
        let mut base_url = https(domain);
        if let Some(server) = config.auth_server.as_deref().filter(|server| !server.is_empty()) {
            base_url = format!("{base_url}/oauth2/{server}");
        }

        ProviderConfig::new(base_url)
    }
}

/// Google accounts.
#[derive(Debug, Clone, Copy, Default)]
pub struct Google;

impl IdentityProvider for Google {
    fn config_defaults(&self, _config: &ProviderConfig) -> ProviderConfig {
        ProviderConfig::new("https://accounts.google.com")
    }
}

/// Telegram Login. The user's ID is the numeric Telegram user ID that bots and Mini Apps know,
/// the `id` claim of the `profile` scope, rather than the opaque `sub`, which stays in `raw`. So
/// `profile` is always asked for, and Telegram has no `email` scope or user info endpoint.
#[derive(Debug, Clone, Copy, Default)]
pub struct Telegram;

impl IdentityProvider for Telegram {
    fn config_defaults(&self, _config: &ProviderConfig) -> ProviderConfig {
        ProviderConfig::new("https://oauth.telegram.org")
    }

    fn default_scopes(&self) -> Vec<String> {
        vec!["openid".into(), "profile".into()]
    }

    fn scopes(&self, mut scopes: Vec<String>) -> Vec<String> {
        if !scopes.iter().any(|scope| scope == "profile") {
            scopes.push("profile".into());
        }
        scopes
    }

    fn has_user_info(&self) -> bool {
        false
    }

    /// Telegram leaves `id` out of tokens signed with EdDSA or ES256K, and out of logins without
    /// the `profile` scope. Such a login fails rather than fall back to `sub`.
    fn map_user(&self, user: &mut User) -> Result<(), String> {
        let id = match user.raw.get("id") {
            Some(Value::Number(id)) if id.is_u64() || id.is_i64() => id.to_string(),
            Some(Value::String(id)) if !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()) => id.clone(),
            _ => {
                return Err(
                    "has no Telegram user ID: it needs the `profile` scope and a bot signing its ID \
                            tokens with RS256 or ES256, since Telegram leaves it out of EdDSA and ES256K tokens"
                        .into(),
                );
            }
        };
        let string = |name: &str| user.raw.get(name).and_then(Value::as_str).map(str::to_owned);

        user.nickname = string("preferred_username");
        user.avatar = string("picture");
        user.id = id;
        Ok(())
    }
}

/// `https://` and the domain, without a scheme or trailing slash it was written with.
fn https(domain: &str) -> String {
    let domain = domain.trim().trim_end_matches('/');
    let host = domain
        .strip_prefix("https://")
        .or_else(|| domain.strip_prefix("http://"))
        .unwrap_or(domain);

    format!("https://{host}")
}

/// The built-in kinds, by the name `{PROVIDER}_PROVIDER` gives.
pub(crate) fn built_in() -> [(&'static str, Arc<dyn IdentityProvider>); 6] {
    [
        ("entra", Arc::new(Entra)),
        ("keycloak", Arc::new(Keycloak)),
        ("auth0", Arc::new(Auth0)),
        ("okta", Arc::new(Okta)),
        ("google", Arc::new(Google)),
        ("telegram", Arc::new(Telegram)),
    ]
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn defaults(kind: &dyn IdentityProvider, settings: &[(&str, &str)]) -> ProviderConfig {
        let mut config = ProviderConfig::default();
        for (key, value) in settings {
            let value = Some((*value).to_owned());
            match *key {
                "tenant" => config.tenant = value,
                "server_url" => config.server_url = value,
                "realm" => config.realm = value,
                "domain" => config.domain = value,
                "auth_server" => config.auth_server = value,
                _ => unreachable!(),
            }
        }
        kind.config_defaults(&config)
    }

    #[test]
    fn built_in_kinds_build_the_base_url_from_friendlier_settings() {
        let base_url = |kind: &dyn IdentityProvider, settings| defaults(kind, settings).base_url;

        assert_eq!(
            base_url(&Entra, &[]).as_deref(),
            Some("https://login.microsoftonline.com/common/v2.0")
        );
        assert_eq!(
            base_url(&Entra, &[("tenant", "contoso.onmicrosoft.com")]).as_deref(),
            Some("https://login.microsoftonline.com/contoso.onmicrosoft.com/v2.0")
        );
        assert_eq!(
            base_url(
                &Keycloak,
                &[("server_url", "https://id.example.com/"), ("realm", "staff")]
            )
            .as_deref(),
            Some("https://id.example.com/realms/staff")
        );
        assert_eq!(base_url(&Keycloak, &[("realm", "staff")]), None);
        assert_eq!(
            base_url(&Auth0, &[("domain", "http://acme.us.auth0.com/")]).as_deref(),
            Some("https://acme.us.auth0.com")
        );
        assert_eq!(
            base_url(&Okta, &[("domain", "acme.okta.com")]).as_deref(),
            Some("https://acme.okta.com")
        );
        assert_eq!(
            base_url(&Okta, &[("domain", "acme.okta.com"), ("auth_server", "default")]).as_deref(),
            Some("https://acme.okta.com/oauth2/default")
        );
        assert_eq!(base_url(&Google, &[]).as_deref(), Some("https://accounts.google.com"));
        assert_eq!(base_url(&Telegram, &[]).as_deref(), Some("https://oauth.telegram.org"));
    }

    #[test]
    fn built_in_kinds_pin_their_quirks() {
        assert_eq!(
            defaults(&Auth0, &[]).token_auth_method,
            Some(TokenAuthMethod::ClientSecretPost)
        );
        assert_eq!(defaults(&Entra, &[]).email_claims, ["preferred_username"]);
        assert!(Entra.acceptable_email("taylor@contoso.com"));
        assert!(!Entra.acceptable_email("+15555550100"));
        assert_eq!(Telegram.scopes(vec!["openid".into()]), ["openid", "profile"]);
        assert!(!Telegram.has_user_info());
    }

    #[test]
    fn the_entra_validator_fills_the_tenant_into_the_issuer_template() {
        let template = "https://login.microsoftonline.com/{tenantid}/v2.0";
        let claims = |iss: &str, tid: &str| json!({ "iss": iss, "tid": tid });

        assert!(EntraIssuerValidator.validate(template, &claims("https://login.microsoftonline.com/t1/v2.0", "t1")));
        assert!(EntraIssuerValidator.validate(
            "https://login.microsoftonline.com/{tenantId}/v2.0",
            &claims("https://login.microsoftonline.com/t1/v2.0", "t1")
        ));
        assert!(!EntraIssuerValidator.validate(template, &claims("https://login.microsoftonline.com/t2/v2.0", "t1")));
        assert!(!EntraIssuerValidator.validate(template, &json!({ "iss": template })));
        assert!(EntraIssuerValidator.validate(
            "https://login.microsoftonline.com/t1/v2.0",
            &claims("https://login.microsoftonline.com/t1/v2.0", "t2")
        ));
    }

    #[test]
    fn the_default_validator_compares_strictly() {
        assert!(DefaultIssuerValidator.validate("https://id.test", &json!({ "iss": "https://id.test" })));
        assert!(!DefaultIssuerValidator.validate("https://id.test", &json!({ "iss": "https://id.test/" })));
        assert!(!DefaultIssuerValidator.validate("", &json!({ "iss": "" })));
        assert!(!DefaultIssuerValidator.validate("https://id.test", &json!({})));
    }
}
