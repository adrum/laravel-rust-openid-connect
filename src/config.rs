//! The OpenID Connect providers users can log in with, a config section read from the environment.
//!
//! `OIDC_PROVIDERS` names the providers, and each reads its issuer and options from variables named
//! after it, as social login reads its client:
//!
//! ```ini
//! OIDC_PROVIDERS=acme
//!
//! ACME_BASE_URL=https://id.example.com
//! ACME_SCOPES=roles
//! ACME_CLIENT_ID=
//! ACME_CLIENT_SECRET=
//! ```
//!
//! The application may also add or change providers in `with_config`:
//!
//! ```ignore
//! .with_config(|config, _| {
//!     config
//!         .section_mut::<laravel_openid_connect::OpenIdConnectConfig>()
//!         .providers
//!         .insert("okta".into(), laravel_openid_connect::ProviderConfig::new("https://example.okta.com"));
//! })
//! ```

use std::collections::BTreeMap;

use laravel::config::Env;

/// The scopes every login asks for, which return the standard profile claims.
pub(crate) const DEFAULT_SCOPES: [&str; 3] = ["openid", "email", "profile"];

/// The OpenID Connect providers, by the name social login knows each by.
#[derive(Debug, Clone, Default)]
pub struct OpenIdConnectConfig {
    pub providers: BTreeMap<String, ProviderConfig>,
}

/// One OpenID Connect provider, a connection in socialiteproviders/openidconnect's terms.
#[derive(Debug, Clone, Default)]
pub struct ProviderConfig {
    /// The issuer's URL, such as `https://id.example.com`. Discovery reads
    /// `{base_url}/.well-known/openid-configuration`. Read from `{PROVIDER}_BASE_URL`, or from a
    /// `{PROVIDER}_ISSUER` set without it, which used to name the base.
    pub base_url: Option<String>,
    /// The `iss` the provider's tokens must name, instead of the discovery document's `issuer`.
    /// Read from `{PROVIDER}_ISSUER` when `{PROVIDER}_BASE_URL` is set too.
    pub issuer: Option<String>,
    /// The scopes every login asks for, instead of `openid email profile`, such as
    /// `openid email roles`. `openid` is always sent, since without it there's no ID token. Read
    /// from `{PROVIDER}_SCOPES`, separated by whitespace or commas.
    pub scopes: Vec<String>,
    /// The algorithms the provider's tokens may be signed with, such as `RS256`. When empty, those
    /// the provider advertises, or else RS256. `none` and HMAC are never accepted. Read from
    /// `{PROVIDER}_JWT_ALGORITHM`, separated by spaces or commas.
    pub jwt_algorithm: Vec<String>,
    /// A PEM public key or certificate that verifies the provider's tokens instead of the keys at
    /// its `jwks_uri`. Read from `{PROVIDER}_JWT_PUBLIC_KEY`, where `\n` may stand for line breaks.
    pub jwt_public_key: Option<String>,
    /// How the client authenticates at the token endpoint. When `None`, `client_secret_basic` if
    /// the provider advertises it, and otherwise `client_secret_post`. Read from
    /// `{PROVIDER}_TOKEN_AUTH_METHOD`.
    pub token_auth_method: Option<TokenAuthMethod>,
    /// The claims the user's email comes from, the first that holds one winning. When empty,
    /// `email`. Read from `{PROVIDER}_EMAIL_CLAIMS`, separated by whitespace or commas.
    pub email_claims: Vec<String>,
    /// Whether a login without an email fails. Read from `{PROVIDER}_REQUIRE_EMAIL`, off by
    /// default.
    pub require_email: Option<bool>,
    /// Whether to merge the user info endpoint's claims into the ID token's: `Some(true)` on every
    /// login, `Some(false)` never, and `None` when the ID token has no email. Read from
    /// `{PROVIDER}_USER_INFO`.
    pub user_info: Option<bool>,
    /// Where the provider sends the browser after a [`logout`](crate::logout), unless the logout
    /// names another place. A path is relative to the application's URL. Read from
    /// `{PROVIDER}_POST_LOGOUT_REDIRECT_URI`.
    pub post_logout_redirect_uri: Option<String>,
}

impl ProviderConfig {
    /// A provider discovered at `base_url`, such as `https://id.example.com`.
    #[must_use]
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: Some(base_url.into()),
            ..Self::default()
        }
    }

    /// The scopes every login asks for: the configured ones, or else the defaults, with `openid`
    /// first.
    pub(crate) fn all_scopes(&self) -> Vec<String> {
        let configured = if self.scopes.is_empty() {
            DEFAULT_SCOPES.map(str::to_owned).to_vec()
        } else {
            self.scopes.clone()
        };

        let mut scopes = vec!["openid".to_owned()];
        for scope in configured {
            if !scopes.contains(&scope) {
                scopes.push(scope);
            }
        }
        scopes
    }
}

/// How the client authenticates at the provider's token endpoint (OpenID Connect Core 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenAuthMethod {
    /// The client ID and secret in an HTTP Basic `Authorization` header.
    ClientSecretBasic,
    /// The client ID and secret in the form.
    ClientSecretPost,
}

impl TokenAuthMethod {
    /// The method by its name in OpenID Connect, such as `client_secret_basic`.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name.trim() {
            "client_secret_basic" => Some(Self::ClientSecretBasic),
            "client_secret_post" => Some(Self::ClientSecretPost),
            _ => None,
        }
    }
}

impl OpenIdConnectConfig {
    pub(crate) fn from_env(env: &Env) -> Self {
        let names: String = env.get("OIDC_PROVIDERS").unwrap_or_default();
        let providers = names
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(|name| (name.to_owned(), ProviderConfig::from_env(env, name)))
            .collect();

        Self { providers }
    }
}

impl ProviderConfig {
    /// Reads the provider's settings from the variables named after it, as social login reads its
    /// client: `acme-id` reads `ACME_ID_*`.
    pub(crate) fn from_env(env: &Env, name: &str) -> Self {
        let prefix = env_prefix(name);
        let string = |key: &str| {
            env.get::<String>(&format!("{prefix}_{key}"))
                .filter(|value| !value.trim().is_empty())
        };
        let list = |key: &str| list(&string(key).unwrap_or_default());

        // `ISSUER` used to name the discovery base. Alone, it still does...
        let (base_url, issuer) = match (string("BASE_URL"), string("ISSUER")) {
            (None, Some(issuer)) => (Some(issuer), None),
            settings => settings,
        };

        Self {
            base_url,
            issuer,
            scopes: list("SCOPES"),
            jwt_algorithm: list("JWT_ALGORITHM"),
            jwt_public_key: string("JWT_PUBLIC_KEY"),
            token_auth_method: string("TOKEN_AUTH_METHOD").and_then(|method| {
                let parsed = TokenAuthMethod::parse(&method);
                if parsed.is_none() {
                    tracing::warn!(
                        "{prefix}_TOKEN_AUTH_METHOD is `{method}`: use client_secret_basic or client_secret_post"
                    );
                }
                parsed
            }),
            email_claims: list("EMAIL_CLAIMS"),
            require_email: env.get(&format!("{prefix}_REQUIRE_EMAIL")),
            user_info: env.get(&format!("{prefix}_USER_INFO")),
            post_logout_redirect_uri: string("POST_LOGOUT_REDIRECT_URI"),
        }
    }
}

/// A list separated by whitespace or commas.
fn list(value: &str) -> Vec<String> {
    value
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The prefix of a provider's variables, as social login spells it: `acme-id` reads `ACME_ID_*`.
fn env_prefix(name: &str) -> String {
    name.to_ascii_uppercase().replace('-', "_")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn providers_read_their_settings_from_variables_named_after_them() {
        let config = OpenIdConnectConfig::from_env(&Env::from_iter([
            ("OIDC_PROVIDERS", "acme-id, okta"),
            ("ACME_ID_BASE_URL", "https://id.example.com"),
            ("ACME_ID_ISSUER", "https://issuer.example.com"),
            ("ACME_ID_SCOPES", "email roles,\topenid"),
            ("ACME_ID_POST_LOGOUT_REDIRECT_URI", "/goodbye"),
            ("ACME_ID_EMAIL_CLAIMS", "upn email"),
            ("ACME_ID_REQUIRE_EMAIL", "true"),
            ("OKTA_BASE_URL", "https://example.okta.com"),
            ("OKTA_USER_INFO", "false"),
            ("OKTA_JWT_ALGORITHM", "RS256, ES256"),
            ("OKTA_TOKEN_AUTH_METHOD", "client_secret_post"),
            ("ACME_ID_TOKEN_AUTH_METHOD", "private_key_jwt"),
        ]));

        let acme = &config.providers["acme-id"];
        assert_eq!(acme.base_url.as_deref(), Some("https://id.example.com"));
        assert_eq!(acme.issuer.as_deref(), Some("https://issuer.example.com"));
        assert_eq!(acme.all_scopes(), ["openid", "email", "roles"]);
        assert_eq!(acme.post_logout_redirect_uri.as_deref(), Some("/goodbye"));
        assert_eq!(acme.user_info, None);
        assert_eq!(acme.email_claims, ["upn", "email"]);
        assert_eq!(acme.require_email, Some(true));
        let okta = &config.providers["okta"];
        assert_eq!(okta.user_info, Some(false));
        assert_eq!(okta.jwt_algorithm, ["RS256", "ES256"]);
        assert_eq!(okta.issuer, None);
        assert_eq!(okta.token_auth_method, Some(TokenAuthMethod::ClientSecretPost));
        assert_eq!(acme.token_auth_method, None);
        assert_eq!(okta.all_scopes(), ["openid", "email", "profile"]);
    }

    #[test]
    fn an_issuer_set_alone_is_the_base_url_as_before() {
        let config = OpenIdConnectConfig::from_env(&Env::from_iter([
            ("OIDC_PROVIDERS", "acme"),
            ("ACME_ISSUER", "https://id.example.com"),
        ]));

        assert_eq!(
            config.providers["acme"].base_url.as_deref(),
            Some("https://id.example.com")
        );
        assert_eq!(config.providers["acme"].issuer, None);
    }
}
