//! The OpenID Connect providers users can log in with, a config section read from the environment.
//!
//! `OIDC_PROVIDERS` names the providers, and each reads its settings from variables named after it,
//! socialiteproviders/openidconnect's connection keys upper-snake-cased, as social login reads its
//! client:
//!
//! ```ini
//! OIDC_PROVIDERS=acme,staff
//!
//! ACME_BASE_URL=https://id.example.com
//! ACME_SCOPES="openid email roles"
//! ACME_CLIENT_ID=
//! ACME_CLIENT_SECRET=
//!
//! STAFF_PROVIDER=keycloak
//! STAFF_SERVER_URL=https://id.example.com
//! STAFF_REALM=staff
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
use std::fmt;
use std::sync::Arc;

use laravel::config::Env;

use crate::providers::{self, IdentityProvider, IssuerValidator};

/// The scopes every login asks for, which return the standard profile claims.
pub(crate) const DEFAULT_SCOPES: [&str; 3] = ["openid", "email", "profile"];

/// The OpenID Connect providers, by the name social login knows each by, and the kinds of provider
/// they may name.
#[derive(Debug, Clone)]
pub struct OpenIdConnectConfig {
    pub providers: BTreeMap<String, ProviderConfig>,
    /// The kinds a provider may name in `{PROVIDER}_PROVIDER`, by name: `entra`, `keycloak`,
    /// `auth0`, `okta`, `google`, `telegram`, and those the application adds with
    /// [`identity_provider`](Self::identity_provider).
    pub identity_providers: BTreeMap<String, Arc<dyn IdentityProvider>>,
}

impl Default for OpenIdConnectConfig {
    fn default() -> Self {
        Self {
            providers: BTreeMap::new(),
            identity_providers: providers::built_in()
                .into_iter()
                .map(|(name, kind)| (name.to_owned(), kind))
                .collect(),
        }
    }
}

/// One OpenID Connect provider, a connection in socialiteproviders/openidconnect's terms. The
/// `Debug` output never includes the client secret.
#[derive(Clone, Default)]
pub struct ProviderConfig {
    /// The kind of provider, which derives settings from friendlier ones: `entra`, `keycloak`,
    /// `auth0`, `okta`, `google`, `telegram`, or one the application registered. When `None`, any
    /// provider at `base_url`. Read from `{PROVIDER}_PROVIDER`.
    pub provider: Option<String>,
    /// Entra's tenant, `common` unless set. Read from `{PROVIDER}_TENANT`.
    pub tenant: Option<String>,
    /// Keycloak's server, such as `https://id.example.com`. Read from `{PROVIDER}_SERVER_URL`.
    pub server_url: Option<String>,
    /// Keycloak's realm. Read from `{PROVIDER}_REALM`.
    pub realm: Option<String>,
    /// Auth0's or Okta's domain, such as `acme.okta.com`. Read from `{PROVIDER}_DOMAIN`.
    pub domain: Option<String>,
    /// Okta's custom authorization server, such as `default`. Read from `{PROVIDER}_AUTH_SERVER`.
    pub auth_server: Option<String>,
    /// The client's ID at the provider. Read from `{PROVIDER}_CLIENT_ID`, as social login reads it.
    pub client_id: Option<String>,
    /// The client's secret, which a public client that relies on PKCE alone doesn't have. Read
    /// from `{PROVIDER}_CLIENT_SECRET`.
    pub client_secret: Option<String>,
    /// The callback URL registered with the provider, `/auth/{provider}/callback` unless set. A
    /// path is relative to the application's URL. Read from `{PROVIDER}_REDIRECT_URI`.
    pub redirect: Option<String>,
    /// The issuer's URL, such as `https://id.example.com`. Discovery reads
    /// `{base_url}/.well-known/openid-configuration`. Read from `{PROVIDER}_BASE_URL`, or from a
    /// `{PROVIDER}_ISSUER` set without it, which used to name the base.
    pub base_url: Option<String>,
    /// The `iss` the provider's tokens must name, instead of the discovery document's `issuer`.
    /// Read from `{PROVIDER}_ISSUER` when `{PROVIDER}_BASE_URL` is set too.
    pub issuer: Option<String>,
    /// How a token's `iss` is compared with the expected issuer, strictly unless set. Entra sets
    /// [`EntraIssuerValidator`](crate::EntraIssuerValidator).
    pub issuer_validator: Option<Arc<dyn IssuerValidator>>,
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
    /// Whether ID tokens' signatures are checked, on unless set to `false`, for the rare provider
    /// that can't serve keys. Their claims are checked either way, and back-channel logout tokens
    /// are always verified. Read from `{PROVIDER}_VERIFY_JWT`.
    pub verify_jwt: Option<bool>,
    /// Whether logins send and check a `nonce`, on unless set to `false`. Read from
    /// `{PROVIDER}_USE_NONCE`.
    pub use_nonce: Option<bool>,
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
    /// How many seconds a back-channel logout token's `jti` is remembered, so the token can't be
    /// replayed. When `None`, until the token expires, plus the clock skew and a minute; `0` turns
    /// the check off, for applications that handle replays themselves. Read from
    /// `{PROVIDER}_LOGOUT_TOKEN_REPLAY_TTL`.
    pub logout_token_replay_ttl: Option<u64>,
    /// How many seconds the discovery document and the keys are kept before they're fetched again,
    /// an hour unless set. Read from `{PROVIDER}_CACHE_TTL`.
    pub cache_ttl: Option<u64>,
    /// How many seconds the provider's clock may drift from the application's when checking a
    /// token's `exp`, `nbf`, and `iat`, none unless set. Read from `{PROVIDER}_CLOCK_SKEW`.
    pub clock_skew: Option<u64>,
    /// How many seconds a call to the provider may take, 10 unless set. Read from
    /// `{PROVIDER}_HTTP_TIMEOUT`.
    pub http_timeout: Option<f64>,
    /// How many seconds connecting to the provider may take, 5 unless set. Read from
    /// `{PROVIDER}_HTTP_CONNECT_TIMEOUT`.
    pub http_connect_timeout: Option<f64>,
    /// The proxy calls to the provider go through, such as `http://proxy.internal:3128`. Read from
    /// `{PROVIDER}_PROXY`.
    pub proxy: Option<String>,
    /// Where the provider sends the browser after a [`logout`](crate::logout), unless the logout
    /// names another place. A path is relative to the application's URL. Read from
    /// `{PROVIDER}_POST_LOGOUT_REDIRECT_URI`.
    pub post_logout_redirect_uri: Option<String>,
}

impl fmt::Debug for ProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderConfig")
            .field("provider", &self.provider)
            .field("tenant", &self.tenant)
            .field("server_url", &self.server_url)
            .field("realm", &self.realm)
            .field("domain", &self.domain)
            .field("auth_server", &self.auth_server)
            .field("client_id", &self.client_id)
            .field("client_secret", &self.client_secret.as_ref().map(|_| "[redacted]"))
            .field("redirect", &self.redirect)
            .field("base_url", &self.base_url)
            .field("issuer", &self.issuer)
            .field("issuer_validator", &self.issuer_validator)
            .field("scopes", &self.scopes)
            .field("jwt_algorithm", &self.jwt_algorithm)
            .field("jwt_public_key", &self.jwt_public_key)
            .field("verify_jwt", &self.verify_jwt)
            .field("use_nonce", &self.use_nonce)
            .field("token_auth_method", &self.token_auth_method)
            .field("email_claims", &self.email_claims)
            .field("require_email", &self.require_email)
            .field("user_info", &self.user_info)
            .field("logout_token_replay_ttl", &self.logout_token_replay_ttl)
            .field("cache_ttl", &self.cache_ttl)
            .field("clock_skew", &self.clock_skew)
            .field("http_timeout", &self.http_timeout)
            .field("http_connect_timeout", &self.http_connect_timeout)
            .field("proxy", &self.proxy)
            .field("post_logout_redirect_uri", &self.post_logout_redirect_uri)
            .finish()
    }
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

    /// The scopes every login asks for: the configured ones, or else the kind's defaults, with
    /// `openid` first.
    pub(crate) fn all_scopes(&self, kind: &dyn IdentityProvider) -> Vec<String> {
        let configured = if self.scopes.is_empty() {
            kind.default_scopes()
        } else {
            self.scopes.clone()
        };

        let mut scopes = vec!["openid".to_owned()];
        for scope in kind.scopes(configured) {
            if !scopes.contains(&scope) {
                scopes.push(scope);
            }
        }
        scopes
    }

    /// These settings, with `defaults` wherever they set nothing.
    #[must_use]
    pub(crate) fn or(self, defaults: Self) -> Self {
        let list = |list: Vec<String>, default: Vec<String>| if list.is_empty() { default } else { list };

        Self {
            provider: self.provider.or(defaults.provider),
            tenant: self.tenant.or(defaults.tenant),
            server_url: self.server_url.or(defaults.server_url),
            realm: self.realm.or(defaults.realm),
            domain: self.domain.or(defaults.domain),
            auth_server: self.auth_server.or(defaults.auth_server),
            client_id: self.client_id.or(defaults.client_id),
            client_secret: self.client_secret.or(defaults.client_secret),
            redirect: self.redirect.or(defaults.redirect),
            base_url: self.base_url.or(defaults.base_url),
            issuer: self.issuer.or(defaults.issuer),
            issuer_validator: self.issuer_validator.or(defaults.issuer_validator),
            scopes: list(self.scopes, defaults.scopes),
            jwt_algorithm: list(self.jwt_algorithm, defaults.jwt_algorithm),
            jwt_public_key: self.jwt_public_key.or(defaults.jwt_public_key),
            verify_jwt: self.verify_jwt.or(defaults.verify_jwt),
            use_nonce: self.use_nonce.or(defaults.use_nonce),
            token_auth_method: self.token_auth_method.or(defaults.token_auth_method),
            email_claims: list(self.email_claims, defaults.email_claims),
            require_email: self.require_email.or(defaults.require_email),
            user_info: self.user_info.or(defaults.user_info),
            post_logout_redirect_uri: self.post_logout_redirect_uri.or(defaults.post_logout_redirect_uri),
            logout_token_replay_ttl: self.logout_token_replay_ttl.or(defaults.logout_token_replay_ttl),
            cache_ttl: self.cache_ttl.or(defaults.cache_ttl),
            clock_skew: self.clock_skew.or(defaults.clock_skew),
            http_timeout: self.http_timeout.or(defaults.http_timeout),
            http_connect_timeout: self.http_connect_timeout.or(defaults.http_connect_timeout),
            proxy: self.proxy.or(defaults.proxy),
        }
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
    /// Registers a kind of provider under a name, which `{PROVIDER}_PROVIDER` or
    /// [`ProviderConfig::provider`] may then give:
    ///
    /// ```ignore
    /// .with_config(|config, _| {
    ///     config
    ///         .section_mut::<laravel_openid_connect::OpenIdConnectConfig>()
    ///         .identity_provider("mycorp", MyCorp);
    /// })
    /// ```
    pub fn identity_provider(&mut self, name: impl Into<String>, kind: impl IdentityProvider) -> &mut Self {
        self.identity_providers
            .insert(name.into().to_ascii_lowercase(), Arc::new(kind));
        self
    }

    pub(crate) fn from_env(env: &Env) -> Self {
        let names: String = env.get("OIDC_PROVIDERS").unwrap_or_default();
        let providers = names
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(|name| (name.to_owned(), ProviderConfig::from_env(env, name)))
            .collect();

        Self {
            providers,
            ..Self::default()
        }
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
            provider: string("PROVIDER"),
            tenant: string("TENANT"),
            server_url: string("SERVER_URL"),
            realm: string("REALM"),
            domain: string("DOMAIN"),
            auth_server: string("AUTH_SERVER"),
            client_id: string("CLIENT_ID"),
            client_secret: string("CLIENT_SECRET"),
            redirect: string("REDIRECT_URI"),
            base_url,
            issuer,
            issuer_validator: None,
            scopes: list("SCOPES"),
            jwt_algorithm: list("JWT_ALGORITHM"),
            jwt_public_key: string("JWT_PUBLIC_KEY"),
            verify_jwt: env.get(&format!("{prefix}_VERIFY_JWT")),
            use_nonce: env.get(&format!("{prefix}_USE_NONCE")),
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
            logout_token_replay_ttl: env.get(&format!("{prefix}_LOGOUT_TOKEN_REPLAY_TTL")),
            cache_ttl: env.get(&format!("{prefix}_CACHE_TTL")),
            clock_skew: env.get(&format!("{prefix}_CLOCK_SKEW")),
            http_timeout: env.get(&format!("{prefix}_HTTP_TIMEOUT")),
            http_connect_timeout: env.get(&format!("{prefix}_HTTP_CONNECT_TIMEOUT")),
            proxy: string("PROXY"),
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
            ("ACME_ID_CLIENT_ID", "acme-client"),
            ("ACME_ID_CLIENT_SECRET", "s3cr3t"),
            ("ACME_ID_REDIRECT_URI", "/login/acme/callback"),
            ("ACME_ID_ISSUER", "https://issuer.example.com"),
            ("ACME_ID_SCOPES", "email roles,\topenid"),
            ("ACME_ID_POST_LOGOUT_REDIRECT_URI", "/goodbye"),
            ("ACME_ID_EMAIL_CLAIMS", "upn email"),
            ("ACME_ID_REQUIRE_EMAIL", "true"),
            ("OKTA_BASE_URL", "https://example.okta.com"),
            ("OKTA_USER_INFO", "false"),
            ("OKTA_JWT_ALGORITHM", "RS256, ES256"),
            ("OKTA_TOKEN_AUTH_METHOD", "client_secret_post"),
            ("OKTA_VERIFY_JWT", "false"),
            ("OKTA_USE_NONCE", "false"),
            ("OKTA_LOGOUT_TOKEN_REPLAY_TTL", "0"),
            ("OKTA_CACHE_TTL", "600"),
            ("OKTA_CLOCK_SKEW", "30"),
            ("OKTA_HTTP_TIMEOUT", "2.5"),
            ("OKTA_HTTP_CONNECT_TIMEOUT", "1"),
            ("OKTA_PROXY", "http://proxy.internal:3128"),
            ("ACME_ID_TOKEN_AUTH_METHOD", "private_key_jwt"),
        ]));

        let acme = &config.providers["acme-id"];
        assert_eq!(acme.base_url.as_deref(), Some("https://id.example.com"));
        assert_eq!(acme.issuer.as_deref(), Some("https://issuer.example.com"));
        assert_eq!(acme.client_id.as_deref(), Some("acme-client"));
        assert_eq!(acme.redirect.as_deref(), Some("/login/acme/callback"));
        assert!(!format!("{acme:?}").contains("s3cr3t"));
        assert_eq!(acme.all_scopes(&providers::Generic), ["openid", "email", "roles"]);
        assert_eq!(acme.post_logout_redirect_uri.as_deref(), Some("/goodbye"));
        assert_eq!(acme.user_info, None);
        assert_eq!(acme.email_claims, ["upn", "email"]);
        assert_eq!(acme.require_email, Some(true));
        let okta = &config.providers["okta"];
        assert_eq!(okta.user_info, Some(false));
        assert_eq!(okta.jwt_algorithm, ["RS256", "ES256"]);
        assert_eq!(okta.issuer, None);
        assert_eq!(okta.token_auth_method, Some(TokenAuthMethod::ClientSecretPost));
        assert_eq!((okta.verify_jwt, okta.use_nonce), (Some(false), Some(false)));
        assert_eq!((acme.verify_jwt, acme.use_nonce), (None, None));
        assert_eq!(okta.logout_token_replay_ttl, Some(0));
        assert_eq!((okta.cache_ttl, okta.clock_skew), (Some(600), Some(30)));
        assert_eq!((okta.http_timeout, okta.http_connect_timeout), (Some(2.5), Some(1.0)));
        assert_eq!(okta.proxy.as_deref(), Some("http://proxy.internal:3128"));
        assert_eq!((acme.http_timeout, acme.proxy.as_deref()), (None, None));
        assert_eq!(acme.token_auth_method, None);
        assert_eq!(okta.all_scopes(&providers::Generic), ["openid", "email", "profile"]);
    }

    #[test]
    fn a_kind_reads_its_friendlier_settings_and_explicit_ones_win() {
        let config = OpenIdConnectConfig::from_env(&Env::from_iter([
            ("OIDC_PROVIDERS", "staff, sso"),
            ("STAFF_PROVIDER", "keycloak"),
            ("STAFF_SERVER_URL", "https://id.example.com"),
            ("STAFF_REALM", "staff"),
            ("SSO_PROVIDER", "auth0"),
            ("SSO_DOMAIN", "acme.us.auth0.com"),
            ("SSO_TOKEN_AUTH_METHOD", "client_secret_basic"),
        ]));

        let staff = &config.providers["staff"];
        assert_eq!(staff.provider.as_deref(), Some("keycloak"));
        let defaults = config.identity_providers["keycloak"].config_defaults(staff);
        let resolved = staff.clone().or(defaults);
        assert_eq!(
            resolved.base_url.as_deref(),
            Some("https://id.example.com/realms/staff")
        );

        let sso = &config.providers["sso"];
        let resolved = sso.clone().or(config.identity_providers["auth0"].config_defaults(sso));
        assert_eq!(resolved.base_url.as_deref(), Some("https://acme.us.auth0.com"));
        assert_eq!(resolved.token_auth_method, Some(TokenAuthMethod::ClientSecretBasic));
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
