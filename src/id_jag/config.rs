//! The settings for accepting ID-JAGs, a config section read from `OIDC_JWT_BEARER_ID_JAG_*`.
//!
//! ```ini
//! OIDC_JWT_BEARER_ID_JAG_ENABLED=true
//! OIDC_JWT_BEARER_ID_JAG_RESOURCES=https://app.example.com/mcp
//! OIDC_JWT_BEARER_ID_JAG_TRUSTED_ISSUERS=acme-id
//!
//! OIDC_JWT_BEARER_ID_JAG_ACME_ID_ISSUER=https://id.example.com
//! OIDC_JWT_BEARER_ID_JAG_ACME_ID_SUBJECT_CLAIM=public_id
//! OIDC_JWT_BEARER_ID_JAG_ACME_ID_ALLOW_EMAIL_FALLBACK=true
//! ```

use std::collections::{BTreeMap, BTreeSet};

use laravel::config::Env;

const PREFIX: &str = "OIDC_JWT_BEARER_ID_JAG";

/// The algorithms an ID-JAG may be signed with when configured. `none`, the HMAC algorithms, and
/// anything this package can't verify are never accepted.
pub(crate) const SUPPORTED_ALGORITHMS: [&str; 4] = ["RS256", "RS384", "RS512", "ES256"];

/// How the authorization server accepts ID-JAGs through the JWT bearer grant.
#[derive(Debug, Clone)]
pub struct IdJagConfig {
    /// Whether ID-JAGs are accepted. Off by default. Read from `OIDC_JWT_BEARER_ID_JAG_ENABLED`.
    pub enabled: bool,
    /// This authorization server's issuer identifier, which an ID-JAG's `aud` must equal exactly.
    /// Read from `OIDC_JWT_BEARER_ID_JAG_AUDIENCE`, or `APP_URL` without its trailing slash.
    pub audience: Option<String>,
    /// The algorithms an ID-JAG may be signed with, `RS256` and `ES256` by default. Read from
    /// `OIDC_JWT_BEARER_ID_JAG_ALGORITHMS`.
    pub algorithms: Vec<String>,
    /// Seconds of clock skew allowed on `exp`, `iat`, and `nbf`, 60 by default.
    pub leeway: u64,
    /// The longest an ID-JAG may be valid for, from `iat` to `exp`, in seconds. 600 by default.
    pub max_lifetime: u64,
    /// The resources this server issues tokens for. Read from `OIDC_JWT_BEARER_ID_JAG_RESOURCES`.
    pub resources: Vec<String>,
    /// The resource a token is for when neither the ID-JAG nor the request names one.
    pub default_resource: Option<String>,
    /// Whether the token endpoint issues a refresh token too. Off by default, since the draft
    /// says it SHOULD NOT: the client presents a new ID-JAG instead. The application acts on it.
    pub issue_refresh_token: bool,
    /// Whether only confidential clients may present an ID-JAG. On by default.
    pub require_confidential_client: bool,
    /// How long an issuer's keys are reused, in seconds. 3600 by default.
    pub jwks_cache_ttl: u64,
    /// Lets key and discovery fetches reach private and loopback addresses over plain HTTP, for
    /// local development only. Off by default.
    pub allow_private_hosts: bool,
    /// The issuers whose ID-JAGs are accepted, by name.
    pub trusted_issuers: BTreeMap<String, TrustedIssuer>,
    /// Problems reading the environment, reported when the application boots.
    pub(crate) env_errors: Vec<String>,
}

/// An issuer whose ID-JAGs are accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedIssuer {
    /// The issuer identifier, which the ID-JAG's `iss` must equal exactly. Read from
    /// `OIDC_JWT_BEARER_ID_JAG_{NAME}_ISSUER`.
    pub issuer: String,
    /// Where the issuer's keys are. Without one, they're found through the issuer's
    /// `oauth-authorization-server` metadata, then its `openid-configuration`.
    pub jwks_uri: Option<String>,
    /// The clients that may present this issuer's ID-JAGs. Empty allows any client.
    pub allowed_client_ids: Vec<String>,
    /// The claim that identifies the user, `sub` by default.
    pub subject_claim: String,
    /// Whether the subject resolver may match users by email when the subject claim matches none.
    pub allow_email_fallback: bool,
    /// Whether an email counts as verified without `email_verified: true`, for issuers that don't
    /// send it.
    pub trust_unverified_email: bool,
}

impl TrustedIssuer {
    #[must_use]
    pub fn new(issuer: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            jwks_uri: None,
            allowed_client_ids: Vec::new(),
            subject_claim: "sub".into(),
            allow_email_fallback: false,
            trust_unverified_email: false,
        }
    }

    /// Whether the client may present this issuer's ID-JAGs.
    #[must_use]
    pub fn allows_client(&self, client_id: &str) -> bool {
        self.allowed_client_ids.is_empty() || self.allowed_client_ids.iter().any(|allowed| allowed == client_id)
    }
}

impl Default for IdJagConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            audience: None,
            algorithms: vec!["RS256".into(), "ES256".into()],
            leeway: 60,
            max_lifetime: 600,
            resources: Vec::new(),
            default_resource: None,
            issue_refresh_token: false,
            require_confidential_client: true,
            jwks_cache_ttl: 3600,
            allow_private_hosts: false,
            trusted_issuers: BTreeMap::new(),
            env_errors: Vec::new(),
        }
    }
}

impl IdJagConfig {
    pub(crate) fn from_env(env: &Env) -> Self {
        let defaults = Self::default();
        let get = |name: &str| format!("{PREFIX}_{name}");
        let mut env_errors = Vec::new();

        let audience = env
            .get::<String>(&get("AUDIENCE"))
            .or_else(|| {
                env.get::<String>("APP_URL")
                    .map(|url| url.trim_end_matches('/').to_owned())
            })
            .filter(|audience| !audience.is_empty());

        let mut trusted_issuers = BTreeMap::new();
        let mut prefixes = BTreeSet::new();
        for name in list(env.get(&get("TRUSTED_ISSUERS"))) {
            if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                env_errors.push(format!(
                    "the trusted issuer name `{name}` may only have letters, digits, `-`, and `_`"
                ));
                continue;
            }
            let prefix = format!("{PREFIX}_{}", name.to_ascii_uppercase().replace('-', "_"));
            if !prefixes.insert(prefix.clone()) {
                env_errors.push(format!("the trusted issuer `{name}` reads {prefix}_* like another one"));
                continue;
            }
            let Some(issuer) = env
                .get::<String>(&format!("{prefix}_ISSUER"))
                .filter(|issuer| !issuer.is_empty())
            else {
                env_errors.push(format!("set {prefix}_ISSUER for the trusted issuer `{name}`"));
                continue;
            };

            trusted_issuers.insert(
                name,
                TrustedIssuer {
                    issuer,
                    jwks_uri: env.get(&format!("{prefix}_JWKS_URI")),
                    allowed_client_ids: list(env.get(&format!("{prefix}_ALLOWED_CLIENT_IDS"))),
                    subject_claim: env
                        .get::<String>(&format!("{prefix}_SUBJECT_CLAIM"))
                        .filter(|claim| !claim.is_empty())
                        .unwrap_or_else(|| "sub".into()),
                    allow_email_fallback: env.get(&format!("{prefix}_ALLOW_EMAIL_FALLBACK")).unwrap_or(false),
                    trust_unverified_email: env.get(&format!("{prefix}_TRUST_UNVERIFIED_EMAIL")).unwrap_or(false),
                },
            );
        }

        let algorithms = list(env.get(&get("ALGORITHMS")));

        Self {
            enabled: env.get(&get("ENABLED")).unwrap_or(defaults.enabled),
            audience,
            algorithms: if algorithms.is_empty() {
                defaults.algorithms
            } else {
                algorithms
            },
            leeway: env.get(&get("LEEWAY")).unwrap_or(defaults.leeway),
            max_lifetime: env.get(&get("MAX_LIFETIME")).unwrap_or(defaults.max_lifetime),
            resources: list(env.get(&get("RESOURCES"))),
            default_resource: env
                .get::<String>(&get("DEFAULT_RESOURCE"))
                .filter(|resource| !resource.is_empty()),
            issue_refresh_token: env
                .get(&get("ISSUE_REFRESH_TOKEN"))
                .unwrap_or(defaults.issue_refresh_token),
            require_confidential_client: env
                .get(&get("REQUIRE_CONFIDENTIAL_CLIENT"))
                .unwrap_or(defaults.require_confidential_client),
            jwks_cache_ttl: env.get(&get("JWKS_CACHE_TTL")).unwrap_or(defaults.jwks_cache_ttl),
            allow_private_hosts: env
                .get(&get("ALLOW_PRIVATE_HOSTS"))
                .unwrap_or(defaults.allow_private_hosts),
            trusted_issuers,
            env_errors,
        }
    }

    /// Checks the settings when ID-JAGs are enabled, so a mistake stops the application from
    /// booting instead of refusing every ID-JAG.
    pub(crate) fn validate(&self) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }

        let mut problems = self.env_errors.clone();
        if self.audience.as_deref().is_none_or(str::is_empty) {
            problems.push(format!(
                "set {PREFIX}_AUDIENCE or APP_URL to this authorization server's issuer"
            ));
        }
        if self.algorithms.is_empty() {
            problems.push("allow at least one algorithm".into());
        }
        for algorithm in &self.algorithms {
            if !SUPPORTED_ALGORITHMS.contains(&algorithm.as_str()) {
                problems.push(format!(
                    "the algorithm `{algorithm}` isn't supported; use any of {}",
                    SUPPORTED_ALGORITHMS.join(", ")
                ));
            }
        }
        if let Some(resource) = &self.default_resource
            && !self.resources.contains(resource)
        {
            problems.push(format!("the default resource `{resource}` isn't one of the resources"));
        }
        let mut issuers = BTreeSet::new();
        for (name, trusted) in &self.trusted_issuers {
            if trusted.issuer.is_empty() {
                problems.push(format!("the trusted issuer `{name}` has no issuer"));
            } else if !issuers.insert(trusted.issuer.as_str()) {
                problems.push(format!("the issuer `{}` is trusted twice", trusted.issuer));
            }
            if trusted.subject_claim.is_empty() {
                problems.push(format!("the trusted issuer `{name}` has no subject claim"));
            }
        }

        if problems.is_empty() {
            Ok(())
        } else {
            Err(format!("ID-JAGs can't be accepted: {}", problems.join("; ")))
        }
    }

    /// The trusted issuer with this issuer identifier.
    pub(crate) fn trusted_issuer(&self, issuer: &str) -> Option<(&str, &TrustedIssuer)> {
        self.trusted_issuers
            .iter()
            .find(|(_, trusted)| trusted.issuer == issuer)
            .map(|(name, trusted)| (name.as_str(), trusted))
    }
}

fn list(value: Option<String>) -> Vec<String> {
    value
        .unwrap_or_default()
        .split([',', ' '])
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> Env {
        Env::from_iter(pairs.iter().copied())
    }

    #[test]
    fn settings_are_read_from_the_shared_variable_names() {
        let config = IdJagConfig::from_env(&env(&[
            ("APP_URL", "https://app.example.com/"),
            ("OIDC_JWT_BEARER_ID_JAG_ENABLED", "true"),
            (
                "OIDC_JWT_BEARER_ID_JAG_RESOURCES",
                "https://app.example.com/mcp, https://app.example.com/api",
            ),
            ("OIDC_JWT_BEARER_ID_JAG_DEFAULT_RESOURCE", "https://app.example.com/mcp"),
            ("OIDC_JWT_BEARER_ID_JAG_LEEWAY", "30"),
            ("OIDC_JWT_BEARER_ID_JAG_TRUSTED_ISSUERS", "acme-id partner"),
            ("OIDC_JWT_BEARER_ID_JAG_ACME_ID_ISSUER", "https://id.example.com"),
            ("OIDC_JWT_BEARER_ID_JAG_ACME_ID_SUBJECT_CLAIM", "public_id"),
            ("OIDC_JWT_BEARER_ID_JAG_ACME_ID_ALLOW_EMAIL_FALLBACK", "true"),
            (
                "OIDC_JWT_BEARER_ID_JAG_PARTNER_ISSUER",
                "https://identity.example.com/issuers/org",
            ),
            ("OIDC_JWT_BEARER_ID_JAG_PARTNER_ALLOWED_CLIENT_IDS", "partner,hub"),
            ("OIDC_JWT_BEARER_ID_JAG_PARTNER_TRUST_UNVERIFIED_EMAIL", "true"),
        ]));

        assert_eq!(config.validate(), Ok(()));
        assert!(config.enabled);
        assert_eq!(config.audience.as_deref(), Some("https://app.example.com"));
        assert_eq!(config.algorithms, ["RS256", "ES256"]);
        assert_eq!(config.leeway, 30);
        assert_eq!(config.max_lifetime, 600);
        assert_eq!(config.resources.len(), 2);
        assert!(config.require_confidential_client);
        assert!(!config.issue_refresh_token);

        let acme = &config.trusted_issuers["acme-id"];
        assert_eq!(acme.subject_claim, "public_id");
        assert!(acme.allow_email_fallback);
        assert!(acme.allows_client("anyone"));
        let partner = &config.trusted_issuers["partner"];
        assert_eq!(partner.subject_claim, "sub");
        assert!(partner.trust_unverified_email);
        assert!(partner.allows_client("hub"));
        assert!(!partner.allows_client("someone-else"));
    }

    #[test]
    fn the_audience_variable_is_used_exactly() {
        let config = IdJagConfig::from_env(&env(&[
            ("APP_URL", "https://app.example.com"),
            ("OIDC_JWT_BEARER_ID_JAG_AUDIENCE", "https://auth.example.com/"),
        ]));

        assert_eq!(config.audience.as_deref(), Some("https://auth.example.com/"));
    }

    #[test]
    fn mistakes_stop_the_application_from_booting_only_when_enabled() {
        let pairs = [
            ("OIDC_JWT_BEARER_ID_JAG_ALGORITHMS", "RS256,ES384,none"),
            ("OIDC_JWT_BEARER_ID_JAG_RESOURCES", "https://app.example.com/mcp"),
            (
                "OIDC_JWT_BEARER_ID_JAG_DEFAULT_RESOURCE",
                "https://elsewhere.example.com",
            ),
            (
                "OIDC_JWT_BEARER_ID_JAG_TRUSTED_ISSUERS",
                "acme-id,acme_id,missing,two,bad.name",
            ),
            ("OIDC_JWT_BEARER_ID_JAG_ACME_ID_ISSUER", "https://id.example.com"),
            ("OIDC_JWT_BEARER_ID_JAG_TWO_ISSUER", "https://id.example.com"),
        ];
        assert_eq!(IdJagConfig::from_env(&env(&pairs)).validate(), Ok(()));

        let enabled = [&pairs[..], &[("OIDC_JWT_BEARER_ID_JAG_ENABLED", "true")]].concat();
        let problem = IdJagConfig::from_env(&env(&enabled)).validate().unwrap_err();

        for expected in [
            "AUDIENCE or APP_URL",
            "`ES384` isn't supported",
            "`none` isn't supported",
            "default resource",
            "`acme_id` reads OIDC_JWT_BEARER_ID_JAG_ACME_ID_* like another one",
            "set OIDC_JWT_BEARER_ID_JAG_MISSING_ISSUER",
            "`bad.name`",
            "`https://id.example.com` is trusted twice",
        ] {
            assert!(problem.contains(expected), "{expected} is missing from: {problem}");
        }
    }
}
