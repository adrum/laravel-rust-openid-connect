//! OpenID Connect Discovery: each provider's endpoints and signing keys, fetched from its issuer
//! and kept in memory.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use laravel::auth::social::{self, Provider};
use laravel::config::social::Credentials;
use laravel::http::client::{Client, reqwest};
use serde::Deserialize;
use serde_json::Value;

use crate::config::ProviderConfig;
use crate::driver::now;
use crate::jwt::{self, JwkSet, Jws};
use crate::providers::{DefaultIssuerValidator, IdentityProvider, IssuerValidator};

/// How long a key set may be reused before an unknown `kid` refetches it, so a burst of forged
/// tokens can't make every request fetch the keys again...
const KEYS_REFETCH_AFTER: i64 = 60;

/// How many seconds the discovery document and the keys are kept, unless `{PROVIDER}_CACHE_TTL`
/// says otherwise.
const DEFAULT_CACHE_TTL: i64 = 3600;

/// What a provider's discovery document says about it.
#[derive(Debug, Clone, Deserialize)]
pub struct Metadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    #[serde(default)]
    pub jwks_uri: Option<String>,
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
    #[serde(default)]
    pub backchannel_logout_supported: bool,
    #[serde(default)]
    pub backchannel_logout_session_supported: bool,
    #[serde(default)]
    pub revocation_endpoint: Option<String>,
    #[serde(default)]
    pub scopes_supported: Vec<String>,
    #[serde(default)]
    pub id_token_signing_alg_values_supported: Vec<String>,
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Vec<String>,
}

/// One provider's issuer, with what discovery last found there.
#[derive(Debug)]
pub struct Issuer {
    provider: Provider,
    url: String,
    settings: ProviderConfig,
    kind: Arc<dyn IdentityProvider>,
    client: Option<Credentials>,
    http: Client,
    /// The configured public key, which replaces the JWKS, or why it can't be read.
    public_key: Option<Result<Arc<JwkSet>, String>>,
    metadata: RwLock<Option<(Arc<Metadata>, i64)>>,
    keys: RwLock<Option<(Arc<JwkSet>, i64)>>,
    discovering: AtomicBool,
}

impl Issuer {
    pub(crate) fn new(
        provider: Provider,
        url: String,
        settings: ProviderConfig,
        kind: Arc<dyn IdentityProvider>,
        client: Option<Credentials>,
    ) -> Self {
        let public_key = settings.jwt_public_key.as_deref().map(|pem| {
            crate::pem::public_key(pem)
                .map(|key| Arc::new(JwkSet { keys: vec![key] }))
                .map_err(|problem| format!("couldn't be checked: the configured public key {problem}"))
        });
        if let Some(Err(problem)) = &public_key {
            tracing::warn!("{provider}'s tokens {problem}");
        }

        let http = http_client(&provider, &settings);

        Self {
            public_key,
            provider,
            url,
            settings,
            kind,
            client,
            http,
            metadata: RwLock::new(None),
            keys: RwLock::new(None),
            discovering: AtomicBool::new(false),
        }
    }

    /// The provider's name.
    #[must_use]
    pub fn provider(&self) -> &Provider {
        &self.provider
    }

    /// The URL discovery reads `/.well-known/openid-configuration` under.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The provider's OAuth client, or `None` when its client ID and secret aren't set.
    pub(crate) fn client(&self) -> Option<&Credentials> {
        self.client.as_ref()
    }

    /// The provider's settings.
    pub(crate) fn settings(&self) -> &ProviderConfig {
        &self.settings
    }

    /// The `iss` the provider's tokens must name: the configured issuer, or else the discovery
    /// document's.
    pub(crate) fn expected_issuer<'a>(&'a self, metadata: &'a Metadata) -> &'a str {
        self.settings.issuer.as_deref().unwrap_or(&metadata.issuer)
    }

    /// The kind of provider.
    pub(crate) fn kind(&self) -> &dyn IdentityProvider {
        &*self.kind
    }

    /// How a token's `iss` is compared with the expected issuer.
    pub(crate) fn issuer_validator(&self) -> &dyn IssuerValidator {
        self.settings
            .issuer_validator
            .as_deref()
            .unwrap_or(&DefaultIssuerValidator)
    }

    /// The scopes every login asks for.
    pub(crate) fn scopes(&self) -> Vec<String> {
        self.settings.all_scopes(&*self.kind)
    }

    /// Whether a login merges the user info endpoint's claims into these: on every login, never,
    /// or, by default, when they hold no email.
    pub(crate) fn wants_user_info(&self, claims: &Value) -> bool {
        self.kind.has_user_info() && self.settings.user_info.unwrap_or_else(|| self.email(claims).is_none())
    }

    /// The user's email: the first of the email claims that holds one, and whether the provider
    /// verified it, which only `email_verified` says, and only of the `email` claim.
    pub(crate) fn email(&self, claims: &Value) -> Option<(String, bool)> {
        let default = ["email".to_owned()];
        let names = if self.settings.email_claims.is_empty() {
            &default[..]
        } else {
            &self.settings.email_claims
        };

        names.iter().find_map(|name| {
            let value = claims
                .get(name)?
                .as_str()
                .filter(|value| !value.is_empty() && self.kind.acceptable_email(value))?;
            let verified = name == "email" && claims.get("email_verified") == Some(&Value::Bool(true));
            Some((value.to_owned(), verified))
        })
    }

    /// Whether a login without an email fails.
    pub(crate) fn requires_email(&self) -> bool {
        self.settings.require_email.unwrap_or(false)
    }

    /// The HTTP client that calls the provider. It follows no redirects, so the client's
    /// credentials only reach the provider.
    pub(crate) fn http(&self) -> &Client {
        &self.http
    }

    /// What discovery last found, or `None` before it first succeeds.
    #[must_use]
    pub fn metadata(&self) -> Option<Arc<Metadata>> {
        let metadata = self.metadata.read().expect("discovery lock");
        metadata.as_ref().map(|(metadata, _)| metadata.clone())
    }

    /// The discovery document, fetched now if it hasn't been yet or is older than
    /// `{PROVIDER}_CACHE_TTL`. When fetching it again fails, the document from before is used until
    /// a fetch succeeds.
    ///
    /// # Errors
    ///
    /// Fails like [`discover`](Self::discover) when no document was fetched before.
    pub async fn ensure(&self) -> Result<Arc<Metadata>, social::Error> {
        let cached = self.metadata.read().expect("discovery lock").clone();
        match cached {
            Some((metadata, fetched_at)) if !self.expired(fetched_at) => Ok(metadata),
            Some((metadata, _)) => match self.discover().await {
                Ok(fresh) => Ok(fresh),
                Err(error) => {
                    tracing::warn!("{error}; using the discovery document fetched before");
                    Ok(metadata)
                }
            },
            None => self.discover().await,
        }
    }

    /// Whether the discovery document is missing or older than `{PROVIDER}_CACHE_TTL`.
    pub(crate) fn is_stale(&self) -> bool {
        let metadata = self.metadata.read().expect("discovery lock");
        metadata
            .as_ref()
            .is_none_or(|(_, fetched_at)| self.expired(*fetched_at))
    }

    /// How many seconds the discovery document and the keys are kept, an hour unless set.
    pub(crate) fn cache_ttl(&self) -> i64 {
        self.settings
            .cache_ttl
            .map_or(DEFAULT_CACHE_TTL, |ttl| i64::try_from(ttl).unwrap_or(i64::MAX))
    }

    fn expired(&self, fetched_at: i64) -> bool {
        now() - fetched_at >= self.cache_ttl()
    }

    /// How far, in seconds, the provider's clock may drift from the application's when checking
    /// a token's `exp`, `nbf`, and `iat`. None unless set.
    pub(crate) fn clock_skew(&self) -> i64 {
        self.settings
            .clock_skew
            .map_or(0, |skew| i64::try_from(skew).unwrap_or(i64::MAX))
    }

    /// Fetches the discovery document from `{issuer}/.well-known/openid-configuration` and keeps
    /// it, replacing what an earlier discovery found.
    ///
    /// # Errors
    ///
    /// Fails with [`social::Error::Provider`] when the URL isn't `https`, or the issuer can't be
    /// reached or its document can't be read. The document's `issuer` may differ from the URL, such as Entra's
    /// `{tenantid}` template or Auth0's trailing slash: it's what tokens' `iss` must match, unless
    /// `{PROVIDER}_ISSUER` names another.
    pub async fn discover(&self) -> Result<Arc<Metadata>, social::Error> {
        secure(&self.url).map_err(|problem| self.error(problem))?;
        let url = format!("{}/.well-known/openid-configuration", self.url.trim_end_matches('/'));
        let metadata: Metadata = self
            .http
            .get(&url)
            .accept_json()
            .ensure_successful()
            .send()
            .await
            .and_then(|response| response.json())
            .map_err(|error| self.error(format!("couldn't read the discovery document at {url}: {error}")))?;
        let metadata = Arc::new(metadata);
        *self.metadata.write().expect("discovery lock") = Some((metadata.clone(), now()));
        Ok(metadata)
    }

    /// Starts a discovery in the background, unless one is running, for the synchronous parts of
    /// a login that can't wait for it.
    pub(crate) fn discover_in_background(self: &Arc<Self>) {
        if self.discovering.swap(true, Ordering::AcqRel) {
            return;
        }
        let issuer = self.clone();
        let started = laravel::task::background(async move {
            let discovered = issuer.discover().await;
            issuer.discovering.store(false, Ordering::Release);
            discovered.map(|_| ()).map_err(Into::into)
        });
        if started.is_err() {
            self.discovering.store(false, Ordering::Release);
        }
    }

    /// Decodes a JWT from the provider and checks its signature against the provider's keys. A
    /// `kid` the cached keys lack, or a signature none of them verify, refetches the keys, at most
    /// once a minute, since providers rotate their keys.
    pub(crate) async fn verify<'a>(&self, token: &'a str) -> Result<Jws<'a>, String> {
        let jws = Jws::decode(token)?;
        let alg = jws.header.alg.as_str();
        if !jwt::ALGORITHMS.contains(&alg) {
            return Err(format!("is signed with `{alg}`, which isn't accepted"));
        }
        let metadata = self
            .ensure()
            .await
            .map_err(|error| format!("couldn't be checked: {error}"))?;
        let allowed = jwt::allowed_algorithms(
            &self.settings.jwt_algorithm,
            &metadata.id_token_signing_alg_values_supported,
        );
        if !allowed.iter().any(|allowed| allowed == alg) {
            return Err(format!(
                "is signed with `{alg}`, not one of the allowed {}",
                allowed.join(", ")
            ));
        }

        if let Some(public_key) = &self.public_key {
            let keys = public_key.as_ref().map_err(Clone::clone)?;
            return if verified_by(&jws, keys) {
                Ok(jws)
            } else {
                Err(unverified(&jws, keys))
            };
        }

        let cached = self.keys.read().expect("keys lock").clone();
        let fresh = cached.as_ref().filter(|(_, fetched_at)| !self.expired(*fetched_at));
        if let Some((keys, fetched_at)) = fresh {
            if verified_by(&jws, keys) {
                return Ok(jws);
            }
            if now() - fetched_at < KEYS_REFETCH_AFTER {
                return Err(unverified(&jws, keys));
            }
        }

        // Keys fetched again for a token they lack may have been rotated, so caches between here
        // and the provider are skipped too...
        let keys = self
            .fetch_keys(fresh.is_some())
            .await
            .map_err(|error| format!("couldn't be checked: {error}"))?;
        if verified_by(&jws, &keys) {
            return Ok(jws);
        }
        Err(unverified(&jws, &keys))
    }

    async fn fetch_keys(&self, rotated: bool) -> Result<Arc<JwkSet>, social::Error> {
        let metadata = self.ensure().await?;
        let Some(jwks_uri) = &metadata.jwks_uri else {
            let prefix = laravel::config::social::Social::env_prefix(self.provider.as_str());
            return Err(self.error(format!(
                "the discovery document has no `jwks_uri`: set {prefix}_JWT_PUBLIC_KEY"
            )));
        };
        let mut request = self.http.get(jwks_uri).accept_json();
        if rotated {
            request = request.header("cache-control", "no-cache").header("pragma", "no-cache");
        }
        let keys: JwkSet = request
            .ensure_successful()
            .send()
            .await
            .and_then(|response| response.json())
            .map_err(|error| self.error(format!("couldn't read the keys at {jwks_uri}: {error}")))?;

        let keys = Arc::new(keys);
        *self.keys.write().expect("keys lock") = Some((keys.clone(), now()));
        Ok(keys)
    }

    pub(crate) fn error(&self, message: impl std::fmt::Display) -> social::Error {
        social::Error::Provider(format!("{}: {message}", self.provider))
    }
}

/// The client that calls the provider: it follows no redirects, so the client's credentials only
/// reach the provider, waits as long as the provider's timeouts say, ten seconds for a response and
/// five to connect unless set, and goes through its proxy, if any.
fn http_client(provider: &Provider, settings: &ProviderConfig) -> Client {
    let seconds = |value: Option<f64>, default: f64| {
        std::time::Duration::from_secs_f64(
            value
                .filter(|value| value.is_finite() && *value >= 0.0)
                .unwrap_or(default),
        )
    };
    let proxy = settings
        .proxy
        .as_deref()
        .and_then(|url| match reqwest::Proxy::all(url) {
            Ok(proxy) => Some(proxy),
            Err(error) => {
                tracing::warn!("{provider}'s proxy `{url}` is invalid, so it's not used: {error}");
                None
            }
        });

    Client::new()
        .timeout(seconds(settings.http_timeout, 10.0))
        .connect_timeout(seconds(settings.http_connect_timeout, 5.0))
        .configure_transport(move |transport| {
            let transport = transport.redirect(reqwest::redirect::Policy::none());
            match &proxy {
                Some(proxy) => transport.proxy(proxy.clone()),
                None => transport,
            }
        })
}

/// Checks that the base URL uses `https`. Every endpoint comes from it, so a plaintext issuer would
/// expose discovery, the keys, and the token exchange to tampering. Loopback hosts may use `http`,
/// so local development works.
fn secure(url: &str) -> Result<(), String> {
    let parsed = url::Url::parse(url).map_err(|error| format!("the base URL `{url}` is invalid: {error}"))?;
    let loopback = match parsed.host() {
        Some(url::Host::Domain(host)) => {
            host.eq_ignore_ascii_case("localhost") || host.to_ascii_lowercase().ends_with(".localhost")
        }
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };

    match parsed.scheme() {
        "https" => Ok(()),
        "http" if loopback => Ok(()),
        scheme => Err(format!(
            "the base URL must use https, not {scheme}; only loopback hosts may use http"
        )),
    }
}

/// Whether one of the keys that fit the token verifies its signature.
fn verified_by(jws: &Jws<'_>, keys: &JwkSet) -> bool {
    let candidates = keys.candidates(jws.header.kid.as_deref(), &jws.header.alg);
    candidates.into_iter().any(|key| jws.verify(key).is_ok())
}

/// Why no key verified the token: the provider has no key that fits it, or its signature is
/// invalid.
fn unverified(jws: &Jws<'_>, keys: &JwkSet) -> String {
    if keys.candidates(jws.header.kid.as_deref(), &jws.header.alg).is_empty() {
        return match jws.header.kid.as_deref() {
            Some(kid) => format!("is signed by the key `{kid}`, which the provider doesn't publish"),
            None => format!(
                "is signed with `{}`, which none of the provider's keys fit",
                jws.header.alg
            ),
        };
    }
    "has an invalid signature".into()
}

/// Every OpenID Connect provider's issuer, by provider name. The service provider registers it in
/// the container.
#[derive(Debug, Default)]
pub struct Issuers(pub(crate) BTreeMap<Provider, Arc<Issuer>>);

impl Issuers {
    /// The provider's issuer, or `None` when it isn't an OpenID Connect provider.
    #[must_use]
    pub fn get(&self, provider: &Provider) -> Option<&Arc<Issuer>> {
        self.0.get(provider)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Arc<Issuer>> {
        self.0.values()
    }
}

/// The OpenID Connect provider's issuer.
///
/// # Errors
///
/// Fails with [`social::Error::UnknownProvider`], a `404`, when no OpenID Connect provider is
/// registered under the name.
pub async fn issuer(provider: impl Into<Provider>) -> laravel::Result<Arc<Issuer>> {
    let provider = provider.into();
    let issuers = laravel::resolve::<Issuers>().await?;

    issuers
        .get(&provider)
        .cloned()
        .ok_or_else(|| social::Error::UnknownProvider(provider).into())
}

/// Discovers every provider whose document is missing or older than its cache TTL, as the
/// `openid-connect:discover` tick does in the server and queue workers. One provider failing
/// doesn't stop the others.
pub(crate) async fn refresh(issuers: laravel::container::Inject<Issuers>) -> laravel::Result<()> {
    for issuer in issuers.iter().filter(|issuer| issuer.is_stale()) {
        if let Err(error) = issuer.discover().await {
            laravel::report(error);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_base_url_must_use_https_except_on_loopback_hosts() {
        assert!(secure("https://id.example.com").is_ok());
        assert!(secure("http://localhost:8080/realms/dev").is_ok());
        assert!(secure("http://keycloak.localhost").is_ok());
        assert!(secure("http://127.0.0.1:9000").is_ok());
        assert!(secure("http://[::1]:9000").is_ok());

        assert!(secure("http://id.example.com").unwrap_err().contains("https"));
        assert!(secure("http://localhost.example.com").is_err());
        assert!(secure("ftp://localhost").is_err());
        assert!(secure("id.example.com").is_err());
    }
}
