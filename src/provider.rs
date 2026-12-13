//! The package's service provider.

use std::collections::BTreeMap;
use std::sync::Arc;

use laravel::auth::social::Provider;
use laravel::config::social::Credentials;
use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::http::middleware::PreventRequestForgery;
use laravel::prelude::*;

use crate::OpenIdConnectConfig;
use crate::discovery::{self, Issuer, Issuers};
use crate::driver::OpenIdDriver;
use crate::logout;
use crate::providers::{self, IdentityProvider};

/// The OpenID Connect service provider. It registers each configured provider with social login,
/// a tick that discovers them in the server and queue workers, and the back-channel logout route.
///
/// ```ignore
/// laravel::Application::configure().with_providers(|providers| {
///     providers.add(laravel_openid_connect::OpenIdConnect);
/// })
/// ```
#[derive(Debug, Default, Clone, Copy)]
pub struct OpenIdConnect;

impl ServiceProvider for OpenIdConnect {
    fn config(&self, config: &mut Config, env: &Env) {
        config.set(OpenIdConnectConfig::from_env(env));
    }

    fn register(&self, app: &mut Registrar) {
        let config = app.config().section::<OpenIdConnectConfig>().clone();
        let providers = config.providers;
        let mut issuers = BTreeMap::new();

        for (name, settings) in providers {
            let provider = Provider::from(name);
            let prefix = laravel::config::social::Social::env_prefix(provider.as_str());
            let kind: Arc<dyn IdentityProvider> = match settings.provider.as_deref() {
                None => Arc::new(providers::Generic),
                Some(kind) => match config.identity_providers.get(&kind.to_ascii_lowercase()) {
                    Some(kind) => kind.clone(),
                    None => {
                        let known: Vec<_> = config.identity_providers.keys().map(String::as_str).collect();
                        tracing::warn!(
                            "{prefix}_PROVIDER is `{kind}`, which isn't one of {}: the `{provider}` OpenID Connect provider is off",
                            known.join(", ")
                        );
                        continue;
                    }
                },
            };
            let defaults = kind.config_defaults(&settings);
            let settings = settings.or(defaults);
            let Some(url) = settings.base_url.clone() else {
                tracing::warn!("set {prefix}_BASE_URL to log in with the `{provider}` OpenID Connect provider");
                continue;
            };
            let client = credentials(&settings, app.config().social.client(provider.as_str()));
            let issuer = Arc::new(Issuer::new(provider.clone(), url, settings, kind, client));
            issuers.insert(provider.clone(), issuer.clone());

            app.social().extend(provider, move |_| OpenIdDriver::new(issuer));
        }

        // The tick discovers each provider again once its cache TTL passes, so it runs as often as
        // the shortest one asks, between once a minute and once an hour...
        let every = issuers
            .values()
            .map(|issuer| issuer.cache_ttl())
            .min()
            .unwrap_or(3600)
            .clamp(60, 3600);
        app.instance(Issuers(issuers));
        app.ticks()
            .every(every.seconds(), discovery::refresh)
            .name("openid-connect:discover")
            .immediately()
            .jitter((every / 10).seconds());
        app.routing().web(|route| {
            route
                .post("/auth/{provider}/backchannel-logout", logout::backchannel)
                .without_middleware::<PreventRequestForgery>();
        });
    }
}

/// The provider's OAuth client: its own settings, else social login's. Without a secret, it's a
/// public client that relies on PKCE.
fn credentials(settings: &crate::ProviderConfig, social: Option<&Credentials>) -> Option<Credentials> {
    Some(Credentials {
        client_id: settings
            .client_id
            .clone()
            .or_else(|| social.map(|client| client.client_id.clone()))?,
        client_secret: settings
            .client_secret
            .clone()
            .or_else(|| social.map(|client| client.client_secret.clone()))
            .unwrap_or_default(),
        redirect: settings
            .redirect
            .clone()
            .or_else(|| social.and_then(|client| client.redirect.clone())),
    })
}
