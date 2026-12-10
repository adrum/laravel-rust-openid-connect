//! The package's service provider.

use std::collections::BTreeMap;
use std::sync::Arc;

use laravel::auth::social::Provider;
use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel::http::middleware::PreventRequestForgery;
use laravel::prelude::*;

use crate::OpenIdConnectConfig;
use crate::discovery::{self, Issuer, Issuers};
use crate::driver::OpenIdDriver;
use crate::id_jag::{IdJagConfig, IdJagKeys};
use crate::logout;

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
        config.set(IdJagConfig::from_env(env));
    }

    fn register(&self, app: &mut Registrar) {
        let providers = app.config().section::<OpenIdConnectConfig>().providers.clone();
        let mut issuers = BTreeMap::new();

        for (name, settings) in providers {
            let provider = Provider::from(name);
            let issuer = Arc::new(Issuer::new(provider.clone(), &settings.issuer));
            issuers.insert(provider.clone(), issuer.clone());

            app.social()
                .extend(provider, move |config| OpenIdDriver::new(issuer, &settings, config));
        }

        app.instance(Issuers(issuers));
        app.instance(IdJagKeys::default());
        app.ticks()
            .every(1.hour(), discovery::refresh)
            .name("openid-connect:discover")
            .immediately()
            .jitter(5.minutes());
        app.routing().web(|route| {
            route
                .post("/auth/{provider}/backchannel-logout", logout::backchannel)
                .without_middleware::<PreventRequestForgery>();
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let _ = app;
        laravel::config()
            .section::<IdJagConfig>()
            .validate()
            .map_err(laravel::Error::msg)
    }
}
