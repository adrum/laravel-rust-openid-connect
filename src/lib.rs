//! An OpenID Connect client for Laravel for Rust.
//!
//! Each provider named in `OIDC_PROVIDERS` is configured from its issuer's discovery document:
//!
//! ```ini
//! OIDC_PROVIDERS=acme
//! ACME_BASE_URL=https://id.example.com
//! ACME_CLIENT_ID=
//! ACME_CLIENT_SECRET=
//! ```
//!
//! ```ignore
//! laravel::Application::configure().with_providers(|providers| {
//!     providers.add(laravel_openid_connect::OpenIdConnect);
//! })
//! ```
//!
//! [`redirect`] sends the user to the provider with a `state`, a PKCE challenge, and a `nonce`, and
//! [`user`] completes the login on the callback route. It verifies the ID token's signature against
//! the provider's keys, and its issuer, audience, lifetime, `nonce`, and `at_hash`, before it
//! returns the [`User`].
//!
//! Each provider is also registered with social login, so `social::redirect` and `social::user`
//! work for it too. That path checks the ID token's claims but not its signature, since social
//! login doesn't hand its drivers the raw ID token.
//!
//! [`logout`] sends the browser to the provider's end session endpoint, and the package's
//! `POST /auth/{provider}/backchannel-logout` route dispatches [`BackchannelLogout`] when the
//! provider ends a session.

mod config;
mod discovery;
mod driver;
mod jwt;
mod login;
mod logout;
mod pem;
mod provider;
mod providers;

pub use config::{OpenIdConnectConfig, ProviderConfig, TokenAuthMethod};
pub use discovery::{Issuer, Issuers, Metadata, issuer};
pub use login::{Connection, User, connection, redirect, user};
pub use logout::{
    BackchannelLogout, InvalidLogoutToken, PendingLogout, backchannel, logout, validate_logout_state,
    verify_logout_token,
};
pub use provider::OpenIdConnect;
pub use providers::{
    Auth0, DefaultIssuerValidator, Entra, EntraIssuerValidator, Generic, Google, IdentityProvider, IssuerValidator,
    Keycloak, Okta, Telegram,
};

/// A redirect that leaves the application. An Inertia visit fetches responses in the background
/// and can't follow a redirect to another site, so it gets a `409` with `X-Inertia-Location`.
pub(crate) fn leave_for(request: &laravel::http::Request, url: String) -> laravel::http::Redirect {
    if request.header("x-inertia").is_some() {
        return laravel::http::Redirect::to(url.clone())
            .status(409)
            .with_header("x-inertia-location", url);
    }

    laravel::http::Redirect::to(url)
}

/// The request's query parameters.
pub(crate) fn query(request: &laravel::http::Request) -> std::collections::HashMap<String, String> {
    url::form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes())
        .into_owned()
        .collect()
}
