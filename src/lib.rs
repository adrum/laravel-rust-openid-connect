//! OpenID Connect providers for Laravel for Rust's social login.
//!
//! Each provider named in `OIDC_PROVIDERS` becomes a social login provider, configured from its
//! issuer's discovery document. The application's `/auth/{provider}/redirect` and
//! `/auth/{provider}/callback` routes, `social::redirect`, `social::user`, and `social::fake` work
//! for it as they do for Google:
//!
//! ```ini
//! OIDC_PROVIDERS=acme
//! ACME_ISSUER=https://id.example.com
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
//! The profile's `id` is the user's `sub`, and its `raw` holds the ID token's claims together with
//! the user info endpoint's, such as a `roles` claim. A login checks that the ID token was
//! issued by the provider for this client and is current, and that the user info is for the same
//! user.
//!
//! [`logout`] sends the browser to the provider's end session endpoint, and the package's
//! `POST /auth/{provider}/backchannel-logout` route dispatches [`BackchannelLogout`] when the
//! provider ends a session.
//!
//! [`id_jag`] lets the application's own token endpoint accept ID-JAGs from trusted IdPs, for MCP
//! Enterprise-Managed Authorization. It's off unless `OIDC_JWT_BEARER_ID_JAG_ENABLED` is set.

mod config;
mod discovery;
mod driver;
pub mod id_jag;
mod jwt;
mod logout;
mod provider;

pub use config::{OpenIdConnectConfig, ProviderConfig};
pub use discovery::{Issuer, Issuers, Metadata, issuer};
pub use logout::{BackchannelLogout, PendingLogout, backchannel, logout};
pub use provider::OpenIdConnect;
