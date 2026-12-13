# laravel-openid-connect

OpenID Connect providers for [Laravel for Rust](https://laravel.com/rust/docs)'s [social login](https://laravel.com/rust/docs/social-login).

Each provider you name becomes a social login provider, configured from its issuer's discovery document. Your `/auth/{provider}/redirect` and `/auth/{provider}/callback` routes, `social::redirect`, `social::user`, and `social::fake` work for it just as they do for Google.

- Discovery from `{issuer}/.well-known/openid-configuration`, refreshed hourly
- ID token checks: issuer, audience, `azp`, and lifetime
- User info claims merged into the profile when their `sub` matches the ID token
- RP-initiated logout through the provider's end session endpoint
- Back-channel logout with signed logout tokens (RS256, RS384, RS512, ES256), checked for replays

## Installation

```shell
cargo add laravel-openid-connect
```

Register the service provider in `src/app.rs`:

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(laravel_openid_connect::OpenIdConnect);
    })
```

## Configuration

Name your providers in `OIDC_PROVIDERS`. Each one reads its settings from variables named after it, the same way social login reads its client:

```ini
OIDC_PROVIDERS=acme

ACME_ISSUER=https://id.example.com
ACME_CLIENT_ID=
ACME_CLIENT_SECRET=

# Optional
ACME_SCOPES=roles                      # added to openid, email, and profile
ACME_USER_INFO=true                    # merge the user info endpoint's claims
ACME_POST_LOGOUT_REDIRECT_URI=/        # where the provider sends users after logout
ACME_REDIRECT_URI=/auth/acme/callback  # social login's callback, if it differs
```

The issuer must match the discovery document's `issuer` exactly. Register `https://your-app.test/auth/acme/callback` as the client's redirect URI with the provider.

You can also add providers in code:

```rust
use laravel_openid_connect::{OpenIdConnectConfig, ProviderConfig};

Application::configure()
    .with_config(|config, _| {
        config
            .section_mut::<OpenIdConnectConfig>()
            .providers
            .insert("okta".into(), ProviderConfig::new("https://example.okta.com"));
    })
```

## Logging in

Follow the [social login guide](https://laravel.com/rust/docs/social-login). The profile from `social::user` has:

- `id`: the user's `sub`
- `name`, `nickname` (`preferred_username`), and `avatar` (`picture`)
- `email`, verified only when the provider sends `email_verified: true`
- `raw`: the ID token's claims together with the user info claims, such as `sid` or a custom `roles` claim

Look users up by `provider` and `id`, and link existing accounts only through `verified_email()`.

## Logging out

After logging the user out of your app, send them to the provider's end session endpoint:

```rust
pub async fn destroy(auth: Auth<User>, request: Request) -> laravel::Result<Redirect> {
    auth.logout().await?;

    laravel_openid_connect::logout("acme")
        .return_to("/")
        .redirect(&request)
        .await
}
```

Inertia visits get a `409` with `X-Inertia-Location`, so the browser leaves with a full page load.

## Back-channel logout

The package registers `POST /auth/{provider}/backchannel-logout`. Register that URL with the provider as the client's back-channel logout URI. A verified logout token dispatches `BackchannelLogout`; your app ends the matching sessions in a listener:

```rust
use laravel::event::{Event, listener};
use laravel_openid_connect::BackchannelLogout;

#[listener]
pub async fn end_sessions(logout: Event<BackchannelLogout>) -> laravel::Result<()> {
    // Find the user by `logout.provider` and `logout.subject`, then end their sessions...
    Ok(())
}
```

The replay check stores each token's `jti` in the cache, so use a shared store such as Redis or the database when you run more than one process.

## Limitations

These come from laravel-rust 0.3, whose `social::Tokens` doesn't expose the raw ID token:

- The ID token's signature isn't checked. It comes straight from the token endpoint over TLS, which OpenID Connect Core 3.1.3.7 accepts instead.
- Logout can't send `id_token_hint` on its own. Providers that require it may ask the user to confirm and ignore `return_to`. Pass a token with `.id_token_hint(..)` if you have one.
- There is no `nonce`. Social login's PKCE protects the code exchange instead.

A login that arrives before the first discovery finishes gets a `502`, and discovery starts in the background for the next attempt.

## Testing

`social::fake()` works for these providers like any other:

```rust
let social = social::fake().with("acme", social::User::fake("42").verified_email("taylor@example.com"));
```

## License

MIT
