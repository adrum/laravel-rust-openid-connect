# laravel-openid-connect

An OpenID Connect client for [Laravel for Rust](https://laravel.com/rust/docs). Each provider you name is configured from its issuer's discovery document, and its logins are checked the way OpenID Connect asks.

- Discovery from `{base_url}/.well-known/openid-configuration`, cached with the keys for an hour
- The authorization code flow with `state`, PKCE (`S256`), and a `nonce`, kept in the session
- ID tokens verified against the provider's JWKS (RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512, EdDSA), with keys fetched again when the provider rotates them
- ID token checks: `iss`, `aud`, `azp`, `exp`, `nbf`, `iat`, `nonce`, `at_hash`, and `sub`
- User info claims merged in when the ID token has no email, once their `sub` matches the ID token
- Each provider also registered with [social login](https://laravel.com/rust/docs/social-login), for apps that only need sign-in
- RP-initiated logout through the provider's end session endpoint
- Back-channel logout with signed logout tokens, checked for replays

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

Name your providers in `OIDC_PROVIDERS`. Each one reads its settings from variables named after it, the same way social login reads its client (`acme-id` reads `ACME_ID_*`):

```ini
OIDC_PROVIDERS=acme

ACME_BASE_URL=https://id.example.com
ACME_CLIENT_ID=
ACME_CLIENT_SECRET=
```

| Variable | Default | |
| --- | --- | --- |
| `OIDC_PROVIDERS` | none | Provider names, separated by commas |
| `{NAME}_PROVIDER` | any provider at `BASE_URL` | `entra`, `keycloak`, `auth0`, `okta`, `google`, `telegram`, or one you [register](#your-own-providers) |
| `{NAME}_BASE_URL` | derived by `PROVIDER` | Discovery reads `{BASE_URL}/.well-known/openid-configuration`. Must be `https`, unless the host is `localhost`, `*.localhost`, or a loopback address |
| `{NAME}_TENANT` | `common` | Entra's tenant |
| `{NAME}_SERVER_URL`, `{NAME}_REALM` | none | Keycloak's server and realm |
| `{NAME}_DOMAIN` | none | Auth0's or Okta's domain |
| `{NAME}_AUTH_SERVER` | none | Okta's custom authorization server |
| `{NAME}_CLIENT_ID`, `{NAME}_CLIENT_SECRET` | none | Social login's, read here too. Without a secret, the client is public and relies on PKCE |
| `{NAME}_REDIRECT_URI` | `/auth/{name}/callback` | The callback registered with the provider. A path resolves against `APP_URL` |
| `{NAME}_ISSUER` | the discovery document's `issuer` | The `iss` tokens must name. Set without `BASE_URL`, it's the base URL, as it used to be |
| `{NAME}_SCOPES` | `openid email profile` | Replaces the defaults, separated by whitespace or commas. `openid` is always sent |
| `{NAME}_EMAIL_CLAIMS` | `email` (Entra: `preferred_username`) | Claims the email comes from, the first that holds one winning |
| `{NAME}_REQUIRE_EMAIL` | `false` | Fail logins without an email |
| `{NAME}_USER_INFO` | when the ID token has no email | Read the user info endpoint: `true` on every login, `false` never |
| `{NAME}_VERIFY_JWT` | `true` | Verify ID tokens' signatures. Back-channel logout tokens are always verified |
| `{NAME}_JWT_PUBLIC_KEY` | none | A PEM public key or certificate to verify with instead of the JWKS. `\n` may stand for line breaks |
| `{NAME}_JWT_ALGORITHM` | advertised, else `RS256` | The signing algorithms tokens may use, such as `RS256,ES256` |
| `{NAME}_TOKEN_AUTH_METHOD` | advertised, preferring basic | `client_secret_basic` or `client_secret_post` |
| `{NAME}_USE_NONCE` | `true` | Send and check a `nonce` |
| `{NAME}_POST_LOGOUT_REDIRECT_URI` | none | Where the provider sends users after [logout](#logging-out) |
| `{NAME}_LOGOUT_TOKEN_REPLAY_TTL` | until the token expires, plus the skew and a minute | Seconds a back-channel logout token's `jti` is remembered. `0` turns the replay check off |
| `{NAME}_CACHE_TTL` | `3600` | Seconds the discovery document and keys are kept |
| `{NAME}_CLOCK_SKEW` | `0` | Seconds the provider's clock may drift, for `exp`, `nbf`, and `iat` |
| `{NAME}_HTTP_TIMEOUT`, `{NAME}_HTTP_CONNECT_TIMEOUT` | `10`, `5` | Seconds a call to the provider, and connecting to it, may take |
| `{NAME}_PROXY` | none | A proxy for calls to the provider, such as `http://proxy.internal:3128` |

Tokens must name the discovery document's `issuer`, which may differ from the base URL, as Entra's `{tenantid}` template and Auth0's trailing slash do. Register `https://your-app.test/auth/acme/callback` as the client's redirect URI with the provider. A provider without a base URL, or of an unknown kind, is left out with a warning.

You can also add or change providers in code. `ProviderConfig` has a field for each variable:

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

## Built-in providers

`{PROVIDER}_PROVIDER` picks a kind of provider that knows its URL shape, so you set a tenant, realm, or domain instead of the base URL. Anything you set explicitly wins over what the kind derives:

| `PROVIDER` | Reads | Derives |
| --- | --- | --- |
| `entra` | `TENANT` (default `common`) | `BASE_URL`, multi-tenant issuer checks with `EntraIssuerValidator`, the email from `preferred_username` only |
| `keycloak` | `SERVER_URL`, `REALM` | `BASE_URL` = `{SERVER_URL}/realms/{REALM}` |
| `auth0` | `DOMAIN` | `BASE_URL`, `client_secret_post` token auth |
| `okta` | `DOMAIN`, `AUTH_SERVER` | `BASE_URL`, with `/oauth2/{AUTH_SERVER}` when named |
| `google` | none | `BASE_URL` = `https://accounts.google.com` |
| `telegram` | none | `BASE_URL` = `https://oauth.telegram.org`, scopes `openid profile`, the user's ID from the `id` claim, no user info call |

```ini
OIDC_PROVIDERS=entra,staff

ENTRA_PROVIDER=entra
ENTRA_TENANT=contoso.onmicrosoft.com
ENTRA_CLIENT_ID=
ENTRA_CLIENT_SECRET=

STAFF_PROVIDER=keycloak
STAFF_SERVER_URL=https://id.example.com
STAFF_REALM=staff
STAFF_CLIENT_ID=
STAFF_CLIENT_SECRET=
```

Entra's multi-tenant discovery document names its issuer `https://login.microsoftonline.com/{tenantid}/v2.0`, and `EntraIssuerValidator` puts the token's `tid` in the placeholder before comparing. Entra's `email` claim is a directory attribute any tenant's admin can set to any address (the nOAuth takeover), so the email comes from `preferred_username`, a UPN whose domain the tenant verified, and only when it holds an `@`. Set `ENTRA_EMAIL_CLAIMS=preferred_username,email` to fall back to `email` if you trust your directory, and key accounts on `id` either way.

Telegram's `id` is the numeric user ID bots and Mini Apps know; the opaque `sub` stays in `raw`. It comes with the `profile` scope, which is always asked for, and only in tokens signed with RS256 or ES256, so keep the bot's signing algorithm at one of those. A login without it fails. Telegram's ID tokens are valid for 30 seconds, so keep the server's clock in sync or set `{PROVIDER}_CLOCK_SKEW`.

### Your own providers

Implement `IdentityProvider` for another provider's shape, and register it under a name `{PROVIDER}_PROVIDER` can give. `config_defaults` derives settings from the connection's own, and `default_scopes`, `scopes`, `acceptable_email`, `has_user_info`, and `map_user` change the rest:

```rust
use laravel_openid_connect::{IdentityProvider, OpenIdConnectConfig, ProviderConfig};

struct MyCorp;

impl IdentityProvider for MyCorp {
    fn config_defaults(&self, config: &ProviderConfig) -> ProviderConfig {
        let tenant = config.tenant.as_deref().unwrap_or("default");

        ProviderConfig::new(format!("https://sso.mycorp.example/tenants/{tenant}"))
    }
}

Application::configure()
    .with_config(|config, _| {
        config
            .section_mut::<OpenIdConnectConfig>()
            .identity_provider("mycorp", MyCorp);
    })
```

A provider whose issuer a strict comparison can't match takes an `IssuerValidator` in `ProviderConfig::issuer_validator`, which a kind's `config_defaults` may set too, and one login can use its own with `connection(..).validate_issuer_using(..)`. It gets every claim, and closures work:

```rust
provider.issuer_validator = Some(Arc::new(|_expected: &str, claims: &Value| {
    claims["iss"].as_str().is_some_and(|iss| iss.starts_with("https://sso.mycorp.example/"))
}));
```

## Logging in

Add two routes in the `web` group, which keeps the login's `state`, PKCE verifier, and `nonce` in the session:

```rust
use laravel::auth::social::Provider;
use laravel::prelude::*;

pub async fn redirect(Params(provider): Params<Provider>, request: Request) -> laravel::Result<Redirect> {
    laravel_openid_connect::redirect(&request, provider).await
}

pub async fn callback(Params(provider): Params<Provider>, request: Request) -> laravel::Result<Redirect> {
    let user = laravel_openid_connect::user(&request, provider).await?;
    // Find or create the user by `user.provider` and `user.id`, then log them in...

    Ok(Redirect::to("/dashboard"))
}
```

`user` checks the callback's `state`, exchanges the code with the PKCE verifier, and verifies the ID token: its signature against the provider's JWKS, `iss`, `aud`, `azp`, `exp` (required), `nbf` and `iat`, the login's `nonce` (used once), `at_hash`, and `sub`. The token endpoint gets the client's credentials as `{PROVIDER}_TOKEN_AUTH_METHOD` says (`client_secret_basic` or `client_secret_post`), else with `client_secret_basic` when the provider advertises it, and in the form otherwise. Basic credentials are form-encoded first (RFC 6749 2.3.1), so any secret works. The user has:

- `id`: the user's `sub`
- `email`, from the first of `{PROVIDER}_EMAIL_CLAIMS` that holds one (`email` by default), or `None` when the provider didn't grant it, unless `{PROVIDER}_REQUIRE_EMAIL` fails the login instead
- `email_verified` and `verified_email()`, the address only when it came from the `email` claim with `email_verified: true`
- `name`, `nickname`, `given_name`, `family_name`, `avatar` (`picture`), `idp`, `role`, and `groups`
- `raw`: the ID token's claims together with the user info claims, such as a custom `roles` claim. The user info endpoint never replaces the ID token's own claims (`iss`, `sub`, `aud`, `exp`, `nonce`, `sid` and so on).
- `token`: the access and refresh tokens, and `approved_scopes()`
- `id_token`, `sid`, and `token_response`, the token endpoint's whole response

When the ID token has no email, the user info endpoint is read with the access token in the `Authorization` header and merged in, once its `sub` matches. Look users up by `provider` and `id`, and link existing accounts only through `verified_email()`. `social::User::from(user)` turns it into social login's profile.

`connection` asks for more scopes or adds parameters:

```rust
laravel_openid_connect::connection("acme")
    .scopes(["offline_access"])
    .with([("prompt", "login")])
    .redirect(&request)
    .await
```

A token's `alg` must be one the provider advertises in `id_token_signing_alg_values_supported`, or RS256 when it advertises none, unless `{PROVIDER}_JWT_ALGORITHM` pins them. The header only picks among those, and `none` and HMAC are never accepted, even when named. RSA keys must have at least 2048 bits. For a provider that publishes no JWKS, `{PROVIDER}_JWT_PUBLIC_KEY` holds a PEM public key (RSA, EC, or Ed25519) or certificate, with `\n` standing in for line breaks if you like.

### Opting out

Like the reference, every check is on by default, and each can be turned off for a provider or a deployment that can't support it:

- `{PROVIDER}_VERIFY_JWT=false` skips ID tokens' signatures, for the rare provider that can't serve keys. It leans on OpenID Connect Core 3.1.3.7's step 6: the token answers this client's own request over TLS, bound to the login by PKCE and the `nonce`. Every claim is still checked, and back-channel logout tokens, which arrive unsolicited, are always verified.
- `{PROVIDER}_USE_NONCE=false`, or `.without_nonce()`, sends and checks no `nonce`.
- `.stateless()` skips the `state` check and the `nonce`, which is safe for the code flow, since PKCE binds the code to this client. PKCE still keeps its verifier in the session, so with no session at all, add `.without_pkce()`:

```rust
laravel_openid_connect::connection("acme")
    .stateless()
    .without_pkce()
    .redirect(&request)
    .await
```

Call the same methods on the callback's `connection(..).user(&request)`.

A failed login returns social login's errors: `Denied` (`403`) when the user cancels, `InvalidState` (`403`) for a callback that doesn't match a pending login, and `Provider` (`502`) when the provider fails or anything it sent fails a check.

### Social login

Each provider is also a social login provider under its name, so `social::redirect`, `social::user`, and `social::fake` work for it as they do for Google. That path checks the ID token's claims but not its signature or a `nonce`, since social login doesn't hand its drivers the raw ID token, and it always sends the client secret in the form. It's fine when sign-in is all you need, but use the package's login for verified tokens, logout's `id_token_hint`, and the `sid` back-channel logout names. Social login's endpoints are synchronous, so one that arrives before the first discovery finishes gets a `502`, and discovery starts in the background for the next attempt.

## Logging out

Send the user to the provider's end session endpoint with `client_id`, `post_logout_redirect_uri`, and the login's ID token as `id_token_hint`, which the session kept from `user`. Build the redirect before logging the user out of your app, which empties the session:

```rust
pub async fn destroy(auth: Auth<User>, request: Request) -> laravel::Result<Redirect> {
    let redirect = laravel_openid_connect::logout("acme")
        .return_to("/")
        .redirect(&request)
        .await?;
    auth.logout().await?;

    Ok(redirect)
}
```

`.id_token_hint(..)` sends another ID token, such as one you stored to log out from elsewhere, and `.with(..)` adds parameters such as `logout_hint`. A provider without an end session endpoint sends the browser straight to `return_to`, or `/`.

The logout also sends a random `state` and keeps it in the session. To log the user out of your app only once the provider has, return the logout's redirect alone, then check the state on the `return_to` route. It works once, so a replayed redirect fails:

```rust
pub async fn logged_out(auth: Auth<User>, request: Request) -> laravel::Result<Redirect> {
    laravel::abort_unless(laravel_openid_connect::validate_logout_state(&request), 403)?;
    auth.logout().await?;

    Ok(Redirect::to("/"))
}
```

Logging out of your app first empties the session, and the state with it.

Inertia visits get a `409` with `X-Inertia-Location`, so the browser leaves with a full page load.

## Tokens

To get fresh tokens with the user's refresh token (ask for `offline_access` to get one from most providers):

```rust
let tokens = laravel_openid_connect::connection("acme").refresh_token(&refresh_token).await?;
// tokens["access_token"], tokens["refresh_token"], tokens["expires_in"]...
```

To revoke a token at the provider's revocation endpoint (RFC 7009), such as the refresh token when the user logs out, so it dies now rather than when it expires:

```rust
if let Err(error) = laravel_openid_connect::connection("acme").revoke(&refresh_token, "refresh_token").await {
    laravel::report(error); // best effort: never block the logout on it
}
```

`revoke` returns `Ok(true)` when the provider answers `200` or `204`, which it does even for a token already revoked, so `Ok(false)` means it refused, such as the client's credentials. A provider without a revocation endpoint, or one that can't be reached, fails.

Access, refresh, and ID tokens are bearer credentials. To keep them past the session, such as to refresh or revoke from a queued job or back-channel logout, store them encrypted with `laravel::crypt::encrypt`, and never where JavaScript can read them.

## Back-channel logout

The package registers `POST /auth/{provider}/backchannel-logout`. Register that URL with the provider as the client's back-channel logout URI. A verified logout token dispatches `BackchannelLogout`; your app ends the matching sessions in a listener:

```rust
use laravel::event::{Event, listener};
use laravel_openid_connect::BackchannelLogout;

#[listener]
pub async fn end_sessions(logout: Event<BackchannelLogout>) -> laravel::Result<()> {
    // End the sessions that logged in with `logout.session`, or all of `logout.subject`'s...
    Ok(())
}
```

`logout.session` is the `sid` the login returned as `user.sid`, so remember it with the session ID at login. A provider that sends no `sid` (see `backchannel_logout_session_supported` in its discovery document) names only the user.

To receive logout tokens at an endpoint of your own, `verify_logout_token("acme", &token)` runs the same checks and returns the token's claims, or why it refused it; answer the provider with a `400` then.

The replay check stores each token's `jti` in the cache until the token expires, plus the clock skew and a minute, so use a shared store such as Redis or the database when you run more than one process. `{PROVIDER}_LOGOUT_TOKEN_REPLAY_TTL` sets how many seconds instead, and `0` turns the check off for apps that handle replays themselves.

## Testing

For routes that use `social::user`, `social::fake()` works for these providers like any other:

```rust
let social = social::fake().with("acme", social::User::fake("42").verified_email("taylor@example.com"));
```

For the package's own login, fake the provider's endpoints with `laravel::http::client::fake()`: discovery, the keys, and a token endpoint that signs an ID token with the `nonce` from the authorization redirect. The package's own tests do this in `tests/common`.

## Compared with socialiteproviders/openidconnect

This is the Laravel for Rust counterpart of [socialiteproviders/openidconnect](https://github.com/SocialiteProviders/OpenIDConnect) 1.3, and of the Go sibling [laravel-go-openid-connect](https://github.com/adrum/laravel-go-openid-connect). It keeps the reference's checks, settings, and defaults, with these differences:

- Providers come from `OIDC_PROVIDERS` and `{NAME}_*` variables, the reference's keys upper-snake-cased, rather than `config/oidc.php` connections. There's no `oidc_` driver prefix and no single `services.openidconnect` connection, which are how Socialite finds drivers.
- Provider classes are `IdentityProvider` values registered by name, and `issuer_validator` is an `IssuerValidator` value in `ProviderConfig`, since Rust can't resolve a class from its name. `validateIssuerUsing` is `Connection::validate_issuer_using`.
- Of the `guzzle` options, only the timeouts and proxy are settings.
- Discovery and keys are cached in memory, per process, rather than in the cache, which PHP needs because each request starts afresh. The replay check's `jti`s are in the cache, as in the reference.
- HMAC is never accepted, even with a shared secret as `JWT_PUBLIC_KEY`, which the reference allows.
- The user info endpoint never replaces the ID token's own claims (`iss`, `sub`, `aud`, `nonce` and so on), where the reference merges it over all of them. `{NAME}_USER_INFO` can also read it on every login, or never.
- Stricter: RSA keys need 2048 bits, logout tokens' `typ` and `azp` are checked when present, and Entra's issuer template is refused for a token without a `tid`.
- A logout from a provider without an end session endpoint, such as Google, sends the browser to `return_to` rather than failing, as the Go sibling does.
- `refresh_token` fails on an OAuth error response rather than returning it.
- Beyond the reference: the back-channel logout route and its event, the login's ID token kept in the session for `id_token_hint`, public clients, and each provider registered with social login.

## License

MIT
