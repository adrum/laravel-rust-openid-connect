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

## Accepting ID-JAGs (Enterprise-Managed Authorization)

An app that runs its own OAuth authorization server, such as one in front of an MCP server, can accept Identity Assertion JWT Authorization Grants (ID-JAGs) from IdPs it trusts. This is the receiving side of [MCP Enterprise-Managed Authorization](https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization) and [draft-ietf-oauth-identity-assertion-authz-grant](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/). The client trades an ID-JAG for an access token, and the user never has to click Connect.

It's off by default. Turn it on and name the issuers you trust:

```ini
OIDC_JWT_BEARER_ID_JAG_ENABLED=true
OIDC_JWT_BEARER_ID_JAG_RESOURCES=https://app.example.com/mcp
OIDC_JWT_BEARER_ID_JAG_TRUSTED_ISSUERS=acme-id

OIDC_JWT_BEARER_ID_JAG_ACME_ID_ISSUER=https://id.example.com
OIDC_JWT_BEARER_ID_JAG_ACME_ID_SUBJECT_CLAIM=public_id
OIDC_JWT_BEARER_ID_JAG_ACME_ID_ALLOW_EMAIL_FALLBACK=true

# Optional, with their defaults
OIDC_JWT_BEARER_ID_JAG_AUDIENCE=                  # this server's issuer; APP_URL without its trailing slash
OIDC_JWT_BEARER_ID_JAG_ALGORITHMS=RS256,ES256     # also RS384, RS512
OIDC_JWT_BEARER_ID_JAG_LEEWAY=60
OIDC_JWT_BEARER_ID_JAG_MAX_LIFETIME=600
OIDC_JWT_BEARER_ID_JAG_DEFAULT_RESOURCE=
OIDC_JWT_BEARER_ID_JAG_ISSUE_REFRESH_TOKEN=false
OIDC_JWT_BEARER_ID_JAG_REQUIRE_CONFIDENTIAL_CLIENT=true
OIDC_JWT_BEARER_ID_JAG_JWKS_CACHE_TTL=3600
OIDC_JWT_BEARER_ID_JAG_ALLOW_PRIVATE_HOSTS=false  # local development only

# Optional, for each trusted issuer
OIDC_JWT_BEARER_ID_JAG_ACME_ID_JWKS_URI=             # otherwise discovered
OIDC_JWT_BEARER_ID_JAG_ACME_ID_ALLOWED_CLIENT_IDS=   # empty allows any client
OIDC_JWT_BEARER_ID_JAG_ACME_ID_TRUST_UNVERIFIED_EMAIL=false
```

These names match openid-connect (PHP) and oidc-go. A mistake in them stops the app from booting while ID-JAGs are enabled.

The package doesn't run a token endpoint. Yours authenticates the client and calls `id_jag::verify`. Then it issues an access token whose audience is the grant's `resource`, with the grant's `scopes` narrowed to what the client may have:

```rust
use laravel_openid_connect::id_jag::{self, Subject, SubjectResolver, TokenRequest};

struct Users;

impl SubjectResolver for Users {
    type User = User;

    async fn resolve(&self, subject: Subject<'_>) -> laravel::Result<Option<User>> {
        if let Some(user) = User::by_issuer_subject(&subject.issuer.issuer, subject.subject).await? {
            return Ok(Some(user));
        }
        match subject.email_fallback() {
            Some(email) => User::by_email(email).await,
            None => Ok(None),
        }
    }
}

// For grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer, once the client is authenticated:
let request = TokenRequest::new(&form.assertion, &client.id, client.confidential)
    .scope(form.scope.as_deref())
    .resource(form.resource.as_deref());
let grant = match id_jag::verify(&request, &Users).await {
    Ok(grant) => grant,
    Err(error) => return Ok(error.into_response()),
};
```

How the resolver should behave:

- Match users on the issuer and its subject claim first. Fall back to email only through `email_fallback()`. That requires the issuer's `ALLOW_EMAIL_FALLBACK`, plus `email_verified: true` or `TRUST_UNVERIFIED_EMAIL`.
- It may create users, but it must look before it creates. A replayed ID-JAG can reach it twice before its `jti` is spent.
- Returning `None` refuses the request with `access_denied`.

Merge `id_jag::metadata()` into your authorization server metadata. It adds the JWT bearer grant type and `authorization_grant_profiles_supported`.

What gets checked:

- The header's `typ` and `alg`, the trusted `iss`, and that there's no `cnf`.
- The issuer's key and the signature, an `aud` of exactly this server, and the times.
- The `client_id` matches the authenticated client, and the issuer allows that client.
- The resource and scopes are ones this server serves and the ID-JAG grants.
- The `jti`, spent last, so a refused scope or resource leaves the ID-JAG usable.

Responses for a bad assertion only ever say `invalid_grant`. The reason is logged, and `Error::InvalidGrant` holds its code.

Each issuer's keys come from its `JWKS_URI`, or from its `oauth-authorization-server` metadata and then its `openid-configuration`. They're fetched only over HTTPS from public addresses, checked after DNS resolution, and redirects aren't followed. As with back-channel logout, spent `jti`s live in the cache, so use a shared store when you run more than one process.

## Limitations

These come from laravel-rust 0.1.4, whose `social::Tokens` doesn't expose the raw ID token:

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
