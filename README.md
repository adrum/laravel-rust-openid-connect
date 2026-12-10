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

## Enterprise-managed authorization (ID-JAG)

An app that serves MCP tools behind its own authorization server can accept [ID-JAGs](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/). These are the assertions an enterprise IdP issues for [MCP Enterprise-Managed Authorization](https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization). The user signs in at the IdP once. A client such as an MCP gateway trades that sign-in for an ID-JAG for each app. It presents the ID-JAG at the app's token endpoint in the JWT bearer grant (RFC 7523) and gets an access token, so the user never connects the app by hand.

This package is the receiving side, in the app that provides the tools. The IdP issues the ID-JAGs, and the client only sends two requests, so neither needs it. The checks, settings and logged reasons match [openid-connect](https://github.com/adrum/openid-connect) for PHP and [openid-connect-go](https://github.com/adrum/openid-connect-go). All three run the same conformance cases, here in `tests/fixtures/id_jag_vectors.json`.

### With your authorization server

Laravel for Rust has no OAuth server, so the package doesn't answer `/oauth/token` itself. Your token endpoint handles `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`:

1. It authenticates the client.
2. It calls `id_jag::verify`.
3. It issues an access token for the returned `Grant`. The token's `aud` must name `grant.resource`. Its scopes are `grant.scopes`, narrowed to what the client may have. Refuse the token on other resources' routes.

```rust
use laravel_openid_connect::id_jag::{self, TokenRequest};

let request = TokenRequest::new(&form.assertion, &client.id, client.confidential)
    .scope(form.scope.as_deref())
    .resource(form.resource.as_deref());
let grant = match id_jag::verify(&request, &Users).await {
    Ok(grant) => grant,
    Err(error) => return Ok(error.into_response()),
};
```

A refusal renders as the token endpoint's OAuth error, with `Cache-Control: no-store`. Merge `id_jag::metadata()` into your `/.well-known/oauth-authorization-server`. It adds the JWT bearer grant type and `authorization_grant_profiles_supported: ["urn:ietf:params:oauth:grant-profile:id-jag"]`. Add a refresh token only when `grant.refresh_token` is set.

### Settings

```ini
OIDC_JWT_BEARER_ID_JAG_ENABLED=true
OIDC_JWT_BEARER_ID_JAG_RESOURCES=https://app.example.com/mcp
OIDC_JWT_BEARER_ID_JAG_TRUSTED_ISSUERS=acme-id

OIDC_JWT_BEARER_ID_JAG_ACME_ID_ISSUER=https://id.example.com
OIDC_JWT_BEARER_ID_JAG_ACME_ID_SUBJECT_CLAIM=public_id
OIDC_JWT_BEARER_ID_JAG_ACME_ID_ALLOW_EMAIL_FALLBACK=true
OIDC_JWT_BEARER_ID_JAG_ACME_ID_ALLOWED_CLIENT_IDS=9f1c...
```

| Variable (`OIDC_JWT_BEARER_ID_JAG_…`) | Default | |
|---|---|---|
| `ENABLED` | `false` | Accept ID-JAGs |
| `AUDIENCE` | `APP_URL` | This authorization server's issuer, which an ID-JAG's `aud` must equal exactly. `APP_URL` loses its trailing slash |
| `ALGORITHMS` | `RS256,ES256` | Also `RS384` or `RS512`; never `none` or HMAC |
| `LEEWAY` | `60` | Seconds of clock drift allowed on `exp`, `iat` and `nbf` |
| `MAX_LIFETIME` | `600` | The longest an ID-JAG may be valid for, in seconds |
| `RESOURCES` | none | The resources tokens may be for, such as the MCP server's URL |
| `DEFAULT_RESOURCE` | none | The resource when neither the ID-JAG nor the request names one |
| `ISSUE_REFRESH_TOKEN` | `false` | Add a refresh token; the client should present a new ID-JAG instead |
| `REQUIRE_CONFIDENTIAL_CLIENT` | `true` | Refuse public clients with `unauthorized_client` |
| `JWKS_CACHE_TTL` | `3600` | Seconds an issuer's keys are kept |
| `ALLOW_PRIVATE_HOSTS` | `false` | Fetch issuers' keys from private addresses and over plain HTTP, for local development only |
| `TRUSTED_ISSUERS` | none | The IdPs to trust, by name, separated by commas or spaces |

Each trusted issuer reads `OIDC_JWT_BEARER_ID_JAG_{NAME}_…`, where `{NAME}` is the name in capitals with dashes as underscores:

- `ISSUER` is required.
- `JWKS_URI`, when empty, is found from the issuer's RFC 8414 metadata, then its OpenID Connect discovery.
- `ALLOWED_CLIENT_IDS`, when empty, allows any client.
- `SUBJECT_CLAIM` defaults to `sub`.
- `ALLOW_EMAIL_FALLBACK` and `TRUST_UNVERIFIED_EMAIL` both default to `false`.

The same fields are on the `IdJagConfig` config section. While ID-JAGs are enabled, settings that can't work stop the app from booting. These include:

- a missing audience
- an unsupported algorithm
- a default resource that isn't served
- an issuer trusted twice
- an issuer without `ISSUER`
- two names that read the same variables, such as `acme-id` and `acme_id`

### Finding the user

`verify` takes a `SubjectResolver`. It gets a `Subject`:

- the trusted issuer
- the value of its `SUBJECT_CLAIM`
- the `email`
- `email_fallback_allowed`, which is set only when the issuer allows the fallback and `email_verified` is JSON `true`, or the issuer is trusted with unverified emails

Match the subject first, and the email only when the fallback is allowed. `email_fallback()` returns the email only in that case. Return `None` when there's no user, which refuses the request with `access_denied`. The resolver may create the user, but two requests replaying one ID-JAG can both reach it, so find before you create:

```rust
use laravel_openid_connect::id_jag::{Subject, SubjectResolver};

struct Users;

impl SubjectResolver for Users {
    type User = User;

    async fn resolve(&self, subject: Subject<'_>) -> laravel::Result<Option<User>> {
        if let Some(user) = User::by_public_id(subject.subject).await? {
            return Ok(Some(user));
        }
        match subject.email_fallback() {
            Some(email) => User::by_email(email).await,
            None => Ok(None),
        }
    }
}
```

### What's checked

An ID-JAG is refused with `invalid_grant` unless all of these hold:

- its header's `typ` is `oauth-id-jag+jwt` and its `alg` is allowed
- its `iss` is a trusted issuer
- it has no `cnf`, since sender-constrained ID-JAGs aren't supported
- it's signed by a key the issuer publishes
- it has `iss`, `sub`, `aud`, `client_id`, `jti`, `exp` and `iat`
- its `aud` is this server alone
- it's current and valid for no longer than `MAX_LIFETIME`
- its `client_id` is the client that authenticated

The client only ever learns `The assertion is invalid.`. The reason is logged and carried by `Error::InvalidGrant`: `malformed`, `typ`, `alg`, `iss`, `cnf`, `kid`, `jwks`, `jwk`, `signature`, `claims`, `aud`, `exp`, `iat`, `nbf`, `lifetime`, `client_id`, `resource`, `scope` or `replay`.

The issuer's keys must also hold up. An RSA key needs at least 2048 bits and an odd exponent of at least 3. An EC key must be a valid P-256 point. A key's `use`, `key_ops` and `alg` must allow verifying with the token's algorithm. Without a `kid`, the issuer must publish exactly one key.

A valid ID-JAG can still be refused:

- A client the issuer doesn't allow, or a user the resolver doesn't find, gets `access_denied`.
- The token's resource must be one of `RESOURCES`, or the request gets `invalid_target`. The resource is the ID-JAG's, which the request may repeat but not change. Without one, it's the request's, then `DEFAULT_RESOURCE`.
- Requested scopes must be among the ID-JAG's, or the request gets `invalid_scope`. With none requested, the token gets the ID-JAG's.

The `jti` is spent last, in the cache until the ID-JAG expires. A request refused for its scope, resource or user can be corrected, and a replay gets `invalid_grant`. Use a shared cache store, such as Redis or the database, when you run more than one process.

Issuers' metadata and keys are fetched over HTTPS from public addresses only, without following redirects or using a proxy. The address is checked as the connection is made, so a name can't resolve to a public address for the check and a private one for the connection. `ALLOW_PRIVATE_HOSTS` turns this off for local development.

### Differences from the PHP and Go libraries

- `ES384` and P-384 keys aren't supported. Listing `ES384` in `ALGORITHMS` stops the app from booting.
- The package doesn't issue tokens or authenticate clients, so it doesn't check tokens on your routes either. Your authorization server does all three.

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
