#![allow(dead_code)]

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::auth::social::{self, Provider};
use laravel::foundation::ApplicationBuilder;
use laravel::http::client::{self, HttpFake};
use laravel::testing::prelude::*;
use laravel_openid_connect::OpenIdConnect;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

pub const ISSUER: &str = "https://id.example.test";
pub const CLIENT_ID: &str = "client-123";

pub fn configure() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("APP_URL", "https://app.example.test"),
            ("OIDC_PROVIDERS", "acme"),
            ("ACME_BASE_URL", ISSUER),
            ("ACME_SCOPES", "email profile roles"),
            ("ACME_CLIENT_ID", CLIENT_ID),
            ("ACME_CLIENT_SECRET", "secret"),
        ])
        .with_providers(|providers| {
            providers.add(OpenIdConnect);
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/auth/{provider}/redirect", redirect);
                route.get("/auth/{provider}/callback", callback);
                route.get("/oidc/{provider}/redirect", oidc_redirect);
                route.get("/oidc/{provider}/callback", oidc_callback);
                route.post("/logout", logout);
                route.get("/goodbye", goodbye);
                route.get("/lenient/{provider}/redirect", oidc_redirect);
                route.get("/lenient/{provider}/callback", lenient_callback);
                route.get("/stateless/{provider}/redirect", stateless_redirect);
                route.get("/stateless/{provider}/callback", stateless_callback);
            });
            // Without the `web` group, there's no session...
            routing.routes(|route| {
                route.get("/bare/{provider}/redirect", bare_redirect);
                route.get("/bare/{provider}/callback", bare_callback);
            });
        })
}

pub fn create() -> Application {
    configure().create()
}

async fn redirect(Params(provider): Params<Provider>) -> laravel::Result<Redirect> {
    social::redirect(provider)
}

async fn callback(Params(provider): Params<Provider>) -> laravel::Result<Json<Value>> {
    let user = social::user(provider).await?;

    Ok(Json(json!({
        "provider": user.provider,
        "id": user.id,
        "name": user.name,
        "nickname": user.nickname,
        "email": user.verified_email(),
        "avatar": user.avatar,
        "raw": user.raw,
    })))
}

async fn oidc_redirect(Params(provider): Params<Provider>, request: Request) -> laravel::Result<Redirect> {
    laravel_openid_connect::redirect(&request, provider).await
}

async fn oidc_callback(Params(provider): Params<Provider>, request: Request) -> laravel::Result<Json<Value>> {
    let user = laravel_openid_connect::user(&request, provider).await?;

    Ok(Json(json!({
        "provider": user.provider,
        "id": user.id,
        "email": user.email,
        "email_verified": user.email_verified,
        "verified_email": user.verified_email(),
        "name": user.name,
        "nickname": user.nickname,
        "given_name": user.given_name,
        "family_name": user.family_name,
        "avatar": user.avatar,
        "idp": user.idp,
        "role": user.role,
        "groups": user.groups,
        "sid": user.sid,
        "id_token": user.id_token,
        "access_token": user.token.access,
        "refresh_token": user.token.refresh,
        "scopes": user.approved_scopes(),
        "token_response": user.token_response,
        "raw": user.raw,
    })))
}

async fn lenient_callback(Params(provider): Params<Provider>, request: Request) -> laravel::Result<Json<Value>> {
    let user = laravel_openid_connect::connection(provider)
        .validate_issuer_using(|_expected: &str, claims: &Value| claims["iss"] == "https://tenant.example.test")
        .user(&request)
        .await?;
    Ok(Json(json!({ "id": user.id })))
}

async fn stateless_redirect(Params(provider): Params<Provider>, request: Request) -> laravel::Result<Redirect> {
    laravel_openid_connect::connection(provider)
        .stateless()
        .redirect(&request)
        .await
}

async fn stateless_callback(Params(provider): Params<Provider>, request: Request) -> laravel::Result<Json<Value>> {
    let user = laravel_openid_connect::connection(provider)
        .stateless()
        .user(&request)
        .await?;
    Ok(Json(json!({ "id": user.id })))
}

async fn bare_redirect(Params(provider): Params<Provider>, request: Request) -> laravel::Result<Redirect> {
    laravel_openid_connect::connection(provider)
        .stateless()
        .without_pkce()
        .redirect(&request)
        .await
}

async fn bare_callback(Params(provider): Params<Provider>, request: Request) -> laravel::Result<Json<Value>> {
    let user = laravel_openid_connect::connection(provider)
        .stateless()
        .without_pkce()
        .user(&request)
        .await?;
    Ok(Json(json!({ "id": user.id })))
}

async fn logout(request: Request) -> laravel::Result<Redirect> {
    laravel_openid_connect::logout("acme")
        .return_to("/goodbye")
        .redirect(&request)
        .await
}

async fn goodbye(request: Request) -> Json<Value> {
    Json(json!({ "valid": laravel_openid_connect::validate_logout_state(&request) }))
}

pub fn discovery() -> Value {
    json!({
        "issuer": ISSUER,
        "authorization_endpoint": format!("{ISSUER}/oauth/authorize"),
        "token_endpoint": format!("{ISSUER}/oauth/token"),
        "userinfo_endpoint": format!("{ISSUER}/oauth/user"),
        "jwks_uri": format!("{ISSUER}/oauth/jwks"),
        "end_session_endpoint": format!("{ISSUER}/oauth/logout"),
        "revocation_endpoint": format!("{ISSUER}/oauth/revoke"),
        "backchannel_logout_supported": true,
        "id_token_signing_alg_values_supported": ["RS256", "ES256"],
    })
}

pub fn id_token_claims() -> Value {
    let now = laravel::now().timestamp().as_second();
    json!({
        "iss": ISSUER,
        "sub": "42",
        "aud": CLIENT_ID,
        "iat": now,
        "exp": now + 300,
        "sid": "op-session-1",
        "email": "taylor@example.com",
        "email_verified": true,
    })
}

/// A fake identity provider: discovery, the token endpoint issuing an ID token with `claims`,
/// and the user info endpoint answering with `user_info`.
pub fn provider(claims: Value, user_info: Value) -> HttpFake {
    client::fake()
        .with("id.example.test/.well-known/openid-configuration", discovery())
        .with(
            "id.example.test/oauth/token",
            json!({
                "access_token": "access-token",
                "token_type": "Bearer",
                "expires_in": 3600,
                "id_token": unsigned_jwt(&claims),
            }),
        )
        .with("id.example.test/oauth/user", user_info)
        .with("id.example.test/oauth/jwks", json!({ "keys": [signing_jwk()] }))
        .prevent_stray_requests()
}

/// An ID token as the token endpoint returns it. Social login trusts it because it came over TLS,
/// so its signature is never read.
pub fn unsigned_jwt(claims: &Value) -> String {
    format!(
        "{}.{}.signature",
        encode(&json!({ "alg": "RS256", "typ": "JWT" })),
        encode(claims)
    )
}

fn signing_key() -> SigningKey {
    signing_key_for("key-1")
}

/// The provider's ES256 keys: `key-1`, and `key-2` that it rotates to.
fn signing_key_for(kid: &str) -> SigningKey {
    let seed = if kid == "key-2" { 8u8 } else { 7u8 };
    SigningKey::from_slice(&[seed; 32]).unwrap()
}

pub fn signing_jwk() -> Value {
    signing_jwk_for("key-1")
}

pub fn signing_jwk_for(kid: &str) -> Value {
    let point = signing_key_for(kid).verifying_key().to_sec1_point(false);
    let bytes = point.as_bytes();
    json!({
        "kty": "EC",
        "crv": "P-256",
        "kid": kid,
        "alg": "ES256",
        "use": "sig",
        "x": URL_SAFE_NO_PAD.encode(&bytes[1..33]),
        "y": URL_SAFE_NO_PAD.encode(&bytes[33..65]),
    })
}

/// The provider's `key-1` as a PEM public key, for `{PROVIDER}_JWT_PUBLIC_KEY`.
pub fn signing_key_pem() -> String {
    use base64::engine::general_purpose::STANDARD;

    // A P-256 SubjectPublicKeyInfo is this prefix, then the uncompressed point...
    let mut der = vec![
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
        0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    der.extend_from_slice(signing_key().verifying_key().to_sec1_point(false).as_bytes());

    format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----",
        STANDARD.encode(der)
    )
}

/// A JWT signed with the provider's ES256 key.
pub fn signed_jwt(claims: &Value) -> String {
    let input = format!(
        "{}.{}",
        encode(&json!({ "alg": "ES256", "typ": "logout+jwt", "kid": "key-1" })),
        encode(claims)
    );
    let signature: Signature = signing_key().sign(input.as_bytes());

    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}

/// A JWT signed with the provider's ES256 key, with this header.
pub fn signed_jwt_with(header: &Value, claims: &Value) -> String {
    let input = format!("{}.{}", encode(header), encode(claims));
    let kid = header["kid"].as_str().unwrap_or("key-1");
    let signature: Signature = signing_key_for(kid).sign(input.as_bytes());

    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}

pub fn encode(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).unwrap())
}

/// A fake identity provider that runs a whole login: it remembers the `nonce` and PKCE challenge
/// the authorization redirect carried, checks the verifier at its token endpoint, and issues an ID
/// token signed with its ES256 key.
pub struct FakeProvider {
    state: Arc<Mutex<FakeState>>,
    pub http: HttpFake,
}

pub struct FakeState {
    /// The ID token's claims, before the provider adds the login's `nonce`.
    pub claims: Value,
    /// The ID token's header.
    pub header: Value,
    pub user_info: Value,
    pub discovery: Value,
    pub jwks: Value,
    pub token_response: Value,
    pub nonce: Option<String>,
    pub challenge: Option<String>,
    /// The revocation endpoint's status.
    pub revocation: u16,
}

impl FakeProvider {
    pub fn new() -> Self {
        let state = Arc::new(Mutex::new(FakeState {
            claims: id_token_claims(),
            header: json!({ "alg": "ES256", "typ": "JWT", "kid": "key-1" }),
            user_info: json!({ "sub": "42" }),
            discovery: discovery(),
            jwks: json!({ "keys": [signing_jwk()] }),
            token_response: json!({
                "access_token": "access-token",
                "token_type": "Bearer",
                "expires_in": 3600,
                "refresh_token": "refresh-token",
                "scope": "openid email profile",
            }),
            nonce: None,
            challenge: None,
            revocation: 200,
        }));

        let discovered = state.clone();
        let tokens = state.clone();
        let user_info = state.clone();
        let jwks = state.clone();
        let revocation = state.clone();
        let http = client::fake()
            .with(
                "id.example.test/*.well-known/openid-configuration",
                move |_: &client::Request| discovered.lock().unwrap().discovery.clone(),
            )
            .with("id.example.test/oauth/token", move |request: &client::Request| {
                tokens.lock().unwrap().token_endpoint(request)
            })
            .with("id.example.test/oauth/user", move |_: &client::Request| {
                user_info.lock().unwrap().user_info.clone()
            })
            .with("id.example.test/oauth/jwks", move |_: &client::Request| {
                jwks.lock().unwrap().jwks.clone()
            })
            .with("id.example.test/oauth/revoke", move |_: &client::Request| {
                revocation.lock().unwrap().revocation
            })
            .prevent_stray_requests();

        Self { state, http }
    }

    pub fn change(&self, change: impl FnOnce(&mut FakeState)) -> &Self {
        change(&mut self.state.lock().unwrap());
        self
    }

    /// Starts a login through the package's routes and returns the authorization URL's query.
    pub async fn authorize(&self, app: &Application) -> (HashMap<String, String>, laravel::testing::TestResponse) {
        self.authorize_at(app, "oidc").await
    }

    /// Starts a login through the routes under `prefix`.
    pub async fn authorize_at(
        &self,
        app: &Application,
        prefix: &str,
    ) -> (HashMap<String, String>, laravel::testing::TestResponse) {
        let redirect = app.get(format!("/{prefix}/acme/redirect")).await;
        let location = Url::parse(redirect.header("location").expect("a redirect to the provider")).unwrap();
        let query: HashMap<String, String> = location.query_pairs().into_owned().collect();

        let mut state = self.state.lock().unwrap();
        state.nonce = query.get("nonce").cloned();
        state.challenge = query.get("code_challenge").cloned();

        (query, redirect)
    }

    /// Logs in through the package's routes: the redirect, then the callback with a code.
    pub async fn log_in(&self, app: &Application) -> laravel::testing::TestResponse {
        self.log_in_at(app, "oidc").await
    }

    /// Logs in through the routes under `prefix`.
    pub async fn log_in_at(&self, app: &Application, prefix: &str) -> laravel::testing::TestResponse {
        let (query, redirect) = self.authorize_at(app, prefix).await;
        let state = query.get("state").cloned().unwrap_or_default();

        app.get(format!("/{prefix}/acme/callback?code=the-code&state={state}"))
            .with_cookies_from(&redirect)
            .await
    }
}

impl FakeState {
    fn token_endpoint(&self, request: &client::Request) -> client::FakeResponse {
        let form = request.data();
        if let Some(challenge) = &self.challenge {
            let verifier = form["code_verifier"].as_str().unwrap_or_default();
            if URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())) != *challenge {
                return client::response()
                    .status(400)
                    .json(json!({ "error": "invalid_grant", "error_description": "PKCE failed" }));
            }
        }

        let mut claims = self.claims.clone();
        if let Some(nonce) = &self.nonce
            && claims.get("nonce").is_none()
        {
            claims["nonce"] = json!(nonce);
        }
        let mut response = self.token_response.clone();
        if response.get("id_token").is_none() {
            response["id_token"] = json!(signed_jwt_with(&self.header, &claims));
        }

        client::response().json(response)
    }
}

/// The `at_hash` of an access token signed with ES256.
pub fn at_hash(access_token: &str) -> String {
    let digest = Sha256::digest(access_token.as_bytes());
    URL_SAFE_NO_PAD.encode(&digest[..16])
}
