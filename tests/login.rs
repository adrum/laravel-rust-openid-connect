mod common;

use common::{CLIENT_ID, FakeProvider, ISSUER, at_hash};
use laravel::testing::prelude::*;
use laravel::time::ToSpan;
use serde_json::{Value, json};

#[laravel::test(app = common::create)]
async fn the_login_sends_state_pkce_and_a_nonce(app: Application) {
    let provider = FakeProvider::new();

    let (query, _) = provider.authorize(&app).await;

    assert_eq!(query["client_id"], CLIENT_ID);
    assert_eq!(query["response_type"], "code");
    assert_eq!(query["scope"], "openid email profile roles");
    assert_eq!(query["redirect_uri"], "https://app.example.test/auth/acme/callback");
    assert_eq!(query["code_challenge_method"], "S256");
    assert_eq!(query["state"].len(), 40);
    assert_eq!(query["nonce"].len(), 40);
    assert!(!query["code_challenge"].is_empty());
}

#[laravel::test(app = common::create)]
async fn a_verified_login_returns_the_user_and_their_tokens(app: Application) {
    let provider = FakeProvider::new();
    provider.change(|idp| {
        idp.claims["name"] = json!("Taylor Otwell");
        idp.claims["nickname"] = json!("taylor");
        idp.claims["given_name"] = json!("Taylor");
        idp.claims["family_name"] = json!("Otwell");
        idp.claims["groups"] = json!(["staff"]);
        idp.claims["at_hash"] = json!(at_hash("access-token"));
        // Without an email in the ID token, the user info endpoint fills it in...
        idp.claims.as_object_mut().unwrap().remove("email");
        idp.user_info = json!({
            "sub": "42",
            "email": "taylor@example.com",
            "email_verified": true,
            "roles": ["admin"],
            "iss": "https://evil.example.test",
        });
    });

    let response = provider.log_in(&app).await;

    response.assert_ok();
    let user = response.json();
    assert_eq!(user["provider"], "acme");
    assert_eq!(user["id"], "42");
    assert_eq!(user["name"], "Taylor Otwell");
    assert_eq!(user["nickname"], "taylor");
    assert_eq!(user["given_name"], "Taylor");
    assert_eq!(user["family_name"], "Otwell");
    assert_eq!(user["groups"], json!(["staff"]));
    assert_eq!(user["verified_email"], "taylor@example.com");
    assert_eq!(user["sid"], "op-session-1");
    assert_eq!(user["access_token"], "access-token");
    assert_eq!(user["refresh_token"], "refresh-token");
    assert_eq!(user["scopes"], json!(["openid", "email", "profile"]));
    assert_eq!(user["raw"]["roles"], json!(["admin"]));
    assert_eq!(user["raw"]["iss"], ISSUER);
    assert!(user["id_token"].as_str().unwrap().starts_with("ey"));
    assert_eq!(user["token_response"]["token_type"], "Bearer");
}

#[laravel::test(app = common::create)]
async fn the_code_is_exchanged_with_the_pkce_verifier_and_client_secret(app: Application) {
    let provider = FakeProvider::new();

    provider.log_in(&app).await.assert_ok();

    provider.http.assert_sent(|request| {
        let form = request.data();
        request.url() == format!("{ISSUER}/oauth/token")
            && form["grant_type"] == "authorization_code"
            && form["code"] == "the-code"
            && form["redirect_uri"] == "https://app.example.test/auth/acme/callback"
            && form["code_verifier"]
                .as_str()
                .is_some_and(|verifier| verifier.len() == 64)
            && form["client_id"] == CLIENT_ID
            && form["client_secret"] == "secret"
    });
    // The ID token has an email, so the user info endpoint isn't asked...
    provider
        .http
        .assert_not_sent(|request| request.url() == format!("{ISSUER}/oauth/user"));
}

#[laravel::test(app = common::create)]
async fn the_client_authenticates_with_basic_when_the_provider_advertises_it(app: Application) {
    let provider = FakeProvider::new();
    provider.change(|idp| {
        idp.discovery["token_endpoint_auth_methods_supported"] = json!(["client_secret_basic", "client_secret_post"]);
    });

    provider.log_in(&app).await.assert_ok();

    provider.http.assert_sent(|request| {
        request.url() == format!("{ISSUER}/oauth/token")
            && request
                .header("authorization")
                .is_some_and(|value| value.starts_with("Basic "))
            && request.data().get("client_secret").is_none()
    });
}

#[laravel::test(app = common::create)]
async fn a_callback_with_another_state_is_refused(app: Application) {
    let provider = FakeProvider::new();
    let (_, redirect) = provider.authorize(&app).await;

    app.get("/oidc/acme/callback?code=the-code&state=forged")
        .with_cookies_from(&redirect)
        .await
        .assert_status(403);
}

#[laravel::test(app = common::create)]
async fn a_callback_works_once(app: Application) {
    let provider = FakeProvider::new();
    let (query, redirect) = provider.authorize(&app).await;
    let callback = format!("/oidc/acme/callback?code=the-code&state={}", query["state"]);

    let first = app.get(&callback).with_cookies_from(&redirect).await;
    first.assert_ok();
    app.get(&callback).with_cookies_from(&first).await.assert_status(403);
}

#[laravel::test(app = common::create)]
async fn a_cancelled_login_is_denied(app: Application) {
    let provider = FakeProvider::new();
    let (query, redirect) = provider.authorize(&app).await;

    app.get(format!(
        "/oidc/acme/callback?error=access_denied&state={}",
        query["state"]
    ))
    .with_cookies_from(&redirect)
    .await
    .assert_status(403);
}

#[laravel::test(app = common::create)]
async fn a_failed_pkce_check_fails_the_login(app: Application) {
    let provider = FakeProvider::new();
    let (query, redirect) = provider.authorize(&app).await;
    provider.change(|idp| idp.challenge = Some("another-challenge".into()));

    app.get(format!("/oidc/acme/callback?code=the-code&state={}", query["state"]))
        .with_cookies_from(&redirect)
        .await
        .assert_status(502);
}

type Change = Box<dyn FnOnce(&mut common::FakeState)>;

/// Logs in with the ID token's claims or header changed, and returns the failure's message.
async fn refused(app: &Application, change: impl FnOnce(&mut common::FakeState)) -> String {
    let provider = FakeProvider::new();
    provider.change(change);

    let response = provider.log_in(app).await;

    response.assert_status(502);
    response.text()
}

#[laravel::test(app = common::create)]
async fn id_tokens_that_fail_a_check_are_refused(app: Application) {
    let now = laravel::now().timestamp().as_second();
    let cases: Vec<(&str, Change)> = vec![
        ("another nonce", Box::new(|idp| idp.claims["nonce"] = json!("replayed"))),
        (
            "issued by",
            Box::new(|idp| idp.claims["iss"] = json!("https://evil.example.test")),
        ),
        (
            "meant for this application",
            Box::new(|idp| idp.claims["aud"] = json!("someone-else")),
        ),
        (
            "another party",
            Box::new(|idp| idp.claims["azp"] = json!("someone-else")),
        ),
        ("expired", Box::new(move |idp| idp.claims["exp"] = json!(now - 3600))),
        (
            "no `exp`",
            Box::new(|idp| drop(idp.claims.as_object_mut().unwrap().remove("exp"))),
        ),
        (
            "no `sub`",
            Box::new(|idp| drop(idp.claims.as_object_mut().unwrap().remove("sub"))),
        ),
        (
            "at_hash",
            Box::new(|idp| idp.claims["at_hash"] = json!(at_hash("another-token"))),
        ),
        ("`none`", Box::new(|idp| idp.header["alg"] = json!("none"))),
        ("`HS256`", Box::new(|idp| idp.header["alg"] = json!("HS256"))),
        ("publish", Box::new(|idp| idp.header["kid"] = json!("unknown"))),
        (
            "invalid signature",
            Box::new(|idp| idp.token_response["id_token"] = json!(tampered(&idp.claims))),
        ),
        (
            "no ID token",
            Box::new(|idp| idp.token_response["id_token"] = json!("")),
        ),
    ];

    for (problem, change) in cases {
        let message = refused(&app, change).await;
        assert!(message.contains(problem), "{message} should mention {problem}");
    }
}

fn tampered(claims: &Value) -> String {
    let token = common::signed_jwt_with(&json!({ "alg": "ES256", "kid": "key-1" }), claims);
    let (input, _) = token.rsplit_once('.').unwrap();
    let mut other = claims.clone();
    other["sub"] = json!("mallory");
    let (_, signature) = common::signed_jwt_with(&json!({ "alg": "ES256", "kid": "key-1" }), &other)
        .rsplit_once('.')
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
        .unwrap();
    format!("{input}.{signature}")
}

#[laravel::test(app = common::create)]
async fn user_info_for_another_user_is_refused(app: Application) {
    let message = refused(&app, |idp| {
        idp.claims.as_object_mut().unwrap().remove("email");
        idp.user_info = json!({ "sub": "43", "email": "mallory@example.com" });
    })
    .await;

    assert!(message.contains("another user"), "{message}");
}

#[laravel::test(app = common::create)]
async fn a_rotated_key_is_fetched_again(app: Application) {
    let provider = FakeProvider::new();
    provider.log_in(&app).await.assert_ok();
    let fetches = || {
        provider
            .http
            .sent()
            .iter()
            .filter(|request| request.url().ends_with("/jwks"))
            .count()
    };
    assert_eq!(fetches(), 1);

    provider.change(|idp| {
        idp.header["kid"] = json!("key-2");
        idp.jwks = json!({ "keys": [common::signing_jwk_for("key-2")] });
    });

    // Within a minute of the last fetch, an unknown key doesn't fetch the keys again, so forged
    // tokens can't make every request fetch them...
    provider.log_in(&app).await.assert_status(502);
    assert_eq!(fetches(), 1);

    app.travel(2.minutes());
    provider.log_in(&app).await.assert_ok();
    assert_eq!(fetches(), 2);
    // ...and caches between the app and the provider are skipped, since they'd have the old keys.
    provider
        .http
        .assert_sent(|request| request.url().ends_with("/jwks") && request.has_header("cache-control", "no-cache"));
}

#[laravel::test(app = common::create)]
async fn a_token_signed_with_an_algorithm_the_provider_doesnt_advertise_is_refused(app: Application) {
    let message = refused(&app, |idp| {
        idp.discovery["id_token_signing_alg_values_supported"] = json!(["RS256"]);
    })
    .await;

    assert!(message.contains("not one of the allowed RS256"), "{message}");
}

fn pinned_to_ps256() -> Application {
    common::configure()
        .with_envs([("ACME_JWT_ALGORITHM", "PS256")])
        .create()
}

#[laravel::test(app = pinned_to_ps256)]
async fn the_app_can_pin_the_algorithms(app: Application) {
    let message = refused(&app, |_| {}).await;

    assert!(message.contains("not one of the allowed PS256"), "{message}");
}

fn with_a_public_key() -> Application {
    common::configure()
        .with_envs([("ACME_JWT_PUBLIC_KEY", common::signing_key_pem().replace('\n', "\\n"))])
        .create()
}

#[laravel::test(app = with_a_public_key)]
async fn a_configured_public_key_replaces_the_jwks(app: Application) {
    let provider = FakeProvider::new();
    provider.change(|idp| {
        idp.discovery.as_object_mut().unwrap().remove("jwks_uri");
        idp.header.as_object_mut().unwrap().remove("kid");
    });

    provider.log_in(&app).await.assert_ok();

    provider
        .http
        .assert_not_sent(|request| request.url().ends_with("/jwks"));
}

#[laravel::test(app = common::create)]
async fn a_provider_without_a_jwks_uri_needs_a_public_key(app: Application) {
    let message = refused(&app, |idp| {
        drop(idp.discovery.as_object_mut().unwrap().remove("jwks_uri"))
    })
    .await;

    assert!(message.contains("ACME_JWT_PUBLIC_KEY"), "{message}");
}

#[laravel::test(app = common::create)]
async fn tokens_must_name_the_issuer_the_discovery_document_names(app: Application) {
    // Auth0's issuer has a trailing slash its URL lacks...
    let provider = FakeProvider::new();
    provider.change(|idp| {
        idp.discovery["issuer"] = json!(format!("{ISSUER}/"));
        idp.claims["iss"] = json!(format!("{ISSUER}/"));
    });
    provider.log_in(&app).await.assert_ok();

    let message = refused(&app, |idp| idp.discovery["issuer"] = json!(format!("{ISSUER}/"))).await;
    assert!(message.contains("issued by"), "{message}");
}

fn with_an_issuer_override() -> Application {
    common::configure()
        .with_envs([
            ("ACME_BASE_URL", ISSUER),
            ("ACME_ISSUER", "https://tenant.example.test"),
        ])
        .create()
}

#[laravel::test(app = with_an_issuer_override)]
async fn the_issuer_setting_overrides_the_expected_iss(app: Application) {
    let provider = FakeProvider::new();
    provider.change(|idp| idp.claims["iss"] = json!("https://tenant.example.test"));
    provider.log_in(&app).await.assert_ok();

    let message = refused(&app, |_| {}).await;
    assert!(message.contains("tenant.example.test"), "{message}");
}

fn over_http() -> Application {
    common::configure()
        .with_envs([("ACME_BASE_URL", "http://id.example.test")])
        .create()
}

#[laravel::test(app = over_http)]
async fn a_plaintext_issuer_is_refused(app: Application) {
    let provider = FakeProvider::new();

    let response = app.get("/oidc/acme/redirect").await;

    response.assert_status(502);
    assert!(response.text().contains("must use https"));
    provider.http.assert_nothing_sent();
}

fn with_post_auth() -> Application {
    common::configure()
        .with_envs([("ACME_TOKEN_AUTH_METHOD", "client_secret_post")])
        .create()
}

#[laravel::test(app = with_post_auth)]
async fn the_app_can_choose_the_token_auth_method(app: Application) {
    let provider = FakeProvider::new();
    provider.change(|idp| {
        idp.discovery["token_endpoint_auth_methods_supported"] = json!(["client_secret_basic", "client_secret_post"]);
    });

    provider.log_in(&app).await.assert_ok();

    provider.http.assert_sent(|request| {
        request.url() == format!("{ISSUER}/oauth/token")
            && request.header("authorization").is_none()
            && request.data()["client_secret"] == "secret"
    });
}

#[laravel::test(app = common::create)]
async fn the_user_info_is_read_with_the_access_token_when_the_id_token_has_no_email(app: Application) {
    let provider = FakeProvider::new();
    provider.change(|idp| drop(idp.claims.as_object_mut().unwrap().remove("email")));

    let response = provider.log_in(&app).await;

    response.assert_ok();
    assert_eq!(response.json()["email"], json!(null));
    provider.http.assert_sent(|request| {
        request.url() == format!("{ISSUER}/oauth/user") && request.has_header("authorization", "Bearer access-token")
    });
}

fn with_email_settings() -> Application {
    common::configure()
        .with_envs([
            ("ACME_EMAIL_CLAIMS", "upn, email"),
            ("ACME_REQUIRE_EMAIL", "true"),
            ("ACME_USER_INFO", "true"),
        ])
        .create()
}

#[laravel::test(app = with_email_settings)]
async fn the_email_comes_from_the_first_email_claim_that_holds_one(app: Application) {
    let provider = FakeProvider::new();
    provider.change(|idp| idp.claims["upn"] = json!("taylor@corp.example.test"));

    let response = provider.log_in(&app).await;

    response.assert_ok();
    let user = response.json();
    assert_eq!(user["email"], "taylor@corp.example.test");
    // Only the `email` claim's address is verified by `email_verified`...
    assert_eq!(user["email_verified"], false);
    // `{PROVIDER}_USER_INFO=true` reads the user info on every login...
    provider
        .http
        .assert_sent(|request| request.url() == format!("{ISSUER}/oauth/user"));
}

#[laravel::test(app = with_email_settings)]
async fn a_login_without_an_email_fails_when_one_is_required(app: Application) {
    let message = refused(&app, |idp| drop(idp.claims.as_object_mut().unwrap().remove("email"))).await;

    assert!(message.contains("no email"), "{message}");
}

#[laravel::test(app = common::create)]
async fn a_stateless_login_skips_the_state_and_nonce_but_keeps_pkce(app: Application) {
    let provider = FakeProvider::new();

    let (query, _) = provider.authorize_at(&app, "stateless").await;
    assert!(!query.contains_key("state") && !query.contains_key("nonce"));
    assert!(query.contains_key("code_challenge"));

    provider.log_in_at(&app, "stateless").await.assert_ok();
    // PKCE's verifier is still in the session, so a callback without it fails...
    app.get("/stateless/acme/callback?code=the-code")
        .await
        .assert_status(403);
}

#[laravel::test(app = common::create)]
async fn a_login_without_a_session_needs_to_be_stateless_and_without_pkce(app: Application) {
    let provider = FakeProvider::new();

    let (query, _) = provider.authorize_at(&app, "bare").await;
    assert!(!query.contains_key("code_challenge") && !query.contains_key("state"));

    let response = provider.log_in_at(&app, "bare").await;
    response.assert_ok();
    assert_eq!(response.json()["id"], "42");
    provider.http.assert_sent(|request| {
        request.url().ends_with("/oauth/token") && request.data().get("code_verifier").is_none()
    });
}

fn without_nonce() -> Application {
    common::configure().with_envs([("ACME_USE_NONCE", "false")]).create()
}

#[laravel::test(app = without_nonce)]
async fn the_nonce_can_be_turned_off(app: Application) {
    let provider = FakeProvider::new();

    let (query, _) = provider.authorize(&app).await;
    assert!(!query.contains_key("nonce"));
    assert!(query.contains_key("state"));
    provider.change(|idp| idp.claims["nonce"] = json!("anything"));

    provider.log_in(&app).await.assert_ok();
}

fn without_jwt_verification() -> Application {
    common::configure().with_envs([("ACME_VERIFY_JWT", "false")]).create()
}

#[laravel::test(app = without_jwt_verification)]
async fn without_jwt_verification_the_signature_is_skipped_but_the_claims_are_checked(app: Application) {
    let provider = FakeProvider::new();
    provider.change(|idp| idp.header = json!({ "alg": "RS256", "kid": "unknown" }));

    provider.log_in(&app).await.assert_ok();
    provider
        .http
        .assert_not_sent(|request| request.url().ends_with("/jwks"));

    let message = refused(&app, |idp| {
        idp.header = json!({ "alg": "RS256", "kid": "unknown" });
        idp.claims["aud"] = json!("someone-else");
    })
    .await;
    assert!(message.contains("meant for this application"), "{message}");
}

#[laravel::test(app = common::create)]
async fn tokens_get_no_clock_skew_unless_configured(app: Application) {
    let now = laravel::now().timestamp().as_second();

    let message = refused(&app, move |idp| idp.claims["exp"] = json!(now - 5)).await;
    assert!(message.contains("expired"), "{message}");
}

fn with_clock_skew() -> Application {
    common::configure().with_envs([("ACME_CLOCK_SKEW", "60")]).create()
}

#[laravel::test(app = with_clock_skew)]
async fn the_clock_skew_forgives_a_providers_drifting_clock(app: Application) {
    let now = laravel::now().timestamp().as_second();
    let provider = FakeProvider::new();
    provider.change(|idp| {
        idp.claims["exp"] = json!(now - 30);
        idp.claims["iat"] = json!(now + 30);
    });

    provider.log_in(&app).await.assert_ok();
}

fn with_cache_ttl() -> Application {
    common::configure().with_envs([("ACME_CACHE_TTL", "600")]).create()
}

#[laravel::test(app = with_cache_ttl)]
async fn the_discovery_document_and_keys_are_kept_for_the_cache_ttl(app: Application) {
    let provider = FakeProvider::new();
    let now = laravel::now().timestamp().as_second();
    provider.change(|idp| idp.claims["exp"] = json!(now + 3600));
    let fetches = |path: &str| {
        provider
            .http
            .sent()
            .iter()
            .filter(|request| request.url().ends_with(path))
            .count()
    };

    provider.log_in(&app).await.assert_ok();
    app.travel(5.minutes());
    provider.log_in(&app).await.assert_ok();
    assert_eq!((fetches("openid-configuration"), fetches("/jwks")), (1, 1));

    app.travel(6.minutes());
    provider.log_in(&app).await.assert_ok();
    assert_eq!((fetches("openid-configuration"), fetches("/jwks")), (2, 2));
}

#[laravel::test(app = with_cache_ttl)]
async fn a_stale_discovery_document_is_used_while_the_provider_is_down(app: Application) {
    let provider = FakeProvider::new();
    let now = laravel::now().timestamp().as_second();
    provider.change(|idp| idp.claims["exp"] = json!(now + 3600));
    provider.log_in(&app).await.assert_ok();

    app.travel(11.minutes());
    provider.change(|idp| idp.discovery = json!("down"));

    provider.log_in(&app).await.assert_ok();
}

fn with_http_settings() -> Application {
    common::configure()
        .with_envs([
            ("ACME_HTTP_TIMEOUT", "2.5"),
            ("ACME_HTTP_CONNECT_TIMEOUT", "1"),
            ("ACME_PROXY", "http://proxy.internal:3128"),
        ])
        .create()
}

#[laravel::test(app = with_http_settings)]
async fn calls_to_the_provider_take_its_timeouts_and_proxy(app: Application) {
    let provider = FakeProvider::new();

    provider.log_in(&app).await.assert_ok();
}

fn public_client() -> Application {
    common::configure()
        .with_envs([
            ("ACME_CLIENT_SECRET", ""),
            ("ACME_REDIRECT_URI", "/login/acme/callback"),
        ])
        .create()
}

#[laravel::test(app = public_client)]
async fn a_public_client_logs_in_with_pkce_alone(app: Application) {
    let provider = FakeProvider::new();

    let (query, _) = provider.authorize(&app).await;
    assert_eq!(query["redirect_uri"], "https://app.example.test/login/acme/callback");
    provider.log_in(&app).await.assert_ok();

    provider.http.assert_sent(|request| {
        let form = request.data();
        request.url().ends_with("/oauth/token")
            && form["client_id"] == CLIENT_ID
            && form.get("client_secret").is_none()
            && request.header("authorization").is_none()
    });
}

#[laravel::test(app = common::create)]
async fn a_login_can_compare_the_issuer_its_own_way(app: Application) {
    let provider = FakeProvider::new();
    provider.change(|idp| idp.claims["iss"] = json!("https://tenant.example.test"));

    provider.log_in_at(&app, "lenient").await.assert_ok();
    provider.log_in(&app).await.assert_status(502);
}
