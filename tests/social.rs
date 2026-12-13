mod common;

use common::{CLIENT_ID, ISSUER, id_token_claims, provider};
use laravel::auth::social::{self, Provider};
use laravel::http::client;
use laravel::testing::prelude::*;
use serde_json::json;
use url::Url;

/// Starts a login and follows the provider back to the callback with a code.
async fn log_in(app: &Application) -> laravel::testing::TestResponse {
    app.tick("openid-connect:discover").await.unwrap();

    let redirect = app.get("/auth/acme/redirect").await;
    let location = Url::parse(redirect.header("location").expect("a redirect to the provider")).unwrap();
    let state = location
        .query_pairs()
        .find(|(name, _)| name == "state")
        .map(|(_, state)| state.into_owned())
        .unwrap();

    app.get(format!("/auth/acme/callback?code=the-code&state={state}"))
        .with_cookies_from(&redirect)
        .await
}

#[laravel::test(app = common::create)]
async fn the_login_goes_to_the_discovered_authorization_endpoint(app: Application) {
    let _provider = provider(id_token_claims(), json!({}));
    app.tick("openid-connect:discover").await.unwrap();

    let response = app.get("/auth/acme/redirect").await;

    let location = Url::parse(response.header("location").unwrap()).unwrap();
    let query: std::collections::HashMap<_, _> = location.query_pairs().into_owned().collect();
    assert_eq!(
        location.as_str().split('?').next(),
        Some("https://id.example.test/oauth/authorize")
    );
    assert_eq!(query["client_id"], CLIENT_ID);
    assert_eq!(query["scope"], "openid email profile roles");
    assert_eq!(query["redirect_uri"], "https://app.example.test/auth/acme/callback");
    assert_eq!(query["code_challenge_method"], "S256");
}

#[laravel::test(app = common::create)]
async fn a_login_before_discovery_fails_and_discovers_for_the_next_attempt(app: Application) {
    let _provider = provider(id_token_claims(), json!({}));

    app.get("/auth/acme/redirect").await.assert_status(502);

    laravel_openid_connect::issuer("acme")
        .await
        .unwrap()
        .ensure()
        .await
        .unwrap();
    app.get("/auth/acme/redirect").await.assert_redirect();
}

#[laravel::test(app = common::create)]
async fn the_profile_combines_the_id_token_with_the_user_info(app: Application) {
    let provider = provider(
        id_token_claims(),
        json!({
            "sub": "42",
            "name": "Taylor Otwell",
            "preferred_username": "taylor",
            "picture": "https://id.example.test/taylor.png",
            "email": "taylor@example.com",
            "email_verified": true,
            "roles": ["admin"],
        }),
    );

    let response = log_in(&app).await;

    response.assert_ok();
    let profile = response.json();
    assert_eq!(profile["provider"], "acme");
    assert_eq!(profile["id"], "42");
    assert_eq!(profile["name"], "Taylor Otwell");
    assert_eq!(profile["nickname"], "taylor");
    assert_eq!(profile["email"], "taylor@example.com");
    assert_eq!(profile["avatar"], "https://id.example.test/taylor.png");
    assert_eq!(profile["raw"]["roles"], json!(["admin"]));
    assert_eq!(profile["raw"]["sid"], "op-session-1");
    provider.assert_sent(|request| {
        request.url() == format!("{ISSUER}/oauth/token") && request.data()["client_id"] == CLIENT_ID
    });
}

#[laravel::test(app = common::create)]
async fn an_unverified_email_is_not_offered_for_linking(app: Application) {
    let mut claims = id_token_claims();
    claims["email_verified"] = json!(false);
    let _provider = provider(claims, json!({ "sub": "42", "email_verified": false }));

    let response = log_in(&app).await;

    response.assert_ok();
    assert_eq!(response.json()["email"], json!(null));
}

#[laravel::test(app = common::create)]
async fn an_id_token_from_another_issuer_is_refused(app: Application) {
    let mut claims = id_token_claims();
    claims["iss"] = json!("https://evil.example.test");
    let _provider = provider(claims, json!({ "sub": "42" }));

    log_in(&app).await.assert_status(502);
}

#[laravel::test(app = common::create)]
async fn an_expired_id_token_is_refused(app: Application) {
    let mut claims = id_token_claims();
    claims["exp"] = json!(laravel::now().timestamp().as_second() - 3600);
    let _provider = provider(claims, json!({ "sub": "42" }));

    log_in(&app).await.assert_status(502);
}

#[laravel::test(app = common::create)]
async fn user_info_for_another_user_is_refused(app: Application) {
    let _provider = provider(
        id_token_claims(),
        json!({ "sub": "43", "email": "mallory@example.com" }),
    );

    log_in(&app).await.assert_status(502);
}

#[laravel::test(app = common::create)]
async fn a_discovery_document_for_another_issuer_is_refused(_app: Application) {
    let mut discovery = common::discovery();
    discovery["issuer"] = json!("https://evil.example.test");
    let _http = client::fake().with("id.example.test/*", discovery);

    let issuer = laravel_openid_connect::issuer("acme").await.unwrap();

    assert!(
        issuer
            .discover()
            .await
            .unwrap_err()
            .to_string()
            .contains("evil.example.test")
    );
    assert!(issuer.metadata().is_none());
}

#[laravel::test(app = common::create)]
async fn tests_can_fake_the_provider_like_any_other(app: Application) {
    let social = social::fake().with(
        "acme",
        social::User::fake("42")
            .name("Taylor")
            .verified_email("taylor@example.com"),
    );

    app.get("/auth/acme/redirect").await.assert_redirect();
    social.assert_redirected(Provider::new("acme"));

    let response = app.get("/auth/acme/callback").await;
    response.assert_ok();
    assert_eq!(response.json()["id"], "42");
}
