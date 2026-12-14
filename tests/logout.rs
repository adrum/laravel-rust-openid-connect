mod common;

use common::{CLIENT_ID, FakeProvider, ISSUER, id_token_claims, provider, signed_jwt};
use laravel::event;
use laravel::testing::prelude::*;
use laravel_openid_connect::BackchannelLogout;
use serde_json::{Value, json};
use url::Url;

fn logout_claims() -> Value {
    let now = laravel::now().timestamp().as_second();
    json!({
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "iat": now,
        "exp": now + 120,
        "jti": "logout-1",
        "sub": "42",
        "sid": "op-session-1",
        "events": { "http://schemas.openid.net/event/backchannel-logout": {} },
    })
}

#[laravel::test(app = common::create)]
async fn logging_out_goes_to_the_end_session_endpoint(app: Application) {
    let _provider = provider(id_token_claims(), json!({}));

    let response = app.post("/logout").await;

    let location = Url::parse(response.header("location").unwrap()).unwrap();
    let query: std::collections::HashMap<_, _> = location.query_pairs().into_owned().collect();
    assert_eq!(
        location.as_str().split('?').next(),
        Some("https://id.example.test/oauth/logout")
    );
    assert_eq!(query["client_id"], CLIENT_ID);
    assert_eq!(query["post_logout_redirect_uri"], "https://app.example.test/goodbye");
}

#[laravel::test(app = common::create)]
async fn logging_out_fails_without_an_end_session_endpoint(app: Application) {
    let provider = FakeProvider::new();
    provider.change(|state| {
        state.discovery.as_object_mut().unwrap().remove("end_session_endpoint");
    });

    app.post("/logout").await.assert_status(502);
}

#[laravel::test(app = common::create)]
async fn logging_out_sends_the_logins_id_token_once(app: Application) {
    let provider = FakeProvider::new();
    let login = provider.log_in(&app).await;
    let id_token = login.json()["id_token"].as_str().unwrap().to_owned();

    let first = app.post("/logout").with_cookies_from(&login).await;
    assert_eq!(query(&first).get("id_token_hint"), Some(&id_token));

    let second = app.post("/logout").with_cookies_from(&first).await;
    assert_eq!(query(&second).get("id_token_hint"), None);
}

#[laravel::test(app = common::create)]
async fn the_logout_state_comes_back_once(app: Application) {
    let _provider = provider(id_token_claims(), json!({}));
    let logout = app.post("/logout").await;
    let state = query(&logout)["state"].clone();
    assert_eq!(state.len(), 40);

    let forged = app.get("/goodbye?state=forged").with_cookies_from(&logout).await;
    assert_eq!(forged.json()["valid"], false);

    let logout = app.post("/logout").await;
    let state = query(&logout)["state"].clone();
    let back = app
        .get(format!("/goodbye?state={state}"))
        .with_cookies_from(&logout)
        .await;
    assert_eq!(back.json()["valid"], true);
    let replayed = app
        .get(format!("/goodbye?state={state}"))
        .with_cookies_from(&back)
        .await;
    assert_eq!(replayed.json()["valid"], false);
}

fn query(response: &laravel::testing::TestResponse) -> std::collections::HashMap<String, String> {
    Url::parse(response.header("location").unwrap())
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

#[laravel::test(app = common::create)]
async fn an_inertia_logout_leaves_with_a_full_page_load(app: Application) {
    let _provider = provider(id_token_claims(), json!({}));

    let response = app.post("/logout").header("x-inertia", "true").await;

    response.assert_status(409);
    assert!(
        response
            .header("x-inertia-location")
            .unwrap()
            .starts_with("https://id.example.test/oauth/logout?")
    );
}

#[laravel::test(app = common::create)]
async fn a_verified_logout_token_dispatches_the_logout(app: Application) {
    let _provider = provider(id_token_claims(), json!({}));
    let events = event::fake();

    app.post("/auth/acme/backchannel-logout")
        .form([("logout_token", signed_jwt(&logout_claims()))])
        .await
        .assert_ok()
        .assert_header("cache-control", "no-store");

    events.assert_dispatched_where::<BackchannelLogout>(|logout| {
        logout.provider == "acme"
            && logout.subject.as_deref() == Some("42")
            && logout.session.as_deref() == Some("op-session-1")
    });
}

#[laravel::test(app = common::create)]
async fn a_logout_token_works_once(app: Application) {
    let _provider = provider(id_token_claims(), json!({}));
    let events = event::fake();
    let token = signed_jwt(&logout_claims());

    app.post("/auth/acme/backchannel-logout")
        .form([("logout_token", &token)])
        .await
        .assert_ok();
    app.post("/auth/acme/backchannel-logout")
        .form([("logout_token", &token)])
        .await
        .assert_status(400);

    events.assert_dispatched_times::<BackchannelLogout>(1);
}

#[laravel::test(app = common::create)]
async fn invalid_logout_tokens_are_refused(app: Application) {
    let _provider = provider(id_token_claims(), json!({}));
    let events = event::fake();

    let mut tampered = signed_jwt(&logout_claims());
    tampered.replace_range(tampered.len() - 4.., "AAAA");

    let mut without_event = logout_claims();
    without_event["events"] = json!({});

    let mut with_nonce = logout_claims();
    with_nonce["nonce"] = json!("n-0S6_WzA2Mj");

    let mut for_another_client = logout_claims();
    for_another_client["aud"] = json!("someone-else");

    let mut for_nobody = logout_claims();
    let claims = for_nobody.as_object_mut().unwrap();
    claims.remove("sub");
    claims.remove("sid");

    let unsigned = format!(
        "{}.{}.",
        common::encode(&json!({ "alg": "none" })),
        common::encode(&logout_claims())
    );

    for (token, problem) in [
        (tampered, "invalid signature"),
        (signed_jwt(&without_event), "no back-channel logout event"),
        (signed_jwt(&with_nonce), "nonce"),
        (signed_jwt(&for_another_client), "isn't meant for this application"),
        (signed_jwt(&for_nobody), "neither a user nor a session"),
        (unsigned, "`none`"),
    ] {
        let response = app
            .post("/auth/acme/backchannel-logout")
            .form([("logout_token", token)])
            .await;

        response.assert_status(400);
        let description = response.json()["error_description"].as_str().unwrap().to_owned();
        assert!(description.contains(problem), "{description} should mention {problem}");
    }

    app.post("/auth/acme/backchannel-logout").await.assert_status(400);
    events.assert_not_dispatched::<BackchannelLogout>();
}

fn without_jwt_verification() -> Application {
    common::configure().with_envs([("ACME_VERIFY_JWT", "false")]).create()
}

#[laravel::test(app = without_jwt_verification)]
async fn logout_tokens_are_verified_even_without_jwt_verification(app: Application) {
    let _provider = provider(id_token_claims(), json!({}));
    let mut tampered = signed_jwt(&logout_claims());
    tampered.replace_range(tampered.len() - 4.., "AAAA");

    app.post("/auth/acme/backchannel-logout")
        .form([("logout_token", tampered)])
        .await
        .assert_status(400);
}

fn without_replay_protection() -> Application {
    common::configure()
        .with_envs([("ACME_LOGOUT_TOKEN_REPLAY_TTL", "0")])
        .create()
}

#[laravel::test(app = without_replay_protection)]
async fn the_replay_check_can_be_left_to_the_app(app: Application) {
    let _provider = provider(id_token_claims(), json!({}));
    let events = event::fake();
    let token = signed_jwt(&logout_claims());

    for _ in 0..2 {
        app.post("/auth/acme/backchannel-logout")
            .form([("logout_token", &token)])
            .await
            .assert_ok();
    }

    events.assert_dispatched_times::<BackchannelLogout>(2);
}

#[laravel::test(app = common::create)]
async fn an_app_can_verify_logout_tokens_at_its_own_endpoint() {
    let _provider = provider(id_token_claims(), json!({}));
    let token = signed_jwt(&logout_claims());

    let claims = laravel_openid_connect::verify_logout_token("acme", &token)
        .await
        .unwrap();
    assert_eq!(claims["sid"], "op-session-1");

    let replayed = laravel_openid_connect::verify_logout_token("acme", &token)
        .await
        .unwrap_err();
    assert_eq!(replayed.to_string(), "the logout token was already used");
}
