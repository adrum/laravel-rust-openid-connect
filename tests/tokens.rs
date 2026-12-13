mod common;

use common::{CLIENT_ID, FakeProvider, ISSUER};
use laravel_openid_connect::connection;
use serde_json::json;

#[laravel::test(app = common::create)]
async fn a_refresh_token_gets_fresh_tokens() {
    let provider = FakeProvider::new();
    provider.change(|idp| idp.token_response["access_token"] = json!("fresh-access-token"));

    let tokens = connection("acme").refresh_token("refresh-token").await.unwrap();

    assert_eq!(tokens["access_token"], "fresh-access-token");
    provider.http.assert_sent(|request| {
        let form = request.data();
        request.url() == format!("{ISSUER}/oauth/token")
            && form["grant_type"] == "refresh_token"
            && form["refresh_token"] == "refresh-token"
            && form["client_id"] == CLIENT_ID
            && form["client_secret"] == "secret"
    });
}

#[laravel::test(app = common::create)]
async fn a_refused_refresh_fails() {
    let provider = FakeProvider::new();
    provider.change(|idp| idp.token_response = json!({ "error": "invalid_grant" }));

    let error = connection("acme").refresh_token("expired").await.unwrap_err();

    assert!(error.to_string().contains("invalid_grant"), "{error}");
}

#[laravel::test(app = common::create)]
async fn a_token_is_revoked_at_the_revocation_endpoint() {
    let provider = FakeProvider::new();

    assert!(
        connection("acme")
            .revoke("refresh-token", "refresh_token")
            .await
            .unwrap()
    );

    provider.http.assert_sent(|request| {
        let form = request.data();
        request.url() == format!("{ISSUER}/oauth/revoke")
            && form["token"] == "refresh-token"
            && form["token_type_hint"] == "refresh_token"
            && form["client_secret"] == "secret"
    });
}

#[laravel::test(app = common::create)]
async fn a_refused_revocation_returns_false() {
    let provider = FakeProvider::new();
    provider.change(|idp| idp.revocation = 401);

    assert!(!connection("acme").revoke("refresh-token", "").await.unwrap());
}

#[laravel::test(app = common::create)]
async fn revoking_needs_a_revocation_endpoint() {
    let provider = FakeProvider::new();
    provider.change(|idp| drop(idp.discovery.as_object_mut().unwrap().remove("revocation_endpoint")));

    let error = connection("acme").revoke("refresh-token", "").await.unwrap_err();

    assert!(error.to_string().contains("no revocation endpoint"), "{error}");
}

#[laravel::test(app = common::create)]
async fn an_unknown_provider_is_not_found() {
    let error = connection("nobody").revoke("token", "").await.unwrap_err();

    assert!(matches!(error, laravel::auth::social::Error::UnknownProvider(_)));
}
