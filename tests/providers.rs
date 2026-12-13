mod common;

use common::{FakeProvider, ISSUER};
use laravel::testing::prelude::*;
use laravel_openid_connect::{IdentityProvider, OpenIdConnectConfig, ProviderConfig};
use serde_json::{Value, json};

fn entra() -> Application {
    common::configure().with_envs([("ACME_PROVIDER", "entra")]).create()
}

#[laravel::test(app = entra)]
async fn entra_fills_the_tenant_into_its_issuer_and_takes_the_email_from_the_upn(app: Application) {
    let provider = FakeProvider::new();
    provider.change(|idp| {
        idp.discovery["issuer"] = json!(format!("{ISSUER}/{{tenantid}}/v2.0"));
        idp.claims["iss"] = json!(format!("{ISSUER}/tenant-1/v2.0"));
        idp.claims["tid"] = json!("tenant-1");
        idp.claims["preferred_username"] = json!("taylor@contoso.example");
        idp.claims["email"] = json!("spoofed@example.com");
    });

    let response = provider.log_in(&app).await;

    response.assert_ok();
    assert_eq!(response.json()["email"], "taylor@contoso.example");
    assert_eq!(response.json()["verified_email"], json!(null));
}

#[laravel::test(app = entra)]
async fn entra_refuses_another_tenants_issuer(app: Application) {
    let provider = FakeProvider::new();
    provider.change(|idp| {
        idp.discovery["issuer"] = json!(format!("{ISSUER}/{{tenantid}}/v2.0"));
        idp.claims["iss"] = json!(format!("{ISSUER}/tenant-2/v2.0"));
        idp.claims["tid"] = json!("tenant-1");
    });

    provider.log_in(&app).await.assert_status(502);
}

#[laravel::test(app = entra)]
async fn entra_ignores_a_phone_number_upn(app: Application) {
    let provider = FakeProvider::new();
    provider.change(|idp| idp.claims["preferred_username"] = json!("+15555550100"));

    let response = provider.log_in(&app).await;

    response.assert_ok();
    assert_eq!(response.json()["email"], json!(null));
}

fn telegram() -> Application {
    common::configure()
        .with_envs([("ACME_PROVIDER", "telegram"), ("ACME_SCOPES", "")])
        .create()
}

#[laravel::test(app = telegram)]
async fn telegram_users_are_known_by_their_telegram_id(app: Application) {
    let provider = FakeProvider::new();
    provider.change(|idp| {
        idp.claims = json!({
            "iss": ISSUER,
            "sub": "opaque-sub",
            "aud": common::CLIENT_ID,
            "exp": laravel::now().timestamp().as_second() + 30,
            "id": 123_456_789,
            "preferred_username": "taylor",
            "picture": "https://t.me/i/taylor.jpg",
        });
    });

    let (query, _) = provider.authorize(&app).await;
    assert_eq!(query["scope"], "openid profile");
    let response = provider.log_in(&app).await;

    response.assert_ok();
    let user = response.json();
    assert_eq!(user["id"], "123456789");
    assert_eq!(user["nickname"], "taylor");
    assert_eq!(user["avatar"], "https://t.me/i/taylor.jpg");
    assert_eq!(user["raw"]["sub"], "opaque-sub");
    provider
        .http
        .assert_not_sent(|request| request.url().ends_with("/oauth/user"));
}

#[laravel::test(app = telegram)]
async fn a_telegram_login_without_its_user_id_fails(app: Application) {
    let provider = FakeProvider::new();

    let response = provider.log_in(&app).await;

    response.assert_status(502);
    assert!(response.text().contains("Telegram user ID"));
}

struct MyCorp;

impl IdentityProvider for MyCorp {
    fn config_defaults(&self, config: &ProviderConfig) -> ProviderConfig {
        let tenant = config.tenant.as_deref().unwrap_or("default");
        let mut defaults = ProviderConfig::new(format!("{ISSUER}/{tenant}"));
        defaults.issuer_validator = Some(std::sync::Arc::new(|_expected: &str, claims: &Value| {
            claims["iss"]
                .as_str()
                .is_some_and(|iss| iss.starts_with("https://sso.mycorp.example/"))
        }));
        defaults
    }
}

fn mycorp() -> Application {
    common::configure()
        .with_envs([
            ("ACME_PROVIDER", "MyCorp"),
            ("ACME_TENANT", "acme"),
            ("ACME_BASE_URL", ""),
        ])
        .with_config(|config, _| {
            config
                .section_mut::<OpenIdConnectConfig>()
                .identity_provider("mycorp", MyCorp);
        })
        .create()
}

#[laravel::test(app = mycorp)]
async fn an_application_can_add_its_own_kind_of_provider(app: Application) {
    let provider = FakeProvider::new();
    provider.change(|idp| idp.claims["iss"] = json!("https://sso.mycorp.example/acme"));

    provider.log_in(&app).await.assert_ok();

    provider
        .http
        .assert_sent(|request| request.url() == format!("{ISSUER}/acme/.well-known/openid-configuration"));
}

fn unknown_kind() -> Application {
    common::configure().with_envs([("ACME_PROVIDER", "nonsense")]).create()
}

#[laravel::test(app = unknown_kind)]
async fn a_provider_of_an_unknown_kind_is_off(app: Application) {
    let _provider = FakeProvider::new();

    app.get("/oidc/acme/redirect").await.assert_status(404);
}
