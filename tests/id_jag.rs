//! Accepting ID-JAGs, checked against the conformance cases shared with openid-connect (PHP) and
//! oidc-go in `tests/fixtures/id_jag_vectors.json`.

use std::sync::LazyLock;

use laravel::foundation::ApplicationBuilder;
use laravel::http::client::{self, HttpFake};
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_openid_connect::OpenIdConnect;
use laravel_openid_connect::id_jag::{self, Error, Subject, SubjectResolver, TokenRequest};
use serde_json::{Value, json};

static VECTORS: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(include_str!("fixtures/id_jag_vectors.json")).unwrap());

const ISSUER: &str = "https://idp.example.com";
const CLIENT_ID: &str = "client-1";

fn configure(extra: &[(&'static str, &'static str)]) -> ApplicationBuilder {
    let mut envs = vec![
        ("APP_URL", "https://as.example.com"),
        ("OIDC_JWT_BEARER_ID_JAG_ENABLED", "true"),
        ("OIDC_JWT_BEARER_ID_JAG_RESOURCES", "https://as.example.com/mcp"),
        ("OIDC_JWT_BEARER_ID_JAG_TRUSTED_ISSUERS", "idp"),
        ("OIDC_JWT_BEARER_ID_JAG_IDP_ISSUER", ISSUER),
        ("OIDC_JWT_BEARER_ID_JAG_IDP_ALLOWED_CLIENT_IDS", CLIENT_ID),
        ("OIDC_JWT_BEARER_ID_JAG_IDP_SUBJECT_CLAIM", "public_id"),
        ("OIDC_JWT_BEARER_ID_JAG_IDP_ALLOW_EMAIL_FALLBACK", "true"),
    ];
    envs.extend_from_slice(extra);

    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(envs)
        .with_providers(|providers| {
            providers.add(OpenIdConnect);
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route
                    .post("/oauth/token", token)
                    .without_middleware::<laravel::http::middleware::PreventRequestForgery>();
            });
        })
}

fn create() -> Application {
    at_vector_time(configure(&[]).create())
}

fn create_for_client_2() -> Application {
    at_vector_time(configure(&[("OIDC_JWT_BEARER_ID_JAG_IDP_ALLOWED_CLIENT_IDS", "client-2")]).create())
}

fn create_with_private_keys() -> Application {
    at_vector_time(configure(&[("OIDC_JWT_BEARER_ID_JAG_IDP_JWKS_URI", "https://127.0.0.1/jwks")]).create())
}

fn at_vector_time(app: Application) -> Application {
    app.travel_to(Timestamp::from_second(VECTORS["now"].as_i64().unwrap()).unwrap());
    app
}

#[laravel::input]
struct TokenForm {
    assertion: Option<String>,
    client_id: Option<String>,
    public: Option<String>,
    scope: Option<String>,
    resource: Option<String>,
    unknown_user: Option<String>,
}

struct Users {
    known: bool,
}

impl SubjectResolver for Users {
    type User = Value;

    async fn resolve(&self, subject: Subject<'_>) -> laravel::Result<Option<Value>> {
        Ok(self.known.then(|| {
            json!({
                "subject": subject.subject,
                "email": subject.email,
                "email_fallback_allowed": subject.email_fallback_allowed,
            })
        }))
    }
}

/// A token endpoint that has already authenticated the client named in the form.
async fn token(request: Request) -> laravel::Result<Response> {
    let form: TokenForm = request.parse()?;
    let assertion = form.assertion.unwrap_or_default();
    let client_id = form.client_id.unwrap_or_else(|| CLIENT_ID.into());
    let request = TokenRequest::new(&assertion, &client_id, form.public.is_none())
        .scope(form.scope.as_deref())
        .resource(form.resource.as_deref());
    let users = Users {
        known: form.unknown_user.is_none(),
    };

    Ok(match id_jag::verify(&request, &users).await {
        Ok(grant) => Json(json!({
            "user": grant.user,
            "client_id": grant.client_id,
            "issuer": grant.issuer,
            "resource": grant.resource,
            "scopes": grant.scopes,
            "refresh_token": grant.refresh_token,
        }))
        .into_response(),
        Err(Error::InvalidGrant(reason)) => ([("x-reason", reason)], Error::InvalidGrant(reason)).into_response(),
        Err(error) => error.into_response(),
    })
}

/// The IdP: its authorization server metadata and keys.
fn idp() -> HttpFake {
    client::fake()
        .with(
            "idp.example.com/.well-known/oauth-authorization-server",
            json!({ "issuer": ISSUER, "jwks_uri": format!("{ISSUER}/jwks") }),
        )
        .with("idp.example.com/jwks", VECTORS["jwks"].clone())
        .prevent_stray_requests()
}

fn case(name: &str) -> &'static Value {
    VECTORS["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == name)
        .unwrap()
}

fn assertion(name: &str) -> String {
    case(name)["assertion"].as_str().unwrap().to_owned()
}

#[laravel::test(app = create)]
async fn the_shared_conformance_cases_pass(app: Application) {
    let _idp = idp();
    let accepted = &VECTORS["expected_on_accept"];

    for case in VECTORS["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let mut form = vec![("assertion".to_owned(), case["assertion"].as_str().unwrap().to_owned())];
        for (param, value) in case["request"].as_object().into_iter().flatten() {
            form.push((param.clone(), value.as_str().unwrap().to_owned()));
        }

        let response = app.post("/oauth/token").form(form).await;
        let body = response.json();
        let expect = &case["expect"];

        if expect["outcome"] == "accept" {
            assert_eq!(response.status(), 200, "{name}: {body}");
            let scopes = if name == "scope-narrowed" {
                json!(["read"])
            } else {
                accepted["scopes"].clone()
            };
            let fallback = name != "email-unverified-string";
            assert_eq!(body["user"]["subject"], accepted["subject"], "{name}");
            assert_eq!(body["user"]["email"], accepted["email"], "{name}");
            assert_eq!(body["user"]["email_fallback_allowed"], fallback, "{name}");
            assert_eq!(body["resource"], accepted["resource"], "{name}");
            assert_eq!(body["scopes"], scopes, "{name}");
            continue;
        }

        assert_eq!(response.status(), 400, "{name}: {body}");
        assert_eq!(body["error"], expect["outcome"], "{name}: {body}");
        if expect["outcome"] == "invalid_grant" {
            assert_eq!(body["error_description"], "The assertion is invalid.", "{name}");
            let reason = response.header("x-reason").unwrap_or_default();
            let reasons: Vec<&str> = match expect.get("reasons") {
                Some(reasons) => reasons
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| r.as_str().unwrap())
                    .collect(),
                None => vec![expect["reason"].as_str().unwrap()],
            };
            assert!(reasons.contains(&reason), "{name}: expected {reasons:?}, got {reason}");
        }
    }
}

#[laravel::test(app = create)]
async fn an_id_jag_works_once(app: Application) {
    let _idp = idp();
    let token = assertion("valid-rs256");

    app.post("/oauth/token").form([("assertion", &token)]).await.assert_ok();
    let replay = app.post("/oauth/token").form([("assertion", &token)]).await;

    replay.assert_status(400).assert_header("x-reason", "replay");
    assert_eq!(replay.json()["error"], "invalid_grant");
}

#[laravel::test(app = create)]
async fn a_refused_scope_or_resource_leaves_the_id_jag_usable(app: Application) {
    let _idp = idp();
    let token = assertion("valid-es256");

    let refused = app
        .post("/oauth/token")
        .form([("assertion", token.as_str()), ("scope", "admin")])
        .await;
    assert_eq!(refused.json()["error"], "invalid_scope");
    let refused = app
        .post("/oauth/token")
        .form([
            ("assertion", token.as_str()),
            ("resource", "https://as.example.com/other"),
        ])
        .await;
    assert_eq!(refused.json()["error"], "invalid_target");

    app.post("/oauth/token").form([("assertion", &token)]).await.assert_ok();
}

#[laravel::test(app = create)]
async fn an_unknown_user_or_disallowed_client_is_denied(app: Application) {
    let _idp = idp();

    let unknown = app
        .post("/oauth/token")
        .form([("assertion", assertion("valid-rs256").as_str()), ("unknown_user", "1")])
        .await;
    assert_eq!(unknown.json()["error"], "access_denied");

    // Still unspent, since the user wasn't found.
    app.post("/oauth/token")
        .form([("assertion", assertion("valid-rs256"))])
        .await
        .assert_ok();
}

#[laravel::test(app = create_for_client_2)]
async fn a_client_the_issuer_doesnt_allow_is_denied(app: Application) {
    let _idp = idp();

    let response = app
        .post("/oauth/token")
        .form([("assertion", assertion("valid-rs256"))])
        .await;

    assert_eq!(response.json()["error"], "access_denied");
}

#[laravel::test(app = create)]
async fn public_clients_and_empty_assertions_are_refused(app: Application) {
    let _idp = idp();

    let public = app
        .post("/oauth/token")
        .form([("assertion", assertion("valid-rs256").as_str()), ("public", "1")])
        .await;
    assert_eq!(public.json()["error"], "unauthorized_client");

    let empty = app.post("/oauth/token").form([("assertion", "")]).await;
    assert_eq!(empty.json()["error"], "invalid_request");
}

#[laravel::test(app = create)]
async fn keys_are_found_through_the_openid_configuration_when_the_server_metadata_is_wrong(app: Application) {
    let _idp = client::fake()
        .with(
            "idp.example.com/.well-known/oauth-authorization-server",
            json!({ "issuer": "https://elsewhere.example.com", "jwks_uri": "https://elsewhere.example.com/jwks" }),
        )
        .with(
            "idp.example.com/.well-known/openid-configuration",
            json!({ "issuer": ISSUER, "jwks_uri": format!("{ISSUER}/keys") }),
        )
        .with("idp.example.com/keys", VECTORS["jwks"].clone())
        .prevent_stray_requests();

    app.post("/oauth/token")
        .form([("assertion", assertion("valid-rs256"))])
        .await
        .assert_ok();
}

#[laravel::test(app = create)]
async fn keys_that_cant_be_fetched_refuse_the_assertion(app: Application) {
    let _idp = client::fake()
        .with("idp.example.com/*", client::response().status(500))
        .prevent_stray_requests();

    let response = app
        .post("/oauth/token")
        .form([("assertion", assertion("valid-rs256"))])
        .await;

    response.assert_status(400).assert_header("x-reason", "jwks");
}

#[laravel::test(app = create_with_private_keys)]
async fn keys_on_a_private_host_are_never_fetched(app: Application) {
    let idp = client::fake().with("*", VECTORS["jwks"].clone());

    let response = app
        .post("/oauth/token")
        .form([("assertion", assertion("valid-rs256"))])
        .await;

    response.assert_status(400).assert_header("x-reason", "jwks");
    idp.assert_nothing_sent();
}

#[laravel::test]
async fn id_jags_are_refused_unless_enabled() {
    let app = configure(&[("OIDC_JWT_BEARER_ID_JAG_ENABLED", "false")]).create();

    let response = app
        .post("/oauth/token")
        .form([("assertion", assertion("valid-rs256"))])
        .await;

    assert_eq!(response.json()["error"], "unsupported_grant_type");
}

#[laravel::test]
async fn a_mistake_in_the_settings_stops_the_application_from_booting() {
    let app = configure(&[("OIDC_JWT_BEARER_ID_JAG_ALGORITHMS", "ES384")]).create();

    let error = app.boot().await.unwrap_err();

    assert!(error.to_string().contains("`ES384` isn't supported"), "{error}");
}

#[test]
fn the_metadata_advertises_the_grant_and_its_profile() {
    assert_eq!(
        id_jag::metadata(),
        json!({
            "grant_types_supported": ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
            "authorization_grant_profiles_supported": ["urn:ietf:params:oauth:grant-profile:id-jag"],
        })
    );
}
