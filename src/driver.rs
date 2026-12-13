//! The social login driver every OpenID Connect provider is registered with.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, OnceLock};

use laravel::auth::social::{self, Driver, Profile, Tokens};
use laravel::config::Config;
use serde_json::Value;

use crate::discovery::Issuer;
use crate::jwt;
use crate::login::{TokenResponse, User};

pub(crate) struct OpenIdDriver {
    issuer: Arc<Issuer>,
    client_id: Option<String>,
    scopes: Vec<&'static str>,
}

impl OpenIdDriver {
    pub(crate) fn new(issuer: Arc<Issuer>, config: &Config) -> Self {
        Self {
            client_id: config
                .social
                .client(issuer.provider().as_str())
                .map(|client| client.client_id.clone()),
            scopes: issuer.scopes().into_iter().map(intern).collect(),
            issuer,
        }
    }

    /// An endpoint from discovery. Before discovery first succeeds there's none, so the login fails
    /// with a `502` while discovery starts in the background for the next attempt...
    fn endpoint(&self, endpoint: impl Fn(&crate::Metadata) -> &String) -> String {
        if let Some(metadata) = self.issuer.metadata() {
            return endpoint(&metadata).clone();
        }

        tracing::warn!(
            "{} hasn't been discovered yet; discovering {} now",
            self.issuer.provider(),
            self.issuer.url()
        );
        self.issuer.discover_in_background();
        String::new()
    }
}

impl Driver for OpenIdDriver {
    fn authorize_url(&self) -> String {
        self.endpoint(|metadata| &metadata.authorization_endpoint)
    }

    fn token_url(&self) -> String {
        self.endpoint(|metadata| &metadata.token_endpoint)
    }

    fn scopes(&self) -> &[&str] {
        &self.scopes
    }

    async fn user(&self, tokens: &Tokens<'_>) -> Result<Profile, social::Error> {
        let metadata = self.issuer.ensure().await?;
        let client_id = self
            .client_id
            .as_deref()
            .ok_or_else(|| self.issuer.error("has no client ID"))?;

        // The ID token came straight from the token endpoint over TLS, which OpenID Connect Core
        // 3.1.3.7 accepts in place of checking its signature...
        let mut claims = tokens.id_token()?;
        jwt::ClaimsCheck {
            issuer: self.issuer.expected_issuer(&metadata),
            validator: self.issuer.issuer_validator(),
            client_id,
            now: now(),
            leeway: self.issuer.clock_skew(),
            require_iat: false,
        }
        .check(&claims)
        .map_err(|problem| self.issuer.error(format!("the ID token {problem}")))?;
        let subject = claims
            .get("sub")
            .and_then(Value::as_str)
            .filter(|subject| !subject.is_empty())
            .ok_or_else(|| self.issuer.error("the ID token has no `sub`"))?
            .to_owned();

        if self.issuer.wants_user_info(&claims)
            && let Some(url) = &metadata.userinfo_endpoint
        {
            let info = tokens.user_info(url).await?;
            if info.id != subject {
                return Err(self.issuer.error("the user info is for another user than the ID token"));
            }
            crate::login::merge_user_info(&mut claims, info.raw);
        }

        let email = self.issuer.email(&claims);
        if email.is_none() && self.issuer.requires_email() {
            return Err(self.issuer.error("sent no email for the user"));
        }

        let mut user = User::map(
            self.issuer.provider().clone(),
            claims,
            email,
            &TokenResponse::default(),
            String::new(),
        );
        self.issuer
            .kind()
            .map_user(&mut user)
            .map_err(|problem| self.issuer.error(format!("the ID token {problem}")))?;
        let user = social::User::from(user);

        Ok(Profile {
            id: user.id,
            name: user.name,
            nickname: user.nickname,
            email: user.email,
            avatar: user.avatar,
            raw: user.raw,
        })
    }
}

pub(crate) fn now() -> i64 {
    laravel::now().timestamp().as_second()
}

/// A scope as the `'static` string the `Driver` trait lends out. Each distinct scope is leaked
/// once, so building an application per test doesn't leak more...
fn intern(scope: String) -> &'static str {
    static SCOPES: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let mut scopes = SCOPES.get_or_init(Mutex::default).lock().expect("scopes lock");
    if let Some(interned) = scopes.get(scope.as_str()) {
        return interned;
    }

    let interned: &'static str = scope.leak();
    scopes.insert(interned);
    interned
}
