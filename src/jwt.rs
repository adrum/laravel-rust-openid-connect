//! Signed JWTs (JWS compact serialization), the JSON Web Keys that verify them, and the claim
//! checks OpenID Connect shares between ID tokens and logout tokens.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::Value;

/// How far a provider's clock may drift from ours, in seconds.
pub(crate) const LEEWAY: i64 = 60;

/// The algorithms a signature may use. `none` and the HMAC algorithms are never accepted: the
/// first proves nothing, and the second would make the client secret a signing key.
pub(crate) const ALGORITHMS: [&str; 4] = ["RS256", "RS384", "RS512", "ES256"];

/// A signed JWT, decoded but not yet verified.
#[derive(Debug)]
pub(crate) struct Jws<'a> {
    pub header: Header,
    pub claims: Value,
    signing_input: &'a str,
    signature: Vec<u8>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct Header {
    pub alg: String,
    pub kid: Option<String>,
    pub typ: Option<String>,
}

impl<'a> Jws<'a> {
    pub(crate) fn decode(token: &'a str) -> Result<Self, String> {
        let mut parts = token.split('.');
        let (Some(header), Some(payload), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("isn't a signed JWT".into());
        };
        let header: Header = json(header).ok_or("has an unreadable header")?;
        let claims: Value = json(payload).filter(Value::is_object).ok_or("has unreadable claims")?;
        let signature = URL_SAFE_NO_PAD
            .decode(signature)
            .map_err(|_| "has an unreadable signature")?;

        Ok(Self {
            header,
            claims,
            signing_input: &token[..header_and_payload_len(token)],
            signature,
        })
    }

    /// Checks the signature with `key`.
    pub(crate) fn verify(&self, key: &Jwk) -> Result<(), String> {
        let message = self.signing_input.as_bytes();
        let verified = match self.header.alg.as_str() {
            "RS256" => verify_rsa::<sha2::Sha256>(key, message, &self.signature),
            "RS384" => verify_rsa::<sha2::Sha384>(key, message, &self.signature),
            "RS512" => verify_rsa::<sha2::Sha512>(key, message, &self.signature),
            "ES256" => verify_p256(key, message, &self.signature),
            alg => return Err(format!("is signed with `{alg}`, which isn't accepted")),
        };

        if verified {
            Ok(())
        } else {
            Err("has an invalid signature".into())
        }
    }
}

fn json<T: serde::de::DeserializeOwned>(segment: &str) -> Option<T> {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(segment).ok()?).ok()
}

fn header_and_payload_len(token: &str) -> usize {
    token.rfind('.').unwrap_or(token.len())
}

/// A provider's signing keys, from its `jwks_uri`.
#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct JwkSet {
    #[serde(default)]
    pub keys: Vec<Jwk>,
}

impl JwkSet {
    /// The keys that may have signed a token with this `kid` and `alg`: the key with that `kid`,
    /// or without a `kid`, every key that fits the algorithm, since each is the provider's own.
    pub(crate) fn candidates(&self, kid: Option<&str>, alg: &str) -> Vec<&Jwk> {
        let fitting = self.keys.iter().filter(|key| key.fits(alg));
        match kid {
            Some(kid) => fitting.filter(|key| key.kid.as_deref() == Some(kid)).collect(),
            None => fitting.collect(),
        }
    }
}

/// A public JSON Web Key, RSA or P-256.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Jwk {
    pub kty: String,
    pub kid: Option<String>,
    pub alg: Option<String>,
    #[serde(rename = "use")]
    pub usage: Option<String>,
    pub n: Option<String>,
    pub e: Option<String>,
    pub crv: Option<String>,
    pub x: Option<String>,
    pub y: Option<String>,
}

impl Jwk {
    fn fits(&self, alg: &str) -> bool {
        let kty = if alg.starts_with("RS") { "RSA" } else { "EC" };
        self.kty == kty
            && self.alg.as_deref().is_none_or(|own| own == alg)
            && self.usage.as_deref().is_none_or(|usage| usage == "sig")
    }

    fn part(&self, value: Option<&String>) -> Option<Vec<u8>> {
        URL_SAFE_NO_PAD.decode(value?).ok()
    }
}

fn verify_rsa<D>(key: &Jwk, message: &[u8], signature: &[u8]) -> bool
where
    D: sha2::Digest + sha2::digest::const_oid::AssociatedOid,
{
    use rsa::BoxedUint;
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::signature::Verifier;

    let (Some(n), Some(e)) = (key.part(key.n.as_ref()), key.part(key.e.as_ref())) else {
        return false;
    };
    let Ok(public) = rsa::PublicKey::new(
        BoxedUint::from_be_slice_vartime(&n),
        BoxedUint::from_be_slice_vartime(&e),
    ) else {
        return false;
    };
    let Ok(signature) = Signature::try_from(signature) else {
        return false;
    };

    VerifyingKey::<D>::new(public).verify(message, &signature).is_ok()
}

fn verify_p256(key: &Jwk, message: &[u8], signature: &[u8]) -> bool {
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, VerifyingKey};

    if key.crv.as_deref() != Some("P-256") {
        return false;
    }
    let (Some(x), Some(y)) = (key.part(key.x.as_ref()), key.part(key.y.as_ref())) else {
        return false;
    };
    let point = [&[0x04], x.as_slice(), y.as_slice()].concat();
    let (Ok(public), Ok(signature)) = (VerifyingKey::from_sec1_bytes(&point), Signature::from_slice(signature)) else {
        return false;
    };

    public.verify(message, &signature).is_ok()
}

/// The claims every token from the provider must carry: who issued it, who it's for, and when it's
/// valid. OpenID Connect Core 3.1.3.7 and Back-Channel Logout 2.6 both require these.
pub(crate) struct ClaimsCheck<'a> {
    /// The `iss` the token must name.
    pub issuer: &'a str,
    /// This application's client ID, which `aud` must name.
    pub client_id: &'a str,
    /// The current time, in seconds since the epoch.
    pub now: i64,
    /// How far the provider's clock may drift from ours, in seconds.
    pub leeway: i64,
    /// Whether the token must have an `iat`, as a logout token must (Back-Channel Logout 2.4).
    pub require_iat: bool,
}

impl ClaimsCheck<'_> {
    pub(crate) fn check(&self, claims: &Value) -> Result<(), String> {
        let iss = claims.get("iss").and_then(Value::as_str);
        if iss.is_none_or(|iss| iss.is_empty() || iss != self.issuer) {
            return Err(format!(
                "was issued by `{}`, not `{}`",
                iss.unwrap_or("nobody"),
                self.issuer
            ));
        }

        let audiences: Vec<&str> = match claims.get("aud") {
            Some(Value::String(audience)) => vec![audience.as_str()],
            Some(Value::Array(audiences)) => audiences.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        if !audiences.contains(&self.client_id) {
            return Err("isn't meant for this application".into());
        }
        let azp = claims.get("azp").and_then(Value::as_str);
        if azp.is_some_and(|azp| azp != self.client_id) || (audiences.len() > 1 && azp.is_none()) {
            return Err("was authorized for another party".into());
        }

        // A token without `exp` would never expire, so it's required outright...
        let Some(expires) = numeric(claims, "exp") else {
            return Err("has no `exp`".into());
        };
        if self.now - self.leeway >= expires {
            return Err("has expired".into());
        }
        match numeric(claims, "iat") {
            None if self.require_iat => return Err("has no `iat`".into()),
            Some(issued_at) if issued_at > self.now + self.leeway => return Err("was issued in the future".into()),
            _ => {}
        }
        if numeric(claims, "nbf").is_some_and(|not_before| not_before > self.now + self.leeway) {
            return Err("isn't valid yet".into());
        }

        Ok(())
    }
}

/// A NumericDate claim, in seconds since the epoch.
fn numeric(claims: &Value, name: &str) -> Option<i64> {
    let value = claims.get(name)?;
    value.as_i64().or_else(|| value.as_f64().map(|seconds| seconds as i64))
}

/// Whether an `at_hash` claim matches the access token: the left half of the token's hash with the
/// ID token's algorithm, base64url encoded (OpenID Connect Core 3.1.3.6).
pub(crate) fn at_hash_matches(alg: &str, access_token: &str, at_hash: &str) -> bool {
    use sha2::Digest as _;
    use subtle::ConstantTimeEq as _;

    let digest = match alg {
        "RS384" | "PS384" | "ES384" => sha2::Sha384::digest(access_token).to_vec(),
        "RS512" | "PS512" | "ES512" | "EdDSA" => sha2::Sha512::digest(access_token).to_vec(),
        _ => sha2::Sha256::digest(access_token).to_vec(),
    };
    let expected = URL_SAFE_NO_PAD.encode(&digest[..digest.len() / 2]);

    expected.as_bytes().ct_eq(at_hash.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn claims() -> Value {
        json!({ "iss": "https://id.test", "aud": "client", "iat": 1_000, "exp": 1_300 })
    }

    fn check(claims: &Value, now: i64) -> Result<(), String> {
        ClaimsCheck {
            issuer: "https://id.test",
            client_id: "client",
            now,
            leeway: 60,
            require_iat: false,
        }
        .check(claims)
    }

    #[test]
    fn claims_from_the_issuer_for_this_client_pass() {
        assert_eq!(check(&claims(), 1_100), Ok(()));
    }

    #[test]
    fn claims_are_refused_for_another_issuer_audience_or_time() {
        assert!(check(&claims(), 2_000).unwrap_err().contains("expired"));
        assert!(check(&claims(), 800).unwrap_err().contains("future"));

        let mut other = claims();
        other["iss"] = json!("https://id.test/");
        assert!(check(&other, 1_100).unwrap_err().contains("issued by"));

        let mut other = claims();
        other["aud"] = json!(["someone-else"]);
        assert!(check(&other, 1_100).is_err());

        let mut other = claims();
        other["aud"] = json!(["client", "someone-else"]);
        assert!(check(&other, 1_100).unwrap_err().contains("another party"));
        other["azp"] = json!("client");
        assert_eq!(check(&other, 1_100), Ok(()));

        let mut other = claims();
        other["nbf"] = json!(1_200);
        assert!(check(&other, 1_100).unwrap_err().contains("valid yet"));
    }

    #[test]
    fn exp_is_required_and_iat_only_when_asked_for() {
        let mut without_exp = claims();
        without_exp.as_object_mut().unwrap().remove("exp");
        assert!(check(&without_exp, 1_100).unwrap_err().contains("`exp`"));

        let mut without_iat = claims();
        without_iat.as_object_mut().unwrap().remove("iat");
        assert_eq!(check(&without_iat, 1_100), Ok(()));
        let logout = ClaimsCheck {
            issuer: "https://id.test",
            client_id: "client",
            now: 1_100,
            leeway: 0,
            require_iat: true,
        };
        assert!(logout.check(&without_iat).unwrap_err().contains("`iat`"));
    }

    #[test]
    fn at_hash_is_the_left_half_of_the_access_tokens_hash() {
        // OpenID Connect Core A.3's example.
        let access_token = "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y";
        assert!(at_hash_matches("RS256", access_token, "77QmUPtjPfzWtF2AnpK9RQ"));
        assert!(!at_hash_matches("RS256", "another-token", "77QmUPtjPfzWtF2AnpK9RQ"));
    }

    #[test]
    fn without_a_kid_every_key_that_fits_the_algorithm_is_a_candidate() {
        let key = |kid: Option<&str>| Jwk {
            kty: "EC".into(),
            kid: kid.map(str::to_owned),
            alg: None,
            usage: None,
            n: None,
            e: None,
            crv: Some("P-256".into()),
            x: None,
            y: None,
        };

        let one = JwkSet { keys: vec![key(None)] };
        assert_eq!(one.candidates(None, "ES256").len(), 1);
        assert!(one.candidates(None, "RS256").is_empty());

        let two = JwkSet {
            keys: vec![key(Some("a")), key(Some("b"))],
        };
        assert_eq!(two.candidates(None, "ES256").len(), 2);
        assert_eq!(two.candidates(Some("b"), "ES256")[0].kid.as_deref(), Some("b"));
        assert!(two.candidates(Some("c"), "ES256").is_empty());
    }
}
