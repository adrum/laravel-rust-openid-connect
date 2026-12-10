//! Signed JWTs (JWS compact serialization), the JSON Web Keys that verify them, and the claim
//! checks OpenID Connect shares between ID tokens and logout tokens.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::Value;

/// How far a provider's clock may drift from ours, in seconds.
const LEEWAY: i64 = 60;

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
    /// The key that signed a token with this `kid` and `alg`. Without a `kid`, the set's only key
    /// that fits the algorithm, since guessing among several would let any of them sign...
    pub(crate) fn find(&self, kid: Option<&str>, alg: &str) -> Option<&Jwk> {
        let mut candidates = self.keys.iter().filter(|key| key.fits(alg));
        match kid {
            Some(kid) => candidates.find(|key| key.kid.as_deref() == Some(kid)),
            None => {
                let key = candidates.next()?;
                candidates.next().is_none().then_some(key)
            }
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
    #[serde(default)]
    pub key_ops: Option<Vec<String>>,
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

/// Checks the claims every token from the provider carries: who issued it, who it's for, and
/// when it's valid. OpenID Connect Core 3.1.3.7 and Back-Channel Logout 2.6 both require these.
pub(crate) fn check_claims(claims: &Value, issuer: &str, client_id: &str, now: i64) -> Result<(), String> {
    let iss = claims.get("iss").and_then(Value::as_str);
    if iss != Some(issuer) {
        return Err(format!("was issued by `{}`, not `{issuer}`", iss.unwrap_or("nobody")));
    }

    let audiences: Vec<&str> = match claims.get("aud") {
        Some(Value::String(audience)) => vec![audience.as_str()],
        Some(Value::Array(audiences)) => audiences.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    if !audiences.contains(&client_id) {
        return Err("isn't meant for this application".into());
    }
    let azp = claims.get("azp").and_then(Value::as_str);
    if azp.is_some_and(|azp| azp != client_id) || (audiences.len() > 1 && azp.is_none()) {
        return Err("was authorized for another party".into());
    }

    let Some(issued_at) = claims.get("iat").and_then(Value::as_i64) else {
        return Err("has no `iat`".into());
    };
    if issued_at > now + LEEWAY {
        return Err("was issued in the future".into());
    }
    if claims
        .get("exp")
        .and_then(Value::as_i64)
        .is_some_and(|expires| expires + LEEWAY <= now)
    {
        return Err("has expired".into());
    }
    if claims
        .get("nbf")
        .and_then(Value::as_i64)
        .is_some_and(|not_before| not_before > now + LEEWAY)
    {
        return Err("isn't valid yet".into());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn claims() -> Value {
        json!({ "iss": "https://id.test", "aud": "client", "iat": 1_000, "exp": 1_300 })
    }

    #[test]
    fn claims_from_the_issuer_for_this_client_pass() {
        assert_eq!(check_claims(&claims(), "https://id.test", "client", 1_100), Ok(()));
    }

    #[test]
    fn claims_are_refused_for_another_issuer_audience_or_time() {
        let check = |claims: &Value, now| check_claims(claims, "https://id.test", "client", now);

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
        other.as_object_mut().unwrap().remove("iat");
        assert!(check(&other, 1_100).is_err());
    }

    #[test]
    fn a_key_set_without_kids_only_answers_when_one_key_fits() {
        let key = |kid: Option<&str>| Jwk {
            kty: "EC".into(),
            kid: kid.map(str::to_owned),
            alg: None,
            usage: None,
            key_ops: None,
            n: None,
            e: None,
            crv: Some("P-256".into()),
            x: None,
            y: None,
        };

        let one = JwkSet { keys: vec![key(None)] };
        assert!(one.find(None, "ES256").is_some());
        assert!(one.find(None, "RS256").is_none());

        let two = JwkSet {
            keys: vec![key(Some("a")), key(Some("b"))],
        };
        assert!(two.find(None, "ES256").is_none());
        assert_eq!(two.find(Some("b"), "ES256").unwrap().kid.as_deref(), Some("b"));
    }
}
