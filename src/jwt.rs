//! Signed JWTs (JWS compact serialization), the JSON Web Keys that verify them, and the claim
//! checks OpenID Connect shares between ID tokens and logout tokens.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::Value;

/// How far a provider's clock may drift from ours, in seconds.
pub(crate) const LEEWAY: i64 = 60;

/// The algorithms a signature may use, whatever a provider advertises or the application allows.
/// `none` and the HMAC algorithms are never accepted: the first proves nothing, and the second
/// would make a public key, or the client secret, a key anyone holding it could sign with.
pub(crate) const ALGORITHMS: [&str; 10] = [
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA",
];

/// The algorithm a token's signature is checked with when neither the application nor the
/// provider names any (OpenID Connect Discovery 3).
pub(crate) const DEFAULT_ALGORITHM: &str = "RS256";

/// The smallest RSA modulus a signing key may have, in bits.
const MIN_RSA_BITS: usize = 2048;

/// The algorithms a token may be signed with: those the application allows, else those the
/// provider advertises, else RS256. `none` and HMAC never count, even when named. The token's own
/// `alg` header is only checked against this list, never trusted to pick the algorithm
/// (RFC 8725 2.1).
pub(crate) fn allowed_algorithms(configured: &[String], advertised: &[String]) -> Vec<String> {
    let named = if configured.is_empty() { advertised } else { configured };
    let allowed: Vec<String> = named
        .iter()
        .map(|alg| alg.trim())
        .filter(|alg| ALGORITHMS.contains(alg))
        .map(str::to_owned)
        .collect();

    if allowed.is_empty() {
        vec![DEFAULT_ALGORITHM.to_owned()]
    } else {
        allowed
    }
}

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
        if !key.fits(&self.header.alg) {
            return Err(format!(
                "is signed with `{}`, which its key can't verify",
                self.header.alg
            ));
        }
        let signature = &self.signature;
        let verified = match self.header.alg.as_str() {
            "RS256" => verify_rsa::<sha2::Sha256>(key, message, signature, false),
            "RS384" => verify_rsa::<sha2::Sha384>(key, message, signature, false),
            "RS512" => verify_rsa::<sha2::Sha512>(key, message, signature, false),
            "PS256" => verify_rsa::<sha2::Sha256>(key, message, signature, true),
            "PS384" => verify_rsa::<sha2::Sha384>(key, message, signature, true),
            "PS512" => verify_rsa::<sha2::Sha512>(key, message, signature, true),
            "ES256" => verify_ec::<p256::ecdsa::VerifyingKey, p256::ecdsa::Signature>(key, message, signature),
            "ES384" => verify_ec::<p384::ecdsa::VerifyingKey, p384::ecdsa::Signature>(key, message, signature),
            "ES512" => verify_ec::<p521::ecdsa::VerifyingKey, p521::ecdsa::Signature>(key, message, signature),
            "EdDSA" => verify_ed25519(key, message, signature),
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

/// A public JSON Web Key: RSA, EC (P-256, P-384, or P-521), or OKP (Ed25519).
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
    /// Whether the key may verify a signature made with `alg`: its type and curve fit, and its own
    /// `alg`, `use`, and `key_ops` allow it.
    pub(crate) fn fits(&self, alg: &str) -> bool {
        let (kty, crv) = match alg {
            "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => ("RSA", None),
            "ES256" => ("EC", Some("P-256")),
            "ES384" => ("EC", Some("P-384")),
            "ES512" => ("EC", Some("P-521")),
            "EdDSA" => ("OKP", Some("Ed25519")),
            _ => return false,
        };
        self.kty == kty
            && crv.is_none_or(|crv| self.crv.as_deref() == Some(crv))
            && self
                .alg
                .as_deref()
                .is_none_or(|own| own == alg || (alg == "EdDSA" && own == "Ed25519"))
            && self.usage.as_deref().is_none_or(|usage| usage == "sig")
            && self
                .key_ops
                .as_ref()
                .is_none_or(|ops| ops.iter().any(|op| op == "verify"))
    }

    fn part(&self, value: Option<&String>) -> Option<Vec<u8>> {
        URL_SAFE_NO_PAD.decode(value?).ok()
    }
}

fn verify_rsa<D>(key: &Jwk, message: &[u8], signature: &[u8], pss: bool) -> bool
where
    D: sha2::Digest + sha2::digest::const_oid::AssociatedOid + sha2::digest::FixedOutputReset,
{
    use rsa::BoxedUint;
    use rsa::signature::Verifier;

    let (Some(n), Some(e)) = (key.part(key.n.as_ref()), key.part(key.e.as_ref())) else {
        return false;
    };
    let n = BoxedUint::from_be_slice_vartime(&n);
    if (n.bit_width() as usize) < MIN_RSA_BITS {
        return false;
    }
    let Ok(public) = rsa::PublicKey::new(n, BoxedUint::from_be_slice_vartime(&e)) else {
        return false;
    };

    if pss {
        let Ok(signature) = rsa::pss::Signature::try_from(signature) else {
            return false;
        };
        rsa::pss::VerifyingKey::<D>::new(public)
            .verify(message, &signature)
            .is_ok()
    } else {
        let Ok(signature) = rsa::pkcs1v15::Signature::try_from(signature) else {
            return false;
        };
        rsa::pkcs1v15::VerifyingKey::<D>::new(public)
            .verify(message, &signature)
            .is_ok()
    }
}

/// Checks an ECDSA signature, which JWS writes as R and S, each padded to the curve's size
/// (RFC 7518 3.4), against an uncompressed point built from the key's `x` and `y`.
fn verify_ec<K, S>(key: &Jwk, message: &[u8], signature: &[u8]) -> bool
where
    K: EcKey<S>,
    S: for<'a> TryFrom<&'a [u8]>,
{
    let (Some(x), Some(y)) = (key.part(key.x.as_ref()), key.part(key.y.as_ref())) else {
        return false;
    };
    let point = [&[0x04], x.as_slice(), y.as_slice()].concat();
    let (Some(public), Ok(signature)) = (K::from_point(&point), S::try_from(signature)) else {
        return false;
    };

    public.verifies(message, &signature)
}

/// The ECDSA verifying keys of the curves JWS uses.
trait EcKey<S>: Sized {
    fn from_point(point: &[u8]) -> Option<Self>;
    fn verifies(&self, message: &[u8], signature: &S) -> bool;
}

macro_rules! ec_key {
    ($curve:ident) => {
        impl EcKey<$curve::ecdsa::Signature> for $curve::ecdsa::VerifyingKey {
            fn from_point(point: &[u8]) -> Option<Self> {
                Self::from_sec1_bytes(point).ok()
            }

            fn verifies(&self, message: &[u8], signature: &$curve::ecdsa::Signature) -> bool {
                use $curve::ecdsa::signature::Verifier as _;
                self.verify(message, signature).is_ok()
            }
        }
    };
}

ec_key!(p256);
ec_key!(p384);
ec_key!(p521);

fn verify_ed25519(key: &Jwk, message: &[u8], signature: &[u8]) -> bool {
    let Some(Ok(x)) = key.part(key.x.as_ref()).map(<[u8; 32]>::try_from) else {
        return false;
    };
    let (Ok(public), Ok(signature)) = (
        ed25519_dalek::VerifyingKey::from_bytes(&x),
        ed25519_dalek::Signature::from_slice(signature),
    ) else {
        return false;
    };

    public.verify_strict(message, &signature).is_ok()
}

/// The claims every token from the provider must carry: who issued it, who it's for, and when it's
/// valid. OpenID Connect Core 3.1.3.7 and Back-Channel Logout 2.6 both require these.
pub(crate) struct ClaimsCheck<'a> {
    /// The `iss` the token must name.
    pub issuer: &'a str,
    /// How `iss` is compared with `issuer`.
    pub validator: &'a dyn crate::IssuerValidator,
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
        if !self.validator.validate(self.issuer, claims) {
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
            validator: &crate::DefaultIssuerValidator,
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
            validator: &crate::DefaultIssuerValidator,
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
            key_ops: None,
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

    /// An RSA key and tokens it signed with RS256 and PS256, made with OpenSSL.
    const RSA_N: &str = "qPeDn_u59YbArM5oZXJMn2O_kY6X-k9ohg7s8IasEB6GtmGDPXymga4G3wY20K4NxboFk8BEXTKN-zTjWzqx87mEeqZ8d-jlaItPKbco1uf3XCJ6BhSVBEH3qca6oEMUWI5YOJ4TWMmGds61FT9QehpA9kaXsT7notyRNVOmJTzvW5kvVje_VKlJqgasX73ocK3JSnq9jTKfqhdU3Au0wahKfc_3qOwZd3Qf5OK1sKRGELRzQyr5wX2x3OsN7Q4_zmlORbx7xz2uuCmZJ_Sbell5I8oZPvY-4zWU2haWSq6FRH0JWf3Fb1LJmEfIljSbAc6CAzPREP8egfzSRuKJYw";
    const RS256_TOKEN: &str = "eyJhbGciOiJSUzI1NiIsImtpZCI6InJzYS0xIn0.eyJzdWIiOiI0MiJ9.GKkXWEo2BZqZHYm7Jo9QrhaynEH3c_puoeT-o7Xh-AlAXqpNoxVfMyAlHN2kAAN0VyoGSplzNXQxeyvMHHSsrXWq_a8d7GsxzBK64oJDaWt-OGR76DRYPXZH1E6TTTrQtvac0jkPUaHurhM_wud-nO8hDBmhuRzyxE0rYbkMkp7kaKAuyDDgQ0ABhFXDVLtWGJ-xWCNY0UCtu7X7PYRolrHnxF7YE4wYq3jSSc7LC7MKgWs8mNB_F0vQg96R1SCx7E5QAmkqCOpSEHHD7euM53D4yD-O4Hjkj7tcbBzwK31-kyiLO_GsdwnBc5cFmo0A-pwWQy__47M6qKT8d5Ui4Q";
    const PS256_TOKEN: &str = "eyJhbGciOiJQUzI1NiIsImtpZCI6InJzYS0xIn0.eyJzdWIiOiI0MiJ9.RisfcBjF5EphCyhzDx4MnkRJ4cmNCV1Q2IM7fExe_qFWQnK9MB0Na0lyWRIFirBBhUeDUQPdadgAsUDVLVx8W26Q4IJrVythKuZ3hGhj5-MSe8YVEPG9FLDPgU9_1kWwohz7xZYs2JTmACcPyR1G1RCzXChTJ0QvRkTeIAXSaUpcMOoYnvzLb5gSmPP4i3i3Qb4UJ36hao6Q5ENsMvAEjCI1CAfLojhifSAT8EYfihZ2-QC690C7JyoFa1-re4S7zoM7EI6Toa38djsBSOQATz4gFBDZ3ibeNpzHpFuAA3i8aNosmIf2cjLramrVpFB4GMvlKf3U0Kcrs6EgojCWWQ";

    fn rsa_key() -> Jwk {
        serde_json::from_value(json!({ "kty": "RSA", "kid": "rsa-1", "n": RSA_N, "e": "AQAB" })).unwrap()
    }

    #[test]
    fn rsa_signatures_verify_with_pkcs1_and_pss() {
        assert_eq!(Jws::decode(RS256_TOKEN).unwrap().verify(&rsa_key()), Ok(()));
        assert_eq!(Jws::decode(PS256_TOKEN).unwrap().verify(&rsa_key()), Ok(()));

        let mut forged = PS256_TOKEN.replace("eyJzdWIiOiI0MiJ9", "eyJzdWIiOiI0MyJ9");
        assert!(Jws::decode(&forged).unwrap().verify(&rsa_key()).is_err());
        forged = RS256_TOKEN.replacen("eyJhbGciOiJSUzI1NiIs", "eyJhbGciOiJQUzI1NiIs", 1);
        assert!(Jws::decode(&forged).unwrap().verify(&rsa_key()).is_err());
    }

    fn sign(alg: &str, sign: impl Fn(&[u8]) -> Vec<u8>) -> String {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(json!({ "alg": alg }).to_string()),
            URL_SAFE_NO_PAD.encode(r#"{"sub":"42"}"#)
        );
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sign(input.as_bytes())))
    }

    fn ec_key(crv: &str, point: &[u8]) -> Jwk {
        let size = (point.len() - 1) / 2;
        serde_json::from_value(json!({
            "kty": "EC",
            "crv": crv,
            "x": URL_SAFE_NO_PAD.encode(&point[1..=size]),
            "y": URL_SAFE_NO_PAD.encode(&point[size + 1..]),
        }))
        .unwrap()
    }

    #[test]
    fn ec_and_ed25519_signatures_verify() {
        use p256::ecdsa::signature::Signer as _;

        let p384 = p384::ecdsa::SigningKey::from_slice(&[3u8; 48]).unwrap();
        let token = sign("ES384", |input| {
            let signature: p384::ecdsa::Signature = p384.sign(input);
            signature.to_bytes().to_vec()
        });
        let key = ec_key("P-384", p384.verifying_key().to_sec1_point(false).as_bytes());
        assert_eq!(Jws::decode(&token).unwrap().verify(&key), Ok(()));
        let mut on_another_curve = key.clone();
        on_another_curve.crv = Some("P-256".into());
        assert!(Jws::decode(&token).unwrap().verify(&on_another_curve).is_err());

        let mut seed = [0u8; 66];
        seed[65] = 5;
        let p521 = p521::ecdsa::SigningKey::from_slice(&seed).unwrap();
        let token = sign("ES512", |input| {
            let signature: p521::ecdsa::Signature = p521.sign(input);
            signature.to_bytes().to_vec()
        });
        let point = p521::ecdsa::VerifyingKey::from(&p521).to_sec1_point(false);
        assert_eq!(
            Jws::decode(&token).unwrap().verify(&ec_key("P-521", point.as_bytes())),
            Ok(())
        );

        let ed25519 = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let token = sign("EdDSA", |input| {
            ed25519_dalek::Signer::sign(&ed25519, input).to_bytes().to_vec()
        });
        let key: Jwk = serde_json::from_value(json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": URL_SAFE_NO_PAD.encode(ed25519.verifying_key().as_bytes()),
        }))
        .unwrap();
        assert_eq!(Jws::decode(&token).unwrap().verify(&key), Ok(()));
    }

    #[test]
    fn a_key_only_verifies_what_its_type_alg_use_and_ops_allow() {
        let key = |extra: Value| {
            let mut key = json!({ "kty": "RSA", "n": RSA_N, "e": "AQAB" });
            key.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            serde_json::from_value::<Jwk>(key).unwrap()
        };

        assert!(key(json!({})).fits("PS512"));
        assert!(!key(json!({})).fits("ES256"));
        assert!(!key(json!({ "alg": "RS512" })).fits("RS256"));
        assert!(!key(json!({ "use": "enc" })).fits("RS256"));
        assert!(!key(json!({ "key_ops": ["encrypt"] })).fits("RS256"));
        assert!(key(json!({ "key_ops": ["verify"] })).fits("RS256"));
        assert!(!key(json!({})).fits("HS256"));
    }

    #[test]
    fn the_allowed_algorithms_are_the_apps_else_the_providers_else_rs256() {
        let list = |algs: &[&str]| algs.iter().map(|alg| (*alg).to_owned()).collect::<Vec<_>>();

        assert_eq!(allowed_algorithms(&[], &[]), ["RS256"]);
        assert_eq!(allowed_algorithms(&[], &list(&["ES256", "none", "HS256"])), ["ES256"]);
        assert_eq!(allowed_algorithms(&list(&["PS256"]), &list(&["ES256"])), ["PS256"]);
        assert_eq!(allowed_algorithms(&list(&["none", "HS512"]), &[]), ["RS256"]);
    }
}
