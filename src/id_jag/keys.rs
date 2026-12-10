//! Trusted issuers' signing keys: found through their metadata, fetched only from public hosts
//! over HTTPS, cached, and checked strictly before they verify anything.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::http::client::{self, reqwest};
use serde::Deserialize;
use url::{Host, Url};

use super::config::{IdJagConfig, TrustedIssuer};
use crate::jwt::{Jwk, JwkSet};

/// How long a key set is kept before an unknown `kid` may fetch it again, so a burst of forged
/// tokens can't make every request fetch the keys.
const REFETCH_AFTER: Duration = Duration::from_secs(60);

/// Every trusted issuer's keys, by issuer identifier. The service provider registers it in the
/// container when ID-JAGs are enabled.
#[derive(Debug, Default)]
pub struct IdJagKeys {
    sets: Mutex<HashMap<String, (Arc<JwkSet>, Instant)>>,
}

/// Why a key couldn't be found.
#[derive(Debug)]
pub(crate) enum KeyProblem {
    /// The keys couldn't be fetched.
    Jwks(String),
    /// The keys have no key for the token.
    Kid(String),
}

impl IdJagKeys {
    /// The key with this `kid`, or without one, the set's only key. A `kid` the cached set lacks
    /// fetches the set again, at most once a minute.
    pub(crate) async fn key(
        &self,
        trusted: &TrustedIssuer,
        kid: Option<&str>,
        config: &IdJagConfig,
    ) -> Result<Jwk, KeyProblem> {
        let cached = self.sets.lock().expect("keys lock").get(&trusted.issuer).cloned();
        if let Some((keys, fetched_at)) = &cached {
            let age = fetched_at.elapsed();
            if age < Duration::from_secs(config.jwks_cache_ttl) || age < REFETCH_AFTER {
                if let Some(key) = pick(keys, kid) {
                    return Ok(key.clone());
                }
                if age < REFETCH_AFTER {
                    return Err(unknown_key(kid));
                }
            }
        }

        let keys = Arc::new(fetch_keys(trusted, config).await.map_err(KeyProblem::Jwks)?);
        self.sets
            .lock()
            .expect("keys lock")
            .insert(trusted.issuer.clone(), (keys.clone(), Instant::now()));

        pick(&keys, kid).cloned().ok_or_else(|| unknown_key(kid))
    }
}

fn pick<'a>(keys: &'a JwkSet, kid: Option<&str>) -> Option<&'a Jwk> {
    match kid {
        Some(kid) => keys.keys.iter().find(|key| key.kid.as_deref() == Some(kid)),
        None if keys.keys.len() == 1 => keys.keys.first(),
        None => None,
    }
}

fn unknown_key(kid: Option<&str>) -> KeyProblem {
    KeyProblem::Kid(match kid {
        Some(kid) => format!("the issuer has no key `{kid}`"),
        None => "the assertion has no kid and the issuer has more than one key".into(),
    })
}

#[derive(Deserialize)]
struct ServerMetadata {
    issuer: String,
    jwks_uri: Option<String>,
}

async fn fetch_keys(trusted: &TrustedIssuer, config: &IdJagConfig) -> Result<JwkSet, String> {
    let jwks_uri = match &trusted.jwks_uri {
        Some(uri) => uri.clone(),
        None => discover_jwks_uri(trusted, config).await?,
    };

    fetch_json::<JwkSet>(&jwks_uri, config)
        .await
        .map_err(|error| format!("couldn't read the keys at {jwks_uri}: {error}"))
}

/// The issuer's `jwks_uri`, from its OAuth authorization server metadata (RFC 8414), or failing
/// that its OpenID configuration. Metadata naming another issuer is skipped (RFC 8414 3.3).
async fn discover_jwks_uri(trusted: &TrustedIssuer, config: &IdJagConfig) -> Result<String, String> {
    let mut problems = Vec::new();
    for url in metadata_urls(&trusted.issuer)? {
        match fetch_json::<ServerMetadata>(&url, config).await {
            Ok(metadata) if metadata.issuer != trusted.issuer => {
                problems.push(format!("{url} names the issuer `{}`", metadata.issuer));
            }
            Ok(ServerMetadata {
                jwks_uri: Some(uri), ..
            }) => return Ok(uri),
            Ok(_) => problems.push(format!("{url} has no jwks_uri")),
            Err(error) => problems.push(format!("{url}: {error}")),
        }
    }

    Err(format!("couldn't discover the issuer's keys: {}", problems.join("; ")))
}

/// `{origin}/.well-known/oauth-authorization-server{path}`, then
/// `{issuer}/.well-known/openid-configuration`.
pub(crate) fn metadata_urls(issuer: &str) -> Result<[String; 2], String> {
    let url = Url::parse(issuer).map_err(|error| format!("the issuer isn't a URL: {error}"))?;
    let origin = url.origin().ascii_serialization();
    let path = url.path().trim_end_matches('/');

    Ok([
        format!("{origin}/.well-known/oauth-authorization-server{path}"),
        format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/')),
    ])
}

async fn fetch_json<T: serde::de::DeserializeOwned>(url: &str, config: &IdJagConfig) -> Result<T, String> {
    let mut request = client::get(url)
        .accept_json()
        .ensure_successful()
        .timeout(laravel::time::ToSpan::seconds(10));
    if !config.allow_private_hosts {
        check_url(url)?;
        request = request.configure_transport(|transport| {
            transport
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .dns_resolver(Arc::new(PublicOnly))
        });
    }

    request
        .send()
        .await
        .and_then(|response| response.json())
        .map_err(|error| error.to_string())
}

/// Refuses URLs that aren't HTTPS or that name a private host.
pub(crate) fn check_url(url: &str) -> Result<(), String> {
    let url = Url::parse(url).map_err(|error| format!("{url} isn't a URL: {error}"))?;
    if url.scheme() != "https" {
        return Err(format!("{url} isn't HTTPS"));
    }
    let private = match url.host() {
        Some(Host::Ipv4(ip)) => !is_public(IpAddr::V4(ip)),
        Some(Host::Ipv6(ip)) => !is_public(IpAddr::V6(ip)),
        Some(Host::Domain(domain)) => {
            let domain = domain.trim_end_matches('.').to_ascii_lowercase();
            domain == "localhost" || domain.ends_with(".localhost")
        }
        None => true,
    };
    if private {
        return Err(format!("{url} is a private host"));
    }

    Ok(())
}

/// Resolves names only to public addresses. The connection uses the addresses checked here, so a
/// name can't resolve to a public address for the check and a private one for the request.
struct PublicOnly;

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if addresses.is_empty() || addresses.iter().any(|address| !is_public(address.ip())) {
                return Err(format!("{host} resolves to a private address").into());
            }
            let addresses: reqwest::dns::Addrs = Box::new(addresses.into_iter());
            Ok(addresses)
        })
    }
}

pub(crate) fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(mapped) => is_public_v4(mapped),
            None => is_public_v6(ip),
        },
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || a == 0
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && ip.octets()[2] == 0)
        || (a == 198 && (18..20).contains(&b))
        || a >= 240)
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || (first & 0xfe00) == 0xfc00
        || (first & 0xffc0) == 0xfe80
        || (first == 0x2001 && ip.segments()[1] == 0x0db8)
        || (first == 0x0064 && ip.segments()[1] == 0xff9b)
        || ip
            .to_ipv4()
            .is_some_and(|_| ip.segments()[..6].iter().all(|segment| *segment == 0)))
}

/// Checks that the key may verify a token signed with `alg`: its type, curve, and size fit, and
/// nothing about it says otherwise.
pub(crate) fn check_key(key: &Jwk, alg: &str) -> Result<(), String> {
    if key.usage.as_deref().is_some_and(|usage| usage != "sig") {
        return Err("the key isn't for signatures".into());
    }
    if key
        .key_ops
        .as_ref()
        .is_some_and(|ops| !ops.iter().any(|op| op == "verify"))
    {
        return Err("the key's key_ops don't include verify".into());
    }
    if key.alg.as_deref().is_some_and(|own| own != alg) {
        return Err(format!(
            "the key is for `{}`, not `{alg}`",
            key.alg.as_deref().unwrap_or_default()
        ));
    }

    match alg {
        "RS256" | "RS384" | "RS512" => check_rsa(key),
        "ES256" => check_p256(key),
        _ => Err(format!("`{alg}` isn't supported")),
    }
}

fn check_rsa(key: &Jwk) -> Result<(), String> {
    if key.kty != "RSA" {
        return Err(format!("an RSA algorithm needs an RSA key, not `{}`", key.kty));
    }
    let n = decode(key.n.as_deref(), "n")?;
    let e = decode(key.e.as_deref(), "e")?;
    let n = trim_leading_zeros(&n);
    let e = trim_leading_zeros(&e);

    let bits = n
        .first()
        .map_or(0, |first| (n.len() - 1) * 8 + (8 - first.leading_zeros() as usize));
    if bits < 2048 {
        return Err(format!("the RSA key has {bits} bits, fewer than 2048"));
    }
    if e.last().is_none_or(|last| last % 2 == 0) || (e.len() == 1 && e[0] < 3) {
        return Err("the RSA exponent isn't odd and at least 3".into());
    }

    Ok(())
}

fn check_p256(key: &Jwk) -> Result<(), String> {
    if key.kty != "EC" {
        return Err(format!("ES256 needs an EC key, not `{}`", key.kty));
    }
    if key.crv.as_deref() != Some("P-256") {
        return Err(format!(
            "ES256 needs a P-256 key, not `{}`",
            key.crv.as_deref().unwrap_or("none")
        ));
    }
    let x = decode(key.x.as_deref(), "x")?;
    let y = decode(key.y.as_deref(), "y")?;
    if x.len() != 32 || y.len() != 32 {
        return Err("the P-256 coordinates aren't 32 bytes".into());
    }
    let point = [&[0x04], x.as_slice(), y.as_slice()].concat();
    p256::PublicKey::from_sec1_bytes(&point).map_err(|_| "the point isn't on the P-256 curve")?;

    Ok(())
}

fn decode(value: Option<&str>, name: &str) -> Result<Vec<u8>, String> {
    let value = value.ok_or_else(|| format!("the key has no `{name}`"))?;
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| format!("the key's `{name}` isn't base64url"))
}

fn trim_leading_zeros(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|byte| *byte != 0).unwrap_or(bytes.len());
    &bytes[start..]
}

#[cfg(test)]
mod tests {
    use p256::elliptic_curve::sec1::ToSec1Point;
    use rsa::traits::PublicKeyParts;
    use serde_json::{Value, json};

    use super::*;

    /// The public keys from RFC 7517 appendix A.1.
    fn rfc_ec() -> Value {
        json!({
            "kty": "EC",
            "crv": "P-256",
            "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
            "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
            "use": "enc",
            "kid": "1",
        })
    }

    fn rfc_rsa() -> Value {
        json!({
            "kty": "RSA",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "e": "AQAB",
            "alg": "RS256",
            "kid": "2011-04-29",
        })
    }

    fn jwk(value: Value) -> Jwk {
        serde_json::from_value(value).unwrap()
    }

    fn with(mut value: Value, changes: Value) -> Jwk {
        for (name, change) in changes.as_object().unwrap() {
            if change.is_null() {
                value.as_object_mut().unwrap().remove(name);
            } else {
                value[name] = change.clone();
            }
        }
        jwk(value)
    }

    #[test]
    fn the_rfc_7517_keys_are_accepted_and_round_trip() {
        let ec = with(rfc_ec(), json!({ "use": "sig" }));
        assert_eq!(check_key(&ec, "ES256"), Ok(()));
        let x = URL_SAFE_NO_PAD.decode(ec.x.as_deref().unwrap()).unwrap();
        let y = URL_SAFE_NO_PAD.decode(ec.y.as_deref().unwrap()).unwrap();
        let key = p256::PublicKey::from_sec1_bytes(&[&[0x04], x.as_slice(), y.as_slice()].concat()).unwrap();
        let point = key.to_sec1_point(false);
        assert_eq!(&point.as_bytes()[1..33], x.as_slice());
        assert_eq!(&point.as_bytes()[33..65], y.as_slice());

        let rsa = jwk(rfc_rsa());
        assert_eq!(check_key(&rsa, "RS256"), Ok(()));
        let n = URL_SAFE_NO_PAD.decode(rsa.n.as_deref().unwrap()).unwrap();
        let e = URL_SAFE_NO_PAD.decode(rsa.e.as_deref().unwrap()).unwrap();
        let public = rsa::PublicKey::new(
            rsa::BoxedUint::from_be_slice_vartime(&n),
            rsa::BoxedUint::from_be_slice_vartime(&e),
        )
        .unwrap();
        assert_eq!(trim_leading_zeros(&public.n().to_be_bytes()), n.as_slice());
        assert_eq!(trim_leading_zeros(&public.e().to_be_bytes()), e.as_slice());
    }

    #[test]
    fn keys_that_dont_fit_fail_closed() {
        let ec = rfc_ec();
        let rsa = rfc_rsa();
        let refused = [
            (with(ec.clone(), json!({})), "ES256", "isn't for signatures"),
            (
                with(ec.clone(), json!({ "use": null, "kty": "RSA" })),
                "ES256",
                "needs an EC key",
            ),
            (with(rsa.clone(), json!({ "kty": "EC" })), "RS256", "needs an RSA key"),
            (with(ec.clone(), json!({ "use": null, "y": null })), "ES256", "no `y`"),
            (
                with(ec.clone(), json!({ "use": null, "crv": "P-384" })),
                "ES256",
                "P-256 key",
            ),
            (
                with(ec.clone(), json!({ "use": null, "x": "not+base64/url==" })),
                "ES256",
                "base64url",
            ),
            (
                with(
                    ec.clone(),
                    json!({ "use": null, "x": URL_SAFE_NO_PAD.encode([1u8; 32]) }),
                ),
                "ES256",
                "isn't on the P-256 curve",
            ),
            (
                with(rsa.clone(), json!({ "n": URL_SAFE_NO_PAD.encode([0xffu8; 128]) })),
                "RS256",
                "1024 bits",
            ),
            (with(rsa.clone(), json!({ "e": "Ag" })), "RS256", "exponent"),
            (with(rsa.clone(), json!({ "e": "AQ" })), "RS256", "exponent"),
            (with(rsa.clone(), json!({})), "RS384", "is for `RS256`"),
            (with(rsa.clone(), json!({ "key_ops": ["sign"] })), "RS256", "key_ops"),
            (with(ec, json!({ "use": null })), "ES384", "isn't supported"),
        ];

        for (key, alg, expected) in refused {
            let problem = check_key(&key, alg).unwrap_err();
            assert!(problem.contains(expected), "expected {expected:?}, got {problem:?}");
        }
        assert_eq!(check_key(&with(rsa, json!({ "key_ops": ["verify"] })), "RS256"), Ok(()));
    }

    #[test]
    fn metadata_is_found_at_the_path_inserted_url_first() {
        assert_eq!(
            metadata_urls("https://id.example.com").unwrap(),
            [
                "https://id.example.com/.well-known/oauth-authorization-server",
                "https://id.example.com/.well-known/openid-configuration",
            ]
        );
        assert_eq!(
            metadata_urls("https://identity.example.com/issuers/org-1").unwrap(),
            [
                "https://identity.example.com/.well-known/oauth-authorization-server/issuers/org-1",
                "https://identity.example.com/issuers/org-1/.well-known/openid-configuration",
            ]
        );
    }

    #[test]
    fn only_public_https_urls_are_fetched() {
        assert_eq!(check_url("https://id.example.com/jwks"), Ok(()));
        for url in [
            "http://id.example.com/jwks",
            "https://localhost/jwks",
            "https://api.localhost/jwks",
            "https://127.0.0.1/jwks",
            "https://10.1.2.3/jwks",
            "https://169.254.169.254/latest",
            "https://100.64.0.1/jwks",
            "https://[::1]/jwks",
            "https://[fd00::1]/jwks",
            "https://[fe80::1]/jwks",
            "https://[::ffff:192.168.0.1]/jwks",
        ] {
            assert!(check_url(url).is_err(), "{url} should be refused");
        }
        assert!(is_public("93.184.216.34".parse().unwrap()));
        assert!(is_public("2606:2800:220:1::".parse().unwrap()));
    }
}
