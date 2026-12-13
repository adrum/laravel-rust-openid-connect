//! PEM public keys, configured in place of a provider's JWKS.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use der::{Decode as _, Encode as _};
use p256::elliptic_curve;
use p256::elliptic_curve::sec1::ToSec1Point as _;
use spki::SubjectPublicKeyInfoRef;
use spki::der::asn1::ObjectIdentifier;

use crate::jwt::Jwk;

const RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const EC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const P521: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

/// Reads a PEM public key as the JSON Web Key it would be in a JWKS: a `PUBLIC KEY` (RSA, EC, or
/// Ed25519), an `RSA PUBLIC KEY`, or a `CERTIFICATE`'s key. Environment variables often hold the
/// PEM with its line breaks written out as `\n`, which count as line breaks.
pub(crate) fn public_key(text: &str) -> Result<Jwk, String> {
    let (label, der) = decode(&text.replace("\\n", "\n")).ok_or("isn't a PEM public key")?;

    match label.as_str() {
        "RSA PUBLIC KEY" => rsa(&der),
        "PUBLIC KEY" => spki(&der),
        "CERTIFICATE" => {
            let certificate =
                x509_cert::Certificate::from_der(&der).map_err(|error| format!("isn't a certificate: {error}"))?;
            let info = certificate
                .tbs_certificate()
                .subject_public_key_info()
                .to_der()
                .map_err(|error| error.to_string())?;
            spki(&info)
        }
        label => Err(format!("is a `{label}`, not a public key")),
    }
}

/// A PEM block's label and contents. Lines of any length are read, since a variable may hold the
/// key's base64 on one line.
fn decode(text: &str) -> Option<(String, Vec<u8>)> {
    let text = text.trim();
    let label = text.strip_prefix("-----BEGIN ")?.split_once("-----")?.0;
    let end = format!("-----END {label}-----");
    let body = text.split_once("-----\n").or_else(|| text.split_once("-----\r\n"))?.1;
    let body = body.strip_suffix(end.as_str())?;
    let base64: String = body.chars().filter(|c| !c.is_whitespace()).collect();

    Some((label.to_owned(), STANDARD.decode(base64).ok()?))
}

fn spki(der: &[u8]) -> Result<Jwk, String> {
    let info = SubjectPublicKeyInfoRef::from_der(der).map_err(|error| format!("isn't a public key: {error}"))?;
    let key = info
        .subject_public_key
        .as_bytes()
        .ok_or("has an unreadable public key")?;

    match info.algorithm.oid {
        RSA => rsa(key),
        EC => {
            let curve = info
                .algorithm
                .parameters_oid()
                .map_err(|_| "is an EC key without a named curve")?;
            let (crv, point) = match curve {
                P256 => ("P-256", uncompressed::<p256::NistP256>(key)?),
                P384 => ("P-384", uncompressed::<p384::NistP384>(key)?),
                P521 => ("P-521", uncompressed::<p521::NistP521>(key)?),
                curve => return Err(format!("is an EC key on the unsupported curve {curve}")),
            };
            let size = (point.len() - 1) / 2;
            Ok(jwk(
                "EC",
                Some(crv),
                [None, None, Some(&point[1..=size]), Some(&point[size + 1..])],
            ))
        }
        ED25519 if key.len() == 32 => Ok(jwk("OKP", Some("Ed25519"), [None, None, Some(key), None])),
        oid => Err(format!("is a {oid} key, which can't verify signatures")),
    }
}

fn rsa(der: &[u8]) -> Result<Jwk, String> {
    let key = pkcs1::RsaPublicKey::<der::asn1::UintRef<'_>>::from_der(der)
        .map_err(|error| format!("isn't an RSA public key: {error}"))?;

    Ok(jwk(
        "RSA",
        None,
        [
            Some(key.modulus.as_bytes()),
            Some(key.public_exponent.as_bytes()),
            None,
            None,
        ],
    ))
}

/// The curve point as an uncompressed SEC1 point, `0x04 || x || y`.
fn uncompressed<C>(point: &[u8]) -> Result<Vec<u8>, String>
where
    C: elliptic_curve::CurveArithmetic,
    C::AffinePoint: elliptic_curve::sec1::FromSec1Point<C> + elliptic_curve::sec1::ToSec1Point<C>,
    elliptic_curve::FieldBytesSize<C>: elliptic_curve::sec1::ModulusSize,
{
    let key = elliptic_curve::PublicKey::<C>::from_sec1_bytes(point).map_err(|_| "has an invalid EC point")?;

    Ok(key.to_sec1_point(false).as_bytes().to_vec())
}

/// A JSON Web Key with its `n`, `e`, `x`, and `y` parts.
fn jwk(kty: &str, crv: Option<&str>, [n, e, x, y]: [Option<&[u8]>; 4]) -> Jwk {
    let part = |bytes: Option<&[u8]>| bytes.map(|bytes| URL_SAFE_NO_PAD.encode(bytes));

    Jwk {
        kty: kty.to_owned(),
        kid: None,
        alg: None,
        usage: None,
        key_ops: None,
        n: part(n),
        e: part(e),
        crv: crv.map(str::to_owned),
        x: part(x),
        y: part(y),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The RSA key whose tokens `jwt`'s tests verify, as OpenSSL writes it.
    const RSA_SPKI: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAqPeDn/u59YbArM5oZXJM
n2O/kY6X+k9ohg7s8IasEB6GtmGDPXymga4G3wY20K4NxboFk8BEXTKN+zTjWzqx
87mEeqZ8d+jlaItPKbco1uf3XCJ6BhSVBEH3qca6oEMUWI5YOJ4TWMmGds61FT9Q
ehpA9kaXsT7notyRNVOmJTzvW5kvVje/VKlJqgasX73ocK3JSnq9jTKfqhdU3Au0
wahKfc/3qOwZd3Qf5OK1sKRGELRzQyr5wX2x3OsN7Q4/zmlORbx7xz2uuCmZJ/Sb
ell5I8oZPvY+4zWU2haWSq6FRH0JWf3Fb1LJmEfIljSbAc6CAzPREP8egfzSRuKJ
YwIDAQAB
-----END PUBLIC KEY-----";
    const RSA_PKCS1: &str = "-----BEGIN RSA PUBLIC KEY-----
MIIBCgKCAQEAqPeDn/u59YbArM5oZXJMn2O/kY6X+k9ohg7s8IasEB6GtmGDPXym
ga4G3wY20K4NxboFk8BEXTKN+zTjWzqx87mEeqZ8d+jlaItPKbco1uf3XCJ6BhSV
BEH3qca6oEMUWI5YOJ4TWMmGds61FT9QehpA9kaXsT7notyRNVOmJTzvW5kvVje/
VKlJqgasX73ocK3JSnq9jTKfqhdU3Au0wahKfc/3qOwZd3Qf5OK1sKRGELRzQyr5
wX2x3OsN7Q4/zmlORbx7xz2uuCmZJ/Sbell5I8oZPvY+4zWU2haWSq6FRH0JWf3F
b1LJmEfIljSbAc6CAzPREP8egfzSRuKJYwIDAQAB
-----END RSA PUBLIC KEY-----";
    const RSA_CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----
MIIC3jCCAcagAwIBAgIUI2OyvdROWw+63zg4FG4FG17vU5QwDQYJKoZIhvcNAQEL
BQAwDzENMAsGA1UEAwwEdGVzdDAeFw0yNjEyMTMxNjM2MzlaFw0zNjEyMTAxNjM2
MzlaMA8xDTALBgNVBAMMBHRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK
AoIBAQCo94Of+7n1hsCszmhlckyfY7+Rjpf6T2iGDuzwhqwQHoa2YYM9fKaBrgbf
BjbQrg3FugWTwERdMo37NONbOrHzuYR6pnx36OVoi08ptyjW5/dcInoGFJUEQfep
xrqgQxRYjlg4nhNYyYZ2zrUVP1B6GkD2RpexPuei3JE1U6YlPO9bmS9WN79UqUmq
BqxfvehwrclKer2NMp+qF1TcC7TBqEp9z/eo7Bl3dB/k4rWwpEYQtHNDKvnBfbHc
6w3tDj/OaU5FvHvHPa64KZkn9Jt6WXkjyhk+9j7jNZTaFpZKroVEfQlZ/cVvUsmY
R8iWNJsBzoIDM9EQ/x6B/NJG4oljAgMBAAGjMjAwMB0GA1UdDgQWBBTZAAL1+fDE
rRQcz4lSUWjB2R8+RjAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IB
AQCO/7UPWdmL5qCb1+h+9UlDAwhS3FViv1B+fM3xWVf7jnDQ0DCkLJRvUrtDJpZO
7N2djza/G43rABub3gY0IWo6a35ncX7Fy934qeBPM8ppw5BNg+0uMJJiXFAjICQW
YgM9CzXaggwWPmmuVzv25NiOFHJm76xPkzQaGZqJHFpMBqQRoZCo5UT2aOjq3S2o
yNG9p8+ACQ/WrWgeOE4bvH06UouTAHxta1R5B4Ckns1odpKRHkXyITrg7clS5EO4
womn9TZFhl0oQ9IjLiLUI2mY6R2GeLSYQeFqZ4uGlDSZXeC7C9PWEQbs5FFHJG5S
Ya3fR+FadUZa0SPwZ3JGTfjt
-----END CERTIFICATE-----";
    const P384_SPKI: &str = "-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEFox+nGiFcjrKI56PHSxFhKshNHEHA/GO
YBt/84Y46pO7IPO4pwp49oogiI89dKKrSw6M6TfluU1/prQZjryOQRFXhygdkbdd
My9deZesm/uyED0RFwU9Ydmumq6lSBzb
-----END PUBLIC KEY-----";
    const ED25519_SPKI: &str = "-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA9vq9FfOpn/8KmDHwxZaT5QlOEavjyfbdafpcwbMfElA=
-----END PUBLIC KEY-----";

    const RSA_N: &str = "qPeDn_u59YbArM5oZXJMn2O_kY6X-k9ohg7s8IasEB6GtmGDPXymga4G3wY20K4NxboFk8BEXTKN-zTjWzqx87mEeqZ8d-jlaItPKbco1uf3XCJ6BhSVBEH3qca6oEMUWI5YOJ4TWMmGds61FT9QehpA9kaXsT7notyRNVOmJTzvW5kvVje_VKlJqgasX73ocK3JSnq9jTKfqhdU3Au0wahKfc_3qOwZd3Qf5OK1sKRGELRzQyr5wX2x3OsN7Q4_zmlORbx7xz2uuCmZJ_Sbell5I8oZPvY-4zWU2haWSq6FRH0JWf3Fb1LJmEfIljSbAc6CAzPREP8egfzSRuKJYw";

    #[test]
    fn rsa_keys_read_from_spki_pkcs1_and_certificates() {
        for pem in [RSA_SPKI, RSA_PKCS1, RSA_CERTIFICATE] {
            let key = public_key(pem).unwrap();
            assert_eq!(key.kty, "RSA");
            assert_eq!(key.n.as_deref(), Some(RSA_N));
            assert_eq!(key.e.as_deref(), Some("AQAB"));
            assert!(key.fits("RS256") && key.fits("PS512"));
        }
    }

    #[test]
    fn ec_and_ed25519_keys_read_with_their_curves() {
        let p384 = public_key(P384_SPKI).unwrap();
        assert_eq!((p384.kty.as_str(), p384.crv.as_deref()), ("EC", Some("P-384")));
        assert!(p384.fits("ES384") && !p384.fits("ES256"));

        let ed25519 = public_key(ED25519_SPKI).unwrap();
        assert_eq!((ed25519.kty.as_str(), ed25519.crv.as_deref()), ("OKP", Some("Ed25519")));
        assert!(ed25519.fits("EdDSA"));
    }

    #[test]
    fn line_breaks_may_be_written_out_and_other_pems_are_refused() {
        assert!(public_key(&RSA_SPKI.replace('\n', "\\n")).is_ok());
        assert!(public_key("not a key").unwrap_err().contains("PEM"));
        assert!(
            public_key("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----")
                .unwrap_err()
                .contains("not a public key")
        );
    }
}
