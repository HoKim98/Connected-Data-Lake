#![no_std]

extern crate alloc;

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::str::FromStr;
use itertools::Itertools;
use ring::{digest, hmac};
use wasm_direct_http::{HeaderMap, HttpMethod, Url};

use jiff::{Timestamp, tz::TimeZone};
use wasm_direct_core::{error::bail, result::Result};

const LONG_DATETIME: &str = "%Y%m%dT%H%M%SZ";
const SHORT_DATE: &str = "%Y%m%d";

fn canonical_query_component(input: &str) -> String {
    fn hex(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }

    let bytes = input.as_bytes();
    if !bytes.iter().any(|byte| matches!(byte, b'%' | b'+')) {
        return uri_encode(input);
    }
    let input = bytes;
    let mut output = Vec::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        match input[index] {
            b'+' => {
                output.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < input.len() => {
                match (hex(input[index + 1]), hex(input[index + 2])) {
                    (Some(hi), Some(lo)) => {
                        output.push((hi << 4) | lo);
                        index += 3;
                    }
                    _ => {
                        output.push(b'%');
                        index += 1;
                    }
                }
            }
            byte => {
                output.push(byte);
                index += 1;
            }
        }
    }
    uri_encode(&String::from_utf8_lossy(&output))
}

fn uri_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";

    let mut output = String::with_capacity(input.len().saturating_mul(2));
    for &byte in input.as_bytes() {
        match byte {
            b'a'..=b'z'
            | b'A'..=b'Z'
            | b'0'..=b'9'
            | b'_'
            | b'-'
            | b'~'
            | b'.' => output.push(char::from(byte)),
            _ => {
                output.push('%');
                output.push(char::from(HEX[usize::from(byte >> 4)]));
                output.push(char::from(HEX[usize::from(byte & 0xf)]));
            }
        }
    }
    output
}

fn canonical_query_string(url: &Url<'_>) -> String {
    let mut pairs = Vec::new();
    for sequence in url.query().unwrap_or_default().split('&') {
        if sequence.is_empty() {
            continue;
        }
        let (key, value) = match sequence.split_once('=') {
            Some(pair) => pair,
            None => (sequence, ""),
        };
        let key = canonical_query_component(key);
        let value = canonical_query_component(value);
        let mut pair = String::with_capacity(key.len() + value.len() + 1);
        pair.push_str(&key);
        pair.push('=');
        pair.push_str(&value);
        pairs.push(pair);
    }
    pairs.sort();
    pairs.join("&")
}

fn scope_string(datetime: &Timestamp, region: &str, service: &str) -> String {
    format!(
        "{date}/{region}/{service}/aws4_request",
        date = datetime.to_zoned(TimeZone::UTC).strftime(SHORT_DATE),
    )
}

fn string_to_sign(
    datetime: &Timestamp,
    region: &str,
    canonical_request: &str,
    service: &str,
) -> String {
    let hash = digest::digest(&digest::SHA256, canonical_request.as_bytes());
    format!(
        "AWS4-HMAC-SHA256\n{timestamp}\n{scope}\n{hash}",
        timestamp = datetime.to_zoned(TimeZone::UTC).strftime(LONG_DATETIME),
        scope = scope_string(datetime, region, service),
        hash = hex::encode(hash.as_ref()),
    )
}

fn signing_key(
    datetime: &Timestamp,
    secret_key: &str,
    region: &str,
    service: &str,
) -> Vec<u8> {
    let secret = String::from("AWS4") + secret_key;
    let date_key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let date_tag = hmac::sign(
        &date_key,
        datetime
            .to_zoned(TimeZone::UTC)
            .strftime(SHORT_DATE)
            .to_string()
            .as_bytes(),
    );
    let region_key = hmac::Key::new(hmac::HMAC_SHA256, date_tag.as_ref());
    let region_tag = hmac::sign(&region_key, region.as_bytes());
    let service_key = hmac::Key::new(hmac::HMAC_SHA256, region_tag.as_ref());
    let service_tag = hmac::sign(&service_key, service.as_bytes());
    let signing_key = hmac::Key::new(hmac::HMAC_SHA256, service_tag.as_ref());
    hmac::sign(&signing_key, b"aws4_request").as_ref().into()
}

fn canonical_request(
    url: &Url<'_>,
    method: &HttpMethod,
    headers: &str,
    signed_headers: &str,
    payload_hash: &str,
) -> String {
    format!(
        "{method}\n{uri}\n{query_string}\n{headers}\n\n{signed_headers}\n{payload_hash}",
        uri = url.normalized_path(),
        query_string = canonical_query_string(url),
    )
}

/// Returns the hexadecimal `SHA-256` digest of one payload.
///
/// The value is what an `x-amz-content-sha256` header carries when the payload
/// is signed as one blob, and what one streaming chunk contributes.
#[inline]
pub fn payload_hash(payload: &[u8]) -> String {
    ::hex::encode(digest::digest(&digest::SHA256, payload).as_ref())
}

/// A decomposed credential.
#[derive(Debug)]
struct Credential<'a> {
    access_key: &'a str,
    // datetime: DateTime<Utc>,
    // region: String,
    // service: String,
    // terminal: String,
}

/// A decomposed authorization.
#[derive(Debug)]
pub struct Auth<'a> {
    credential: Credential<'a>,
    // payload_hash: String,
    // signature: String,
    // signed_headers: BTreeMap<String, String>,
}

impl<'a> Auth<'a> {
    /// Returns the access key.
    #[inline]
    pub const fn access_key(&'a self) -> &'a str {
        self.credential.access_key
    }
}

/// A client-side `AWS4-HMAC-SHA256` signature.
#[derive(Debug)]
pub struct Signature {
    authorization: String,
    signature: String,
}

impl Signature {
    /// Returns an `authorization` header value.
    #[inline]
    pub fn authorization(&self) -> &str {
        &self.authorization
    }

    /// Returns a seed signature the payload chunks continue from.
    #[inline]
    pub fn signature(&self) -> &str {
        &self.signature
    }
}

/// A client-side `AWS4-HMAC-SHA256` signer.
///
/// [`login`] rebuilds every string this type signs from the same four private
/// helpers, so a signer and its verifier cannot canonicalize differently.
#[derive(Debug)]
pub struct Signer<'a> {
    /// An access key naming the credential.
    pub access_key: &'a str,
    /// A signing instant. Its `x-amz-date` header keeps the caller's own
    /// spelling, and only the scope and the string to sign reformat it.
    pub datetime: Timestamp,
    /// A signing region.
    pub region: &'a str,
    /// A secret key.
    pub secret_key: &'a str,
    /// A signing service.
    pub service: &'a str,
}

impl Signer<'_> {
    /// Returns an `AWS4-HMAC-SHA256-PAYLOAD` signature of one payload chunk.
    ///
    /// `previous` is the seed signature for the first chunk and the preceding
    /// chunk signature afterwards, so the chunks form one chain.
    pub fn sign_chunk(&self, previous: &str, chunk: &[u8]) -> String {
        let zoned = self.datetime.to_zoned(TimeZone::UTC);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256-PAYLOAD\n{datetime}\n{scope}\n{previous}\n{unsigned_headers}\n{payload}",
            datetime = zoned.strftime(LONG_DATETIME),
            scope = scope_string(&self.datetime, self.region, self.service),
            unsigned_headers = payload_hash(&[]),
            payload = payload_hash(chunk),
        );
        self.sign_string(&string_to_sign)
    }

    /// Returns a [`Signature`] of one request.
    ///
    /// `headers` holds every header the request sends except `authorization`,
    /// each name already lower-cased and each value already trimmed.
    pub fn sign_request(
        &self,
        url: &Url<'_>,
        method: &HttpMethod,
        headers: &[(&str, &str)],
        payload_hash: &str,
    ) -> Signature {
        let mut headers = headers.to_vec();
        headers.sort_unstable();
        let signed_headers = headers.iter().map(|(name, _)| *name).join(";");
        let canonical_headers = headers
            .iter()
            .map(|(name, value)| format!("{name}:{value}"))
            .join("\n");

        let canonical_request = canonical_request(
            url,
            method,
            &canonical_headers,
            &signed_headers,
            payload_hash,
        );
        let string_to_sign = string_to_sign(
            &self.datetime,
            self.region,
            &canonical_request,
            self.service,
        );
        let signature = self.sign_string(&string_to_sign);
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={access_key}/{scope},SignedHeaders={signed_headers},Signature={signature}",
            access_key = self.access_key,
            scope = scope_string(&self.datetime, self.region, self.service),
        );
        Signature {
            authorization,
            signature,
        }
    }

    /// Signs one already composed string to sign.
    #[inline]
    fn sign_string(&self, string_to_sign: &str) -> String {
        let signing_key = signing_key(
            &self.datetime,
            self.secret_key,
            self.region,
            self.service,
        );
        let key = hmac::Key::new(hmac::HMAC_SHA256, &signing_key);
        hex::encode(hmac::sign(&key, string_to_sign.as_bytes()).as_ref())
    }
}

pub async fn login<'a, F, Fut, M>(
    url: &Url<'_>,
    method: &HttpMethod,
    headers: M,
    get_secret_key: F,
) -> Result<Auth<'a>>
where
    F: FnOnce(&'a str) -> Fut,
    Fut: Future<Output = Option<String>>,
    M: HeaderMap<'a>,
{
    const AUTHORIZATION_PREFIX: &str = "AWS4-HMAC-SHA256 ";
    const HEADER_AUTHORIZATION: &str = "authorization"; // NOTE: should be lowercase

    // Parse authorization header
    let auth_header = match headers.get_str(HEADER_AUTHORIZATION) {
        Some(value) => value,
        None => bail!(PermissionDenied, "Missing authorization header"),
    };

    // Validate authorization header
    if !auth_header.starts_with(AUTHORIZATION_PREFIX) {
        bail!(PermissionDenied, "Unsupported authorization method");
    }

    // Decompose authorization header
    let mut credential = None;
    let mut signature = None;
    let mut signed_headers = None;
    for (key, value) in auth_header[AUTHORIZATION_PREFIX.len()..]
        .split(',')
        .filter_map(|kv| kv.trim().split_once('='))
    {
        let entry = match key {
            "Credential" => &mut credential,
            "Signature" => &mut signature,
            "SignedHeaders" => &mut signed_headers,
            _ => continue,
        };
        *entry = Some(value)
    }

    // Validate authorization fields
    let credential = match credential {
        Some(item) => item,
        None => bail!(PermissionDenied, "Missing Credential field"),
    };
    let signature = match signature {
        Some(item) => item,
        None => bail!(PermissionDenied, "Missing Signature field"),
    };
    let signed_headers = match signed_headers {
        Some(item) => item,
        None => bail!(PermissionDenied, "Missing SignedHeaders field"),
    };

    // Decompose credential: ACCESSKEY/DATE/REGION/SERVICE/aws4_request
    let cred_parts = credential.split('/');
    let [access_key, _date, region, service, terminal] =
        match cred_parts.collect_array() {
            Some(list) => list,
            None => bail!(PermissionDenied, "Invalid credential format"),
        };

    if terminal != "aws4_request" {
        bail!(PermissionDenied, "Missing credential terminal");
    }

    // Parse credential parts
    let date_header = match headers
        .get_str("x-amz-date")
        .or_else(|| headers.get_str("date"))
    {
        Some(value) => value,
        None => bail!(PermissionDenied, "Missing date header"),
    };

    let datetime = match Timestamp::from_str(date_header) {
        Ok(ts) => ts,
        Err(_) => bail!(PermissionDenied, "Invalid date format"),
    };

    let mut signed_headers_kv = String::new();
    let mut signed_headers_kv_first = true;
    for key in signed_headers.split(';') {
        if let Some(value) = headers.get_str(key) {
            if signed_headers_kv_first {
                signed_headers_kv_first = false;
            } else {
                signed_headers_kv.push('\n');
            }
            signed_headers_kv.push_str(key);
            signed_headers_kv.push(':');
            signed_headers_kv.push_str(value);
        }
    }

    // Fetch secret key
    let secret_key = match get_secret_key(access_key).await {
        Some(key) => key,
        None => bail!(PermissionDenied, "Invalid secret key"),
    };

    // Compose Canonical Request
    let payload_hash = match headers.get_str("x-amz-content-sha256") {
        Some(value) => value,
        None => bail!(PermissionDenied, "Missing hash"),
    };

    // Validate signature
    let expected_signature = {
        let canonical_request = canonical_request(
            url,
            method,
            &signed_headers_kv,
            signed_headers,
            payload_hash,
        );

        let string_to_sign =
            string_to_sign(&datetime, region, &canonical_request, service);
        let signing_key = signing_key(&datetime, &secret_key, region, service);
        let key = hmac::Key::new(hmac::HMAC_SHA256, &signing_key);
        let tag = hmac::sign(&key, string_to_sign.as_bytes());
        ::hex::encode(tag.as_ref())
    };
    if expected_signature != signature {
        bail!(PermissionDenied, "Invalid signature");
    }

    // Complete
    Ok(Auth {
        credential: Credential {
            access_key,
            // datetime,
            // region: region.into(),
            // service: service.into(),
            // terminal: terminal.into(),
        },
        // payload_hash: payload_hash.into(),
        // signature: expected_signature,
        // signed_headers,
    })
}

#[cfg(test)]
mod tests {
    extern crate std;

    use self::std::{hint::black_box, time::Instant};
    use super::*;
    use core::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };

    #[derive(Copy, Clone)]
    struct TestHeaders<'a>(&'a [(&'a str, &'a str)]);

    impl<'a> HeaderMap<'a> for TestHeaders<'a> {
        fn get_bytes(self, key: &str) -> Option<&'a [u8]> {
            self.0
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| value.as_bytes())
        }
    }

    fn ready<F: Future>(future: F) -> F::Output {
        let mut future = pin!(future);
        let mut context = Context::from_waker(Waker::noop());
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => output,
            Poll::Pending => {
                panic!("test future unexpectedly returned Pending")
            }
        }
    }

    #[test]
    fn canonical_query_matches_existing_implementation() {
        let cases = [
            "",
            "a=1",
            "b=2&a=1",
            "a=2&a=1",
            "empty=&bare",
            "plus=a+b&encoded=a%2Bb",
            "slash=%2F&utf8=%E2%98%83",
            "reserved=%21%2A%27%28%29%3B%3A%40%26%3D%2B%24%2C%2F%3F%25%23%5B%5D",
            "invalid=%GG&short=%2",
            "ignored&&pairs=remain&",
            "x=1#fragment",
            "invalid=%GG&short=%2&bare&empty=&=value&&",
            "utf8=☃&raw=%FF",
        ];
        for query in cases {
            let target = format!("/bucket?{query}");
            let actual_url = Url::from_parts("http", "localhost", &target);
            let reference_url: ::url::Url =
                format!("http://localhost{target}").parse().unwrap();
            assert_eq!(
                canonical_query_string(&actual_url),
                ::aws_sign_v4::canonical_query_string(&reference_url),
                "query={query:?}",
            );
        }
    }

    #[test]
    fn normalized_path_and_fragment_match_url_2_5_8() {
        for target in [
            "",
            "/",
            "//",
            "/a/../b?z=2&a=1",
            "/a/%2e%2e/b?z=2&a=1",
            "/a/%2E/b?z=2&a=1",
            "/a/.%2e/b",
            "/a/%2e./b",
            "/a/%2E%2e/b",
            "/a/.",
            "/a/..",
            "/a//../b",
            "/a/%2f/b",
            "/a/%GG/b",
            "/a\\..\\b",
            "/b?x=1#fragment",
            "/b#fragment?x=1",
        ] {
            let actual = Url::from_parts("http", "localhost", target);
            let reference: ::url::Url =
                format!("http://localhost{target}").parse().unwrap();
            assert_eq!(
                actual.normalized_path(),
                reference.path(),
                "target={target:?}",
            );
            assert_eq!(actual.query(), reference.query(), "target={target:?}");
            assert_eq!(actual.target(), target);
        }
    }

    fn assert_fixed_signature(
        target: &str,
        expected_request: &str,
        expected_hash: &str,
        expected_signature: &str,
    ) {
        let datetime: Timestamp = "2024-01-02T03:04:05Z".parse().unwrap();
        let url = Url::from_parts("http", "localhost", target);
        let request = canonical_request(
            &url,
            &HttpMethod::GET,
            "host:localhost",
            "host",
            "UNSIGNED-PAYLOAD",
        );
        assert_eq!(request, expected_request);
        let string = string_to_sign(&datetime, "us-east-1", &request, "s3");
        assert_eq!(string.rsplit_once('\n').unwrap().1, expected_hash);
        let key = signing_key(&datetime, "secret", "us-east-1", "s3");
        let key = hmac::Key::new(hmac::HMAC_SHA256, &key);
        let signature =
            hex::encode(hmac::sign(&key, string.as_bytes()).as_ref());
        assert_eq!(signature, expected_signature);
    }

    #[test]
    fn canonical_requests_and_signatures_match_fixed_former_vectors() {
        let dot_request =
            "GET\n/b\na=1&z=2\nhost:localhost\n\nhost\nUNSIGNED-PAYLOAD";
        for target in ["/a/../b?z=2&a=1", "/a/%2e%2e/b?z=2&a=1"] {
            assert_fixed_signature(
                target,
                dot_request,
                "671c47f396ae7dbefd7b7091b4f29a7a91f9ca06e83a7662ac279dd5e71f374f",
                "548b3c1eeef8e50db952f6fd4e7be0c1394d5d7d34c2d43da40a66eb987d4289",
            );
        }
        assert_fixed_signature(
            "/b?x=1#fragment",
            "GET\n/b\nx=1\nhost:localhost\n\nhost\nUNSIGNED-PAYLOAD",
            "cdd06234827c347f6e0dc06acd51a568d30fa1b182fd12f98207c9b9df3d2dfe",
            "cd3e330e3631b28e44631d664cd42fe7f4fe3dda1ebc63b2bacb5d3e0dfa906f",
        );
        assert_fixed_signature(
            "/b?x=%2f&x=%2F&plus=a+b&literal=a%2Bb",
            "GET\n/b\nliteral=a%2Bb&plus=a%20b&x=%2F&x=%2F\nhost:localhost\n\nhost\nUNSIGNED-PAYLOAD",
            "e2498a6e44d951159bca11e795383fe42178d664a1bd4486af435fd859afe623",
            "4819868b3cf7833fa9a47c6c6d7585d7b8a251e65e3065400925abe077fc8cc6",
        );
    }

    #[test]
    fn login_accepts_a_former_compatible_normalized_signature() {
        const AUTHORIZATION: &str = concat!(
            "AWS4-HMAC-SHA256 ",
            "Credential=test-access/20240102/us-east-1/s3/aws4_request,",
            "SignedHeaders=host,",
            "Signature=548b3c1eeef8e50db952f6fd4e7be0c1394d5d7d34c2d43da40a66eb987d4289",
        );
        let values = [
            ("authorization", AUTHORIZATION),
            ("host", "localhost"),
            ("x-amz-content-sha256", "UNSIGNED-PAYLOAD"),
            ("x-amz-date", "2024-01-02T03:04:05Z"),
        ];
        let url = Url::from_parts("http", "localhost", "/a/%2e%2e/b?z=2&a=1");
        let result = ready(login(
            &url,
            &HttpMethod::GET,
            TestHeaders(&values),
            |access_key| async move {
                assert_eq!(access_key, "test-access");
                Some(String::from("secret"))
            },
        ))
        .unwrap();
        assert_eq!(result.access_key(), "test-access");
    }

    fn signer() -> Signer<'static> {
        Signer {
            access_key: "admin",
            datetime: "2026-08-09T00:00:00Z".parse().unwrap(),
            region: "us-east-1",
            secret_key: "password",
            service: "s3",
        }
    }

    #[test]
    fn login_accepts_a_signature_this_crate_produced() {
        const DATETIME: &str = "2026-08-09T00:00:00Z";
        const HOST: &str = "127.0.0.1:9000";
        const PAYLOAD: &str = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD";

        let signer = signer();
        let url = Url::from_parts("http", HOST, "/polyasmtest?list-type=2");
        let headers = [
            ("content-length", "86"),
            ("host", HOST),
            ("x-amz-content-sha256", PAYLOAD),
            ("x-amz-date", DATETIME),
        ];
        let signature =
            signer.sign_request(&url, &HttpMethod::PUT, &headers, PAYLOAD);

        let values = [
            ("authorization", signature.authorization()),
            ("content-length", "86"),
            ("host", HOST),
            ("x-amz-content-sha256", PAYLOAD),
            ("x-amz-date", DATETIME),
        ];
        let result = ready(login(
            &url,
            &HttpMethod::PUT,
            TestHeaders(&values),
            |access_key| async move {
                assert_eq!(access_key, "admin");
                Some(String::from("password"))
            },
        ))
        .unwrap();
        assert_eq!(result.access_key(), "admin");
        assert!(signature.authorization().contains(signature.signature()),);
    }

    #[test]
    fn login_refuses_a_signature_of_another_secret_key() {
        const DATETIME: &str = "2026-08-09T00:00:00Z";
        const HOST: &str = "127.0.0.1:9000";
        const PAYLOAD: &str = "UNSIGNED-PAYLOAD";

        let signer = signer();
        let url = Url::from_parts("http", HOST, "/polyasmtest");
        let headers = [
            ("host", HOST),
            ("x-amz-content-sha256", PAYLOAD),
            ("x-amz-date", DATETIME),
        ];
        let signature =
            signer.sign_request(&url, &HttpMethod::GET, &headers, PAYLOAD);

        let values = [
            ("authorization", signature.authorization()),
            ("host", HOST),
            ("x-amz-content-sha256", PAYLOAD),
            ("x-amz-date", DATETIME),
        ];
        let result = ready(login(
            &url,
            &HttpMethod::GET,
            TestHeaders(&values),
            |_| async move { Some(String::from("another")) },
        ));
        assert!(result.is_err());
    }

    #[test]
    fn a_chunk_signature_chain_depends_on_its_whole_history() {
        let signer = signer();
        let seed = "0".repeat(64);

        let first = signer.sign_chunk(&seed, b"first");
        let second = signer.sign_chunk(&first, b"second");
        assert_eq!(first.len(), 64);
        assert_eq!(second.len(), 64);
        assert_eq!(signer.sign_chunk(&seed, b"first"), first);
        assert_ne!(signer.sign_chunk(&seed, b"second"), second);
        assert_ne!(signer.sign_chunk(&first, b"first"), second);
        assert_ne!(signer.sign_chunk(&first, &[]), second);
    }

    fn measure_candidate_signing(target: &str, iterations: usize) -> u128 {
        let datetime: Timestamp = "2024-01-02T03:04:05Z".parse().unwrap();
        let started = Instant::now();
        for _ in 0..iterations {
            let url = Url::from_parts("http", "localhost", target);
            let request = canonical_request(
                &url,
                &HttpMethod::GET,
                "host:localhost",
                "host",
                "UNSIGNED-PAYLOAD",
            );
            let string = string_to_sign(&datetime, "us-east-1", &request, "s3");
            let key = signing_key(&datetime, "secret", "us-east-1", "s3");
            let key = hmac::Key::new(hmac::HMAC_SHA256, &key);
            black_box(hmac::sign(&key, string.as_bytes()));
        }
        started.elapsed().as_nanos()
    }

    fn measure_former_signing(target: &str, iterations: usize) -> u128 {
        let datetime: Timestamp = "2024-01-02T03:04:05Z".parse().unwrap();
        let started = Instant::now();
        for _ in 0..iterations {
            let url: ::url::Url =
                format!("http://localhost{target}").parse().unwrap();
            let request = format!(
                "GET\n{uri}\n{query}\nhost:localhost\n\nhost\nUNSIGNED-PAYLOAD",
                uri = url.path(),
                query = ::aws_sign_v4::canonical_query_string(&url),
            );
            let string = ::aws_sign_v4::string_to_sign(
                &datetime,
                "us-east-1",
                &request,
                "s3",
            );
            let key = ::aws_sign_v4::signing_key(
                &datetime,
                "secret",
                "us-east-1",
                "s3",
            )
            .unwrap();
            let key = hmac::Key::new(hmac::HMAC_SHA256, &key);
            black_box(hmac::sign(&key, string.as_bytes()));
        }
        started.elapsed().as_nanos()
    }

    #[test]
    #[ignore = "pinned host performance gate"]
    fn signing_benchmark_has_no_median_regression() {
        let target = "/a/%2e%2e/b?x=%2f&x=%2F&plus=a+b&literal=a%2Bb";
        measure_candidate_signing(target, 100);
        measure_former_signing(target, 100);

        let mut candidate = Vec::with_capacity(21);
        let mut former = Vec::with_capacity(21);
        for sample in 0..21 {
            if sample % 2 == 0 {
                candidate.push(measure_candidate_signing(target, 500));
                former.push(measure_former_signing(target, 500));
            } else {
                former.push(measure_former_signing(target, 500));
                candidate.push(measure_candidate_signing(target, 500));
            }
        }
        candidate.sort_unstable();
        former.sort_unstable();
        let candidate = candidate[10];
        let former = former[10];
        self::std::println!(
            "sigv4-21-sample-median candidate={candidate}ns former={former}ns",
        );
        assert!(
            candidate <= former,
            "SigV4 median regressed: candidate={candidate}ns former={former}ns",
        );
    }

    #[test]
    fn canonical_query_matches_existing_implementation_for_every_byte() {
        for byte in 0_u16..=255 {
            let query = format!("key=%{byte:02X}");
            let target = format!("/bucket?{query}");
            let actual_url = Url::from_parts("http", "localhost", &target);
            let reference_url: ::url::Url =
                format!("http://localhost{target}").parse().unwrap();
            assert_eq!(
                canonical_query_string(&actual_url),
                ::aws_sign_v4::canonical_query_string(&reference_url),
                "byte={byte:#04x}",
            );
        }
    }

    #[test]
    fn signing_primitives_match_existing_implementation() {
        let datetime: Timestamp = "2024-01-02T03:04:05Z".parse().unwrap();
        let request =
            "GET\n/bucket\na=1\nhost:localhost\n\nhost\nUNSIGNED-PAYLOAD";
        assert_eq!(
            scope_string(&datetime, "us-east-1", "s3"),
            ::aws_sign_v4::scope_string(&datetime, "us-east-1", "s3"),
        );
        assert_eq!(
            string_to_sign(&datetime, "us-east-1", request, "s3"),
            ::aws_sign_v4::string_to_sign(
                &datetime,
                "us-east-1",
                request,
                "s3",
            ),
        );
        assert_eq!(
            signing_key(&datetime, "secret", "us-east-1", "s3"),
            ::aws_sign_v4::signing_key(&datetime, "secret", "us-east-1", "s3",)
                .unwrap(),
        );
    }
}
