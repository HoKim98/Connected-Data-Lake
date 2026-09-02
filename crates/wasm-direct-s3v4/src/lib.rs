#![no_std]

extern crate alloc;

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::str::FromStr;

use itertools::Itertools;
use jiff::{Timestamp, tz::TimeZone};
use ring::{digest, hmac};
use wasm_direct_core::{error::bail, result::Result};
use wasm_direct_http::{HeaderMap, HttpMethod, Url};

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

#[inline]
fn scope_string(datetime: &Timestamp, region: &str, service: &str) -> String {
    format!(
        "{date}/{region}/{service}/aws4_request",
        date = datetime.to_zoned(TimeZone::UTC).strftime(SHORT_DATE),
    )
}

#[inline]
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

#[inline]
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
    #[inline]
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
