#![no_std]

extern crate alloc;

mod consts;

use alloc::{format, string::String, vec::Vec};
use core::str::FromStr;

use aws_sign_v4::{
    authorization, scope_string, signature, string_to_sign, uri_encode,
};
use itertools::Itertools;
use jiff::{Timestamp, tz::TimeZone};
use ring::digest;
use wasm_direct_core::{error::bail, result::Result};
use wasm_direct_http::{HeaderMap, HttpMethod, Url};

use crate::consts::{
    ALGORITHM, AUTHORIZATION_PREFIX, EMPTY_PAYLOAD_SHA256,
    HEADER_AUTHORIZATION, LONG_DATETIME, TERMINAL,
};

/// Percent-encodes one query key or value the way `AWS4-HMAC-SHA256`
/// canonicalizes it, decoding any `+` and `%XX` the request already carries
/// first.
fn canonical_query_component(input: &str) -> String {
    /// Answers the value of one hexadecimal digit.
    fn hex(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }

    if !input.bytes().any(|byte| matches!(byte, b'%' | b'+')) {
        return uri_encode(input, true);
    }
    let input = input.as_bytes();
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
    uri_encode(&String::from_utf8_lossy(&output), true)
}

/// Answers the canonical query string: every pair encoded, then sorted.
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

/// Answers the canonical request the signature covers.
#[inline]
fn canonical_request(
    url: &Url<'_>,
    method: &HttpMethod,
    headers: &str,
    signed_headers: &str,
    payload_sha256: &str,
) -> String {
    format!(
        "{method}\n{uri}\n{query_string}\n{headers}\n\n{signed_headers}\n\
         {payload_sha256}",
        uri = url.normalized_path(),
        query_string = canonical_query_string(url),
    )
}

/// Returns the hexadecimal `SHA-256` of one payload.
///
/// The value is what an `x-amz-content-sha256` header carries when the payload
/// is signed as one blob, and what one streaming chunk contributes.
#[inline]
pub fn content_sha256(payload: &[u8]) -> String {
    ::hex::encode(digest::digest(&digest::SHA256, payload).as_ref())
}

/// A decomposed authorization.
#[derive(Debug)]
pub struct Auth<'a> {
    access_key: &'a str,
}

impl<'a> Auth<'a> {
    /// Returns the access key.
    #[inline]
    pub const fn access_key(&'a self) -> &'a str {
        self.access_key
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
/// [`login`] rebuilds every string this type signs from the same `aws-sign-v4`
/// helpers, so the signing side and the signing-in side canonicalize alike.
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
            "{ALGORITHM}-PAYLOAD\n{datetime}\n{scope}\n{previous}\n\
             {EMPTY_PAYLOAD_SHA256}\n{payload}",
            datetime = zoned.strftime(LONG_DATETIME),
            scope = scope_string(&self.datetime, self.region, self.service),
            payload = content_sha256(chunk),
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
        payload_sha256: &str,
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
            payload_sha256,
        );
        let string_to_sign = string_to_sign(
            &self.datetime,
            self.region,
            &canonical_request,
            self.service,
        );
        let signature = self.sign_string(&string_to_sign);
        let authorization = authorization(
            self.access_key,
            &self.datetime,
            self.region,
            self.service,
            &signed_headers,
            &signature,
        );
        Signature {
            authorization,
            signature,
        }
    }

    /// Signs one already composed string to sign.
    #[inline]
    fn sign_string(&self, string_to_sign: &str) -> String {
        signature(
            &self.datetime,
            self.secret_key,
            self.region,
            self.service,
            string_to_sign,
        )
    }
}

/// Signs a request in by its `AWS4-HMAC-SHA256` authorization header.
///
/// `get_secret_key` answers the secret key of the access key the credential
/// names, and the request signs in when the signature this side rebuilds
/// equals the one the header carries.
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
    // Parse authorization header
    let auth_header = match headers.get_str(HEADER_AUTHORIZATION) {
        Some(value) => value,
        None => bail!(
            PermissionDenied,
            "The request requires an authorization header"
        ),
    };

    // Take the `AWS4-HMAC-SHA256` scheme alone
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

    // Take every authorization field
    let credential = match credential {
        Some(item) => item,
        None => bail!(
            PermissionDenied,
            "The authorization requires a Credential field"
        ),
    };
    let signature = match signature {
        Some(item) => item,
        None => bail!(
            PermissionDenied,
            "The authorization requires a Signature field"
        ),
    };
    let signed_headers = match signed_headers {
        Some(item) => item,
        None => bail!(
            PermissionDenied,
            "The authorization requires a SignedHeaders field"
        ),
    };

    // Decompose credential: ACCESSKEY/DATE/REGION/SERVICE/aws4_request
    let cred_parts = credential.split('/');
    let [access_key, _date, region, service, terminal] = match cred_parts
        .collect_array()
    {
        Some(list) => list,
        None => bail!(
            PermissionDenied,
            "The Credential field takes ACCESSKEY/DATE/REGION/SERVICE/aws4_request"
        ),
    };

    if terminal != TERMINAL {
        bail!(
            PermissionDenied,
            "The Credential field ends with aws4_request"
        );
    }

    // Parse credential parts
    let date_header = match headers
        .get_str("x-amz-date")
        .or_else(|| headers.get_str("date"))
    {
        Some(value) => value,
        None => bail!(PermissionDenied, "The request requires a date header"),
    };

    let datetime = match Timestamp::from_str(date_header) {
        Ok(ts) => ts,
        Err(_) => bail!(
            PermissionDenied,
            "The date header takes an ISO 8601 timestamp"
        ),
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
        None => bail!(
            PermissionDenied,
            "The request requires an access key the store holds"
        ),
    };

    // Compose Canonical Request
    let payload_sha256 = match headers.get_str("x-amz-content-sha256") {
        Some(value) => value,
        None => bail!(
            PermissionDenied,
            "The request requires an x-amz-content-sha256 header"
        ),
    };

    // Rebuild the signature
    let expected_signature = {
        let canonical_request = canonical_request(
            url,
            method,
            &signed_headers_kv,
            signed_headers,
            payload_sha256,
        );

        let string_to_sign =
            string_to_sign(&datetime, region, &canonical_request, service);
        let signer = Signer {
            access_key,
            datetime,
            region,
            secret_key: &secret_key,
            service,
        };
        signer.sign_string(&string_to_sign)
    };
    if expected_signature != signature {
        bail!(PermissionDenied, "Invalid signature");
    }

    // Complete
    Ok(Auth { access_key })
}
