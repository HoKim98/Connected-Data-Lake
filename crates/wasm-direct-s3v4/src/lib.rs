#![no_std]

extern crate alloc;

use alloc::{format, string::String};
use core::str::FromStr;
use itertools::Itertools;
use ring::hmac;
use wasm_direct_http::{HeaderMap, HttpMethod};

use jiff::Timestamp;
use url::Url;
use wasm_direct_core::{error::bail, result::Result};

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

pub async fn login<'a, F, Fut, M>(
    url: &Url,
    method: &HttpMethod,
    headers: M,
    get_secret_key: F,
) -> Result<Auth<'a>>
where
    F: FnOnce(&'a str) -> Fut,
    Fut: Future<Output = Option<String>>,
    M: HeaderMap<'a> + ?Sized,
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
        let canonical_request = format!(
            "{method}\n{uri}\n{query_string}\n{headers}\n\n{signed_headers}\n{payload_hash}",
            uri = url.path(),
            query_string = ::aws_sign_v4::canonical_query_string(url),
            headers = signed_headers_kv,
        );

        let string_to_sign = ::aws_sign_v4::string_to_sign(
            &datetime,
            region,
            &canonical_request,
            service,
        );
        let signing_key = match ::aws_sign_v4::signing_key(
            &datetime,
            &secret_key,
            region,
            service,
        ) {
            Ok(key) => key,
            Err(_) => bail!(PermissionDenied, "Invalid signing key"),
        };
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
