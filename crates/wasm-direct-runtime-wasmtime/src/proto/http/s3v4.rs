use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Utc};
use itertools::Itertools;
use ring::hmac;
use wasm_direct_bindgen_abi_wasmtime::bindings::{
    core::error::{ErrorKind, IoErrorKind},
    proto::{http::Request, http_auth::*},
};
use wasm_direct_fs_sdk::Filesystem;
use wasmtime::{Result, component::Resource};

use crate::{
    state::{State, StateMap},
    types::Map,
};

fn error_permission_denied(message: &str) -> Error {
    Error {
        kind: ErrorKind::Io(IoErrorKind::PermissionDenied),
        message: Some(message.into()),
    }
}

#[inline]
fn to_kms_path(access_key: &str) -> String {
    format!("/kms/{access_key}")
}

#[derive(Debug)]
struct Credential {
    access_key: String,
    // datetime: DateTime<Utc>,
    // region: String,
    // service: String,
    // terminal: String,
}

#[derive(Debug)]
struct Auth {
    credential: Credential,
    // payload_hash: String,
    // signature: String,
    // signed_headers: BTreeMap<String, String>,
}

#[derive(Debug, Default)]
pub(super) struct Store {
    data: Map<S3v4, Auth>,
}

impl Store {
    #[inline]
    pub(super) fn clear(&mut self) {
        self.data.clear()
    }
}

impl<S> State<S>
where
    S: StateMap,
{
    pub(super) async fn http_s3v4(
        &mut self,
        request: &Resource<Request>,
    ) -> Result<Resource<S3v4>, Error> {
        const AUTHORIZATION_PREFIX: &str = "AWS4-HMAC-SHA256 ";
        const HEADER_AUTHORIZATION: &str = "authorization"; // NOTE: should be lowercase

        // Parse authorization header
        let request = self.proto.http.request.get(request);
        let headers = &request.metadata.headers;
        let auth_header = headers
            .get(HEADER_AUTHORIZATION)
            .ok_or_else(|| error_permission_denied("Missing authorization header"))?;

        // Validate authorization header
        if !auth_header.starts_with(AUTHORIZATION_PREFIX) {
            return Err(error_permission_denied("Unsupported authorization method"));
        }

        // Decompose authorization header
        let parts: HashMap<_, _> = auth_header[AUTHORIZATION_PREFIX.len()..]
            .split(',')
            .filter_map(|kv| {
                let (key, value) = kv.split_once('=')?;

                Some((key.trim(), value.trim()))
            })
            .collect();

        let credential = *parts
            .get("Credential")
            .ok_or_else(|| error_permission_denied("Missing Credential field"))?;
        let signature = *parts
            .get("Signature")
            .ok_or_else(|| error_permission_denied("Missing Signature field"))?;
        let signed_headers = *parts
            .get("SignedHeaders")
            .ok_or_else(|| error_permission_denied("Missing SignedHeaders field"))?;

        // Decompose credential: ACCESSKEY/DATE/REGION/SERVICE/aws4_request
        let cred_parts: Vec<&str> = credential.split('/').collect();
        if cred_parts.len() != 5 {
            return Err(error_permission_denied("Invalid credential format"));
        }

        let access_key = cred_parts[0].to_string();
        let _date = cred_parts[1];
        let region = cred_parts[2];
        let service = cred_parts[3];
        let terminal = cred_parts[4];

        if terminal != "aws4_request" {
            return Err(error_permission_denied("Missing credential terminal"));
        }

        // Parse credential parts
        let date_header = headers
            .get("x-amz-date")
            .or_else(|| headers.get("date"))
            .ok_or_else(|| error_permission_denied("Missing date header"))?;

        let datetime = DateTime::parse_from_rfc3339(date_header)
            .or_else(|_| DateTime::parse_from_str(date_header, "%Y%m%dT%H%M%S%#z"))
            .map_err(|_| error_permission_denied("Invalid date format"))?
            .with_timezone(&Utc);

        let signed_headers = signed_headers
            .split(';')
            .filter_map(|key| {
                let value = headers.get(key)?;
                Some((key.to_lowercase(), value.trim().to_string()))
            })
            .collect::<BTreeMap<_, _>>();

        // Fetch secret key
        let error_invalid_secret_key = || error_permission_denied("Invalid secret key");
        let secret_key = {
            let key = to_kms_path(&access_key);
            match self.core.filesystem.current().get(key).await {
                Ok(mut file) => match file.peek_to_end().await {
                    Ok(buf) => match String::from_utf8(buf.to_vec()) {
                        Ok(value) => value,
                        Err(error) => {
                            #[cfg(feature = "tracing")]
                            ::tracing::error!("Failed to parse secret key: {error}");
                            let _ = error;
                            return Err(error_invalid_secret_key());
                        }
                    },
                    Err(_) => return Err(error_invalid_secret_key()),
                },
                Err(error) => {
                    #[cfg(feature = "tracing")]
                    ::tracing::error!("Failed to get secret key: {error}");
                    let _ = error;
                    return Err(error_invalid_secret_key());
                }
            }
        };

        // Compose Canonical Request
        let payload_hash = headers
            .get("x-amz-content-sha256")
            .ok_or_else(|| error_permission_denied("Missing hash"))?;

        // Validate signature
        let expected_signature = {
            let url = &request.metadata.url;
            let canonical_request = format!(
                "{method}\n{uri}\n{query_string}\n{headers}\n\n{signed_headers}\n{payload_hash}",
                method = &request.metadata.method,
                uri = url.path(),
                query_string = ::aws_sign_v4::canonical_query_string(url),
                headers = signed_headers
                    .iter()
                    .map(|(key, value)| { format!("{key}:{value}") })
                    .join("\n"),
                signed_headers = signed_headers.keys().join(";"),
            );

            let string_to_sign =
                ::aws_sign_v4::string_to_sign(&datetime, region, &canonical_request, service);
            let signing_key = ::aws_sign_v4::signing_key(&datetime, &secret_key, region, service)
                .map_err(|_| error_permission_denied("Invalid signing key"))?;
            let key = hmac::Key::new(hmac::HMAC_SHA256, &signing_key);
            let tag = hmac::sign(&key, string_to_sign.as_bytes());
            ::hex::encode(tag.as_ref())
        };
        if expected_signature != signature {
            return Err(error_permission_denied("Invalid signature"));
        }

        let value = Auth {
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
        };
        let auth = &mut self.proto.http.auth.s3v4;
        Ok(auth.data.insert(value))
    }
}

impl<S> Host for State<S> where S: StateMap {}

impl<S> HostS3v4 for State<S>
where
    S: StateMap,
{
    fn access_key(&mut self, self_: Resource<S3v4>) -> String {
        let map = &self.proto.http.auth.s3v4.data;
        let auth = map.get(&self_);
        auth.credential.access_key.clone()
    }

    fn drop(&mut self, rep: Resource<S3v4>) -> Result<()> {
        let map = &mut self.proto.http.auth.s3v4.data;
        map.remove_drop(rep)
    }
}
