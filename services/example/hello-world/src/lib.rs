//! A guest that answers `GET /` with one JSON record.
#![feature(type_alias_impl_trait)]
#![no_std]

use wasm_direct_core::{export, result::Result};
use wasm_direct_http::{HttpHandle, HttpResponse, LazyHttpHandle, offload};

/// The media type of [`BODY`].
const CONTENT_TYPE: &str = "application/json";

/// The record every request receives.
const BODY: &[u8] = br#"{"name":"Alice","age":42}"#;

#[offload(route = r"^/?$", method = "GET", arch = "CPU", protocol = "L7/http")]
pub async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
    let mut response = handle.ok().await?;
    response.append_header("Content-Type", CONTENT_TYPE);
    response.body(BODY).await
}
