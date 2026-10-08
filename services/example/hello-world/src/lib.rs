//! A guest that answers `GET /` with one JSON record.
#![feature(type_alias_impl_trait)]
#![no_std]

mod consts;

use wasm_direct_core::{export, result::Result};
use wasm_direct_http::{HttpHandle, HttpResponse, LazyHttpHandle, offload};

use crate::consts::{BODY, CONTENT_TYPE};

/// Answers every request with [`BODY`].
#[offload(route = r"^/?$", method = "GET", arch = "CPU", protocol = "L7/http")]
pub async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
    let mut response = handle.ok().await?;
    response.append_header("Content-Type", CONTENT_TYPE);
    response.body(BODY).await
}
