//! Model discovery for the development inference gateway.
#![feature(type_alias_impl_trait)]
#![no_std]

mod consts;

use wasm_direct_core::{export, result::Result};
use wasm_direct_http::{HttpHandle, HttpResponse, LazyHttpHandle, offload};

/// Answers the model catalog [`consts::MODELS`].
#[offload(route = r"^/v1/models/?$", method = "GET", protocol = "L7/http")]
pub async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
    let mut response = handle.ok().await?;
    response.append_header("Content-Type", consts::CONTENT_TYPE);
    response.body(consts::MODELS).await
}
