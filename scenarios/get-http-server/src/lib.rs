//! Serves a local file over HTTP.
#![feature(type_alias_impl_trait)]
#![no_std]

use cdl::Object;
use serde::Deserialize;
use wasm_direct_core::{export, path::PathBuf, result::Result};
use wasm_direct_http::{HttpHandle, HttpResponse, LazyHttpHandle, offload};

/// The query of a file request.
#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Query {
    /// The file to serve.
    path: PathBuf,
}

/// Streams the file the query names into the response.
#[cfg_attr(
    target_family = "wasm",
    offload(
        route = r"^/scenario/get/wasm?$",
        method = "GET",
        arch = "CPU",
        protocol = "L7/http"
    )
)]
#[cfg_attr(
    not(target_family = "wasm"),
    offload(
        route = r"^/scenario/get/native?$",
        method = "GET",
        arch = "CPU",
        protocol = "L7/http"
    )
)]
pub async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
    // parse the user query
    let Query { path } = handle.query()?;

    // open
    let object = Object::open(&path).await?;

    // send
    let response = handle.ok().await?;
    object.stream_to(response).await
}
