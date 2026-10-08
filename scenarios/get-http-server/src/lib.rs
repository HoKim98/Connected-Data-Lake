//! Serves a local file over HTTP.
#![feature(type_alias_impl_trait)]
#![no_std]

use serde::Deserialize;
use wasm_direct_core::{export, fs, path::PathBuf, result::Result};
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
    let options = fs::FileOptions::default().read_only();
    let file = fs::File::open(&path, options).await?;

    // append metadata
    let mut response = handle.ok().await?;
    response.append_header("content-type", "application/octet-stream");
    response.set_content_length(file.metadata.size);

    // send
    response.copy_from_file(file).await
}
