#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

use alloc::{boxed::Box, string::String};
use core::pin::Pin;

use serde::Deserialize;
use wasm_direct_core::{export, path::PathBuf, result::Result};
use wasm_direct_http::{HttpHandle, HttpResponse, LazyHttpHandle, offload};
use wasm_direct_pipe::{
    NodeInstance,
    prelude::{Bytes, Node, Stream},
};
use wasm_direct_scenario_log_filter_pipe::build_pipeline;

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Query {
    #[serde(default)]
    path: Option<PathBuf>,

    pattern: String,

    #[serde(default)]
    sha256: bool,
}

#[cfg_attr(
    target_family = "wasm",
    offload(
        route = r"^/scenario/log-filter/wasm?$",
        method = "POST",
        arch = "CPU",
        protocol = "L7/http"
    )
)]
#[cfg_attr(
    not(target_family = "wasm"),
    offload(
        route = r"^/scenario/log-filter/native?$",
        method = "POST",
        arch = "CPU",
        protocol = "L7/http"
    )
)]
pub async fn handle(mut handle: HttpHandle) -> Result<HttpResponse> {
    // parse the user query
    let Query {
        path,
        pattern,
        sha256,
    } = handle.query()?;

    let mut pipeline: Pin<Box<dyn Stream<Item = Result<Bytes>>>> = match path {
        // local file
        Some(path) => {
            // filesrc path={path}
            let node = ::wasm_direct_pipe_filesrc::FileSrc {
                path,
                chunk_size: 0, // inherit
            };
            let src = node.call([]);

            // create a pipeline
            Box::pin(build_pipeline(src, &pattern))
        }

        // transfer-encoding
        None => {
            // create a pipeline
            let src = handle.byte_chunks();
            Box::pin(build_pipeline(src, &pattern))
        }
    };

    // digest
    if sha256 {
        // sha256sum
        let node = ::wasm_direct_pipe_sha256sum::Sha256Sum {};
        pipeline = Box::pin(node.call([NodeInstance::anonymous(pipeline)]));
    }

    // complete
    handle.ok().await?.send_stream(pipeline).await
}
