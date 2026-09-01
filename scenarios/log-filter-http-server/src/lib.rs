#![feature(generic_const_exprs)]
#![feature(more_qualified_paths)]
#![feature(type_alias_impl_trait)]
#![allow(incomplete_features)]
#![no_std]

extern crate alloc;

use alloc::{boxed::Box, string::String};
use core::pin::Pin;

use byte_unit::Byte;
use serde::Deserialize;
use wasm_direct_core::{
    epipe::{AnonymousNodeInstance, EPipeBuf, StaticElement, builtins},
    export,
    futures::Stream,
    path::PathBuf,
    result::Result,
};
use wasm_direct_http::{HttpHandle, HttpResponse, LazyHttpHandle, offload};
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

    let mut pipeline: Pin<Box<dyn Stream<Item = Result<EPipeBuf>>>> = match path
    {
        // local file
        Some(path) => {
            // filesrc path={path}
            let src = AnonymousNodeInstance::call::<builtins::FileSrc>(
                <builtins::FileSrc as StaticElement>::Template {
                    path,
                    chunk_size: Byte::from_u64(0), // inherit
                    size: Byte::from_u64(0),       // inherit
                },
                [],
            );

            // create a pipeline
            Box::pin(build_pipeline(src, &pattern))
        }

        // transfer-encoding
        None => {
            // create a pipeline
            let src = AnonymousNodeInstance::with_chunks(handle.byte_chunks());
            Box::pin(build_pipeline(src, &pattern))
        }
    };

    // digest
    if sha256 {
        // sha256sum
        pipeline =
            Box::pin(AnonymousNodeInstance::call::<builtins::Sha256Sum>(
                <builtins::Sha256Sum as StaticElement>::Template {
                    expect: None,
                },
                [AnonymousNodeInstance::new(pipeline)],
            ));
    }

    // complete
    handle.ok().await?.send_stream(pipeline).await
}
