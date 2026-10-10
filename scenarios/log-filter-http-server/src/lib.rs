//! Filters a local file or a request body through the log filtering
//! pipeline over HTTP.
#![expect(
    incomplete_features,
    reason = "`generic_const_exprs` carries the compiler's unfinished mark; \
the element arrays of the epipe builtins use it"
)]
#![feature(generic_const_exprs)]
#![feature(more_qualified_paths)]
#![feature(type_alias_impl_trait)]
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
    page::PAGE_SIZE,
    path::PathBuf,
    primitive::U64Primitive,
    result::Result,
};
use wasm_direct_http::{HttpHandle, HttpResponse, LazyHttpHandle, offload};
use wasm_direct_scenario_log_filter_pipe::build_pipeline;

/// The query of a filter request.
#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Query {
    /// The file to filter; the request body when absent.
    #[serde(default)]
    path: Option<PathBuf>,

    /// The pattern the kept lines match.
    pattern: String,

    /// Whether the response carries the SHA-256 sum of the result alone.
    #[serde(default)]
    sha256: bool,
}

/// Streams the filtered lines, or their SHA-256 sum, into the response.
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
                    chunk_size: Byte::from_u64(PAGE_SIZE.to_u64()),
                    size: Byte::from_u64(0), // the whole file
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

    // checksum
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
