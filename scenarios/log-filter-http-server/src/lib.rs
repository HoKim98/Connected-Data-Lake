#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

use alloc::{boxed::Box, string::String, vec::Vec};

use bytes::Bytes;
use serde::Deserialize;
use wasm_direct_core::{
    export, fs,
    futures::{Stream, stream},
    path::PathBuf,
    result::Result,
};
use wasm_direct_http::{HttpHandle, HttpResponse, LazyHttpHandle, offload};
use wasm_direct_scenario_log_filter_pipe::build_pipeline;

const CHUNK_SIZE: u64 = 1 << 20;

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Query {
    #[serde(default)]
    path: Option<PathBuf>,

    pattern: String,
}

/// Streams a file as byte chunks.
fn file_chunks(file: fs::File) -> impl Stream<Item = Result<Bytes>> {
    let size = file.metadata.size;
    stream::unfold((file, 0), move |(file, offset)| async move {
        if offset >= size {
            let _ = file.close().await;
            return None;
        }
        let count = CHUNK_SIZE.min(size - offset);
        let mut buf = Vec::<u8>::with_capacity(count as usize);
        match file.read_buf(&mut buf, offset as i64, count).await {
            Ok(0) => {
                let _ = file.close().await;
                None
            }
            Ok(read) => Some((Ok(Bytes::from(buf)), (file, offset + read))),
            Err(error) => Some((Err(error), (file, size))),
        }
    })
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
    let Query { path, pattern } = handle.query()?;

    let src: core::pin::Pin<Box<dyn Stream<Item = Result<Bytes>>>> = match path
    {
        // local file
        Some(path) => {
            let options = fs::FileOptions::default().read_only();
            let file = fs::File::open(&path, options).await?;
            Box::pin(file_chunks(file))
        }

        // transfer-encoding
        None => Box::pin(handle.byte_chunks()),
    };

    // create a pipeline
    let pipeline = build_pipeline(src, &pattern);

    // complete
    let mut response = handle.ok().await?;
    response.append_header("content-type", "application/octet-stream");
    response.send_stream(pipeline).await
}
