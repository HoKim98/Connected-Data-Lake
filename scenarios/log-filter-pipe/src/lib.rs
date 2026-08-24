#![feature(str_from_raw_parts)]
#![feature(type_alias_impl_trait)]
#![no_std]

use core::str;

use byte_unit::Byte;
use bytes::Bytes;
use wasm_direct_core::{
    epipe::{AnonymousNodeInstance, Node, builtins},
    fd::RawFd,
    futures::{Stream, TryStreamExt},
    primitive::U64Primitive,
    result::Result,
};

/// Creates a log filtering pipeline.
pub fn build_pipeline<'a>(
    src: impl Stream<Item = Result<Bytes>> + 'static,
    pattern: &str,
) -> impl Stream<Item = Result<Bytes>> + 'a {
    // grep pattern={pattern}
    let node = builtins::Grep {
        pattern: pattern.into(),
    };
    let src = node.call([AnonymousNodeInstance::new(src)]);

    // interpolate
    let node = builtins::Interpolate {
        sep: "\n".into(),
        tail: Some(true),
    };
    let src = node.call([AnonymousNodeInstance::new(src)]);

    // complete
    src
}

/// Executes a log filtering pipeline.
pub async fn pipe(
    src: RawFd,
    dst: RawFd,
    chunk_size: usize,
    pattern: &str,
) -> Result<()> {
    // fdsrc fd={src} chunk-size={chunk_size}
    let node = builtins::FdSrc {
        fd: src,
        chunk_size: Byte::from_u64(chunk_size.to_u64()),
        nonblock: None,
    };
    let src = node.call([]);

    // create a pipeline
    let src = build_pipeline(src, pattern);

    // fdsink fd={dst}
    let node = builtins::FdSink { fd: dst };
    let src = node.call([AnonymousNodeInstance::new(src)]);

    // wait
    src.map_ok(|_| ()).try_collect().await
}

#[::wasm_direct_core::export(namespace = "scenario", name = "log-filter")]
async fn pipe_export(
    src: RawFd,
    dst: RawFd,
    chunk_size: usize,
    pattern_ptr: *const u8,
    pattern_len: usize,
) -> Result<()> {
    // SAFETY: The inputs must be valid!
    let pattern = unsafe { str::from_raw_parts(pattern_ptr, pattern_len) };
    pipe(src, dst, chunk_size, pattern).await
}

#[::wasm_direct_core::export(namespace = "scenario", name = "log-filter-bench")]
async fn pipe_bench() -> Result<()> {
    // filesrc path={path}
    let node = builtins::FileSrc {
        path: "Cargo.toml".try_into()?,
        chunk_size: Byte::from_u64(0), // inherit
        size: Byte::from_u64(0),       // inherit
    };
    let src = node.call([]);

    // grep pattern={pattern}
    let node = builtins::Grep {
        pattern: "wasm-direct".into(),
    };
    let src = node.call([AnonymousNodeInstance::new(src)]);

    // interpolate
    let node = builtins::Interpolate {
        sep: "\n".into(),
        tail: Some(true),
    };
    let src = node.call([AnonymousNodeInstance::new(src)]);

    // filesink path={path}
    let node = builtins::FileSink {
        create: false,
        path: "/dev/null".try_into()?,
        mkdir: false,
    };
    let src = node.call([AnonymousNodeInstance::new(src)]);

    // wait
    src.map_ok(|_| ()).try_collect().await
}
