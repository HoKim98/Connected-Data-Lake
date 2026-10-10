//! The log filtering pipeline: `grep` and `interpolate` between a source
//! and a sink.
#![expect(
    incomplete_features,
    reason = "`generic_const_exprs` carries the compiler's unfinished mark; \
the element arrays of the epipe builtins use it"
)]
#![feature(generic_const_exprs)]
#![feature(more_qualified_paths)]
#![feature(str_from_raw_parts)]
#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

mod consts;

use alloc::{format, string::String};
use core::str;

use byte_unit::Byte;
use wasm_direct_core::{
    epipe::{AnonymousNodeInstance, EPipeBuf, StaticElement, builtins},
    fd::RawFd,
    futures::{Stream, TryStreamExt},
    page::PAGE_SIZE,
    primitive::U64Primitive,
    result::Result,
};

use crate::consts::SEPARATOR;

/// Creates a log filtering pipeline.
pub fn build_pipeline<'a>(
    src: impl Stream<Item = Result<EPipeBuf>> + 'static,
    pattern: &str,
) -> impl Stream<Item = Result<EPipeBuf>> + 'a {
    // grep pattern={pattern}
    let src = AnonymousNodeInstance::call::<builtins::Grep>(
        <builtins::Grep as StaticElement>::Template {
            pattern: pattern.into(),
        },
        [AnonymousNodeInstance::new(src)],
    );

    // interpolate sep={SEPARATOR}
    let src = AnonymousNodeInstance::call::<builtins::Interpolate>(
        <builtins::Interpolate as StaticElement>::Template {
            sep: SEPARATOR.into(),
            tail: Some(true),
        },
        [src],
    );

    // complete
    src
}

/// The arguments of the `grep` element of the log filtering pipeline over
/// `pattern`.
pub fn grep_args(pattern: &str) -> String {
    format!("pattern='{pattern}'")
}

/// The epipe command stages of the log filtering pipeline over `pattern`:
/// the `grep` and `interpolate` elements [`build_pipeline`] chains.
pub fn stages(pattern: &str) -> [String; 2] {
    [
        format!("grep {}", grep_args(pattern)),
        format!("interpolate sep='{SEPARATOR}'"),
    ]
}

/// Executes a log filtering pipeline.
pub async fn pipe(
    src: RawFd,
    dst: RawFd,
    chunk_size: usize,
    pattern: &str,
) -> Result<()> {
    // fdsrc fd={src} chunk-size={chunk_size}
    let src = AnonymousNodeInstance::call::<builtins::FdSrc>(
        <builtins::FdSrc as StaticElement>::Template {
            fd: src,
            chunk_size: Byte::from_u64(chunk_size.to_u64()),
            nonblock: None,
        },
        [],
    );

    // create a pipeline
    let src = build_pipeline(src, pattern);

    // fdsink fd={dst}
    let src = AnonymousNodeInstance::call::<builtins::FdSink>(
        <builtins::FdSink as StaticElement>::Template { fd: dst },
        [AnonymousNodeInstance::new(src)],
    );

    // wait
    src.map_ok(|_| ()).try_collect().await
}

/// Executes a log filtering pipeline whose pattern the guest passes as a
/// pointer and a length.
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

/// Filters `Cargo.toml` for `wasm-direct` into `/dev/null`.
#[::wasm_direct_core::export(namespace = "scenario", name = "log-filter-bench")]
async fn pipe_bench() -> Result<()> {
    // filesrc path={path}
    let src = AnonymousNodeInstance::call::<builtins::FileSrc>(
        <builtins::FileSrc as StaticElement>::Template {
            path: "Cargo.toml".try_into()?,
            chunk_size: Byte::from_u64(PAGE_SIZE.to_u64()),
            size: Byte::from_u64(0), // the whole file
        },
        [],
    );

    // create a pipeline
    let src = build_pipeline(src, "wasm-direct");

    // filesink path={path}
    let src = AnonymousNodeInstance::call::<builtins::FileSink>(
        <builtins::FileSink as StaticElement>::Template {
            create: false,
            path: "/dev/null".try_into()?,
            mkdir: false,
        },
        [AnonymousNodeInstance::new(src)],
    );

    // wait
    src.map_ok(|_| ()).try_collect().await
}
