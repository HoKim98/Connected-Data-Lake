//! Filters the lines of the standard input that match a pattern into the
//! standard output, natively or through the Wasm build of the pipeline.
#![expect(
    incomplete_features,
    reason = "`generic_const_exprs` carries the compiler's unfinished mark; \
the element arrays of the epipe builtins use it"
)]
#![feature(generic_const_exprs)]

use std::ptr;

use clap::{Parser, ValueEnum};
use wasm_direct_core::{
    dylib::{
        handle::{GuestWorkHandleExt, TypedGuestWork},
        wasmtime::WasmtimeEngineBuilder,
    },
    error::ErrorKind,
    fd::{AsRawFd, RawFd},
    primitive::{Primitive, ShortPrimitive},
    print,
    result::Result,
};
use wasm_direct_scenario_log_filter_pipe::pipe;

/// Where the pipeline runs.
#[derive(Copy, Clone, Debug, ValueEnum)]
enum Kind {
    /// In this process.
    Native,
    /// In the Wasm build of the pipeline.
    Wasm,
}

/// Command-line arguments.
#[derive(Debug, Parser)]
struct Args {
    /// The bytes of one read chunk; zero takes the default.
    #[arg(long, default_value_t = 0)]
    chunk_size: u32,

    /// Where the pipeline runs.
    #[arg(long, value_enum, default_value_t = Kind::Native)]
    kind: Kind,

    /// The pattern the kept lines match.
    pattern: String,

    /// The runtime settings.
    #[command(flatten)]
    rt: ::wasm_direct_core::RuntimeBuilder,
}

/// Runs the pipeline from `src` to `dst` in the Wasm build of the pipeline.
async fn pipe_wasm(
    src: RawFd,
    dst: RawFd,
    chunk_size: u32,
    pattern: &str,
) -> Result<()> {
    // Load
    let engine = WasmtimeEngineBuilder::default().build()?;
    let filename = "wasm_direct_scenario_log_filter_pipe.wasm";
    let module = engine.load(filename)?;
    let template = module.get("scenario".into(), "log-filter".into()).unwrap();
    let mut instance = template.instantiate().unwrap();

    // Store
    let size = pattern.len().try_to_u32().ok_or(ErrorKind::InvalidInput)?;
    let align = align_of::<u8>()
        .try_to_u32()
        .ok_or(ErrorKind::InvalidInput)?;
    let (virt, phy) = instance.alloc_raw(size, align)?;
    // SAFETY: the guest allocation holds `size` bytes apart from `pattern`.
    unsafe {
        ptr::copy_nonoverlapping(
            pattern.as_ptr(),
            phy.cast::<u8>(),
            pattern.len(),
        );
    }

    // Instantiate
    let mut instance: TypedGuestWork<(RawFd, RawFd, u32, u32, u32), (), _> =
        instance.typed().unwrap();

    // Call
    instance(src, dst, chunk_size, virt, size).await.unwrap();
    Ok(())
}

/// Runs the pipeline the command line names over the standard streams.
fn main() -> Result<()> {
    // Parse command-line arguments
    let Args {
        chunk_size,
        kind,
        pattern,
        rt,
    } = Args::parse();

    // Start an event loop
    rt.try_block_on(async move {
        // Take the standard streams
        let src = print::STDIN.as_raw_fd();
        let dst = print::STDOUT.as_raw_fd();

        // Execute a pipeline
        match kind {
            Kind::Native => {
                pipe(src, dst, chunk_size.to_usize(), &pattern).await
            }
            Kind::Wasm => pipe_wasm(src, dst, chunk_size, &pattern).await,
        }
    })
}
