//! Filters the lines of the standard input that match a pattern into the
//! standard output, natively or through the Wasm build of the pipeline.

use std::{ptr, str::FromStr};

use clap::Parser;
use wasm_direct_core::{
    dylib::{
        handle::{GuestWorkHandleExt, TypedGuestWork},
        wasmtime::WasmtimeEngineBuilder,
    },
    error::{Error, ErrorKind, bail},
    fd::{AsRawFd, RawFd},
    primitive::ShortPrimitive,
    print,
    result::Result,
};
use wasm_direct_scenario_log_filter_pipe::pipe;

/// Where the pipeline runs.
#[derive(Copy, Clone, Debug)]
enum Kind {
    /// In this process.
    Native,
    /// In the Wasm build of the pipeline.
    Wasm,
}

impl FromStr for Kind {
    type Err = Error;

    #[inline]
    fn from_str(s: &str) -> ::core::result::Result<Self, Self::Err> {
        match s {
            "native" => Ok(Self::Native),
            "wasm" => Ok(Self::Wasm),
            _ => bail!(InvalidInput, "invalid kind"),
        }
    }
}

/// Command-line arguments.
#[derive(Debug, Parser)]
struct Args {
    /// The bytes of one read chunk; zero takes the default.
    #[arg(long, default_value_t = 0)]
    chunk_size: u32,

    /// Where the pipeline runs.
    #[arg(long, default_value = "native")]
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
    // load
    let engine = WasmtimeEngineBuilder::default().build()?;
    let filename = "wasm_direct_scenario_log_filter_pipe.wasm";
    let module = engine.load(filename)?;
    let template = module.get("scenario".into(), "log-filter".into()).unwrap();
    let mut instance = template.instantiate().unwrap();

    // store
    let size =
        u32::try_from(pattern.len()).map_err(|_| ErrorKind::InvalidInput)?;
    let align =
        u32::try_from(align_of::<u8>()).map_err(|_| ErrorKind::InvalidInput)?;
    let (virt, phy) = instance.alloc_raw(size, align)?;
    // SAFETY: the guest allocation holds `size` bytes
    unsafe { ptr::copy(pattern.as_ptr(), phy.cast::<u8>(), pattern.len()) };

    // instantiate
    let mut instance: TypedGuestWork<(RawFd, RawFd, u32, u32, u32), (), _> =
        instance.typed().unwrap();

    // call
    instance(src, dst, chunk_size, virt, size).await.unwrap();
    Ok(())
}

/// Runs the pipeline the command line names over the standard streams.
fn main() -> Result<()> {
    // parse command-line arguments
    let Args {
        chunk_size,
        kind,
        pattern,
        rt,
    } = Args::parse();

    // start an event loop
    rt.try_block_on(async move {
        // create a pipe pair
        let src = print::STDIN.as_raw_fd();
        let dst = print::STDOUT.as_raw_fd();

        // execute a pipeline
        match kind {
            Kind::Native => {
                pipe(src, dst, chunk_size.to_usize(), &pattern).await
            }
            Kind::Wasm => pipe_wasm(src, dst, chunk_size, &pattern).await,
        }
    })
}
