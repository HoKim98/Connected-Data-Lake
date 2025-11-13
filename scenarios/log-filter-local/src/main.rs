use std::{ptr, str::FromStr};

use clap::Parser;
use wasm_direct_core::{
    dylib::{
        handle::{GuestWorkHandleExt, TypedGuestWork},
        wasmtime::WasmtimeEngineBuilder,
    },
    error::{Error, bail},
    fd::{AsRawFd, RawFd},
    print,
    result::Result,
};
use wasm_direct_scenario_log_filter_pipe::pipe;

#[derive(Copy, Clone, Debug)]
enum Kind {
    Native,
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

#[derive(Debug, Parser)]
struct Args {
    #[arg(long, default_value_t = 0)]
    chunk_size: u32,

    #[arg(long, default_value = "native")]
    kind: Kind,

    pattern: String,

    #[command(flatten)]
    rt: ::wasm_direct_core::RuntimeBuilder,
}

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

    // Store
    let size = pattern.len() as u32;
    let align = align_of::<u8>() as u32;
    let (virt, phy) = instance.alloc_raw(size, align)?;
    // SAFETY: Valid memory layout
    unsafe { ptr::copy(pattern.as_ptr(), phy.cast::<u8>(), pattern.len()) };

    // Instantiate
    let mut instance: TypedGuestWork<(RawFd, RawFd, u32, u32, u32), (), _> =
        instance.typed().unwrap();

    // Call
    instance(src, dst, chunk_size, virt, size).await.unwrap();
    Ok(())
}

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
            Kind::Native => pipe(src, dst, chunk_size as usize, &pattern).await,
            Kind::Wasm => pipe_wasm(src, dst, chunk_size, &pattern).await,
        }
    })
}
