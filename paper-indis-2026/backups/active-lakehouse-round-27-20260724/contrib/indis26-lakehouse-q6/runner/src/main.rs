use std::{mem::align_of, ptr};

use clap::Parser;
use wasm_direct_core::{
    dylib::{
        handle::{GuestWorkHandleExt, TypedGuestWork},
        wasmtime::WasmtimeEngineBuilder,
    },
    error::Error,
    result::Result,
};

#[derive(Debug, Parser)]
struct Args {
    #[arg(long)]
    module: String,

    #[arg(long)]
    path: String,

    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=8))]
    depth: u32,

    #[command(flatten)]
    runtime: wasm_direct_core::RuntimeBuilder,
}

async fn run(module: &str, path: &str, depth: u32) -> Result<i64> {
    let engine = WasmtimeEngineBuilder::default().build()?;
    let module = engine.load::<u32>(module)?;
    let template = module.get("lakehouse".into(), "q-6".into())?;
    let mut instance = template.instantiate()?;

    let size = u32::try_from(path.len())
        .map_err(|_| Error::InvalidInput(format_args!("path is too long")))?;
    let (virtual_address, physical_address) =
        instance.alloc_raw(size, align_of::<u8>() as u32)?;
    unsafe {
        ptr::copy_nonoverlapping(
            path.as_ptr(),
            physical_address.cast::<u8>(),
            path.len(),
        )
    };

    let mut instance: TypedGuestWork<(u32, u32, u32), i64, _> =
        instance.typed()?;
    instance(virtual_address, size, depth).await
}

fn main() -> Result<()> {
    let Args {
        module,
        path,
        depth,
        runtime,
    } = Args::parse();
    let result = runtime
        .try_block_on(async move { run(&module, &path, depth).await })?;
    println!("{result}");
    Ok(())
}
