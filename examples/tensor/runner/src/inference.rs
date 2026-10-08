//! Run the chat guest's inference engine with core-backed files and timing.
extern crate alloc;

use alloc::{string::String, vec::Vec};
use core::fmt::Write;
use wasm_direct_core::{
    builtins::clock, error::ErrorKind, fs, math::consts::*, path::PathBuf,
    result::Result,
};
use wasm_direct_example_tensor_guest::{consts::MESSAGES, engine};
use wasm_direct_service_ai_inference_protocol::{
    request::Chat, response::text,
};

async fn run(arguments: &[&str]) -> Result<()> {
    let [directory, request, output] = arguments else {
        return Err(ErrorKind::InvalidInput.into());
    };
    let directory = PathBuf::try_from(*directory)?;
    let bytes = fs::read(&PathBuf::try_from(*request)?).await?;
    let request = core::str::from_utf8(&bytes)
        .ok()
        .and_then(Chat::<MESSAGES>::parse)
        .ok_or(ErrorKind::InvalidData)?;
    let start = clock::wall_clock_now().await?;
    let result = engine::infer(&request, &directory).await?;
    let elapsed = clock::wall_clock_now()
        .await?
        .as_nanosecond()
        .checked_sub(start.as_nanosecond())
        .filter(|value| *value >= ZERO as i128)
        .ok_or(ErrorKind::InvalidData)?;
    let mut report = String::new();
    write!(&mut report, "{{\"elapsed_nanoseconds\":{elapsed},\"prompt_tokens\":{},\"completion_tokens\":{},\"finish_reason\":",
        result.prompt_tokens, result.completion_tokens).map_err(|_| ErrorKind::OutOfMemory)?;
    text(&mut report, result.finish.name())
        .map_err(|_| ErrorKind::OutOfMemory)?;
    report.push_str(",\"content\":");
    text(&mut report, &result.content).map_err(|_| ErrorKind::OutOfMemory)?;
    report.push('}');
    let file = fs::File::create(&PathBuf::try_from(*output)?, false).await?;
    let written = file.write_all(report.as_bytes()).await;
    file.close().await?;
    written.map(|_| ())
}

fn main() -> Result<()> {
    use clap::Parser;
    let args = wasm_direct_example_base::Arguments::parse();
    let arguments: Vec<_> = args.arguments.iter().map(String::as_str).collect();
    wasm_direct_core::try_block_on(run(&arguments))
}

#[global_allocator]
static ALLOCATOR: wasm_direct_core::alloc::LinuxAllocator =
    wasm_direct_core::alloc::LinuxAllocator::new();
