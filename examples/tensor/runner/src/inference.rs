//! Run the chat guest's inference engine with core-backed files and timing.
#![no_main]
#![no_std]
extern crate alloc;

use alloc::{string::String, vec::Vec};
use core::{
    ffi::{CStr, c_char},
    fmt::Write,
};
use tensor_guest::{consts::MESSAGES, engine};
use wasm_direct_core::{
    builtins::clock, error::ErrorKind, fs, math::consts::*, path::PathBuf,
    result::Result,
};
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

/// # Safety
/// The platform supplies `argc` valid NUL-terminated argument pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn main(argc: i32, argv: *const *const c_char) -> i32 {
    wasm_direct_core::entrypoint(|| {
        let Some(count) =
            usize::try_from(argc).ok().filter(|count| *count >= ONE)
        else {
            return ONE as i32;
        };
        // SAFETY: the startup contract supplies the live argument array.
        let arguments = unsafe { core::slice::from_raw_parts(argv, count) };
        let arguments: core::result::Result<Vec<_>, _> = arguments
            .iter()
            .skip(ONE)
            .map(|&argument| {
                // SAFETY: each argument is a live NUL-terminated string.
                unsafe { CStr::from_ptr(argument) }.to_str()
            })
            .collect();
        let Ok(arguments) = arguments else {
            return ONE as i32;
        };
        match wasm_direct_core::try_block_on(run(&arguments)) {
            Ok(()) => ZERO as i32,
            Err(_) => ONE as i32,
        }
    })
}

#[global_allocator]
static ALLOCATOR: wasm_direct_core::alloc::LinuxAllocator =
    wasm_direct_core::alloc::LinuxAllocator::new();

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    wasm_direct_core::intrinsics::abort()
}
