//! Two sleep eDMAs of different length, on whichever engine loaded this guest.

#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

mod kernels;

use alloc::boxed::Box;
use core::{hint::black_box, time::Duration};

use wasm_direct_core::{builtins, epipe::EPipeCommand, export, result::Result};

/// The copy the ePipe stage evaluates, named by the invocation that staged it.
///
/// `build.rs` sets `epipe_fs_pair` only when the invocation exported both
/// paths, so the constant exists exactly when it can name real files.
#[cfg(epipe_fs_pair)]
const COMMAND: &str = concat!(
    "filesrc path=",
    env!("EPIPE_FS_SRC"),
    " chunk-size=256KiB ! filesink path=",
    env!("EPIPE_FS_SINK")
);

#[export(namespace = "yield", name = "noop")]
pub async fn noop() -> Result<()> {
    Ok(())
}

#[export(namespace = "yield", name = "yield-now-by-guest")]
pub async fn yield_now_by_guest() -> Result<()> {
    //  ::wasm_direct_core::builtins::time::sleep(::core::time::Duration::from_nanos(1)).await
    ::wasm_direct_core::future::yield_now().await;
    Ok(())
}

#[export(namespace = "yield", name = "yield-now-by-host")]
pub async fn yield_now_by_host() -> Result<()> {
    builtins::time::sleep(Duration::from_nanos(1)).await
}

#[export(namespace = "yield", name = "copy-8")]
pub async fn copy_8() -> Result<()> {
    const SRC: &[u8] = &[42; 8];
    let mut dst = [0; 8];
    {
        let src = black_box(SRC);
        let dst = black_box(&mut dst);
        black_box(dst.copy_from_slice(src))
    }
    let _ = dst;
    Ok(())
}

#[export(namespace = "yield", name = "copy-8-1000x")]
pub async fn copy_8_1000x() -> Result<()> {
    const SRC: &[u8] = &[42; 8];
    let mut dst = [0; 8];
    for _ in 0..1000 {
        let src = black_box(SRC);
        let dst = black_box(&mut dst);
        black_box(dst.copy_from_slice(src))
    }
    let _ = dst;
    Ok(())
}

#[export(namespace = "yield", name = "copy-64")]
pub async fn copy_64() -> Result<()> {
    const SRC: &[u8] = &[42; 64];
    let mut dst = [0; 64];
    {
        let src = black_box(SRC);
        let dst = black_box(&mut dst);
        black_box(dst.copy_from_slice(src))
    }
    let _ = dst;
    Ok(())
}

#[export(namespace = "yield", name = "copy-64-1000x")]
pub async fn copy_64_1000x() -> Result<()> {
    const SRC: &[u8] = &[42; 64];
    let mut dst = [0; 64];
    for _ in 0..1000 {
        let src = black_box(SRC);
        let dst = black_box(&mut dst);
        black_box(dst.copy_from_slice(src))
    }
    let _ = dst;
    Ok(())
}

#[export(namespace = "yield", name = "copy-4kib")]
pub async fn copy_4kib() -> Result<()> {
    const SRC: &[u8] = &[42; 4096];
    let mut dst = [0; 4096];
    {
        let src = black_box(SRC);
        let dst = black_box(&mut dst);
        black_box(dst.copy_from_slice(src))
    }
    let _ = dst;
    Ok(())
}

#[export(namespace = "yield", name = "copy-4kib-1000x")]
pub async fn copy_4kib_1000x() -> Result<()> {
    const SRC: &[u8] = &[42; 4096];
    let mut dst = [0; 4096];
    for _ in 0..1000 {
        let src = black_box(SRC);
        let dst = black_box(&mut dst);
        black_box(dst.copy_from_slice(src))
    }
    let _ = dst;
    Ok(())
}

#[export(namespace = "yield", name = "malloc-0-uninit")]
pub async fn malloc_0_uninit() -> Result<()> {
    let mut slots = [const { None }; 1];
    for index in 0..slots.len() {
        let ptr = black_box(Box::<[u8; 0]>::new_uninit());
        slots[index] = Some(ptr)
    }
    Ok(())
}

#[export(namespace = "yield", name = "malloc-0-uninit-1000x")]
pub async fn malloc_0_uninit_1000x() -> Result<()> {
    let mut slots = [const { None }; 1000];
    for index in 0..slots.len() {
        let ptr = black_box(Box::<[u8; 0]>::new_uninit());
        slots[index] = Some(ptr)
    }
    Ok(())
}

#[export(namespace = "yield", name = "malloc-0-zeroed")]
pub async fn malloc_0_zeroed() -> Result<()> {
    let mut slots = [const { None }; 1];
    for index in 0..slots.len() {
        let ptr = black_box(Box::<[u8; 0]>::new_zeroed());
        slots[index] = Some(ptr)
    }
    Ok(())
}

#[export(namespace = "yield", name = "malloc-0-zeroed-1000x")]
pub async fn malloc_0_zeroed_1000x() -> Result<()> {
    let mut slots = [const { None }; 1000];
    for index in 0..slots.len() {
        let ptr = black_box(Box::<[u8; 0]>::new_zeroed());
        slots[index] = Some(ptr)
    }
    Ok(())
}

#[export(namespace = "yield", name = "malloc-8-uninit")]
pub async fn malloc_8_uninit() -> Result<()> {
    let mut slots = [const { None }; 1];
    for index in 0..slots.len() {
        let ptr = black_box(Box::<[u8; 8]>::new_uninit());
        slots[index] = Some(ptr)
    }
    Ok(())
}

#[export(namespace = "yield", name = "malloc-8-uninit-1000x")]
pub async fn malloc_8_uninit_1000x() -> Result<()> {
    let mut slots = [const { None }; 1000];
    for index in 0..slots.len() {
        let ptr = black_box(Box::<[u8; 8]>::new_uninit());
        slots[index] = Some(ptr)
    }
    Ok(())
}

#[export(namespace = "yield", name = "malloc-8-zeroed")]
pub async fn malloc_8_zeroed() -> Result<()> {
    let mut slots = [const { None }; 1];
    for index in 0..slots.len() {
        let ptr = black_box(Box::<[u8; 8]>::new_zeroed());
        slots[index] = Some(ptr)
    }
    Ok(())
}

#[export(namespace = "yield", name = "malloc-8-zeroed-1000x")]
pub async fn malloc_8_zeroed_1000x() -> Result<()> {
    let mut slots = [const { None }; 1000];
    for index in 0..slots.len() {
        let ptr = black_box(Box::<[u8; 8]>::new_zeroed());
        slots[index] = Some(ptr)
    }
    Ok(())
}

#[export(namespace = "yield", name = "malloc-64-uninit")]
pub async fn malloc_64_uninit() -> Result<()> {
    let mut slots = [const { None }; 1];
    for index in 0..slots.len() {
        let ptr = black_box(Box::<[u8; 64]>::new_uninit());
        slots[index] = Some(ptr)
    }
    Ok(())
}

#[export(namespace = "yield", name = "malloc-64-uninit-1000x")]
pub async fn malloc_64_uninit_1000x() -> Result<()> {
    let mut slots = [const { None }; 1000];
    for index in 0..slots.len() {
        let ptr = black_box(Box::<[u8; 64]>::new_uninit());
        slots[index] = Some(ptr)
    }
    Ok(())
}

#[export(namespace = "yield", name = "malloc-64-zeroed")]
pub async fn malloc_64_zeroed() -> Result<()> {
    let mut slots = [const { None }; 1];
    for index in 0..slots.len() {
        let ptr = black_box(Box::<[u8; 64]>::new_zeroed());
        slots[index] = Some(ptr)
    }
    Ok(())
}

#[export(namespace = "yield", name = "malloc-64-zeroed-1000x")]
pub async fn malloc_64_zeroed_1000x() -> Result<()> {
    let mut slots = [const { None }; 1000];
    for index in 0..slots.len() {
        let ptr = black_box(Box::<[u8; 64]>::new_zeroed());
        slots[index] = Some(ptr)
    }
    Ok(())
}

#[export(namespace = "yield", name = "malloc-4kib-uninit")]
pub async fn malloc_4kib_uninit() -> Result<()> {
    let mut slots = [const { None }; 1];
    for index in 0..slots.len() {
        let ptr = black_box(Box::<[u8; 4096]>::new_uninit());
        slots[index] = Some(ptr)
    }
    Ok(())
}

#[export(namespace = "yield", name = "malloc-4kib-uninit-1000x")]
pub async fn malloc_4kib_uninit_1000x() -> Result<()> {
    let mut slots = [const { None }; 1000];
    for index in 0..slots.len() {
        let ptr = black_box(Box::<[u8; 4096]>::new_uninit());
        slots[index] = Some(ptr)
    }
    Ok(())
}

#[export(namespace = "yield", name = "malloc-4kib-zeroed")]
pub async fn malloc_4kib_zeroed() -> Result<()> {
    let mut slots = [const { None }; 1];
    for index in 0..slots.len() {
        let ptr = black_box(Box::<[u8; 4096]>::new_zeroed());
        slots[index] = Some(ptr)
    }
    Ok(())
}

#[export(namespace = "yield", name = "malloc-4kib-zeroed-1000x")]
pub async fn malloc_4kib_zeroed_1000x() -> Result<()> {
    let mut slots = [const { None }; 1000];
    for index in 0..slots.len() {
        let ptr = black_box(Box::<[u8; 4096]>::new_zeroed());
        slots[index] = Some(ptr)
    }
    Ok(())
}

#[export(namespace = "yield", name = "regex-stage-1")]
pub async fn regex_stage_1() -> Result<()> {
    // check performance regressions of `3rd/contrib/regex-*`
    let re = black_box(::regex::Regex::new(r"polytime")?);
    let _ = re;
    Ok(())
}

#[export(namespace = "yield", name = "regex-stage-2")]
pub async fn regex_stage_2() -> Result<()> {
    // check performance regressions of `3rd/contrib/regex-*`
    let re = black_box(::regex::Regex::new(r"polytime")?);

    const SRC: &str = include_str!("../../../../Cargo.toml");
    let count = black_box(re.captures_iter(black_box(SRC)).count());
    let _ = count;
    Ok(())
}

#[export(namespace = "yield", name = "epipe-stage-1")]
pub async fn epipe_stage_1() -> Result<()> {
    let command = black_box(EPipeCommand::new());
    let _ = command;
    Ok(())
}

#[export(namespace = "yield", name = "epipe-stage-2")]
pub async fn epipe_stage_2() -> Result<()> {
    let command = black_box(EPipeCommand::new());
    #[cfg(epipe_fs_pair)]
    {
        command.eval(COMMAND).await
    }
    #[cfg(not(epipe_fs_pair))]
    {
        drop(command);
        ::wasm_direct_core::error::bail!(
            InvalidInput,
            "EPIPE_FS_SRC and EPIPE_FS_SINK name the files this stage copies; the benchmark invocation exports them before it builds the guest"
        )
    }
}

/// The measured work includes the lookup algorithm and its output check.
#[export(namespace = "yield", name = "crc32-256")]
pub async fn crc32_256() -> Result<()> {
    let answer =
        black_box(kernels::crc32(black_box(&kernels::CRC_INPUT[..256])));
    if answer != kernels::CRC_EXPECTED_256 {
        ::wasm_direct_core::error::bail!(
            InvalidData,
            "CRC32-256 oracle mismatch"
        )
    }
    Ok(())
}

#[export(namespace = "yield", name = "crc32-65536")]
pub async fn crc32_65536() -> Result<()> {
    let answer = black_box(kernels::crc32(black_box(&kernels::CRC_INPUT)));
    if answer != kernels::CRC_EXPECTED_65536 {
        ::wasm_direct_core::error::bail!(
            InvalidData,
            "CRC32-65536 oracle mismatch"
        )
    }
    Ok(())
}

#[export(namespace = "yield", name = "dot-f64-4096")]
pub async fn dot_f64_4096() -> Result<()> {
    let answer = black_box(kernels::dot(
        black_box(&kernels::DOT_LEFT),
        black_box(&kernels::DOT_RIGHT),
    ));
    if answer != kernels::DOT_EXPECTED as f64 {
        ::wasm_direct_core::error::bail!(
            InvalidData,
            "binary64 dot product oracle mismatch"
        )
    }
    Ok(())
}

#[export(namespace = "yield", name = "gather-u32-4096")]
pub async fn gather_u32_4096() -> Result<()> {
    let answer = black_box(kernels::gather(
        black_box(&kernels::GATHER_INPUT),
        black_box(&kernels::GATHER_INDICES),
    ));
    if answer != kernels::GATHER_EXPECTED {
        ::wasm_direct_core::error::bail!(
            InvalidData,
            "permutation gather oracle mismatch"
        )
    }
    Ok(())
}
