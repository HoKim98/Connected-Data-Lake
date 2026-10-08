//! Every measured work. Each result passes through a [`black_box`], so every
//! engine retires the same steps.

use alloc::boxed::Box;
use core::{hint::black_box, mem::MaybeUninit};

use regex::bytes::Regex;
use wasm_direct_core::{
    builtins, epipe::EPipeCommand, export, future::yield_now, result::Result,
};

use crate::{consts, kernels};

/// Copies `source` into a stack block `times` times.
#[inline(always)]
fn copy<const BYTES: usize>(source: &'static [u8; BYTES], times: usize) {
    let mut destination = [0_u8; BYTES];
    for _ in 0..times {
        black_box(&mut destination).copy_from_slice(black_box(source));
    }
    black_box(&destination);
}

/// Allocates `SLOTS` uninitialized blocks of `BYTES` bytes, holds them all
/// and frees them together.
#[inline(always)]
fn allocate_uninit<const BYTES: usize, const SLOTS: usize>() {
    let mut slots: [Option<Box<MaybeUninit<[u8; BYTES]>>>; SLOTS] =
        [const { None }; SLOTS];
    for slot in &mut slots {
        *slot = Some(black_box(Box::new_uninit()));
    }
    black_box(&slots);
}

/// Allocates `SLOTS` zeroed blocks of `BYTES` bytes, holds them all and frees
/// them together.
#[inline(always)]
fn allocate_zeroed<const BYTES: usize, const SLOTS: usize>() {
    let mut slots: [Option<Box<MaybeUninit<[u8; BYTES]>>>; SLOTS] =
        [const { None }; SLOTS];
    for slot in &mut slots {
        *slot = Some(black_box(Box::new_zeroed()));
    }
    black_box(&slots);
}

/// Answers at once: entering a work and polling it ready.
#[export(namespace = "yield", name = "noop")]
pub async fn noop() -> Result<()> {
    Ok(())
}

/// Yields once to the guest executor.
#[export(namespace = "yield", name = "yield-now-by-guest")]
pub async fn yield_now_by_guest() -> Result<()> {
    yield_now().await;
    Ok(())
}

/// Yields once through the host clock.
#[export(namespace = "yield", name = "yield-now-by-host")]
pub async fn yield_now_by_host() -> Result<()> {
    builtins::time::sleep(consts::HOST_SLEEP).await
}

/// Copies 8 bytes once.
#[export(namespace = "yield", name = "copy-8")]
pub async fn copy_8() -> Result<()> {
    copy(&consts::COPY_8, 1);
    Ok(())
}

/// Copies 8 bytes a thousand times.
#[export(namespace = "yield", name = "copy-8-1000-x")]
pub async fn copy_8_1000_x() -> Result<()> {
    copy(&consts::COPY_8, consts::REPEAT);
    Ok(())
}

/// Copies one cache line once.
#[export(namespace = "yield", name = "copy-64")]
pub async fn copy_64() -> Result<()> {
    copy(&consts::COPY_64, 1);
    Ok(())
}

/// Copies one cache line a thousand times.
#[export(namespace = "yield", name = "copy-64-1000-x")]
pub async fn copy_64_1000_x() -> Result<()> {
    copy(&consts::COPY_64, consts::REPEAT);
    Ok(())
}

/// Copies one page once.
#[export(namespace = "yield", name = "copy-4-kib")]
pub async fn copy_4_kib() -> Result<()> {
    copy(&consts::COPY_4_KIB, 1);
    Ok(())
}

/// Copies one page a thousand times.
#[export(namespace = "yield", name = "copy-4-kib-1000-x")]
pub async fn copy_4_kib_1000_x() -> Result<()> {
    copy(&consts::COPY_4_KIB, consts::REPEAT);
    Ok(())
}

/// Allocates one empty block.
#[export(namespace = "yield", name = "malloc-0-uninit")]
pub async fn malloc_0_uninit() -> Result<()> {
    allocate_uninit::<0, 1>();
    Ok(())
}

/// Allocates a thousand empty blocks.
#[export(namespace = "yield", name = "malloc-0-uninit-1000-x")]
pub async fn malloc_0_uninit_1000_x() -> Result<()> {
    allocate_uninit::<0, { consts::REPEAT }>();
    Ok(())
}

/// Allocates one zeroed empty block.
#[export(namespace = "yield", name = "malloc-0-zeroed")]
pub async fn malloc_0_zeroed() -> Result<()> {
    allocate_zeroed::<0, 1>();
    Ok(())
}

/// Allocates a thousand zeroed empty blocks.
#[export(namespace = "yield", name = "malloc-0-zeroed-1000-x")]
pub async fn malloc_0_zeroed_1000_x() -> Result<()> {
    allocate_zeroed::<0, { consts::REPEAT }>();
    Ok(())
}

/// Allocates one 8-byte block.
#[export(namespace = "yield", name = "malloc-8-uninit")]
pub async fn malloc_8_uninit() -> Result<()> {
    allocate_uninit::<8, 1>();
    Ok(())
}

/// Allocates a thousand 8-byte blocks.
#[export(namespace = "yield", name = "malloc-8-uninit-1000-x")]
pub async fn malloc_8_uninit_1000_x() -> Result<()> {
    allocate_uninit::<8, { consts::REPEAT }>();
    Ok(())
}

/// Allocates one zeroed 8-byte block.
#[export(namespace = "yield", name = "malloc-8-zeroed")]
pub async fn malloc_8_zeroed() -> Result<()> {
    allocate_zeroed::<8, 1>();
    Ok(())
}

/// Allocates a thousand zeroed 8-byte blocks.
#[export(namespace = "yield", name = "malloc-8-zeroed-1000-x")]
pub async fn malloc_8_zeroed_1000_x() -> Result<()> {
    allocate_zeroed::<8, { consts::REPEAT }>();
    Ok(())
}

/// Allocates one cache line.
#[export(namespace = "yield", name = "malloc-64-uninit")]
pub async fn malloc_64_uninit() -> Result<()> {
    allocate_uninit::<64, 1>();
    Ok(())
}

/// Allocates a thousand cache lines.
#[export(namespace = "yield", name = "malloc-64-uninit-1000-x")]
pub async fn malloc_64_uninit_1000_x() -> Result<()> {
    allocate_uninit::<64, { consts::REPEAT }>();
    Ok(())
}

/// Allocates one zeroed cache line.
#[export(namespace = "yield", name = "malloc-64-zeroed")]
pub async fn malloc_64_zeroed() -> Result<()> {
    allocate_zeroed::<64, 1>();
    Ok(())
}

/// Allocates a thousand zeroed cache lines.
#[export(namespace = "yield", name = "malloc-64-zeroed-1000-x")]
pub async fn malloc_64_zeroed_1000_x() -> Result<()> {
    allocate_zeroed::<64, { consts::REPEAT }>();
    Ok(())
}

/// Allocates one page.
#[export(namespace = "yield", name = "malloc-4-kib-uninit")]
pub async fn malloc_4_kib_uninit() -> Result<()> {
    allocate_uninit::<4_096, 1>();
    Ok(())
}

/// Allocates a thousand pages.
#[export(namespace = "yield", name = "malloc-4-kib-uninit-1000-x")]
pub async fn malloc_4_kib_uninit_1000_x() -> Result<()> {
    allocate_uninit::<4_096, { consts::REPEAT }>();
    Ok(())
}

/// Allocates one zeroed page.
#[export(namespace = "yield", name = "malloc-4-kib-zeroed")]
pub async fn malloc_4_kib_zeroed() -> Result<()> {
    allocate_zeroed::<4_096, 1>();
    Ok(())
}

/// Allocates a thousand zeroed pages.
#[export(namespace = "yield", name = "malloc-4-kib-zeroed-1000-x")]
pub async fn malloc_4_kib_zeroed_1000_x() -> Result<()> {
    allocate_zeroed::<4_096, { consts::REPEAT }>();
    Ok(())
}

/// Compiles the regex pattern.
#[export(namespace = "yield", name = "regex-stage-1")]
pub async fn regex_stage_1() -> Result<()> {
    black_box(Regex::new(black_box(consts::PATTERN))?);
    Ok(())
}

/// Compiles the regex pattern and counts every match in the haystack.
#[export(namespace = "yield", name = "regex-stage-2")]
pub async fn regex_stage_2() -> Result<()> {
    let pattern = black_box(Regex::new(black_box(consts::PATTERN))?);
    black_box(pattern.captures_iter(black_box(&consts::HAYSTACK)).count());
    Ok(())
}

/// Opens an ePipe command.
#[export(namespace = "yield", name = "epipe-stage-1")]
pub async fn epipe_stage_1() -> Result<()> {
    black_box(EPipeCommand::new());
    Ok(())
}

/// Copies the source file into the sink file through one ePipe.
#[export(namespace = "yield", name = "epipe-stage-2")]
pub async fn epipe_stage_2() -> Result<()> {
    black_box(EPipeCommand::new())
        .eval(consts::COPY_PIPELINE)
        .await
}

/// Answers CRC-32 of the input's first 256 bytes.
#[export(namespace = "yield", name = "crc-32-256")]
pub async fn crc_32_256() -> Result<()> {
    black_box(kernels::crc32(black_box(
        &consts::CRC_INPUT[..consts::CRC_SHORT],
    )));
    Ok(())
}

/// Answers CRC-32 of the whole 64-KiB input.
#[export(namespace = "yield", name = "crc-32-65536")]
pub async fn crc_32_65536() -> Result<()> {
    black_box(kernels::crc32(black_box(&consts::CRC_INPUT)));
    Ok(())
}

/// Answers the binary64 dot product of two 4096-element operands.
#[export(namespace = "yield", name = "dot-f-64-4096")]
pub async fn dot_f_64_4096() -> Result<()> {
    black_box(kernels::dot(
        black_box(&consts::DOT_LEFT),
        black_box(&consts::DOT_RIGHT),
    ));
    Ok(())
}

/// Answers the sum of 4096 values gathered through a permutation.
#[export(namespace = "yield", name = "gather-u-32-4096")]
pub async fn gather_u_32_4096() -> Result<()> {
    black_box(kernels::gather(
        black_box(&consts::GATHER_VALUES),
        black_box(&consts::GATHER_INDICES),
    ));
    Ok(())
}
