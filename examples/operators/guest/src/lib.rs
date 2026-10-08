//! Operator rows over input tensors supplied by the runner.

#![no_std]
#![feature(type_alias_impl_trait)]

extern crate alloc;

use alloc::vec::Vec;

use polyasm::property::{Accelerator, arch, marker};
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind},
    export,
    math::op::{self, View},
    result::Result,
};

/// One common operator, using the same body on native and PolyASM targets.
pub fn apply(
    operation: u64,
    scale: f64,
    a: &[f32],
    b: &[f32],
    c: &[f32],
    out: &mut [f32],
) -> core::result::Result<(), u64> {
    let execute = marker::<Accelerator, arch::Npu, _>(|out, a, b, c| {
        op::map_ternary(out, a, b, c, operation, scale)
    });
    execute(View::f32_mut(out), View::f32(a), View::f32(b), View::f32(c))
}

/// Answers the error of a malformed input frame.
fn input_error() -> Error {
    ErrorKind::InvalidData.into()
}

/// Reads standard input until `input` holds `total` bytes.
async fn read_frame(input: &mut Vec<u8>, total: usize) -> Result<()> {
    while input.len() < total {
        let count = (total - input.len()).min(65536) as u64;
        if builtins::pipe::read(0, input, count, false).await? == 0 {
            return Err(input_error());
        }
    }
    Ok(())
}

/// Runs a supplied tensor row and writes its elapsed nanoseconds and every
/// output element, in little-endian order, to standard output.
#[export(namespace = "operators", name = "run")]
pub async fn run() -> Result<()> {
    let mut input = Vec::new();
    read_frame(&mut input, 32).await?;
    let word = |at: usize| -> Result<u64> {
        Ok(u64::from_le_bytes(
            input
                .get(at..at + 8)
                .ok_or_else(input_error)?
                .try_into()
                .map_err(|_| input_error())?,
        ))
    };
    let count = usize::try_from(word(0)?).map_err(|_| input_error())?;
    let operation = word(8)?;
    let repeats = word(16)?;
    let scale = f64::from_bits(word(24)?);
    let bytes = count
        .checked_mul(12)
        .and_then(|n| n.checked_add(32))
        .ok_or_else(input_error)?;
    if repeats == 0 {
        return Err(input_error());
    }
    read_frame(&mut input, bytes).await?;
    let mut values = Vec::with_capacity(count * 3);
    for item in input[32..].as_chunks::<4>().0 {
        values.push(f32::from_bits(u32::from_le_bytes(*item)));
    }
    let (a, rest) = values.split_at(count);
    let (b, c) = rest.split_at(count);
    let mut output = alloc::vec![0.0_f32; count];
    apply(operation, scale, a, b, c, &mut output).map_err(|_| input_error())?;
    let mut answer = Vec::with_capacity(8 + count * 4);
    answer.resize(8, 0);
    let started = builtins::clock::wall_clock_now().await?;
    for _ in 0..repeats {
        apply(operation, scale, a, b, c, &mut output)
            .map_err(|_| input_error())?;
    }
    for value in output {
        answer.extend_from_slice(&value.to_bits().to_le_bytes());
    }
    let stopped = builtins::clock::wall_clock_now().await?;
    let elapsed =
        u64::try_from(stopped.as_nanosecond() - started.as_nanosecond())
            .map_err(|_| input_error())?;
    answer[..8].copy_from_slice(&elapsed.to_le_bytes());
    let mut rest = answer.as_slice();
    while !rest.is_empty() {
        let written =
            builtins::pipe::write(rest, 1, rest.len() as u64, false).await?;
        let written = usize::try_from(written).map_err(|_| input_error())?;
        if written == 0 || written > rest.len() {
            return Err(input_error());
        }
        rest = &rest[written..];
    }
    Ok(())
}
