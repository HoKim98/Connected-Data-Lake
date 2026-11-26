//! Operator rows over input tensors supplied by the runner.
//!
//! With `grid`, the guest also publishes the grid works under the
//! `operators` namespace: each ternary operator crossed with its element
//! types, operand layouts, counts and repetitions, and every function of the
//! extension instruction sets of PolyASM over its counts.

#![cfg_attr(feature = "grid", feature(macro_metavar_expr_concat))]
#![no_std]
#![feature(adt_const_params)]
#![feature(type_alias_impl_trait)]

extern crate alloc;

pub mod consts;
#[cfg(feature = "grid")]
mod grid;
#[cfg(feature = "grid")]
mod sets;

use alloc::vec::Vec;

use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind},
    export,
    math::operator::Ternary,
    result::Result,
};

use self::consts::{
    ELAPSED_BYTES, ELEMENT_BYTES, HEADER_BYTES, INPUTS, OPERATIONS, Operator,
    READ_BYTES, WORD_BYTES,
};

/// The common operator `OP` over the dense rows `a`, `b` and `c` into
/// `out`, the same plain body on every target; the runtime places it.
#[expect(
    clippy::as_conversions,
    reason = "the scale rounds once to the nearest binary32"
)]
fn apply<const OP: Operator>(
    scale: f64,
    a: &[f32],
    b: &[f32],
    c: &[f32],
    out: &mut [f32],
) {
    let count = out.len();
    let strides = [1; 4];
    let value = scale as f32;
    match OP {
        Operator::Fma => <f32 as Ternary>::fma(count, strides, a, b, c, out),
        Operator::Addcmul => {
            <f32 as Ternary>::addcmul(value, count, strides, a, b, c, out)
        }
        Operator::Addcdiv => {
            <f32 as Ternary>::addcdiv(value, count, strides, a, b, c, out)
        }
        Operator::Lerp => <f32 as Ternary>::lerp(count, strides, a, b, c, out),
        Operator::Clamp => {
            <f32 as Ternary>::clamp(count, strides, a, b, c, out)
        }
    }
}

/// Runs the operator `OP` once and then `repeats` times over the rows `a`,
/// `b` and `c`, and answers its frame: the elapsed nanoseconds of the
/// repetitions and every output element, in little-endian order.
async fn measured<const OP: Operator>(
    scale: f64,
    repeats: u64,
    a: &[f32],
    b: &[f32],
    c: &[f32],
) -> Result<Vec<u8>> {
    let count = a.len();
    let mut output = alloc::vec![0.0_f32; count];
    apply::<OP>(scale, a, b, c, &mut output);
    let mut answer = Vec::with_capacity(ELAPSED_BYTES + count * ELEMENT_BYTES);
    answer.resize(ELAPSED_BYTES, 0);
    let started = builtins::clock::wall_clock_now().await?;
    for _ in 0..repeats {
        apply::<OP>(scale, a, b, c, &mut output);
    }
    for value in output {
        answer.extend_from_slice(&value.to_bits().to_le_bytes());
    }
    let stopped = builtins::clock::wall_clock_now().await?;
    let elapsed =
        u64::try_from(stopped.as_nanosecond() - started.as_nanosecond())
            .map_err(|_| input_error())?;
    answer[..ELAPSED_BYTES].copy_from_slice(&elapsed.to_le_bytes());
    Ok(answer)
}

/// Answers the error of a malformed input frame.
fn input_error() -> Error {
    ErrorKind::InvalidData.into()
}

/// Reads standard input until `input` holds `total` bytes.
async fn read_frame(input: &mut Vec<u8>, total: usize) -> Result<()> {
    while input.len() < total {
        let count = u64::try_from((total - input.len()).min(READ_BYTES))
            .map_err(|_| input_error())?;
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
    read_frame(&mut input, HEADER_BYTES).await?;
    let word = |index: usize| -> Result<u64> {
        let at = index * WORD_BYTES;
        Ok(u64::from_le_bytes(
            input
                .get(at..at + WORD_BYTES)
                .ok_or_else(input_error)?
                .try_into()
                .map_err(|_| input_error())?,
        ))
    };
    let count = usize::try_from(word(0)?).map_err(|_| input_error())?;
    let operation = usize::try_from(word(1)?).map_err(|_| input_error())?;
    let operator = *OPERATIONS.get(operation).ok_or_else(input_error)?;
    let repeats = word(2)?;
    let scale = f64::from_bits(word(3)?);
    let bytes = count
        .checked_mul(ELEMENT_BYTES * INPUTS)
        .and_then(|n| n.checked_add(HEADER_BYTES))
        .ok_or_else(input_error)?;
    if repeats == 0 {
        return Err(input_error());
    }
    read_frame(&mut input, bytes).await?;
    let mut values = Vec::with_capacity(count * INPUTS);
    for item in input[HEADER_BYTES..].as_chunks::<ELEMENT_BYTES>().0 {
        values.push(f32::from_bits(u32::from_le_bytes(*item)));
    }
    let (a, rest) = values.split_at(count);
    let (b, c) = rest.split_at(count);
    let answer = match operator {
        Operator::Fma => {
            measured::<{ Operator::Fma }>(scale, repeats, a, b, c).await?
        }
        Operator::Addcmul => {
            measured::<{ Operator::Addcmul }>(scale, repeats, a, b, c).await?
        }
        Operator::Addcdiv => {
            measured::<{ Operator::Addcdiv }>(scale, repeats, a, b, c).await?
        }
        Operator::Lerp => {
            measured::<{ Operator::Lerp }>(scale, repeats, a, b, c).await?
        }
        Operator::Clamp => {
            measured::<{ Operator::Clamp }>(scale, repeats, a, b, c).await?
        }
    };
    let mut rest = answer.as_slice();
    while !rest.is_empty() {
        let length = u64::try_from(rest.len()).map_err(|_| input_error())?;
        let written = builtins::pipe::write(rest, 1, length, false).await?;
        let written = usize::try_from(written).map_err(|_| input_error())?;
        if written == 0 || written > rest.len() {
            return Err(input_error());
        }
        rest = &rest[written..];
    }
    Ok(())
}
