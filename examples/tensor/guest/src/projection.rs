//! One checkpoint matrix projecting one input, in caller-owned memory.

use dynmodel::{
    consts::{EXAMPLE_GUEST_TENSORS, GGUF_MAGIC},
    gguf::Gguf,
    safetensors::Safetensors,
};
use wasm_direct_core::math::{
    consts::{MATRIX_RANK, QUANT_BLOCK_ELEMENTS},
    linear,
};

use crate::consts::WEIGHT;

/// Projects `input` through the checkpoint's `weight` matrix.
///
/// The matrix stands in exported `[output, input]` order, in Safetensors or
/// GGUF, encoded as the checkpoint stores it; the projection decodes it block
/// by block and writes every element of `output`.
pub fn project<const WIDTH: usize, const OUTPUT: usize>(
    checkpoint: &[u8],
    input: &[f32; WIDTH],
    output: &mut [f32; OUTPUT],
) -> Option<()> {
    let payload = if checkpoint.starts_with(GGUF_MAGIC) {
        Gguf::<EXAMPLE_GUEST_TENSORS, MATRIX_RANK>::new(checkpoint)?
            .tensor::<MATRIX_RANK>(WEIGHT)?
    } else {
        Safetensors::new(checkpoint)?
            .index::<EXAMPLE_GUEST_TENSORS, MATRIX_RANK>()?
            .tensor::<MATRIX_RANK>(WEIGHT)?
    };
    if payload.dimensions() != &[OUTPUT, WIDTH] {
        return None;
    }
    linear::project::<WIDTH, OUTPUT, QUANT_BLOCK_ELEMENTS, _>(
        payload.weights(),
        input,
        None,
        output,
    )
}
