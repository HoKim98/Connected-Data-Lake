//! Checkpoint decoding and a projection in caller-owned guest memory.
#![no_std]
#![feature(generic_const_exprs)]
#![expect(incomplete_features, reason = "cross-crate tensor const expressions")]

use dynmodel::{consts::*, gguf::Gguf, safetensors::Safetensors};
use wasm_direct_core::math::{consts::*, linear};

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    wasm_direct_core::intrinsics::abort()
}

/// Reads `weight` in exported `[output,input]` order and projects one input.
/// No allocation, host filesystem, clock, or process arguments are required.
pub fn project<const WIDTH: usize, const OUTPUT: usize>(
    checkpoint: &[u8],
    input: &[f32; WIDTH],
    output: &mut [f32; OUTPUT],
) -> Option<()> {
    let payload = if checkpoint.starts_with(GGUF_MAGIC) {
        Gguf::<EXAMPLE_GUEST_TENSORS, MATRIX_RANK>::new(checkpoint)?
            .tensor::<MATRIX_RANK>("weight")?
    } else {
        Safetensors::new(checkpoint)?
            .index::<EXAMPLE_GUEST_TENSORS, MATRIX_RANK>()?
            .tensor::<MATRIX_RANK>("weight")?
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

/// The compiler-selected PolyASM entry uses borrowed guest buffers directly.
#[cfg(target_abi = "polyasm")]
pub fn polyasm_entry(
    checkpoint: &[u8],
    input: &[f32; NN_WIDTH],
    output: &mut [f32; NN_CLASSES],
) -> u32 {
    if project(checkpoint, input, output).is_some() {
        ZERO as u32
    } else {
        ONE as u32
    }
}

/// Returns zero on success. Output is unspecified on failure.
///
/// # Safety
/// The checkpoint is readable for `length` bytes. Input and output point to
/// aligned initialized arrays of NN_WIDTH and NN_CLASSES f32 values
/// respectively. Output must not overlap checkpoint or input; every range stays
/// live during the call. These are guest-memory offsets when compiled for
/// PolyASM.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tensor_checkpoint_project(
    checkpoint: *const u8,
    length: usize,
    input: *const [f32; NN_WIDTH],
    output: *mut [f32; NN_CLASSES],
) -> u32 {
    // SAFETY: the entrypoint contract guarantees these live disjoint regions.
    let result = unsafe {
        project(
            core::slice::from_raw_parts(checkpoint, length),
            &*input,
            &mut *output,
        )
    };
    if result.is_some() {
        ZERO as u32
    } else {
        ONE as u32
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;
    use alloc::{format, vec::Vec};

    #[test]
    fn quantized_projection_preserves_block_order() {
        for dtype in [GGUF_TYPE_Q4_0, GGUF_TYPE_Q8_0] {
            let mut bytes = Vec::from(GGUF_MAGIC);
            bytes.extend_from_slice(&GGUF_VERSION.to_le_bytes());
            bytes.extend_from_slice(&1u64.to_le_bytes());
            bytes.extend_from_slice(&1u64.to_le_bytes());
            let key = b"general.quantization_version";
            bytes.extend_from_slice(&(key.len() as u64).to_le_bytes());
            bytes.extend_from_slice(key);
            bytes.extend_from_slice(&GGUF_VALUE_U32.to_le_bytes());
            bytes.extend_from_slice(&GGUF_QUANTIZATION_VERSION.to_le_bytes());
            bytes.extend_from_slice(&6u64.to_le_bytes());
            bytes.extend_from_slice(b"weight");
            bytes.extend_from_slice(&2u32.to_le_bytes());
            bytes.extend_from_slice(
                &(QUANT_BLOCK_ELEMENTS as u64).to_le_bytes(),
            );
            bytes.extend_from_slice(&(NN_CLASSES as u64).to_le_bytes());
            bytes.extend_from_slice(&dtype.to_le_bytes());
            bytes.extend_from_slice(&0u64.to_le_bytes());
            bytes.resize(bytes.len().next_multiple_of(GGUF_ALIGNMENT), 0);
            for row in 0..NN_CLASSES {
                bytes.extend_from_slice(&0x3c00u16.to_le_bytes());
                if dtype == GGUF_TYPE_Q4_0 {
                    let packed = (row + 8) | ((row + 9) << 4);
                    bytes.extend(core::iter::repeat_n(
                        packed as u8,
                        QUANT_HALF_BLOCK,
                    ));
                } else {
                    bytes.extend(core::iter::repeat_n(
                        row as u8,
                        QUANT_HALF_BLOCK,
                    ));
                    bytes.extend(core::iter::repeat_n(
                        (row + 1) as u8,
                        QUANT_HALF_BLOCK,
                    ));
                }
            }
            let input =
                core::array::from_fn::<_, QUANT_BLOCK_ELEMENTS, _>(|i| {
                    (i + 1) as f32
                });
            let mut output = [0.0; NN_CLASSES];
            project(&bytes, &input, &mut output).unwrap();
            let expected = core::array::from_fn(|row| {
                input
                    .iter()
                    .enumerate()
                    .map(|(i, x)| {
                        *x * (row + usize::from(i >= QUANT_HALF_BLOCK)) as f32
                    })
                    .sum::<f32>()
            });
            assert_eq!(output, expected);
        }
    }

    #[test]
    fn gguf_projection_uses_the_same_guest_math() {
        let mut bytes = Vec::from(GGUF_MAGIC);
        bytes.extend_from_slice(&GGUF_VERSION.to_le_bytes());
        bytes.extend_from_slice(&(ONE as u64).to_le_bytes());
        bytes.extend_from_slice(&(ZERO as u64).to_le_bytes());
        let name = b"weight";
        bytes.extend_from_slice(&(name.len() as u64).to_le_bytes());
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(&(MATRIX_RANK as u32).to_le_bytes());
        bytes.extend_from_slice(&(NN_WIDTH as u64).to_le_bytes());
        bytes.extend_from_slice(&(NN_CLASSES as u64).to_le_bytes());
        bytes.extend_from_slice(&GGUF_TYPE_F32.to_le_bytes());
        bytes.extend_from_slice(&(ZERO as u64).to_le_bytes());
        bytes.resize(bytes.len().next_multiple_of(GGUF_ALIGNMENT), ZERO as u8);
        for row in ZERO..NN_CLASSES {
            for _ in ZERO..NN_WIDTH {
                bytes.extend_from_slice(&(row as f32).to_le_bytes());
            }
        }
        let input = [F32_ONE; NN_WIDTH];
        let mut output = [F32_ZERO; NN_CLASSES];
        project(&bytes, &input, &mut output).unwrap();
        assert_eq!(output, core::array::from_fn(|row| (row * NN_WIDTH) as f32));
    }

    #[test]
    fn imported_projection_matches_exported_rows() {
        let count = NN_CLASSES * NN_WIDTH;
        let header = format!(
            "{{\"weight\":{{\"dtype\":\"F32\",\"shape\":[{NN_CLASSES},{NN_WIDTH}],\"data_offsets\":[0,{}]}}}}",
            count * WEIGHT_F32_BYTES,
        );
        let mut bytes = Vec::from((header.len() as u64).to_le_bytes());
        bytes.extend_from_slice(header.as_bytes());
        for row in ZERO..NN_CLASSES {
            for _ in ZERO..NN_WIDTH {
                bytes.extend_from_slice(&(row as f32).to_le_bytes());
            }
        }
        let input = core::array::from_fn(|index| (index + ONE) as f32);
        let sum: f32 = input.iter().sum();
        let expected = core::array::from_fn(|row| row as f32 * sum);
        let mut output = [F32_ZERO; NN_CLASSES];
        assert_eq!(project(&bytes, &input, &mut output), Some(()));
        assert_eq!(output, expected);
        // Exercise the same memory entrypoint exported by the guest artifact.
        assert_eq!(
            unsafe {
                tensor_checkpoint_project(
                    bytes.as_ptr(),
                    bytes.len(),
                    &input,
                    &mut output,
                )
            },
            ZERO as u32
        );
        assert_eq!(output, expected);
        for length in ZERO..bytes.len() {
            assert!(project(&bytes[..length], &input, &mut output).is_none());
        }
    }
}
