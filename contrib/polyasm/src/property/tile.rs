//! A portable 8×16 matrix/vector callable with a direct PolyASM definition.
//!
//! On PolyASM targets the compiler linker defines the reserved symbol as a
//! frame-free instruction stream. Other Rust targets use the same scalar
//! computation below. The function remains an ordinary value-level callable:
//! `marker` records a request for it, while host placement proves and binds
//! the finished record independently.

/// Contracts sixteen FP32 inputs with eight row-major rows of FP32 weight
/// bits, storing eight FP32 sums in output row order.
///
/// The RNGD binding accepts exact BF16-representable finite operands; the
/// portable function itself computes the full FP32 expression.
///
/// # Safety
///
/// `input` points to 16 readable `f32` values, `output` points to eight
/// writable `f32` values, and `weights` points to 128 readable `u32` bit
/// patterns. The three ranges remain valid and do not overlap during the
/// call.
#[cfg(target_abi = "polyasm")]
unsafe extern "Rust" {
    #[link_name = "__polyasm_bf16_tile_8x16"]
    pub fn bf16_tile_8x16(
        input: *const f32,
        output: *mut f32,
        weights: *const u32,
    );
}

/// Host-target implementation of the PolyASM tile intrinsic.
///
/// # Safety
///
/// See the PolyASM declaration above; the same three disjoint slices are
/// required on host targets.
#[cfg(not(target_abi = "polyasm"))]
#[inline(never)]
pub unsafe fn bf16_tile_8x16(
    input: *const f32,
    output: *mut f32,
    weights: *const u32,
) {
    for row in 0..8 {
        let mut sum = 0.0_f32;
        for column in 0..16 {
            // SAFETY: The caller provides all three disjoint, sized ranges.
            let weight = unsafe { f32::from_bits(*weights.add(row * 16 + column)) };
            let value = unsafe { *input.add(column) };
            sum += weight * value;
        }
        unsafe { *output.add(row) = sum };
    }
}
