//! Tensor kernels, checkpoint projection and portable transcendentals as one
//! PolyASM guest library.
//!
//! Every work `#[export]` publishes takes its inputs at run time, so the
//! compiler keeps each workload whole. The runner links this library
//! natively beside the PolyASM image it compiles from it, and reports the
//! numbers of both lanes.

#![feature(generic_const_exprs, type_alias_impl_trait)]
#![expect(incomplete_features, reason = "cross-crate tensor const expressions")]
#![no_std]

extern crate alloc;

pub mod consts;
pub mod elementary;
pub mod kernels;
pub mod projection;

use wasm_direct_core::{
    error::{ErrorKind, bail},
    export,
    math::consts::{NN_CLASSES, NN_WIDTH},
    result::Result,
};

/// The compiler-selected entry: the sum of every kernel workload over every
/// benchmark seed, which a CPU machine, an RTL simulation and a GPU launch
/// reach through its record alone.
#[cfg(target_abi = "polyasm")]
pub fn polyasm_entry() -> u32 {
    kernels::combined()
}

/// Work `tensor-matmul`: the tiled matrix product total of one seed.
#[export]
pub async fn tensor_matmul(seed: u32) -> Result<u32> {
    Ok(kernels::seeded_matmul(seed))
}

/// Work `tensor-fused`: the fused zip arithmetic total of one seed.
#[export]
pub async fn tensor_fused(seed: u32) -> Result<u32> {
    Ok(kernels::seeded_fused(seed))
}

/// Work `tensor-dot`: the dot product of one seed.
#[export]
pub async fn tensor_dot(seed: u32) -> Result<u32> {
    Ok(kernels::seeded_dot(seed))
}

/// Work `tensor-cube`: the cube reduction of one seed.
#[export]
pub async fn tensor_cube(seed: u32) -> Result<u32> {
    Ok(kernels::seeded_cube(seed))
}

/// Work `tensor-hypercube`: the permuted hypercube reduction of one seed.
#[export]
pub async fn tensor_hypercube(seed: u32) -> Result<u32> {
    Ok(kernels::seeded_hypercube(seed))
}

/// Work `tensor-elementary`: the bits of [`elementary::combined`] at the
/// argument whose bits `value` holds.
#[export]
pub async fn tensor_elementary(value: u32) -> Result<u32> {
    Ok(elementary::combined(f32::from_bits(value)).to_bits())
}

/// Work `tensor-project`: projects the `NN_WIDTH` floats at `input` through
/// the `weight` matrix of the `length` checkpoint bytes at `checkpoint`,
/// writes `NN_CLASSES` floats at `output` and answers that count.
///
/// The host places all three buffers in guest memory, the floats aligned to
/// four bytes, the output apart from both inputs.
#[export]
pub async fn tensor_project(
    checkpoint: u64,
    length: u64,
    input: u64,
    output: u64,
) -> Result<u32> {
    let (Ok(checkpoint), Ok(length), Ok(input), Ok(output)) = (
        usize::try_from(checkpoint),
        usize::try_from(length),
        usize::try_from(input),
        usize::try_from(output),
    ) else {
        bail!(
            InvalidInput,
            "the buffers lie past this guest's address space"
        )
    };
    // SAFETY: the host lends `length` initialized bytes at `checkpoint` for
    // the whole call.
    let checkpoint = unsafe {
        core::slice::from_raw_parts(
            core::ptr::with_exposed_provenance::<u8>(checkpoint),
            length,
        )
    };
    // SAFETY: the host lends an aligned, initialized input array at `input`.
    let input = unsafe {
        &*core::ptr::with_exposed_provenance::<[f32; NN_WIDTH]>(input)
    };
    // SAFETY: the host lends an aligned output array at `output`, apart from
    // both inputs.
    let output = unsafe {
        &mut *core::ptr::with_exposed_provenance_mut::<[f32; NN_CLASSES]>(
            output,
        )
    };
    projection::project(checkpoint, input, output)
        .ok_or(ErrorKind::InvalidData)?;
    Ok(u32::try_from(NN_CLASSES).map_err(|_| ErrorKind::InvalidData)?)
}
