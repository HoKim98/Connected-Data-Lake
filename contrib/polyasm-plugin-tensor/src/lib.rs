//! The tensor extension instruction set of PolyASM: the products of two
//! matrices of narrow elements a tensor unit multiplies into a wide
//! accumulator. The BF16, FP8 E4M3 and FP8 E5M2 products sum in binary32 and
//! commit binary32 elements, BF16 elements nearest even, or binary32 elements
//! scaled by one factor; the INT8 product sums and commits wrapping 32-bit
//! integers; and the grouped BF16 product takes each row of its left matrix
//! into the right matrix its route names.
//!
//! Each function is an `extern "polyasm" fn` of the namespace
//! [`consts::NAMESPACE`] whose body is its fallback: each pair multiplies and
//! sums through the fused step of its encoding ([`Tensor::fused`]), each
//! narrow float element widened through the lane set, since the binary32
//! product of the matrix set takes binary32 slices and no set holds an
//! allocator for widened operands; a machine spells each function it
//! accelerates with an engine of its own and every other one through that body.
//! A product takes the extents and the row strides of [`Shape`] of the matrix
//! set and sums the products of each row of `a` and each column of `b` in the
//! order of their depth. A machine that accelerates this set spells an engine
//! for every [`Name`].
//!
//! The tensor unit of an RNGD card spells this set: the DPE multiplies the
//! rows its stream carries into the operand its TRF holds, and its commit
//! writes binary32 or BF16 elements and scales them in its epilogue.
//! polytime-machine-npu spells the `within_milli` class of the binary32, BF16,
//! narrow BF16, grouped BF16 and MXFP4 products on the General Matrix
//! Multiply row of the DPE, of the BF16 attention on its Attend row and of the
//! BF16 convolutions on its Convolution row, and keeps every exact class, the
//! scaled, FP8 and INT8 products, the head step and the binary32 output form
//! of the attention on these bodies.

#![cfg_attr(bootstrap, allow(dead_code, unused_imports))]
#![feature(adt_const_params)]
#![feature(const_clone)]
#![feature(const_cmp)]
#![feature(const_trait_impl)]
#![feature(derive_const)]
#![feature(macro_metavar_expr_concat)]
#![no_std]

mod attend;
pub mod consts;
mod convolve;
mod gemm;
mod intrinsics;

pub use self::attend::Attend;
pub use self::convolve::Convolve;
pub use self::gemm::{Blocks, Gemm};
pub use self::intrinsics::{Attention, Convolution, Name};
