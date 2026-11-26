//! The math extension instruction set of PolyASM: the exponential, the
//! softmax, the sine, the cosine, the power, the fused product and sum and
//! the scale by a power of two over binary32 and binary64 values, and the
//! power over the elements of slices.
//!
//! Each function is an `extern "polyasm" fn` of the namespace
//! [`consts::NAMESPACE`] whose body, in the core instructions, is its fallback:
//! a machine spells each function it accelerates with an engine of its own and
//! every other one through that body. A machine that accelerates this set
//! spells an engine for every [`Name`].
//!
//! The vector unit of an RNGD card spells the binary32 functions of this
//! set, each one TUC Start command (opcode 16) of the Vector form (unit mask
//! 43) over one Main image between DMA_W commands (opcode 22) and the Wait
//! command (opcode 17) on the Start: `exp_f32_within_micro` the Exp unit (12),
//! `sin_f32_within_micro` and `cos_f32_within_micro` the FPU (11) with the
//! codes Sin (9) and Cos (10) over `|x| <= 2π`, `pow_f32_within_micro` the FPU
//! logarithm (code 8) of the base, the Mul0 unit (13) by the exponent and the
//! Exp unit in turn, and `softmax_f32_within_micro` the reduce unit FloatMax
//! (4), the FMA SubF (2), the Exp unit, the reduce unit FloatAdd (3) and the
//! FPU Div (1) in turn. Expected: each value within the tolerance of the
//! official EDF task of the same function. The other binary32 functions and the
//! binary64 functions keep this body on the host.

#![feature(adt_const_params)]
#![feature(const_clone)]
#![feature(const_cmp)]
#![cfg_attr(bootstrap, allow(dead_code, unused_imports))]
#![feature(const_trait_impl)]
#![feature(core_float_math)]
#![feature(derive_const)]
#![feature(macro_metavar_expr_concat)]
#![no_std]

pub mod consts;
mod elementary;
mod intrinsics;
mod reduced;

pub use self::consts::Tolerance;
pub use self::elementary::Elementary;
pub use self::intrinsics::Name;
pub use self::reduced::Reduced;
