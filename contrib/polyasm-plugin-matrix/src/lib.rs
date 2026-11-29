//! The matrix extension instruction set of PolyASM: the dot product, `axpy`,
//! the product of two matrices and the sum over `i32`, `i64`, `f32` and `f64`
//! elements.
//!
//! Each function is an `extern "polyasm" fn` of the namespace
//! [`consts::NAMESPACE`] whose body, in the core instructions, is its fallback:
//! a machine spells each function it accelerates with an engine of its own and
//! every other one through that body. Integer elements wrap as the integer
//! instructions of WebAssembly do. A machine that accelerates this set spells
//! an engine for every [`Name`].
//!
//! An RNGD card spells the binary32 and 32-bit integer functions of this
//! set, the binary32 sums in their `within_milli` class: `gemm` on the DPE,
//! the TUC Start command (opcode 16) of the Register File Load form (unit
//! mask 577) loading the panels of `b` into the TRF of each slice and the Start
//! of the Product form (unit mask 39) streaming the rows of `a` through the MAC
//! rows, which sum in binary32 and commit F32 packets of eight channels; `sum`,
//! `dot` and `axpy` on the vector unit, one Start of the Vector form (unit mask
//! 43): `sum` the reduce unit with FloatAdd (3) or IntAdd (0), `dot` the FMA
//! MulF (3) or the FXP Mul (8) ahead of that reduce, and `axpy` the Mul0 unit
//! (13) with `alpha` in its scalar word ahead of the FMA AddF (1) or the FXP
//! Mul and Add (8, 6) over a pair of runs; DMA_W commands (opcode 22) carry the
//! operands in and the result out and the Wait command (opcode 17) on each
//! Start closes it. Expected: the integer functions bits equal to this body,
//! and the binary32 sums within one part in a thousand of it. The 64-bit
//! elements keep this body on the host.

#![feature(adt_const_params)]
#![feature(const_clone)]
#![feature(const_cmp)]
#![feature(const_trait_impl)]
#![feature(derive_const)]
#![feature(macro_metavar_expr_concat)]
#![no_std]

pub mod consts;

mod axpy;
mod dot;
mod intrinsics;
mod sum;

pub use self::axpy::Axpy;
pub use self::dot::{Dot, Dots};
pub use self::intrinsics::{Name, Shape};
pub use self::sum::Sum;
