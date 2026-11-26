//! The vector extension instruction set of PolyASM: the 128-bit vector
//! instructions of WebAssembly over lanes, the element-wise map, zip and
//! reduce over binary32 and binary64 slices, the gather of 32-bit elements
//! through 32-bit indices, into a slice, summed or into the sixteen lanes of
//! one vector, and the masks of the byte comparisons over a run of up to 64
//! bytes, one bit a byte.
//!
//! Each function is an `extern "polyasm" fn` of the namespace
//! [`consts::NAMESPACE`] whose body, in the core instructions, is its fallback:
//! a machine spells each function it accelerates with an engine of its own and
//! every other one through that body. A vector function takes the name of its
//! WebAssembly instruction with `_` in place of `.`, and holds the 128 bits of
//! each vector as an array of lanes whose type names the interpretation the
//! instruction gives them, as [`I8x16`] and [`U8x16`] do for the signed and the
//! unsigned one; lane `k` holds the bits from `k` times the lane width on. A
//! machine that accelerates this set spells an engine for every [`Name`].
//!
//! The vector unit of an RNGD card spells the binary32 slices of this set,
//! each one TUC Start command (opcode 16) of the Vector form (unit mask 43)
//! over one Main image, between DMA_W commands (opcode 22) whose direct
//! descriptors carry the slices into slice SRAM and the result back, and the
//! Wait command (opcode 17) on the Start, fetch conversion 0 and commit cast
//! 0 (F32). `zip_f32` routes each pair of flits through the unit of its
//! operation: the FMA unit (10) with AddF (1), SubF (2) or MulF (3), the
//! Clip Add unit (16) for a sum of two runs, the Divider (15), and the Clip
//! Max (17) and Clip Min (18) units; `map_f32` takes the FPU (11) with the
//! code Sqrt (2) for the square root; and `reduce_f32` takes the reduce unit
//! with FloatAdd (3) or FloatMax (4) over its one row. Expected: each lane
//! operation bits equal to this body, and a fold equal within the rounding
//! of the order of the reduce tree. The 128-bit and 512-bit lane functions
//! and the binary64 slices keep this body on the host: one vector costs less
//! there than one card call.

#![expect(
    clippy::as_conversions,
    reason = "WebAssembly converts lanes as `as` does, saturating to the \
              target and rounding to nearest"
)]
#![feature(adt_const_params)]
#![feature(const_clone)]
#![feature(const_cmp)]
#![feature(const_trait_impl)]
#![cfg_attr(bootstrap, allow(dead_code, unused_imports))]
#![feature(core_float_math)]
#![feature(derive_const)]
#![feature(float_minimum_maximum)]
#![feature(macro_metavar_expr_concat)]
#![no_std]

pub mod consts;

mod all;
mod any;
mod bitmask;
mod bitselect;
mod compare;
mod dot;
mod elements;
mod extadd;
mod extend;
mod extmul;
mod extract;
mod fold;
mod fused;
mod gather;
mod intrinsics;
mod load;
mod lookup;
mod map;
mod mask;
mod masks;
mod narrow;
mod pairs;
mod replace;
mod select;
mod shift;
mod shuffle;
mod splat;
mod store;
mod summed;
mod swizzle;
mod zero;
mod zip;

pub use self::all::AllTrue;
pub use self::any::AnyTrue;
pub use self::bitmask::Bitmask;
pub use self::bitselect::Bitselect;
pub use self::compare::Compare;
pub use self::dot::Dot;
pub use self::elements::Elements;
pub use self::extadd::Extadd;
pub use self::extend::Extend;
pub use self::extmul::Extmul;
pub use self::extract::Extract;
pub use self::fold::Fold;
pub use self::fused::{Coded, Fused, GatedRaised, Raised};
pub use self::gather::Gather;
pub use self::intrinsics::{
    Binary, F32x4, F32x16, F64x2, F64x8, I8x16, I16x8, I32x4, I32x16, I64x2,
    I64x8, Name, U8x16, U16x8, U16x16, U16x32, U32x4, U32x16, U64x2, Unary,
};
pub use self::load::Load;
pub use self::lookup::Lookup;
pub use self::map::Map;
pub use self::mask::ValueMask;
pub use self::masks::PairMask;
pub use self::narrow::Narrow;
pub use self::pairs::Pairs;
pub use self::replace::Replace;
pub use self::select::Blend;
pub use self::shift::Shift;
pub use self::shuffle::Shuffle;
pub use self::splat::Splat;
pub use self::store::Store;
pub use self::summed::Summed;
pub use self::swizzle::Swizzle;
pub use self::zero::Zero;
pub use self::zip::Zip;
