//! The lane extension instruction set of PolyASM: the instructions of a
//! vector unit over runs of lanes. They widen the bits of a BF16, binary16,
//! FP8 E4M3 or FP8 E5M2 lane to binary32 and narrow binary32 back to each
//! form, nearest even, and to FP8 E4M3 holding a value past its range at its
//! largest finite magnitude; widen 8-bit and 16-bit integers to 32 bits and
//! narrow 32-bit integers to 8 and 16 bits, saturating; take the bitwise and,
//! or and exclusive or and the shifts of 32-bit lanes, the wrapping sum and
//! product of 32-bit integer lanes and the scale of binary32 lanes by one
//! factor; fold each row of a block to its sum, its maximum or its minimum; and
//! transpose a block of 16-bit or 32-bit elements.
//!
//! Each function is an `extern "polyasm" fn` of the namespace
//! [`consts::NAMESPACE`] whose body is its fallback: a machine spells each
//! function it accelerates with an engine of its own and every other one
//! through that body. A run function writes each element of its last slice
//! from the elements at its place, up to the shortest of its slices. The body
//! of a run calls the vector set over whole vectors of lanes, the body of a
//! row fold the matrix set or the vector set over each row, and the body of a
//! transpose one strided copy of the transfer set; the lane forms of one
//! value stand in the core instructions, since no other set carries them,
//! and a run of a lane form calls the function of one lane of that form. A
//! machine that accelerates this set spells an engine for every [`Name`].
//!
//! The vector unit of an RNGD card spells this set, each function one TUC
//! Start of the Vector form over one Main image of the unit, the comment
//! above each function naming its fetch conversion, its unit and its commit
//! cast: the lane forms are the fetch forms of its register-file readers and
//! the commit forms of its commit unit, the bitwise functions its Logic
//! cluster and its Xor, Lshift and Rshift units, the integer functions its
//! FXP cluster, the scale its Mul0 unit, the row functions its reduce unit,
//! and the transpose the transpose engine of its route; the fills are the
//! padded tail flit of every run, and the select, rotate, gated, clamped,
//! RMS normalize, quantize and scan functions the Select, Rotate, Gated,
//! Normalize, Quantize and Scan rows of the unit in the compositions of the
//! official tasks, their fallbacks through the vector, function and matrix
//! sets. The other units of
//! the vector unit spell instructions of other sets, each of the same
//! meaning: the FMA AddF, SubF and MulF, the Divider, the Clip Add, Clip Max
//! and Clip Min units the binary32 zip of the vector set, the FPU square
//! root its binary32 map, the reduce unit over one row its binary32 fold,
//! the FMA over a pair of runs `axpy` of the matrix set, the Exp unit and
//! the FPU sine and cosine the math set, and the FPU logarithm, hyperbolic
//! tangent, sigmoid and error function the function set.

#![expect(
    clippy::as_conversions,
    reason = "a lane form takes its fields as the bits of one word, which \
              `as` keeps"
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

mod clamped;
mod compact;
pub mod consts;
mod dequantize;
mod encoding;
mod fill;
mod gated;
mod intrinsics;
mod normalize;
mod pool;
mod quantize;
mod reach;
mod rotate;
mod rows;
mod scale;
mod scan;
mod select;
mod top;
mod transpose;
mod words;

pub use self::clamped::Clamped;
pub use self::compact::Compact;
pub use self::dequantize::Dequantize;
pub use self::encoding::{
    Bf16, E2m1, E8m0, Encoding, F8e4m3, F8e5m2, F16, Mxfp4,
};
pub use self::fill::Fill;
pub use self::gated::Gated;
pub use self::intrinsics::{Name, Window};
pub use self::normalize::Normalize;
pub use self::pool::Pool;
pub use self::quantize::Quantize;
pub use self::reach::Reach;
pub use self::rotate::Rotate;
pub use self::rows::Rows;
pub use self::scale::Scale;
pub use self::scan::Scan;
pub use self::select::Select;
pub use self::top::Top;
pub use self::transpose::Transpose;
pub use self::words::Words;
