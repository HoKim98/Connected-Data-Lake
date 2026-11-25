//! The tensor extension instruction set of PolyASM: the products of two
//! matrices of narrow elements a tensor unit multiplies into a wide
//! accumulator. The BF16, FP8 E4M3 and FP8 E5M2 products sum in binary32 and
//! commit binary32 elements, BF16 elements nearest even, or binary32 elements
//! scaled by one factor; the INT8 product sums and commits wrapping 32-bit
//! integers; and the grouped BF16 product takes each row of its left matrix
//! into the right matrix its route names.
//!
//! Each function is an `extern "polyasm" fn` of the namespace
//! [`consts::NAMESPACE`] whose body is its fallback: each narrow float element
//! widens through the lane set and each product sums in the core
//! instructions, since the binary32 product of the matrix set takes binary32
//! slices and no set holds an allocator for widened operands; a machine spells
//! each function it accelerates with an engine of its own and every other one
//! through that body. A product takes the extents and the row strides of
//! [`Shape`] of the matrix set and sums the products of each row of `a` and
//! each column of `b` in the order of their depth. A machine that accelerates
//! this set spells an engine for every [`Name`].
//!
//! The tensor unit of an RNGD card spells this set: the DPE multiplies the
//! rows its stream carries into the operand its TRF holds, and its commit
//! writes binary32 or BF16 elements and scales them in its epilogue.
//! polytime-machine-npu spells `gemm_bf16` and `gemm_bf16_bf16` on the
//! General Matrix Multiply row of the DPE and keeps the scaled, the FP8, the
//! INT8 and the grouped products on these bodies: that row holds F32 and
//! BF16 elements and a unit scale.

#![cfg_attr(bootstrap, allow(dead_code, unused_imports))]
#![no_std]

pub mod consts;

use ::core::str::FromStr;
use ::polyasm_plugin_lane as lane;
use ::polyasm_plugin_matrix::Shape;

/// Declares the names of the functions of this set: the variants of
/// [`Name`].
macro_rules! tensor {
    ($($variant:ident = $name:ident;)+) => {
        /// One function of this set.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum Name {
            $($variant,)+
        }

        /// Answers the function of each name.
        impl FromStr for Name {
            type Err = ();

            fn from_str(name: &str) -> Result<Self, ()> {
                match name {
                    $(stringify!($name) => Ok(Self::$variant),)+
                    _ => Err(()),
                }
            }
        }
    };
}

tensor! {
    GemmBf16 = gemm_bf16;
    GemmBf16Bf16 = gemm_bf16_bf16;
    GemmScaledBf16 = gemm_scaled_bf16;
    GemmF8e4m3 = gemm_f8e4m3;
    GemmF8e5m2 = gemm_f8e5m2;
    GemmI8 = gemm_i8;
    GemmGroupedBf16 = gemm_grouped_bf16;
}

/// Writes into `c` the commit of the sum, from `zero`, of the products of
/// each row of `a` and each column of `b` of the extents `shape`.
#[inline(always)]
fn product<T: Copy, S: Copy, D>(
    shape: Shape,
    (a, b, c): (&[T], &[T], &mut [D]),
    zero: S,
    fused: impl Fn(S, T, T) -> S,
    commit: impl Fn(S) -> D,
) {
    let Shape {
        rows,
        columns,
        depth,
        strides: [across, down, out],
    } = shape;
    for row in 0..rows {
        for column in 0..columns {
            let mut sum = zero;
            for index in 0..depth {
                sum = fused(
                    sum,
                    a[row * across + index],
                    b[index * down + column],
                );
            }
            c[row * out + column] = commit(sum);
        }
    }
}

/// Answers `sum` plus the product of the BF16 elements `x` and `y`.
#[inline(always)]
fn bf16(sum: f32, x: u16, y: u16) -> f32 {
    sum + lane::__widen_bf16(x) * lane::__widen_bf16(y)
}

/// Writes the product `a · b` of the BF16 elements of the extents `shape` into
/// the binary32 elements of `c`.
///
/// RNGD: the TUC Start command (opcode 16) of the Register File Load form
/// (unit mask 577) loads the BF16 panel of `b` from slice SRAM into the TRF of
/// each slice, sixteen weight channels a slice; the Start of the Product form
/// (unit mask 39) streams the BF16 rows of `a` (fetch conversion 8) through
/// the DPE, whose MAC rows sum each pair in binary32, and its Commit writes
/// one 32-byte packet of eight F32 channel sums a row and entry (Output F32);
/// DMA_W commands (opcode 22) carry the panels in and the result out, and the
/// Wait command (opcode 17) on each Start closes it. Expected: each sum in
/// binary32 in the order of the DPE accumulators: equal to the fallback within
/// the rounding of the summation order, bits equal on exact sums.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(tensor, gemm_bf16)]
pub extern "polyasm" fn __gemm_bf16(
    shape: Shape,
    a: &[u16],
    b: &[u16],
    c: &mut [f32],
) {
    self::product(shape, (a, b, c), 0.0, self::bf16, |sum| sum);
}

/// Writes the product `a · b` of the BF16 elements of the extents `shape` into
/// the BF16 elements of `c`, each sum rounded once, nearest even.
///
/// RNGD: the product of gemm_bf16 whose Commit casts each sum to BF16 (Output
/// Bf16, VRU cast 0x16, nearest even). Expected: each sum of gemm_bf16 rounded
/// once to BF16: bits equal where the binary32 sums are equal.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(tensor, gemm_bf16_bf16)]
pub extern "polyasm" fn __gemm_bf16_bf16(
    shape: Shape,
    a: &[u16],
    b: &[u16],
    c: &mut [u16],
) {
    self::product(shape, (a, b, c), 0.0, self::bf16, |sum| {
        lane::__narrow_bf16(sum)
    });
}

/// Writes `alpha` times the product `a · b` of the BF16 elements of the
/// extents `shape` into the binary32 elements of `c`.
///
/// RNGD: the product of gemm_bf16 in the Product Epilogue form (unit mask 47):
/// the epilogue multiplies each committed sum by `alpha` in the scalar word of
/// its Mul0 unit (13). Expected: `alpha` times each sum of gemm_bf16, rounded
/// once.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(tensor, gemm_scaled_bf16)]
pub extern "polyasm" fn __gemm_scaled_bf16(
    alpha: f32,
    shape: Shape,
    a: &[u16],
    b: &[u16],
    c: &mut [f32],
) {
    self::product(shape, (a, b, c), 0.0, self::bf16, |sum| alpha * sum);
}

/// Writes the product `a · b` of the FP8 E4M3 elements of the extents `shape`
/// into the binary32 elements of `c`.
///
/// RNGD: the product of gemm_bf16 over FP8 E4M3 elements: the TRF holds the
/// E4M3 panel of `b` and the stream of `a` takes fetch conversion 6 (FP8
/// E4M3); the sums in binary32, Commit F32. Expected: each sum in binary32
/// within the rounding of the summation order of the DPE.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(tensor, gemm_f8e4m3)]
pub extern "polyasm" fn __gemm_f8e4m3(
    shape: Shape,
    a: &[u8],
    b: &[u8],
    c: &mut [f32],
) {
    self::product(
        shape,
        (a, b, c),
        0.0,
        |sum, x, y| sum + lane::__widen_f8e4m3(x) * lane::__widen_f8e4m3(y),
        |sum| sum,
    );
}

/// Writes the product `a · b` of the FP8 E5M2 elements of the extents `shape`
/// into the binary32 elements of `c`.
///
/// RNGD: the product of gemm_bf16 over FP8 E5M2 elements: the TRF holds the
/// E5M2 panel of `b` and the stream of `a` takes fetch conversion 7 (FP8
/// E5M2); the sums in binary32, Commit F32. Expected: each sum in binary32
/// within the rounding of the summation order of the DPE.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(tensor, gemm_f8e5m2)]
pub extern "polyasm" fn __gemm_f8e5m2(
    shape: Shape,
    a: &[u8],
    b: &[u8],
    c: &mut [f32],
) {
    self::product(
        shape,
        (a, b, c),
        0.0,
        |sum, x, y| sum + lane::__widen_f8e5m2(x) * lane::__widen_f8e5m2(y),
        |sum| sum,
    );
}

/// Writes the product `a · b` of the INT8 elements of the extents `shape` into
/// the 32-bit elements of `c`, the sums wrapping.
///
/// RNGD: the product of gemm_bf16 over INT8 elements: the TRF holds the INT8
/// panel of `b`, the stream of `a` takes fetch conversion 4 (I8), the MAC rows
/// sum in 32-bit integer accumulators, and the Commit writes I32. Expected:
/// each wrapping 32-bit sum: bits equal.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(tensor, gemm_i8)]
pub extern "polyasm" fn __gemm_i8(
    shape: Shape,
    a: &[i8],
    b: &[i8],
    c: &mut [i32],
) {
    self::product(
        shape,
        (a, b, c),
        0,
        |sum: i32, x, y| sum.wrapping_add(i32::from(x) * i32::from(y)),
        |sum| sum,
    );
}

/// Writes into each row of `c` the product of the row of `a` at its place and
/// the matrix of `b` its element of `routes` names: matrix `g` of `b` spans
/// `shape.depth` rows from row `g · shape.depth` on.
///
/// RNGD: the product of gemm_bf16 in the Product Route form (unit mask 55):
/// each row of `a` reaches the TRF panel of the matrix of `b` its route names,
/// the panels of the routed matrices loaded through the Register File Load
/// form, and the vector route adds the K-group packets ahead of Commit.
/// Expected: each row of gemm_bf16 against its routed matrix, equal within the
/// rounding of the summation order.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(tensor, gemm_grouped_bf16)]
pub extern "polyasm" fn __gemm_grouped_bf16(
    shape: Shape,
    routes: &[usize],
    a: &[u16],
    b: &[u16],
    c: &mut [f32],
) {
    let Shape {
        rows,
        depth,
        strides: [across, down, out],
        ..
    } = shape;
    for (row, &route) in routes.iter().enumerate().take(rows) {
        self::product(
            Shape { rows: 1, ..shape },
            (
                &a[row * across..],
                &b[route * depth * down..],
                &mut c[row * out..],
            ),
            0.0,
            self::bf16,
            |sum| sum,
        );
    }
}
