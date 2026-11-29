//! The low functions of this set: every `extern "polyasm" fn` of the
//! namespace [`NAMESPACE`](crate::consts::NAMESPACE) and the bodies it
//! runs.

use ::core::{
    array,
    f32::math as binary32,
    f64::math as binary64,
    marker::ConstParamTy,
    ops::{Add, Mul},
    str::FromStr,
};

/// Sixteen lanes of `i8`.
pub type I8x16 = [i8; 16];
/// Sixteen lanes of `u8`.
pub type U8x16 = [u8; 16];
/// Eight lanes of `i16`.
pub type I16x8 = [i16; 8];
/// Eight lanes of `u16`.
pub type U16x8 = [u16; 8];
/// Sixteen lanes of `u16`.
pub type U16x16 = [u16; 16];
/// Thirty-two lanes of `u16`.
pub type U16x32 = [u16; 32];
/// Four lanes of `i32`.
pub type I32x4 = [i32; 4];
/// Four lanes of `u32`.
pub type U32x4 = [u32; 4];
/// Two lanes of `i64`.
pub type I64x2 = [i64; 2];
/// Two lanes of `u64`.
pub type U64x2 = [u64; 2];
/// Four lanes of `f32`.
pub type F32x4 = [f32; 4];
/// Two lanes of `f64`.
pub type F64x2 = [f64; 2];
pub type F32x16 = [f32; 16];
pub type F64x8 = [f64; 8];
pub type I32x16 = [i32; 16];
/// Sixteen lanes of `u32`.
pub type U32x16 = [u32; 16];
pub type I64x8 = [i64; 8];

/// One operation over one element of a map, as the WebAssembly operation of
/// its name.
#[derive(Copy, Debug, ConstParamTy)]
#[derive_const(Clone, PartialEq, Eq)]
pub enum Unary {
    Abs,
    Neg,
    Sqrt,
    Ceil,
    Floor,
    Trunc,
    Nearest,
}

/// One operation over two elements of a zip or a reduce, as the WebAssembly
/// operation of its name.
#[derive(Copy, Debug, ConstParamTy)]
#[derive_const(Clone, PartialEq, Eq)]
pub enum Binary {
    Add,
    Sub,
    Mul,
    Div,
    Min,
    Max,
    Copysign,
}

/// The WebAssembly operations over one floating-point element type.
trait Float: Copy {
    /// Answers the operation `OP` over `self`.
    fn unary<const OP: Unary>(self) -> Self;

    /// Answers the operation `OP` over `self` and `other`.
    fn binary<const OP: Binary>(self, other: Self) -> Self;
}

/// Implements [`Float`] for each floating-point type through its math.
macro_rules! floats {
    ($($ty:ident $math:ident),+) => {$(
        impl Float for $ty {
            #[inline(always)]
            fn unary<const OP: Unary>(self) -> $ty {
                match OP {
                    Unary::Abs => self.abs(),
                    Unary::Neg => -self,
                    Unary::Sqrt => $math::sqrt(self),
                    Unary::Ceil => $math::ceil(self),
                    Unary::Floor => $math::floor(self),
                    Unary::Trunc => $math::trunc(self),
                    Unary::Nearest => $math::round_ties_even(self),
                }
            }

            #[inline(always)]
            fn binary<const OP: Binary>(self, other: $ty) -> $ty {
                match OP {
                    Binary::Add => self + other,
                    Binary::Sub => self - other,
                    Binary::Mul => self * other,
                    Binary::Div => self / other,
                    Binary::Min => self.minimum(other),
                    Binary::Max => self.maximum(other),
                    Binary::Copysign => self.copysign(other),
                }
            }
        }
    )+};
}

floats!(f32 binary32, f64 binary64);

/// Declares the functions of this set, each with the rule of its body, the
/// types of its lanes and the operation of the rule: the variants of
/// [`Name`] and the `extern "polyasm" fn` of each.
macro_rules! vector {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
        /// One function of this set.
        #[derive(Copy, Debug, ConstParamTy)]
        #[derive_const(Clone, PartialEq, Eq)]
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

        $(#[cfg(not(bootstrap))] vector!(@$rule $types $name $($op)?);)+
    };
    (@shuffle ($v:ty) $name:ident) => {
        /// Answers in each lane `k` the lane `lanes[k]` of `a` followed by
        /// `b`.
        // RNGD: the transpose engine of the vector route permutes the lanes of
        // a run; one vector of 128 bits costs less on the host than one card
        // call, so the machine keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            a: $v,
            b: $v,
            lanes: U8x16,
        ) -> $v {
            array::from_fn(|k| match usize::from(lanes[k]) {
                lane @ 0..16 => a[lane],
                lane => b[lane - 16],
            })
        }
    };
    (@swizzle ($v:ty) $name:ident) => {
        /// Answers in each lane `k` the lane `lanes[k]` of `a`, and zero
        /// past the last lane of `a`.
        // RNGD: the transpose engine of the vector route permutes the lanes of
        // a run; one vector of 128 bits costs less on the host than one card
        // call, so the machine keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            a: $v,
            lanes: U8x16,
        ) -> $v {
            array::from_fn(|k| {
                a.get(usize::from(lanes[k])).copied().unwrap_or_default()
            })
        }
    };
    (@splat ($v:ty: $t:ty) $name:ident) => {
        /// Answers the vector whose every lane holds `value`.
        // RNGD: one register row of the register file read by every lane; one
        // vector of 128 bits costs less on the host than one card call, so the
        // machine keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(value: $t) -> $v {
            [value; _]
        }
    };
    (@extract ($v:ty => $r:ty) $name:ident) => {
        /// Answers the lane `lane` of `a`, widened.
        // RNGD: the read of one lane of a register row; one vector of 128 bits
        // costs less on the host than one card call, so the machine keeps this
        // body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v, lane: usize) -> $r {
            a[lane].into()
        }
    };
    (@extract ($v:ty: $t:ty) $name:ident) => {
        /// Answers the lane `lane` of `a`.
        // RNGD: the read of one lane of a register row; one vector of 128 bits
        // costs less on the host than one card call, so the machine keeps this
        // body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v, lane: usize) -> $t {
            a[lane]
        }
    };
    (@replace ($v:ty: $t:ty) $name:ident) => {
        /// Answers `a` with `value` in its lane `lane`.
        // RNGD: the write of one lane of a register row; one vector of 128 bits
        // costs less on the host than one card call, so the machine keeps this
        // body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            a: $v,
            lane: usize,
            value: $t,
        ) -> $v {
            let mut a = a;
            a[lane] = value;
            a
        }
    };
    (@map ($v:ty => $r:ty) $name:ident $op:expr) => {
        /// Answers in each lane the operation over the lane of `a`.
        // RNGD: the FMA unit, the FPU (Sqrt, code 2) and the FXP cluster of the
        // vector unit, the conversions through its fetch conversion and its
        // commit cast; one vector of 128 bits costs less on the host than one
        // card call, so the machine keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v) -> $r {
            a.map($op)
        }
    };
    (@apply ($v:ty => $r:ty) $name:ident $op:expr) => {
        /// Answers the operation of its name over every lane of `a` together.
        // RNGD: the Exp unit (12) of the vector unit over the lanes; one
        // vector costs less on the host than one card call, so the machine
        // keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v) -> $r {
            ($op)(a)
        }
    };
    (@unpack ($v:ty => $r:ty) $name:ident $op:expr) => {
        /// Answers the elements of the codes packed in the lanes of `a`, two
        /// a lane, the low code first.
        // RNGD: the dequantization Main of the official mid_tokenwise_moe
        // tasks (mxfp4.py:717-781) fetches each code byte as its pair of the
        // pair table on context 1 and commits BF16 (VRU cast 0x16); one
        // vector costs less on the host than one card call, so the machine
        // keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v) -> $r {
            ($op)(a)
        }
    };
    (@map ($v:ty) $name:ident $op:expr) => {
        vector!(@map ($v => $v) $name $op);
    };
    (@zip ($v:ty) $name:ident $op:expr) => {
        /// Answers in each lane the operation over the lanes of `a` and `b`.
        // RNGD: the FMA AddF, SubF and MulF, the divider, the Clip Add, Clip
        // Max and Clip Min units, the Logic cluster and the FXP cluster of the
        // vector unit; one vector of 128 bits costs less on the host than one
        // card call, so the machine keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v, b: $v) -> $v {
            self::zip(a, b, $op)
        }
    };
    (@foldpairs ($v:ty) $name:ident $op:expr) => {
        /// Answers each block of twice `half` lanes, `half` the operation
        /// names, as the sums of the lane pairs `half` apart in the block of
        /// `a` at its place and then those of `b`: one step of the halving of
        /// the lanes of many vectors together, each lane summed as the halves
        /// of its own vector sum it.
        // RNGD: the transpose engine of the vector route interleaves the
        // blocks of the two runs and the FMA AddF of the vector unit sums the
        // pairs; one vector costs less on the host than one card call, so the
        // machine keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v, b: $v) -> $v {
            let half: usize = $op;
            array::from_fn(|k| {
                let (block, at) = (k / (2 * half) * (2 * half), k % (2 * half));
                let (from, lane) = match at < half {
                    true => (&a, block + at),
                    false => (&b, block + at - half),
                };
                from[lane] + from[lane + half]
            })
        }
    };
    (@fused ($v:ty) $name:ident $op:expr) => {
        /// Answers in each lane the operation over the lanes of `a`, `b`
        /// and `c`.
        // RNGD: the FMA unit of the vector unit, one rounding; one vector of
        // 128 bits costs less on the host than one card call, so the machine
        // keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            a: $v,
            b: $v,
            c: $v,
        ) -> $v {
            array::from_fn(|k| ($op)(a[k], b[k], c[k]))
        }
    };
    (@compare ($v:ty => $r:ty) $name:ident $op:expr) => {
        /// Answers in each lane all ones where the comparison holds of the
        /// lanes of `a` and `b`, and zero elsewhere.
        // RNGD: the Clip units comparing into the mask of the Logic cluster;
        // one vector of 128 bits costs less on the host than one card call, so
        // the machine keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v, b: $v) -> $r {
            self::zip(a, b, |x, y| if ($op)(x, y) { !0 } else { 0 })
        }
    };
    (@compare ($v:ty) $name:ident $op:expr) => {
        vector!(@compare ($v => $v) $name $op);
    };
    (@shift ($v:ty) $name:ident $op:expr) => {
        /// Answers each lane of `a` shifted by `count` modulo the lane width.
        // RNGD: the Lshift and Rshift units of the vector unit; one vector of
        // 128 bits costs less on the host than one card call, so the machine
        // keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v, count: u32) -> $v {
            a.map(|x| ($op)(x, count))
        }
    };
    (@select ($v:ty) $name:ident) => {
        /// Answers the bits of `a` where `c` holds ones, and those of `b`
        /// where `c` holds zeros.
        // RNGD: the Select of the Logic cluster; one vector of 128 bits costs
        // less on the host than one card call, so the machine keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            a: $v,
            b: $v,
            c: $v,
        ) -> $v {
            array::from_fn(|k| (a[k] & c[k]) | (b[k] & !c[k]))
        }
    };
    (@bitselect ($v:ty: $m:ty) $name:ident) => {
        /// Answers the bits of each lane of `a` where `c` holds ones, and
        /// those of `b` where `c` holds zeros.
        // RNGD: the And, Or and Xor of the Logic cluster; one vector of 128
        // bits costs less on the host than one card call, so the machine keeps
        // this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            a: $v,
            b: $v,
            c: $m,
        ) -> $v {
            array::from_fn(|k| {
                let (x, y, mask) = (a[k].to_bits(), b[k].to_bits(), c[k]);
                let mask = mask.cast_unsigned();
                f32::from_bits((x & mask) | (y & !mask))
            })
        }
    };
    (@load ($v:ty: $t:ty) $name:ident) => {
        /// Answers the elements of `from` in the first lanes, as many as the
        /// lanes hold, and zero in each lane past them.
        // RNGD: a DMA_W descriptor (opcode 22) from card memory into slice
        // SRAM; one vector of 128 bits costs less on the host than one card
        // call, so the machine keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(from: &[$t]) -> $v {
            array::from_fn(|k| from.get(k).copied().unwrap_or_default())
        }
    };
    (@loadwide ($v:ty: $t:ty) $name:ident $op:expr) => {
        /// Answers the elements of `from` through the operation in the first
        /// lanes, as many as the lanes hold, and zero in each lane past them.
        // RNGD: a DMA_W descriptor (opcode 22) from card memory into slice
        // SRAM, widened through the fetch conversion of the vector unit; one
        // vector costs less on the host than one card call, so the machine
        // keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(from: &[$t]) -> $v {
            array::from_fn(|k| from.get(k).map_or(0.0, |&it| ($op)(it)))
        }
    };
    (@storenarrow ($v:ty: $t:ty) $name:ident $op:expr) => {
        /// Writes the first lanes of `a` through the operation into the
        /// elements of `to`, as many as `to` holds up to the lanes of `a`.
        // RNGD: the commit cast of the vector unit (VRU cast 0x16), then a
        // DMA_W descriptor (opcode 22) from slice SRAM into card memory; one
        // vector costs less on the host than one card call, so the machine
        // keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(to: &mut [$t], a: $v) {
            for (to, x) in to.iter_mut().zip(a) {
                *to = ($op)(x);
            }
        }
    };
    (@store ($v:ty: $t:ty) $name:ident) => {
        /// Writes the first lanes of `a` into the elements of `to`, as many
        /// as `to` holds up to the lanes of `a`.
        // RNGD: a DMA_W descriptor (opcode 22) from slice SRAM into card
        // memory; one vector of 128 bits costs less on the host than one card
        // call, so the machine keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(to: &mut [$t], a: $v) {
            for (to, x) in to.iter_mut().zip(a) {
                *to = x;
            }
        }
    };
    (@mask ($t:ty: $m:ty) $name:ident $op:expr) => {
        /// Answers one at each bit `k` where the comparison holds of the
        /// element `k` of `a` and `value`, over the first elements of `a`, as
        /// many as the bits hold, and zero at each bit past them.
        // RNGD: the Clip compare and the Logic cluster packing the mask bits;
        // one vector of 128 bits costs less on the host than one card call, so
        // the machine keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: &[$t], value: $t) -> $m {
            let bits = a.iter().zip(0..<$m>::BITS);
            bits.fold(0, |mask, (&x, k)| mask | <$m>::from(($op)(x, value)) << k)
        }
    };
    (@masks ($t:ty: $m:ty) $name:ident $op:expr) => {
        /// Answers one at each bit `k` where the comparison holds of the
        /// elements `k` of `a` and `b`, over the first elements of both, as
        /// many as the bits hold, and zero at each bit past them.
        // RNGD: the Clip compare and the Logic cluster packing the mask bits;
        // one vector of 128 bits costs less on the host than one card call, so
        // the machine keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: &[$t], b: &[$t]) -> $m {
            let bits = a.iter().zip(b).zip(0..<$m>::BITS);
            bits.fold(0, |mask, ((&x, &y), k)| {
                mask | <$m>::from(($op)(x, y)) << k
            })
        }
    };
    (@any ($v:ty) $name:ident) => {
        /// Answers `true` where a bit of `a` holds one.
        // RNGD: the reduce unit over the mask lanes; one vector of 128 bits
        // costs less on the host than one card call, so the machine keeps this
        // body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v) -> bool {
            a.iter().any(|&x| x != 0)
        }
    };
    (@all ($v:ty) $name:ident) => {
        /// Answers `true` where every lane of `a` holds a bit of one.
        // RNGD: the reduce unit over the mask lanes; one vector of 128 bits
        // costs less on the host than one card call, so the machine keeps this
        // body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v) -> bool {
            a.iter().all(|&x| x != 0)
        }
    };
    (@bitmask ($v:ty) $name:ident) => {
        /// Answers the sign bit of each lane `k` of `a` at the bit `k`.
        // RNGD: the reduce unit over the sign bits of the lanes; one vector of
        // 128 bits costs less on the host than one card call, so the machine
        // keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v) -> u32 {
            a.iter().rev().fold(0, |mask, &x| (mask << 1) | u32::from(x < 0))
        }
    };
    (@narrow ($v:ty => $r:ty) $name:ident $op:expr) => {
        /// Answers the lanes of `a` followed by those of `b`, each narrowed
        /// with saturation.
        // RNGD: the saturating commit cast of the vector unit; one vector of
        // 128 bits costs less on the host than one card call, so the machine
        // keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v, b: $v) -> $r {
            let n = a.len();
            array::from_fn(|k| ($op)(if k < n { a[k] } else { b[k - n] }))
        }
    };
    (@deinterleave ($v:ty) $name:ident $op:expr) => {
        /// Answers every other lane of `a` followed by `b` from the lane
        /// `$op` on: the lanes of `a` first.
        // RNGD: the transpose engine of the vector route takes every other
        // lane of both runs; one vector costs less on the host than one card
        // call, so the machine keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v, b: $v) -> $v {
            let n = a.len();
            array::from_fn(|k| {
                let at = 2 * k + $op;
                if at < n { a[at] } else { b[at - n] }
            })
        }
    };
    (@interleave ($v:ty => $r:ty) $name:ident $op:expr) => {
        /// Answers the lanes of `a` and of `b` in turn, the first of `a`
        /// first, each through the operation.
        // RNGD: the commit cast of the vector unit (VRU cast 0x16) of both
        // runs, the transpose engine of the vector route placing their lanes
        // in turn; one vector costs less on the host than one card call, so
        // the machine keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v, b: $v) -> $r {
            array::from_fn(|k| ($op)(if k % 2 == 0 { a[k / 2] } else { b[k / 2] }))
        }
    };
    (@extend ($v:ty => $r:ty) $name:ident $op:expr) => {
        /// Answers the lanes of `a` from the lane of the operation on, each
        /// widened.
        // RNGD: the widening fetch conversion of the vector unit; one vector of
        // 128 bits costs less on the host than one card call, so the machine
        // keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v) -> $r {
            array::from_fn(|k| a[k + $op].into())
        }
    };
    (@extmul ($v:ty => $r:ty) $name:ident $op:expr) => {
        /// Answers the products of the lanes of `a` and `b` from the lane of
        /// the operation on, each widened.
        // RNGD: the FXP cluster Mul over the widened lanes; one vector of 128
        // bits costs less on the host than one card call, so the machine keeps
        // this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v, b: $v) -> $r {
            array::from_fn(|k| self::product(a[k + $op], b[k + $op]))
        }
    };
    (@extadd ($v:ty => $r:ty) $name:ident) => {
        /// Answers the sums of each two adjacent lanes of `a`, widened.
        // RNGD: the FXP cluster adding pairs of widened lanes; one vector of
        // 128 bits costs less on the host than one card call, so the machine
        // keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v) -> $r {
            array::from_fn(|k| self::sum(a[2 * k], a[2 * k + 1]))
        }
    };
    (@dot ($v:ty => $r:ty) $name:ident) => {
        /// Answers the sums of the widened products of each two adjacent
        /// lanes of `a` and `b`, wrapping.
        // RNGD: the FXP cluster Mul and the reduce unit over pairs of lanes;
        // one vector of 128 bits costs less on the host than one card call, so
        // the machine keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v, b: $v) -> $r {
            array::from_fn(|k| {
                let low: i32 = self::product(a[2 * k], b[2 * k]);
                low.wrapping_add(self::product(a[2 * k + 1], b[2 * k + 1]))
            })
        }
    };
    (@dotadd ($v:ty => $r:ty) $name:ident) => {
        /// Answers in each lane `k` the lane of `c` plus the product of the
        /// BFloat16 lanes `2k + 1` of `a` and `b`, then plus the product of
        /// their lanes `2k`: each product exact, each sum rounded once to
        /// nearest even, a subnormal lane read and a subnormal sum answered
        /// as the zero of its sign.
        // RNGD: this body; one vector of 32 pairs costs less on the host than
        // one card call, so the machine keeps this body.
        // Expected: bits equal to this body (the AVX512-BF16 pair dot of the
        // EPYC 9355 answers this order on 3,200,000 of 3,200,000 lanes).
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            c: $r,
            a: $v,
            b: $v,
        ) -> $r {
            array::from_fn(|k| {
                let c = self::flushed(c[k]);
                let odd = self::brain(a[2 * k + 1], b[2 * k + 1], c);
                self::brain(a[2 * k], b[2 * k], odd)
            })
        }
    };
    (@dotwords ($v:ty => $r:ty) $name:ident) => {
        /// Answers [`__f32x16_dot_bf16x32_add`] of `c` and of the BFloat16
        /// lanes of `a` and `b`, two lanes a word of 32 bits, the lane `2k` in
        /// the low half of the word `k` and the lane `2k + 1` in its high
        /// half: the same bits, its operands passed as sixteen words.
        // RNGD: this body; one vector of 32 pairs costs less on the host than
        // one card call, so the machine keeps this body.
        // Expected: bits equal to `f32x16_dot_bf16x32_add` over the same
        // halves.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            c: $r,
            a: $v,
            b: $v,
        ) -> $r {
            let [a, b] = [a, b].map(|words| {
                array::from_fn(|k| {
                    let [l0, l1, h0, h1] = words[k / 2].to_le_bytes();
                    let half = if k % 2 == 0 { [l0, l1] } else { [h0, h1] };
                    u16::from_le_bytes(half)
                })
            });
            self::__f32x16_dot_bf16x32_add(c, a, b)
        }
    };
    (@dotlow ($v:ty => $r:ty) $name:ident) => {
        /// Answers [`__f32x16_dot_bf16x32_words_add`] of `c` and of the
        /// words of `a` and `b`, each word with its two halves swapped: the
        /// BFloat16 lane in the low half of the word `k` added into the lane
        /// `k` of `c` first, then the lane in its high half.
        // RNGD: this body; one vector of 32 pairs costs less on the host than
        // one card call, so the machine keeps this body.
        // Expected: bits equal to `f32x16_dot_bf16x32_words_add` over the
        // words with their halves swapped.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            c: $r,
            a: $v,
            b: $v,
        ) -> $r {
            let [a, b] = [a, b].map(|words| words.map(|it| it.rotate_left(16)));
            self::__f32x16_dot_bf16x32_words_add(c, a, b)
        }
    };
    (@dotcodes ($v:ty => $r:ty) $name:ident) => {
        /// Answers [`__f32x16_dot_bf16x32_add`] of `c`, of the BFloat16
        /// elements of `a` and of the E2M1 codes of the bytes of `codes`
        /// widened as [`__u16x32_widen_e2m1`] widens them, an element past
        /// either slice zero: the same bits, both runs read from their slices.
        // RNGD: this body; one vector of 32 pairs costs less on the host than
        // one card call, so the machine keeps this body.
        // Expected: bits equal to `f32x16_dot_bf16x32_add` over the widened
        // codes.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            c: $r,
            a: &[u16],
            codes: &[u8],
        ) -> $r {
            let a: $v = array::from_fn(|k| a.get(k).copied().unwrap_or(0));
            let codes = array::from_fn(|k| codes.get(k).copied().unwrap_or(0));
            self::__f32x16_dot_bf16x32_add(
                c,
                a,
                self::__u16x32_widen_e2m1(codes),
            )
        }
    };
    (@siluraise ($t:ty) $name:ident) => {
        /// Writes into each first element of `raised` the exponential of the
        /// negated BFloat16 element of `gate` at its place, as many as the
        /// two slices hold, a run of sixteen at a time: [`__f32x16_exp`] of
        /// [`__f32x16_sub`] from zero, the first pass of the gated SiLU of
        /// [`__bf16x64_silu_gated`]; the elements past them kept. The native
        /// code takes 64 lanes a step.
        // RNGD: the vector unit: the Exp row of the negated gate of the gated
        // tile, as the official MLP tiles compose it; a block of a row costs
        // less on the host than one card call, so the machine keeps this body.
        // Expected: bits equal to the composition of those functions.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            raised: &mut [f32],
            gate: &[$t],
        ) {
            let n = raised.len().min(gate.len());
            for start in (0..n).step_by(16) {
                let end = n.min(start + 16);
                let value = self::__f32x16_load_bf16(&gate[start..end]);
                let negated = self::__f32x16_sub([-0.0; 16], value);
                let lanes = self::__f32x16_exp(negated);
                self::__f32x16_store_partial(&mut raised[start..end], lanes);
            }
        }
    };
    (@silugated ($t:ty) $name:ident) => {
        /// Writes into each first element of `y` the gated SiLU of the
        /// BFloat16 elements of `gate` and `up` at its place over the
        /// exponentials of their negated gates in `raised`, as many as the
        /// four slices hold, a run of sixteen at a time: [`__f32x16_add`] of
        /// one, [`__f32x16_div`] of the gate by it, [`__f32x16_round_bf16`],
        /// [`__f32x16_mul`] by the up projection and [`__f32x16_store_bf16`],
        /// the second pass of the gated SiLU over the exponentials of
        /// [`__bf16x64_silu_raise`]; the elements past them kept. The native
        /// code takes 64 lanes a step.
        // RNGD: the vector unit: the Add, Div and Mul rows of the gated tile,
        // each narrowed by the commit cast (VRU cast 0x16), as the official
        // MLP tiles compose them; a block of a row costs less on the host
        // than one card call, so the machine keeps this body.
        // Expected: bits equal to the composition of those functions.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            y: &mut [$t],
            gate: &[$t],
            raised: &[f32],
            up: &[$t],
        ) {
            let n = y.len().min(gate.len()).min(raised.len()).min(up.len());
            for start in (0..n).step_by(16) {
                let end = n.min(start + 16);
                let value = self::__f32x16_load_bf16(&gate[start..end]);
                let lanes = self::__f32x16_load_partial(&raised[start..end]);
                let ups = self::__f32x16_load_bf16(&up[start..end]);
                let below = self::__f32x16_add([1.0; 16], lanes);
                let quotient = self::__f32x16_div(value, below);
                let act = self::__f32x16_round_bf16(quotient);
                let out = self::__f32x16_mul(act, ups);
                self::__f32x16_store_bf16(&mut y[start..end], out);
            }
        }
    };
    (@zero ($v:ty => $r:ty) $name:ident $op:expr) => {
        /// Answers the operation over each lane of `a`, followed by lanes of
        /// zero.
        // RNGD: the commit cast of the vector unit, the upper lanes zero; one
        // vector of 128 bits costs less on the host than one card call, so the
        // machine keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(a: $v) -> $r {
            array::from_fn(|k| a.get(k).map_or_else(Default::default, $op))
        }
    };
    (@elements ($t:ty) $name:ident $op:expr) => {
        /// Writes into each element of `to` the operation over the element
        /// of `from` at its place, through [`self::map`] of that operation.
        // RNGD: f32 on the vector unit: the Map Single row with the operation
        // of its name, one lane Main over the run between the DMA_W commands
        // (opcode 22) that load and commit it and the Wait (opcode 17); Abs and
        // Neg on the FMA unit, Sqrt on the FPU (code 2), Ceil, Floor, Trunc and
        // Nearest through the FP to FXP cast and back; f64 on this body (the
        // unit holds no 64-bit lane).
        // Expected: f32 bits equal (each element rounds once as here).
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(to: &mut [$t], from: &[$t]) {
            self::map(to, from, |x: $t| x.unary::<{ $op }>());
        }
    };
    (@pairs ($t:ty) $name:ident $op:expr) => {
        /// Writes into each element of `to` the operation over the elements
        /// of `a` and `b` at its place.
        // RNGD: f32 on the vector unit: the Map Binary row with the operation
        // of its name, one alternating-run Main of the official binary
        // compositions (the sum and the bounds on the Clip units, the
        // difference and the product on the FMA unit, the quotient on the FPU,
        // the sign on the Logic cluster) between the DMA_W loads of the two
        // runs and the Wait (opcode 17); f64 on this body.
        // Expected: f32 bits equal (each element rounds once as here).
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            to: &mut [$t],
            a: &[$t],
            b: &[$t],
        ) {
            for ((to, &x), &y) in to.iter_mut().zip(a).zip(b) {
                *to = x.binary::<{ $op }>(y);
            }
        }
    };
    (@fold ($t:ty) $name:ident $op:expr) => {
        /// Answers `start` folded with each element of `from` in order
        /// through the operation.
        // RNGD: the f32 min, max and copysign folds on the vector unit: the
        // reduce unit folds the run, the largest from −∞ as the official
        // reduce Mains fold, in one TUC Start of the Vector form; the f32
        // add, sub, mul and div folds on the unit through their
        // `within_milli` class, and f64 on this body.
        // Expected: the largest and the smallest bits equal.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            start: $t,
            from: &[$t],
        ) -> $t {
            from.iter().fold(start, |sum, &x| sum.binary::<{ $op }>(x))
        }
    };
    (@within_fold ($t:ty) $name:ident $exact:expr) => {
        /// Answers what the fold `$exact` answers, within the relative bound
        /// class its name carries (one part in a million for `within_micro`,
        /// one in a thousand for `within_milli`): a machine folds in any
        /// order that keeps that bound, and the fallback folds in order.
        // RNGD: f32 add, sub, mul and div within_milli on the vector unit: the
        // reduce unit folds the run, the sum from zero as the official reduce
        // Mains fold, in its own order in one TUC Start of the Vector form;
        // f64 on this body.
        // Expected: within one part in a thousand.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            start: $t,
            from: &[$t],
        ) -> $t {
            ($exact)(start, from)
        }
    };
    (@gather ($t:ty) $name:ident) => {
        /// Writes into each element of `to` the element of `from` the index
        /// at its place in `indices` names.
        // RNGD: the transfer engines: the DMA_W descriptors (opcode 22) of the
        // Take row, one fragment an index, the Wait (opcode 17) closing them.
        // Expected: bits equal.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            to: &mut [$t],
            from: &[$t],
            indices: &[u32],
        ) {
            for (to, &index) in to.iter_mut().zip(indices) {
                *to = from[usize::try_from(index).unwrap_or(usize::MAX)];
            }
        }
    };
    (@summed ($t:ty) $name:ident) => {
        /// Answers `start` plus, wrapping, the element of `from` each index
        /// of `indices` names: one index at once, every longer gather from the
        /// first index eight a step, then four a step, in two chains, each
        /// pair of elements summed before it joins its chain.
        // RNGD: this body on the host: one sum of gathered words costs less
        // there than one card call.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            start: $t,
            from: &[$t],
            indices: &[u32],
        ) -> $t {
            let at = |index: u32| usize::try_from(index).unwrap_or(usize::MAX);
            let Some((&first, rest)) = indices.split_first() else {
                return start;
            };
            let sum = start.wrapping_add(from[at(first)]);
            if rest.is_empty() {
                return sum;
            }
            let (eights, rest) = indices.as_chunks::<8>();
            let [mut low, mut high] = [start, 0];
            for &[q, r, s, t, w, x, y, z] in eights {
                low = low.wrapping_add(from[at(q)].wrapping_add(from[at(r)]));
                high = high.wrapping_add(from[at(s)].wrapping_add(from[at(t)]));
                low = low.wrapping_add(from[at(w)].wrapping_add(from[at(x)]));
                high = high.wrapping_add(from[at(y)].wrapping_add(from[at(z)]));
            }
            let (quads, last) = rest.as_chunks::<4>();
            for &[w, x, y, z] in quads {
                low = low.wrapping_add(from[at(w)].wrapping_add(from[at(x)]));
                high = high.wrapping_add(from[at(y)].wrapping_add(from[at(z)]));
            }
            for &index in last {
                low = low.wrapping_add(from[at(index)]);
            }
            low.wrapping_add(high)
        }
    };
    (@lookup ($v:ty: $t:ty) $name:ident) => {
        /// Answers in each lane `k` the element of `from` the lane `k` of
        /// `indices` names.
        // RNGD: the table read of a register row by lane index; one vector of
        // 128 bits costs less on the host than one card call, so the machine
        // keeps this body.
        // Expected: bits equal to this body.
        #[::core::polyasm::extension(vector, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            from: &[$t],
            indices: &U32x16,
        ) -> $v {
            indices.map(|index| {
                from[usize::try_from(index).unwrap_or(usize::MAX)]
            })
        }
    };
}

/// Hands every function of this set to the macro `$callback`: its variant
/// of [`Name`], its name, its rule, its types and its operation.
macro_rules! functions {
    ($callback:ident) => {
        $callback! {
    I8x16Shuffle = i8x16_shuffle: shuffle(I8x16);
    I8x16Swizzle = i8x16_swizzle: swizzle(I8x16);
    I8x16Splat = i8x16_splat: splat(I8x16: i8);
    I16x8Splat = i16x8_splat: splat(I16x8: i16);
    I32x4Splat = i32x4_splat: splat(I32x4: i32);
    I64x2Splat = i64x2_splat: splat(I64x2: i64);
    F32x4Splat = f32x4_splat: splat(F32x4: f32);
    F64x2Splat = f64x2_splat: splat(F64x2: f64);
    I8x16ExtractLaneS = i8x16_extract_lane_s: extract(I8x16 => i32);
    I8x16ExtractLaneU = i8x16_extract_lane_u: extract(U8x16 => i32);
    I16x8ExtractLaneS = i16x8_extract_lane_s: extract(I16x8 => i32);
    I16x8ExtractLaneU = i16x8_extract_lane_u: extract(U16x8 => i32);
    I32x4ExtractLane = i32x4_extract_lane: extract(I32x4: i32);
    I64x2ExtractLane = i64x2_extract_lane: extract(I64x2: i64);
    F32x4ExtractLane = f32x4_extract_lane: extract(F32x4: f32);
    F64x2ExtractLane = f64x2_extract_lane: extract(F64x2: f64);
    I8x16ReplaceLane = i8x16_replace_lane: replace(I8x16: i8);
    I16x8ReplaceLane = i16x8_replace_lane: replace(I16x8: i16);
    I32x4ReplaceLane = i32x4_replace_lane: replace(I32x4: i32);
    I64x2ReplaceLane = i64x2_replace_lane: replace(I64x2: i64);
    F32x4ReplaceLane = f32x4_replace_lane: replace(F32x4: f32);
    F64x2ReplaceLane = f64x2_replace_lane: replace(F64x2: f64);
    I8x16Eq = i8x16_eq: compare(I8x16) |a, b| a == b;
    I8x16Ne = i8x16_ne: compare(I8x16) |a, b| a != b;
    I8x16LtS = i8x16_lt_s: compare(I8x16) |a, b| a < b;
    I8x16LtU = i8x16_lt_u: compare(U8x16) |a, b| a < b;
    I8x16GtS = i8x16_gt_s: compare(I8x16) |a, b| a > b;
    I8x16GtU = i8x16_gt_u: compare(U8x16) |a, b| a > b;
    I8x16LeS = i8x16_le_s: compare(I8x16) |a, b| a <= b;
    I8x16LeU = i8x16_le_u: compare(U8x16) |a, b| a <= b;
    I8x16GeS = i8x16_ge_s: compare(I8x16) |a, b| a >= b;
    I8x16GeU = i8x16_ge_u: compare(U8x16) |a, b| a >= b;
    I16x8Eq = i16x8_eq: compare(I16x8) |a, b| a == b;
    I16x8Ne = i16x8_ne: compare(I16x8) |a, b| a != b;
    I16x8LtS = i16x8_lt_s: compare(I16x8) |a, b| a < b;
    I16x8LtU = i16x8_lt_u: compare(U16x8) |a, b| a < b;
    I16x8GtS = i16x8_gt_s: compare(I16x8) |a, b| a > b;
    I16x8GtU = i16x8_gt_u: compare(U16x8) |a, b| a > b;
    I16x8LeS = i16x8_le_s: compare(I16x8) |a, b| a <= b;
    I16x8LeU = i16x8_le_u: compare(U16x8) |a, b| a <= b;
    I16x8GeS = i16x8_ge_s: compare(I16x8) |a, b| a >= b;
    I16x8GeU = i16x8_ge_u: compare(U16x8) |a, b| a >= b;
    I32x4Eq = i32x4_eq: compare(I32x4) |a, b| a == b;
    I32x4Ne = i32x4_ne: compare(I32x4) |a, b| a != b;
    I32x4LtS = i32x4_lt_s: compare(I32x4) |a, b| a < b;
    I32x4LtU = i32x4_lt_u: compare(U32x4) |a, b| a < b;
    I32x4GtS = i32x4_gt_s: compare(I32x4) |a, b| a > b;
    I32x4GtU = i32x4_gt_u: compare(U32x4) |a, b| a > b;
    I32x4LeS = i32x4_le_s: compare(I32x4) |a, b| a <= b;
    I32x4LeU = i32x4_le_u: compare(U32x4) |a, b| a <= b;
    I32x4GeS = i32x4_ge_s: compare(I32x4) |a, b| a >= b;
    I32x4GeU = i32x4_ge_u: compare(U32x4) |a, b| a >= b;
    I64x2Eq = i64x2_eq: compare(I64x2) |a, b| a == b;
    I64x2Ne = i64x2_ne: compare(I64x2) |a, b| a != b;
    I64x2LtS = i64x2_lt_s: compare(I64x2) |a, b| a < b;
    I64x2GtS = i64x2_gt_s: compare(I64x2) |a, b| a > b;
    I64x2LeS = i64x2_le_s: compare(I64x2) |a, b| a <= b;
    I64x2GeS = i64x2_ge_s: compare(I64x2) |a, b| a >= b;
    F32x4Eq = f32x4_eq: compare(F32x4 => I32x4) |a, b| a == b;
    F32x4Ne = f32x4_ne: compare(F32x4 => I32x4) |a, b| a != b;
    F32x4Lt = f32x4_lt: compare(F32x4 => I32x4) |a, b| a < b;
    F32x4Gt = f32x4_gt: compare(F32x4 => I32x4) |a, b| a > b;
    F32x4Le = f32x4_le: compare(F32x4 => I32x4) |a, b| a <= b;
    F32x4Ge = f32x4_ge: compare(F32x4 => I32x4) |a, b| a >= b;
    F64x2Eq = f64x2_eq: compare(F64x2 => I64x2) |a, b| a == b;
    F64x2Ne = f64x2_ne: compare(F64x2 => I64x2) |a, b| a != b;
    F64x2Lt = f64x2_lt: compare(F64x2 => I64x2) |a, b| a < b;
    F64x2Gt = f64x2_gt: compare(F64x2 => I64x2) |a, b| a > b;
    F64x2Le = f64x2_le: compare(F64x2 => I64x2) |a, b| a <= b;
    F64x2Ge = f64x2_ge: compare(F64x2 => I64x2) |a, b| a >= b;
    V128Not = v128_not: map(U64x2) |a: u64| !a;
    V128And = v128_and: zip(U64x2) |a, b| a & b;
    V128Andnot = v128_andnot: zip(U64x2) |a, b| a & !b;
    V128Or = v128_or: zip(U64x2) |a, b| a | b;
    V128Xor = v128_xor: zip(U64x2) |a, b| a ^ b;
    V128Bitselect = v128_bitselect: select(U64x2);
    V128AnyTrue = v128_any_true: any(U64x2);
    I8x16Abs = i8x16_abs: map(I8x16) i8::wrapping_abs;
    I8x16Neg = i8x16_neg: map(I8x16) i8::wrapping_neg;
    I8x16Popcnt = i8x16_popcnt: map(U8x16) |a: u8| a.count_ones() as u8;
    I8x16AllTrue = i8x16_all_true: all(I8x16);
    I8x16Bitmask = i8x16_bitmask: bitmask(I8x16);
    I8x16NarrowI16x8S = i8x16_narrow_i16x8_s:
        narrow(I16x8 => I8x16) |a: i16| a.clamp(-128, 127) as i8;
    I8x16NarrowI16x8U = i8x16_narrow_i16x8_u:
        narrow(I16x8 => U8x16) |a: i16| a.clamp(0, 255) as u8;
    I8x16Shl = i8x16_shl: shift(I8x16) i8::wrapping_shl;
    I8x16ShrS = i8x16_shr_s: shift(I8x16) i8::wrapping_shr;
    I8x16ShrU = i8x16_shr_u: shift(U8x16) u8::wrapping_shr;
    I8x16Add = i8x16_add: zip(I8x16) i8::wrapping_add;
    I8x16AddSatS = i8x16_add_sat_s: zip(I8x16) i8::saturating_add;
    I8x16AddSatU = i8x16_add_sat_u: zip(U8x16) u8::saturating_add;
    I8x16Sub = i8x16_sub: zip(I8x16) i8::wrapping_sub;
    I8x16SubSatS = i8x16_sub_sat_s: zip(I8x16) i8::saturating_sub;
    I8x16SubSatU = i8x16_sub_sat_u: zip(U8x16) u8::saturating_sub;
    I8x16MinS = i8x16_min_s: zip(I8x16) i8::min;
    I8x16MinU = i8x16_min_u: zip(U8x16) u8::min;
    I8x16MaxS = i8x16_max_s: zip(I8x16) i8::max;
    I8x16MaxU = i8x16_max_u: zip(U8x16) u8::max;
    I8x16AvgrU = i8x16_avgr_u: zip(U8x16) |a, b| (a | b) - ((a ^ b) >> 1);
    I16x8ExtaddPairwiseI8x16S = i16x8_extadd_pairwise_i8x16_s:
        extadd(I8x16 => I16x8);
    I16x8ExtaddPairwiseI8x16U = i16x8_extadd_pairwise_i8x16_u:
        extadd(U8x16 => U16x8);
    I16x8Abs = i16x8_abs: map(I16x8) i16::wrapping_abs;
    I16x8Neg = i16x8_neg: map(I16x8) i16::wrapping_neg;
    I16x8Q15mulrSatS = i16x8_q15mulr_sat_s: zip(I16x8) |a: i16, b: i16| {
        let product = (i32::from(a) * i32::from(b) + 0x4000) >> 15;
        product.clamp(-32768, 32767) as i16
    };
    I16x8AllTrue = i16x8_all_true: all(I16x8);
    I16x8Bitmask = i16x8_bitmask: bitmask(I16x8);
    I16x8NarrowI32x4S = i16x8_narrow_i32x4_s:
        narrow(I32x4 => I16x8) |a: i32| a.clamp(-32768, 32767) as i16;
    I16x8NarrowI32x4U = i16x8_narrow_i32x4_u:
        narrow(I32x4 => U16x8) |a: i32| a.clamp(0, 65535) as u16;
    I16x8ExtendLowI8x16S = i16x8_extend_low_i8x16_s: extend(I8x16 => I16x8) 0;
    I16x8ExtendHighI8x16S = i16x8_extend_high_i8x16_s:
        extend(I8x16 => I16x8) 8;
    I16x8ExtendLowI8x16U = i16x8_extend_low_i8x16_u: extend(U8x16 => U16x8) 0;
    I16x8ExtendHighI8x16U = i16x8_extend_high_i8x16_u:
        extend(U8x16 => U16x8) 8;
    I16x8Shl = i16x8_shl: shift(I16x8) i16::wrapping_shl;
    I16x8ShrS = i16x8_shr_s: shift(I16x8) i16::wrapping_shr;
    I16x8ShrU = i16x8_shr_u: shift(U16x8) u16::wrapping_shr;
    I16x8Add = i16x8_add: zip(I16x8) i16::wrapping_add;
    I16x8AddSatS = i16x8_add_sat_s: zip(I16x8) i16::saturating_add;
    I16x8AddSatU = i16x8_add_sat_u: zip(U16x8) u16::saturating_add;
    I16x8Sub = i16x8_sub: zip(I16x8) i16::wrapping_sub;
    I16x8SubSatS = i16x8_sub_sat_s: zip(I16x8) i16::saturating_sub;
    I16x8SubSatU = i16x8_sub_sat_u: zip(U16x8) u16::saturating_sub;
    I16x8Mul = i16x8_mul: zip(I16x8) i16::wrapping_mul;
    I16x8MinS = i16x8_min_s: zip(I16x8) i16::min;
    I16x8MinU = i16x8_min_u: zip(U16x8) u16::min;
    I16x8MaxS = i16x8_max_s: zip(I16x8) i16::max;
    I16x8MaxU = i16x8_max_u: zip(U16x8) u16::max;
    I16x8AvgrU = i16x8_avgr_u: zip(U16x8) |a, b| (a | b) - ((a ^ b) >> 1);
    I16x8ExtmulLowI8x16S = i16x8_extmul_low_i8x16_s: extmul(I8x16 => I16x8) 0;
    I16x8ExtmulHighI8x16S = i16x8_extmul_high_i8x16_s:
        extmul(I8x16 => I16x8) 8;
    I16x8ExtmulLowI8x16U = i16x8_extmul_low_i8x16_u: extmul(U8x16 => U16x8) 0;
    I16x8ExtmulHighI8x16U = i16x8_extmul_high_i8x16_u:
        extmul(U8x16 => U16x8) 8;
    I32x4ExtaddPairwiseI16x8S = i32x4_extadd_pairwise_i16x8_s:
        extadd(I16x8 => I32x4);
    I32x4ExtaddPairwiseI16x8U = i32x4_extadd_pairwise_i16x8_u:
        extadd(U16x8 => U32x4);
    I32x4Abs = i32x4_abs: map(I32x4) i32::wrapping_abs;
    I32x4Neg = i32x4_neg: map(I32x4) i32::wrapping_neg;
    I32x4AllTrue = i32x4_all_true: all(I32x4);
    I32x4Bitmask = i32x4_bitmask: bitmask(I32x4);
    I32x4ExtendLowI16x8S = i32x4_extend_low_i16x8_s: extend(I16x8 => I32x4) 0;
    I32x4ExtendHighI16x8S = i32x4_extend_high_i16x8_s:
        extend(I16x8 => I32x4) 4;
    I32x4ExtendLowI16x8U = i32x4_extend_low_i16x8_u: extend(U16x8 => U32x4) 0;
    I32x4ExtendHighI16x8U = i32x4_extend_high_i16x8_u:
        extend(U16x8 => U32x4) 4;
    I32x4Shl = i32x4_shl: shift(I32x4) i32::wrapping_shl;
    I32x4ShrS = i32x4_shr_s: shift(I32x4) i32::wrapping_shr;
    I32x4ShrU = i32x4_shr_u: shift(U32x4) u32::wrapping_shr;
    I32x4Add = i32x4_add: zip(I32x4) i32::wrapping_add;
    I32x4Sub = i32x4_sub: zip(I32x4) i32::wrapping_sub;
    I32x4Mul = i32x4_mul: zip(I32x4) i32::wrapping_mul;
    I32x4MinS = i32x4_min_s: zip(I32x4) i32::min;
    I32x4MinU = i32x4_min_u: zip(U32x4) u32::min;
    I32x4MaxS = i32x4_max_s: zip(I32x4) i32::max;
    I32x4MaxU = i32x4_max_u: zip(U32x4) u32::max;
    I32x4DotI16x8S = i32x4_dot_i16x8_s: dot(I16x8 => I32x4);
    I32x4ExtmulLowI16x8S = i32x4_extmul_low_i16x8_s: extmul(I16x8 => I32x4) 0;
    I32x4ExtmulHighI16x8S = i32x4_extmul_high_i16x8_s:
        extmul(I16x8 => I32x4) 4;
    I32x4ExtmulLowI16x8U = i32x4_extmul_low_i16x8_u: extmul(U16x8 => U32x4) 0;
    I32x4ExtmulHighI16x8U = i32x4_extmul_high_i16x8_u:
        extmul(U16x8 => U32x4) 4;
    I64x2Abs = i64x2_abs: map(I64x2) i64::wrapping_abs;
    I64x2Neg = i64x2_neg: map(I64x2) i64::wrapping_neg;
    I64x2AllTrue = i64x2_all_true: all(I64x2);
    I64x2Bitmask = i64x2_bitmask: bitmask(I64x2);
    I64x2ExtendLowI32x4S = i64x2_extend_low_i32x4_s: extend(I32x4 => I64x2) 0;
    I64x2ExtendHighI32x4S = i64x2_extend_high_i32x4_s:
        extend(I32x4 => I64x2) 2;
    I64x2ExtendLowI32x4U = i64x2_extend_low_i32x4_u: extend(U32x4 => U64x2) 0;
    I64x2ExtendHighI32x4U = i64x2_extend_high_i32x4_u:
        extend(U32x4 => U64x2) 2;
    I64x2Shl = i64x2_shl: shift(I64x2) i64::wrapping_shl;
    I64x2ShrS = i64x2_shr_s: shift(I64x2) i64::wrapping_shr;
    I64x2ShrU = i64x2_shr_u: shift(U64x2) u64::wrapping_shr;
    I64x2Add = i64x2_add: zip(I64x2) i64::wrapping_add;
    I64x2Sub = i64x2_sub: zip(I64x2) i64::wrapping_sub;
    I64x2Mul = i64x2_mul: zip(I64x2) i64::wrapping_mul;
    I64x2ExtmulLowI32x4S = i64x2_extmul_low_i32x4_s: extmul(I32x4 => I64x2) 0;
    I64x2ExtmulHighI32x4S = i64x2_extmul_high_i32x4_s:
        extmul(I32x4 => I64x2) 2;
    I64x2ExtmulLowI32x4U = i64x2_extmul_low_i32x4_u: extmul(U32x4 => U64x2) 0;
    I64x2ExtmulHighI32x4U = i64x2_extmul_high_i32x4_u:
        extmul(U32x4 => U64x2) 2;
    F32x4Ceil = f32x4_ceil: map(F32x4) binary32::ceil;
    F32x4Floor = f32x4_floor: map(F32x4) binary32::floor;
    F32x4Trunc = f32x4_trunc: map(F32x4) binary32::trunc;
    F32x4Nearest = f32x4_nearest: map(F32x4) binary32::round_ties_even;
    F32x4Abs = f32x4_abs: map(F32x4) f32::abs;
    F32x4Neg = f32x4_neg: map(F32x4) |a: f32| -a;
    F32x4Sqrt = f32x4_sqrt: map(F32x4) binary32::sqrt;
    F32x4Add = f32x4_add: zip(F32x4) |a, b| a + b;
    F32x4Sub = f32x4_sub: zip(F32x4) |a, b| a - b;
    F32x4Mul = f32x4_mul: zip(F32x4) |a, b| a * b;
    F32x4Div = f32x4_div: zip(F32x4) |a, b| a / b;
    F32x4Min = f32x4_min: zip(F32x4) f32::minimum;
    F32x4Max = f32x4_max: zip(F32x4) f32::maximum;
    F32x4Pmin = f32x4_pmin: zip(F32x4) |a, b| if b < a { b } else { a };
    F32x4Pmax = f32x4_pmax: zip(F32x4) |a, b| if a < b { b } else { a };
    F64x2Ceil = f64x2_ceil: map(F64x2) binary64::ceil;
    F64x2Floor = f64x2_floor: map(F64x2) binary64::floor;
    F64x2Trunc = f64x2_trunc: map(F64x2) binary64::trunc;
    F64x2Nearest = f64x2_nearest: map(F64x2) binary64::round_ties_even;
    F64x2Abs = f64x2_abs: map(F64x2) f64::abs;
    F64x2Neg = f64x2_neg: map(F64x2) |a: f64| -a;
    F64x2Sqrt = f64x2_sqrt: map(F64x2) binary64::sqrt;
    F64x2Add = f64x2_add: zip(F64x2) |a, b| a + b;
    F64x2Sub = f64x2_sub: zip(F64x2) |a, b| a - b;
    F64x2Mul = f64x2_mul: zip(F64x2) |a, b| a * b;
    F32x16Add = f32x16_add: zip(F32x16) |a, b| a + b;
    F32x16Mul = f32x16_mul: zip(F32x16) |a, b| a * b;
    F64x8Add = f64x8_add: zip(F64x8) |a, b| a + b;
    F64x8Mul = f64x8_mul: zip(F64x8) |a, b| a * b;
    I32x16Add = i32x16_add: zip(I32x16) i32::wrapping_add;
    I32x16Mul = i32x16_mul: zip(I32x16) i32::wrapping_mul;
    I32x16Evens = i32x16_evens: deinterleave(I32x16) 0;
    I32x16Odds = i32x16_odds: deinterleave(I32x16) 1;
    I64x8Add = i64x8_add: zip(I64x8) i64::wrapping_add;
    I64x8Mul = i64x8_mul: zip(I64x8) i64::wrapping_mul;
    F32x16Fma = f32x16_fma: fused(F32x16) ::libm::fmaf;
    F64x8Fma = f64x8_fma: fused(F64x8) ::libm::fma;
    F32x16DotBf16x32Add = f32x16_dot_bf16x32_add: dotadd(U16x32 => F32x16);
    F32x16DotBf16x32WordsAdd = f32x16_dot_bf16x32_words_add: dotwords(U32x16 => F32x16);
    F32x16DotBf16x32WordsLowAdd = f32x16_dot_bf16x32_words_low_add: dotlow(U32x16 => F32x16);
    F32x16DotBf16E2m1Add = f32x16_dot_bf16_e2m1_add: dotcodes(U16x32 => F32x16);
    F32x16Sub = f32x16_sub: zip(F32x16) |a, b| a - b;
    F32x16FoldPairs8 = f32x16_fold_pairs8: foldpairs(F32x16) 8;
    F32x16FoldPairs4 = f32x16_fold_pairs4: foldpairs(F32x16) 4;
    F32x16FoldPairs2 = f32x16_fold_pairs2: foldpairs(F32x16) 2;
    F32x16FoldPairs1 = f32x16_fold_pairs1: foldpairs(F32x16) 1;
    F32x16Div = f32x16_div: zip(F32x16) |a, b| a / b;
    F32x16Abs = f32x16_abs: map(F32x16) f32::abs;
    F32x16Exp = f32x16_exp: apply(F32x16 => F32x16) self::exp_lanes;
    F32x16NarrowBf16 = f32x16_narrow_bf16: map(F32x16 => U16x16) self::narrow_brain;
    F32x16WidenBf16 = f32x16_widen_bf16: map(U16x16 => F32x16) self::widen_brain;
    U16x32WidenE2m1 = u16x32_widen_e2m1: unpack(U8x16 => U16x32) self::widen_codes;
    F32x16NarrowBf16Pairs = f32x16_narrow_bf16_pairs: interleave(F32x16 => U16x32) self::narrow_brain;
    F32x16WidenE4m3 = f32x16_widen_e4m3: map(U8x16 => F32x16) self::widen_e4m3;
    F32x16RoundBf16 = f32x16_round_bf16: map(F32x16) |x| self::widen_brain(self::narrow_brain(x));
    F32x16Lt = f32x16_lt: compare(F32x16 => I32x16) |a, b| a < b;
    F32x16Ne = f32x16_ne: compare(F32x16 => I32x16) |a, b| a != b;
    F32x16Bitselect = f32x16_bitselect: bitselect(F32x16: I32x16);
    F32x16LoadPartial = f32x16_load_partial: load(F32x16: f32);
    F32x16StorePartial = f32x16_store_partial: store(F32x16: f32);
    F32x16LoadBf16 = f32x16_load_bf16: loadwide(F32x16: u16) self::widen_brain;
    F32x16StoreBf16 = f32x16_store_bf16: storenarrow(F32x16: u16) self::narrow_brain;
    F64x8LoadPartial = f64x8_load_partial: load(F64x8: f64);
    F64x8StorePartial = f64x8_store_partial: store(F64x8: f64);
    I32x16LoadPartial = i32x16_load_partial: load(I32x16: i32);
    I32x16StorePartial = i32x16_store_partial: store(I32x16: i32);
    I64x8LoadPartial = i64x8_load_partial: load(I64x8: i64);
    I64x8StorePartial = i64x8_store_partial: store(I64x8: i64);
    F64x2Div = f64x2_div: zip(F64x2) |a, b| a / b;
    F64x2Min = f64x2_min: zip(F64x2) f64::minimum;
    F64x2Max = f64x2_max: zip(F64x2) f64::maximum;
    F64x2Pmin = f64x2_pmin: zip(F64x2) |a, b| if b < a { b } else { a };
    F64x2Pmax = f64x2_pmax: zip(F64x2) |a, b| if a < b { b } else { a };
    I32x4TruncSatF32x4S = i32x4_trunc_sat_f32x4_s:
        map(F32x4 => I32x4) |a: f32| a as i32;
    I32x4TruncSatF32x4U = i32x4_trunc_sat_f32x4_u:
        map(F32x4 => U32x4) |a: f32| a as u32;
    F32x4ConvertI32x4S = f32x4_convert_i32x4_s:
        map(I32x4 => F32x4) |a: i32| a as f32;
    F32x4ConvertI32x4U = f32x4_convert_i32x4_u:
        map(U32x4 => F32x4) |a: u32| a as f32;
    I32x4TruncSatF64x2SZero = i32x4_trunc_sat_f64x2_s_zero:
        zero(F64x2 => I32x4) |&a: &f64| a as i32;
    I32x4TruncSatF64x2UZero = i32x4_trunc_sat_f64x2_u_zero:
        zero(F64x2 => U32x4) |&a: &f64| a as u32;
    F64x2ConvertLowI32x4S = f64x2_convert_low_i32x4_s: extend(I32x4 => F64x2) 0;
    F64x2ConvertLowI32x4U = f64x2_convert_low_i32x4_u: extend(U32x4 => F64x2) 0;
    F32x4DemoteF64x2Zero = f32x4_demote_f64x2_zero:
        zero(F64x2 => F32x4) |&a: &f64| a as f32;
    F64x2PromoteLowF32x4 = f64x2_promote_low_f32x4: extend(F32x4 => F64x2) 0;
    MapF32Abs = map_f32_abs: elements(f32) Unary::Abs;
    MapF32Neg = map_f32_neg: elements(f32) Unary::Neg;
    MapF32Sqrt = map_f32_sqrt: elements(f32) Unary::Sqrt;
    MapF32Ceil = map_f32_ceil: elements(f32) Unary::Ceil;
    MapF32Floor = map_f32_floor: elements(f32) Unary::Floor;
    MapF32Trunc = map_f32_trunc: elements(f32) Unary::Trunc;
    MapF32Nearest = map_f32_nearest: elements(f32) Unary::Nearest;
    MapF64Abs = map_f64_abs: elements(f64) Unary::Abs;
    MapF64Neg = map_f64_neg: elements(f64) Unary::Neg;
    MapF64Sqrt = map_f64_sqrt: elements(f64) Unary::Sqrt;
    MapF64Ceil = map_f64_ceil: elements(f64) Unary::Ceil;
    MapF64Floor = map_f64_floor: elements(f64) Unary::Floor;
    MapF64Trunc = map_f64_trunc: elements(f64) Unary::Trunc;
    MapF64Nearest = map_f64_nearest: elements(f64) Unary::Nearest;
    ZipF32Add = zip_f32_add: pairs(f32) Binary::Add;
    ZipF32Sub = zip_f32_sub: pairs(f32) Binary::Sub;
    ZipF32Mul = zip_f32_mul: pairs(f32) Binary::Mul;
    ZipF32Div = zip_f32_div: pairs(f32) Binary::Div;
    ZipF32Min = zip_f32_min: pairs(f32) Binary::Min;
    ZipF32Max = zip_f32_max: pairs(f32) Binary::Max;
    ZipF32Copysign = zip_f32_copysign: pairs(f32) Binary::Copysign;
    ZipF64Add = zip_f64_add: pairs(f64) Binary::Add;
    ZipF64Sub = zip_f64_sub: pairs(f64) Binary::Sub;
    ZipF64Mul = zip_f64_mul: pairs(f64) Binary::Mul;
    ZipF64Div = zip_f64_div: pairs(f64) Binary::Div;
    ZipF64Min = zip_f64_min: pairs(f64) Binary::Min;
    ZipF64Max = zip_f64_max: pairs(f64) Binary::Max;
    ZipF64Copysign = zip_f64_copysign: pairs(f64) Binary::Copysign;
    ReduceF32AddExact = reduce_f32_add_exact: fold(f32) Binary::Add;
    ReduceF32SubExact = reduce_f32_sub_exact: fold(f32) Binary::Sub;
    ReduceF32MulExact = reduce_f32_mul_exact: fold(f32) Binary::Mul;
    ReduceF32DivExact = reduce_f32_div_exact: fold(f32) Binary::Div;
    ReduceF32Min = reduce_f32_min: fold(f32) Binary::Min;
    ReduceF32Max = reduce_f32_max: fold(f32) Binary::Max;
    ReduceF32Copysign = reduce_f32_copysign: fold(f32) Binary::Copysign;
    ReduceF64AddExact = reduce_f64_add_exact: fold(f64) Binary::Add;
    ReduceF64SubExact = reduce_f64_sub_exact: fold(f64) Binary::Sub;
    ReduceF64MulExact = reduce_f64_mul_exact: fold(f64) Binary::Mul;
    ReduceF64DivExact = reduce_f64_div_exact: fold(f64) Binary::Div;
    ReduceF64Min = reduce_f64_min: fold(f64) Binary::Min;
    ReduceF64Max = reduce_f64_max: fold(f64) Binary::Max;
    ReduceF64Copysign = reduce_f64_copysign: fold(f64) Binary::Copysign;
    ReduceF32AddWithinMicro = reduce_f32_add_within_micro: within_fold(f32) __reduce_f32_add_exact;
    ReduceF32AddWithinMilli = reduce_f32_add_within_milli: within_fold(f32) __reduce_f32_add_exact;
    ReduceF32SubWithinMicro = reduce_f32_sub_within_micro: within_fold(f32) __reduce_f32_sub_exact;
    ReduceF32SubWithinMilli = reduce_f32_sub_within_milli: within_fold(f32) __reduce_f32_sub_exact;
    ReduceF32MulWithinMicro = reduce_f32_mul_within_micro: within_fold(f32) __reduce_f32_mul_exact;
    ReduceF32MulWithinMilli = reduce_f32_mul_within_milli: within_fold(f32) __reduce_f32_mul_exact;
    ReduceF32DivWithinMicro = reduce_f32_div_within_micro: within_fold(f32) __reduce_f32_div_exact;
    ReduceF32DivWithinMilli = reduce_f32_div_within_milli: within_fold(f32) __reduce_f32_div_exact;
    ReduceF64AddWithinMicro = reduce_f64_add_within_micro: within_fold(f64) __reduce_f64_add_exact;
    ReduceF64AddWithinMilli = reduce_f64_add_within_milli: within_fold(f64) __reduce_f64_add_exact;
    ReduceF64SubWithinMicro = reduce_f64_sub_within_micro: within_fold(f64) __reduce_f64_sub_exact;
    ReduceF64SubWithinMilli = reduce_f64_sub_within_milli: within_fold(f64) __reduce_f64_sub_exact;
    ReduceF64MulWithinMicro = reduce_f64_mul_within_micro: within_fold(f64) __reduce_f64_mul_exact;
    ReduceF64MulWithinMilli = reduce_f64_mul_within_milli: within_fold(f64) __reduce_f64_mul_exact;
    ReduceF64DivWithinMicro = reduce_f64_div_within_micro: within_fold(f64) __reduce_f64_div_exact;
    ReduceF64DivWithinMilli = reduce_f64_div_within_milli: within_fold(f64) __reduce_f64_div_exact;
    GatherU32 = gather_u32: gather(u32);
    GatherSumU32 = gather_sum_u32: summed(u32);
    I8x64EqMask = i8x64_eq_mask: mask(u8: u64) |a, b| a == b;
    I8x64NeMask = i8x64_ne_mask: masks(u8: u64) |a, b| a != b;
    U32x16Gather = u32x16_gather: lookup(U32x16: u32);
    Bf16x64SiluRaise = bf16x64_silu_raise: siluraise(u16);
    Bf16x64SiluGated = bf16x64_silu_gated: silugated(u16);
        }
    };
}

pub(crate) use functions;

functions!(vector);

/// Writes into each element of `to` `f` over the element of `from` at its
/// place: from [`crate::consts::BLOCK`] to [`crate::consts::SHORT`] elements in
/// the block from the first element on and the block that ends on the last,
/// each read whole before its first write; fewer than 4 elements one by one,
/// else in runs of 16 elements, then in runs of 4, then one by one.
#[inline(always)]
fn map<T: Copy>(to: &mut [T], from: &[T], f: impl Fn(T) -> T) {
    let count = to.len().min(from.len());
    let (to, from) = (&mut to[..count], &from[..count]);
    if (crate::consts::BLOCK..=crate::consts::SHORT).contains(&count) {
        let head = from.first_chunk::<{ crate::consts::BLOCK }>();
        if let (Some(to), Some(run)) = (to.first_chunk_mut(), head) {
            *to = run.map(&f);
        }
        let tail = from.last_chunk::<{ crate::consts::BLOCK }>();
        if count > crate::consts::BLOCK
            && let (Some(to), Some(run)) = (to.last_chunk_mut(), tail)
        {
            *to = run.map(&f);
        }
        return;
    }
    if count < 4 {
        for (to, &x) in to.iter_mut().zip(from) {
            *to = f(x);
        }
        return;
    }
    let (wide, to) = to.as_chunks_mut::<16>();
    let (runs, from) = from.as_chunks::<16>();
    for (to, run) in wide.iter_mut().zip(runs) {
        *to = run.map(&f);
    }
    let (narrow, to) = to.as_chunks_mut::<4>();
    let (runs, from) = from.as_chunks::<4>();
    for (to, run) in narrow.iter_mut().zip(runs) {
        *to = run.map(&f);
    }
    for (to, &x) in to.iter_mut().zip(from) {
        *to = f(x);
    }
}

/// Answers in each lane `f` over the lanes of `a` and `b`.
#[inline(always)]
fn zip<T: Copy, R, const N: usize>(
    a: [T; N],
    b: [T; N],
    f: impl Fn(T, T) -> R,
) -> [R; N] {
    array::from_fn(|k| f(a[k], b[k]))
}

/// Answers the product of `a` and `b`, each widened to `W`.
fn product<T: Into<W>, W: Mul<Output = W>>(a: T, b: T) -> W {
    a.into() * b.into()
}

/// Answers the sum of `a` and `b`, each widened to `W`.
fn sum<T: Into<W>, W: Add<Output = W>>(a: T, b: T) -> W {
    a.into() + b.into()
}

/// Answers `sum` plus the exact product of the BFloat16 `a` and `b`, rounded
/// once to nearest even: a subnormal factor reads as the zero of its sign and
/// a subnormal answer is the zero of its sign.
#[inline(always)]
fn brain(a: u16, b: u16, sum: f32) -> f32 {
    let a = self::flushed(f32::from_bits(u32::from(a) << crate::consts::BRAIN));
    let b = self::flushed(f32::from_bits(u32::from(b) << crate::consts::BRAIN));
    self::flushed(::libm::fmaf(a, b, sum))
}

/// Answers `x`, a subnormal `x` as the zero of its sign.
#[inline(always)]
fn flushed(x: f32) -> f32 {
    if x.is_subnormal() {
        f32::from_bits(x.to_bits() & crate::consts::SIGN)
    } else {
        x
    }
}

/// Answers the binary32 exponential of each of the sixteen lanes of `value`
/// through the steps of the binary32 exponential of the math set at each
/// lane: the size bounded by the bound of [`EXP`](crate::consts::EXP) with
/// the sign of `value`, `k` the nearest whole of `x · log2(e)`, `r = x - k ·
/// ln 2` in two fused steps, the series of
/// [`EXP_SERIES`](crate::consts::EXP_SERIES) in the order of Horner, `1 + r ·
/// (1 + r · series)` scaled by `2^k` rounding once (`2^k` as two powers of
/// two of whole halves of `k`, the first product exact) and its absolute
/// value: the bits that exponential answers at each lane.
#[cfg(not(bootstrap))]
#[inline(always)]
fn exp_lanes(value: F32x16) -> F32x16 {
    let [bound, log2, round, high, low] = crate::consts::EXP;
    let fused = <F32x16 as crate::Fused<{ crate::Name::F32x16Fma }>>::fused;
    let size = crate::Map::<{ crate::Name::F32x16Abs }>::map(value);
    let over =
        crate::Compare::<{ crate::Name::F32x16Lt }>::compare([bound; 16], size);
    let size = crate::Bitselect::<{ crate::Name::F32x16Bitselect }>::bitselect(
        [bound; 16],
        size,
        over,
    );
    let x = crate::Bitselect::<{ crate::Name::F32x16Bitselect }>::bitselect(
        value,
        size,
        [i32::MIN; 16],
    );
    let t = fused(x, [log2; 16], [round; 16]);
    let k = crate::Zip::<{ crate::Name::F32x16Sub }>::zip(t, [round; 16]);
    let r = fused(k, [low; 16], fused(k, [high; 16], x));
    let sum = crate::consts::EXP_SERIES[1..]
        .iter()
        .fold([crate::consts::EXP_SERIES[0]; 16], |sum, &c| {
            fused(sum, r, [c; 16])
        });
    let one = [1.0; 16];
    let y = fused(fused(sum, r, one), r, one);
    let near = fused(k, [0.5; 16], [round; 16]);
    let half = crate::Zip::<{ crate::Name::F32x16Sub }>::zip(near, [round; 16]);
    let rest = crate::Zip::<{ crate::Name::F32x16Sub }>::zip(k, half);
    let floor = [-(round.to_bits() as i32); 16];
    let power = |whole: F32x16| {
        let biased = crate::Zip::<{ crate::Name::F32x16Add }>::zip(
            whole,
            [round + 127.0; 16],
        );
        // SAFETY: both are sixteen lanes of four bytes.
        let biased =
            unsafe { ::core::mem::transmute::<F32x16, I32x16>(biased) };
        let biased =
            crate::Zip::<{ crate::Name::I32x16Add }>::zip(biased, floor);
        let bits = crate::Zip::<{ crate::Name::I32x16Mul }>::zip(
            biased,
            [1 << 23; 16],
        );
        // SAFETY: both are sixteen lanes of four bytes.
        unsafe { ::core::mem::transmute::<I32x16, F32x16>(bits) }
    };
    let scaled = crate::Zip::<{ crate::Name::F32x16Mul }>::zip(y, power(rest));
    crate::Map::<{ crate::Name::F32x16Abs }>::map(crate::Zip::<
        { crate::Name::F32x16Mul },
    >::zip(
        scaled, power(half)
    ))
}

/// Answers the binary32 lane of the BF16 bits `bits`: the bits in the high
/// half, the low half zero.
#[inline(always)]
fn widen_brain(bits: u16) -> f32 {
    f32::from_bits(u32::from(bits) << 16)
}

/// Answers the BF16 bits of the 32 E2M1 codes of `codes`, two a byte, the low
/// code first: each code its value of [`E2M1_BF16`](crate::consts::E2M1_BF16),
/// exact in BF16.
#[inline(always)]
fn widen_codes(codes: U8x16) -> U16x32 {
    array::from_fn(|k| {
        let code = (codes[k / 2] >> (4 * (k % 2))) & 15;
        crate::consts::E2M1_BF16[usize::from(code)]
    })
}

/// Answers the binary32 value of E4M3FN bits, exactly: no infinity,
/// `S.1111.111` NaN.
#[inline(always)]
fn widen_e4m3(bits: u8) -> f32 {
    let sign = u32::from(bits & 0x80) << 24;
    let exponent = u32::from((bits >> 3) & 0x0f);
    let mantissa = u32::from(bits & 0x07);
    let magnitude = match (exponent, mantissa) {
        (0x0f, 0x07) => 0x7ff0_0000,
        (0, 0) => 0,
        (0, _) => {
            let shift = mantissa.leading_zeros() - 28;
            let normal = (mantissa << shift) & 0x07;
            ((121 - shift) << 23) | (normal << 20)
        }
        _ => ((exponent + 120) << 23) | (mantissa << 20),
    };
    f32::from_bits(sign | magnitude)
}

/// Answers the BF16 bits of one binary32 lane, to nearest with ties to even,
/// every NaN the one quiet NaN `0x7fc0`.
#[inline(always)]
fn narrow_brain(lane: f32) -> u16 {
    let bits = lane.to_bits();
    let bias = ((bits >> 16) & 1) + 0x7fff;
    let rounded = (bits.wrapping_add(bias) >> 16) as u16;
    match bits & 0x7fff_ffff > 0x7f80_0000 {
        true => 0x7fc0,
        false => rounded,
    }
}
