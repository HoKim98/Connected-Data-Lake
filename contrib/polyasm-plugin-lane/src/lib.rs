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
//! and the transpose the transpose engine of its route. The other units of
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
#![feature(macro_metavar_expr_concat)]
#![cfg_attr(bootstrap, allow(dead_code, unused_imports))]
#![no_std]

pub mod consts;

use ::core::{array, mem::size_of, str::FromStr};
use ::polyasm_plugin_matrix as matrix;
use ::polyasm_plugin_transfer::{self as transfer, Descriptor, consts::AXES};
use ::polyasm_plugin_vector::{self as vector, Binary, U32x4, U64x2};

use self::consts::{F32_BIAS, F32_FRACTION, F32_ZERO_SHIFT};

/// One float form of a lane: the bits of its exponent and of its fraction,
/// its exponent bias, whether its top exponent holds the infinities, and the
/// binary32 value of one unit of its fraction at its subnormal exponent.
#[derive(Copy, Clone, Debug, PartialEq)]
pub(crate) struct Form {
    pub(crate) exponent: u32,
    pub(crate) fraction: u32,
    pub(crate) bias: i32,
    pub(crate) infinite: bool,
    pub(crate) unit: f32,
}

/// Answers the binary32 value of the `bits` of one lane of `form`, exactly.
#[inline(always)]
fn widen(bits: u32, form: Form) -> f32 {
    let Form {
        exponent,
        fraction,
        bias,
        infinite,
        unit,
    } = form;
    let top = (1 << exponent) - 1;
    let field = (bits >> fraction) & top;
    let rest = bits & ((1 << fraction) - 1);
    let magnitude = match (field, infinite) {
        (0, _) => rest as f32 * unit,
        (field, true) if field == top => {
            if rest == 0 {
                f32::INFINITY
            } else {
                f32::NAN
            }
        }
        (field, false) if field == top && rest == (1 << fraction) - 1 => {
            f32::NAN
        }
        (field, _) => f32::from_bits(
            (((field as i32 - bias + F32_BIAS) as u32) << F32_FRACTION)
                | (rest << (F32_FRACTION - fraction)),
        ),
    };
    if (bits >> (exponent + fraction)) & 1 == 1 {
        -magnitude
    } else {
        magnitude
    }
}

/// Answers the bits of the lane of `form` nearest to `value`, ties to even;
/// a value past the largest finite value of the form answers its infinity,
/// or NaN in a form whose top exponent carries values.
#[inline(always)]
fn narrow(value: f32, form: Form) -> u32 {
    let Form {
        exponent,
        fraction,
        bias,
        infinite,
        ..
    } = form;
    let bits = value.to_bits();
    let sign = (bits >> 31) << (exponent + fraction);
    let top = ((1 << exponent) - 1) << fraction;
    let (largest, past) = if infinite {
        (top - 1, top)
    } else {
        (top | ((1 << fraction) - 2), top | ((1 << fraction) - 1))
    };
    if value.is_nan() {
        return sign | top | ((1 << fraction) - 1);
    }
    let field = (bits >> F32_FRACTION) & 0xff;
    let significand = (bits & ((1 << F32_FRACTION) - 1))
        | if field == 0 { 0 } else { 1 << F32_FRACTION };
    let scale = field.max(1) as i32 - F32_BIAS - F32_FRACTION as i32;
    let least = 1 - bias;
    let lead = (scale + 31 - significand.leading_zeros() as i32).max(least);
    let shift = (lead - fraction as i32 - scale) as u32;
    if significand == 0 || shift >= F32_ZERO_SHIFT {
        return sign;
    }
    let kept = significand >> shift;
    let rest = significand & ((1 << shift) - 1);
    let half = 1 << (shift - 1);
    let rounded =
        kept + u32::from(rest > half || (rest == half && kept & 1 == 1));
    let encoded = (((lead - least) as u32) << fraction) + rounded;
    sign | if encoded > largest { past } else { encoded }
}

/// Answers the elements of `from` in the first lanes of one vector and
/// `rest` in each lane past them.
#[inline(always)]
fn lanes<T: Copy, const N: usize>(from: &[T], rest: T) -> [T; N] {
    array::from_fn(|k| from.get(k).copied().unwrap_or(rest))
}

/// Writes the first lanes of `a` into the elements of `to`, as many as `to`
/// holds up to the lanes of `a`.
#[inline(always)]
fn store<T: Copy, const N: usize>(to: &mut [T], a: [T; N]) {
    for (to, x) in to.iter_mut().zip(a) {
        *to = x;
    }
}

/// Answers the elements of `from` from `start` on, none past its end.
#[inline(always)]
fn past<T>(from: &[T], start: usize) -> &[T] {
    from.get(start..).unwrap_or(&[])
}

/// Answers the four 32-bit lanes of `a` as the two 64-bit lanes of the same
/// bits.
#[inline(always)]
fn words(a: U32x4) -> U64x2 {
    [
        u64::from(a[0]) | (u64::from(a[1]) << 32),
        u64::from(a[2]) | (u64::from(a[3]) << 32),
    ]
}

/// Answers the two 64-bit lanes of `a` as the four 32-bit lanes of the same
/// bits.
#[inline(always)]
fn halves(a: U64x2) -> U32x4 {
    [
        a[0] as u32,
        (a[0] >> 32) as u32,
        a[1] as u32,
        (a[1] >> 32) as u32,
    ]
}

/// Answers the loop axes of a strided copy: `first` and `second` on the
/// first two axes and `rest` on each axis past them.
#[inline(always)]
fn axes(first: usize, second: usize, rest: usize) -> [usize; AXES] {
    let mut axes = [rest; AXES];
    axes[0] = first;
    axes[1] = second;
    axes
}

/// Answers the first eight elements of `from`, each within the range of a
/// 16-bit integer, through the saturating narrow of the vector set.
#[cfg(not(bootstrap))]
#[inline(always)]
fn narrow_eight(from: &[i32]) -> vector::I16x8 {
    vector::__i16x8_narrow_i32x4_s(
        self::lanes(from, 0),
        self::lanes(self::past(from, 4), 0),
    )
}

/// Declares the functions of this set, each with the rule of its body, its
/// types and its operation: the variants of [`Name`] and the
/// `extern "polyasm" fn` of each.
macro_rules! lane {
    ($($variant:ident = $name:ident: $rule:ident $types:tt $($op:expr)?;)+) => {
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

        $(#[cfg(not(bootstrap))] lane!(@$rule $types $name $($op)?);)+
    };
    (@widen ($t:ty: $form:ident) $name:ident) => {
        /// Answers the binary32 value of the bits of one lane of its form.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(bits: $t) -> f32 {
            self::widen(u32::from(bits), consts::$form)
        }
    };
    (@upper ($t:ty) $name:ident) => {
        /// Answers the binary32 value whose upper half the bits of one lane
        /// hold, its lower half zero: every BF16 value, NaN payloads too.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(bits: $t) -> f32 {
            f32::from_bits(u32::from(bits) << 16)
        }
    };
    (@narrow ($t:ty: $form:ident) $name:ident) => {
        /// Answers the bits of the lane of its form nearest to `value`.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(value: f32) -> $t {
            self::narrow(value, consts::$form) as $t
        }
    };
    (@bounded ($t:ty: $largest:ident) $name:ident $op:expr) => {
        /// Answers the bits the narrowing of its form answers for `value`
        /// held within its largest finite magnitude, NaN kept.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(value: f32) -> $t {
            $op(value.clamp(-consts::$largest, consts::$largest))
        }
    };
    (@saturate ($t:ty) $name:ident) => {
        /// Answers `value` within the range of its narrow integer.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(value: i32) -> $t {
            value.clamp(<$t>::MIN.into(), <$t>::MAX.into()) as $t
        }
    };
    (@run ($from:ty => $to:ty) $name:ident $op:expr) => {
        /// Writes into each element of `to` the function of one lane of the
        /// element of `from` at its place.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            from: &[$from],
            to: &mut [$to],
        ) {
            for (to, &from) in to.iter_mut().zip(from) {
                *to = $op(from);
            }
        }
    };
    (@vectors ($from:ty => $to:ty: $v:ty) $name:ident $op:expr) => {
        /// Writes into each element of `to` the function of the element of
        /// `from` at its place, one vector of `$v` of the vector set at a
        /// time.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            from: &[$from],
            to: &mut [$to],
        ) {
            let length = to.len().min(from.len());
            let lanes = size_of::<$v>() / size_of::<$to>();
            for (to, from) in
                to[..length].chunks_mut(lanes).zip(from.chunks(lanes))
            {
                self::store(to, ($op)(from));
            }
        }
    };
    (@zip ($t:ty: $v:ty) $name:ident $op:expr) => {
        /// Writes into each element of `y` the operation of the elements of
        /// `a` and `b` at its place, one vector of `$v` of the vector set at
        /// a time.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            a: &[$t],
            b: &[$t],
            y: &mut [$t],
        ) {
            let length = y.len().min(a.len()).min(b.len());
            let lanes = size_of::<$v>() / size_of::<$t>();
            for ((y, a), b) in y[..length]
                .chunks_mut(lanes)
                .zip(a.chunks(lanes))
                .zip(b.chunks(lanes))
            {
                let (a, b): ($v, $v) = (
                    self::lanes(a, <$t>::default()),
                    self::lanes(b, <$t>::default()),
                );
                self::store(y, ($op)(a, b));
            }
        }
    };
    (@shift ($t:ty: $v:ty) $name:ident $op:expr) => {
        /// Writes into each element of `y` the element of `a` at its place
        /// shifted by `shift` modulo the lane bits, one vector of `$v` of the
        /// vector set at a time.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            a: &[$t],
            shift: u32,
            y: &mut [$t],
        ) {
            let length = y.len().min(a.len());
            let lanes = size_of::<$v>() / size_of::<$t>();
            for (y, a) in y[..length].chunks_mut(lanes).zip(a.chunks(lanes)) {
                let a: $v = self::lanes(a, <$t>::default());
                self::store(y, ($op)(a, shift));
            }
        }
    };
    (@scale ($t:ty: $v:ty) $name:ident $op:expr) => {
        /// Writes into each element of `y` the element of `a` at its place
        /// times `alpha`, one vector of `$v` of the vector set at a time.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            alpha: $t,
            a: &[$t],
            y: &mut [$t],
        ) {
            let length = y.len().min(a.len());
            let lanes = size_of::<$v>() / size_of::<$t>();
            let alpha: $v = self::lanes(&[], alpha);
            for (y, a) in y[..length].chunks_mut(lanes).zip(a.chunks(lanes)) {
                let a: $v = self::lanes(a, <$t>::default());
                self::store(y, ($op)(alpha, a));
            }
        }
    };
    (@rows ($t:ty) $name:ident $op:expr) => {
        /// Writes into each element of `y` the fold of the row of `columns`
        /// elements of `a` at its place, the rows one after another.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            columns: usize,
            a: &[$t],
            y: &mut [$t],
        ) {
            for (index, y) in y.iter_mut().enumerate() {
                *y = ($op)(&a[index * columns..][..columns]);
            }
        }
    };
    (@transpose ($t:ty) $name:ident) => {
        /// Writes into `y` the transpose of the block of `rows` rows of
        /// `columns` elements of `a`: element `(r, c)` of `a` lands at
        /// `(c, r)`, through one strided copy of the transfer set.
        #[::core::polyasm::extension(lane, $name)]
        pub extern "polyasm" fn ${concat(__, $name)}(
            rows: usize,
            columns: usize,
            a: &[$t],
            y: &mut [$t],
        ) {
            let (a, y) = (&a[..rows * columns], &mut y[..rows * columns]);
            let size = size_of::<$t>();
            let descriptor = Descriptor {
                fragment: size,
                extents: self::axes(columns, rows, 1),
                from: self::axes(size, columns * size, 0),
                to: self::axes(rows * size, size, 0),
            };
            // SAFETY: each fragment of the descriptor lies in `a` for the
            // read and in `y` for the write, two slices apart.
            unsafe {
                transfer::__copy_strided(
                    descriptor,
                    y.as_mut_ptr().cast(),
                    a.as_ptr().cast(),
                );
            }
        }
    };
}

// The mechanism on an RNGD card of every function below: the TUC Start
// command (opcode 16) of the Vector form (unit mask 43) runs one Main image
// of the vector unit, between DMA_W commands (opcode 22) whose direct
// descriptors (256 bytes, mode 0) carry each slice from card memory into
// slice SRAM and the result back, and the Wait command (opcode 17) on that
// Start closes it; the register-file reader converts each lane on fetch
// (fetch conversion at Main +0x0e), the route word sends the flits through
// the units each comment names, and the commit unit casts each lane (VRU
// cast at Main +0x1c2) and writes it (route Commit, 10). A function of one
// value names the units of the run of one element; polytime-machine-npu
// keeps it on this body, since one value costs less on the host than one
// card call. Each comment names the fetch conversion, the unit and the
// commit cast, then the expected result.
lane! {
    // RNGD: fetch conversion 8 (BF16), no unit, commit cast 0 (F32).
    // Expected: the binary32 value of the bits, exact: bits equal.
    WidenBf16 = widen_bf16: upper (u16);
    // RNGD: fetch conversion 0 (F32), no unit, commit cast 0x16 (BF16).
    // Expected: the nearest BF16, ties to even: bits equal.
    NarrowBf16 = narrow_bf16: narrow (u16: BF16);
    // RNGD: fetch conversion 9 (F16), no unit, commit cast 0 (F32).
    // Expected: the binary32 value of the bits, exact: bits equal.
    WidenF16 = widen_f16: widen (u16: F16);
    // RNGD: fetch conversion 0 (F32), no unit, commit cast 0x17 (F16).
    // Expected: the nearest binary16, ties to even: bits equal.
    NarrowF16 = narrow_f16: narrow (u16: F16);
    // RNGD: fetch conversion 6 (FP8 E4M3), no unit, commit cast 0 (F32).
    // Expected: the binary32 value of the bits, exact: bits equal.
    WidenF8e4m3 = widen_f8e4m3: widen (u8: F8E4M3);
    // RNGD: the commit cast 0x14 (FP8 E4M3) holds a value past 448 at the
    // largest finite magnitude (narrow_f8e4m3_sat), so polytime-machine-npu
    // keeps this form and its run on this body.
    // Expected: the nearest E4M3, ties to even, NaN past 448.
    NarrowF8e4m3 = narrow_f8e4m3: narrow (u8: F8E4M3);
    // RNGD: fetch conversion 0 (F32), no unit, commit cast 0x14 (FP8 E4M3).
    // Expected: the nearest E4M3, ties to even, a value past 448 at ±448:
    // bits equal.
    NarrowF8e4m3Sat = narrow_f8e4m3_sat: bounded (u8: F8E4M3_LARGEST)
        __narrow_f8e4m3;
    // RNGD: fetch conversion 7 (FP8 E5M2), no unit, commit cast 0 (F32).
    // Expected: the binary32 value of the bits, exact: bits equal.
    WidenF8e5m2 = widen_f8e5m2: widen (u8: F8E5M2);
    // RNGD: fetch conversion 0 (F32), no unit, commit cast 0x15 (FP8 E5M2).
    // Expected: the nearest E5M2, ties to even: bits equal.
    NarrowF8e5m2 = narrow_f8e5m2: narrow (u8: F8E5M2);
    // RNGD: the commit cast 0x12 (I8) reads a 32-bit integer lane otherwise
    // than this clamp; the body runs on the host.
    // Expected: the value clamped to -128..=127.
    NarrowI8 = narrow_i8: saturate (i8);
    // RNGD: the commit cast 0x13 (I16) reads a 32-bit integer lane otherwise
    // than this clamp; the body runs on the host.
    // Expected: the value clamped to -32768..=32767.
    NarrowI16 = narrow_i16: saturate (i16);
    // RNGD: the run of widen_bf16, 16 bytes a fetch flit.
    // Expected: bits equal.
    WidenBf16Run = widen_bf16_run: run (u16 => f32) __widen_bf16;
    // RNGD: the run of narrow_bf16, 16 bytes a commit flit.
    // Expected: bits equal.
    NarrowBf16Run = narrow_bf16_run: run (f32 => u16) __narrow_bf16;
    // RNGD: the run of widen_f16, 16 bytes a fetch flit.
    // Expected: bits equal.
    WidenF16Run = widen_f16_run: run (u16 => f32) __widen_f16;
    // RNGD: the run of narrow_f16, 16 bytes a commit flit.
    // Expected: bits equal.
    NarrowF16Run = narrow_f16_run: run (f32 => u16) __narrow_f16;
    // RNGD: the run of widen_f8e4m3, 8 bytes a fetch flit.
    // Expected: bits equal.
    WidenF8e4m3Run = widen_f8e4m3_run: run (u8 => f32) __widen_f8e4m3;
    // RNGD: kept on this body, as narrow_f8e4m3 is.
    // Expected: the nearest E4M3 of each element, NaN past 448.
    NarrowF8e4m3Run = narrow_f8e4m3_run: run (f32 => u8) __narrow_f8e4m3;
    // RNGD: the run of narrow_f8e4m3_sat, 8 bytes a commit flit.
    // Expected: bits equal.
    NarrowF8e4m3SatRun = narrow_f8e4m3_sat_run: run (f32 => u8)
        __narrow_f8e4m3_sat;
    // RNGD: the run of widen_f8e5m2, 8 bytes a fetch flit.
    // Expected: bits equal.
    WidenF8e5m2Run = widen_f8e5m2_run: run (u8 => f32) __widen_f8e5m2;
    // RNGD: the run of narrow_f8e5m2, 8 bytes a commit flit.
    // Expected: bits equal.
    NarrowF8e5m2Run = narrow_f8e5m2_run: run (f32 => u8) __narrow_f8e5m2;
    // RNGD: fetch conversion 4 (I8), no unit, commit cast 0 (I32).
    // Expected: each value sign-extended to 32 bits: bits equal.
    WidenI8Run = widen_i8_run: vectors (i8 => i32: vector::I32x4)
        |from: &[i8]| vector::__i32x4_extend_low_i16x8_s(
            vector::__i16x8_extend_low_i8x16_s(self::lanes(from, 0)),
        );
    // RNGD: fetch conversion 5 (I16), no unit, commit cast 0 (I32).
    // Expected: each value sign-extended to 32 bits: bits equal.
    WidenI16Run = widen_i16_run: vectors (i16 => i32: vector::I32x4)
        |from: &[i16]| vector::__i32x4_extend_low_i16x8_s(
            self::lanes(from, 0),
        );
    // RNGD: the commit cast 0x12 (I8) of a 32-bit integer lane reads the lane
    // otherwise than this clamp (card answer apart from this body), so
    // polytime-machine-npu keeps this run on this body.
    // Expected: each value clamped to -128..=127.
    NarrowI8Run = narrow_i8_run: vectors (i32 => i8: vector::I8x16)
        |from: &[i32]| vector::__i8x16_narrow_i16x8_s(
            self::narrow_eight(from),
            self::narrow_eight(self::past(from, 8)),
        );
    // RNGD: the commit cast 0x13 (I16) of a 32-bit integer lane reads the
    // lane otherwise than this clamp, so polytime-machine-npu keeps this run
    // on this body.
    // Expected: each value clamped to -32768..=32767.
    NarrowI16Run = narrow_i16_run: vectors (i32 => i16: vector::I16x8)
        self::narrow_eight;
    // RNGD: Logic cluster And (unit 1, Logic place 0) over a pair of runs
    // (register-file operand of alternating chunks), fetch and commit I32.
    // Expected: the bitwise and: bits equal.
    AndU32 = and_u32: zip (u32: U32x4)
        |a, b| self::halves(vector::__v128_and(self::words(a), self::words(b)));
    // RNGD: Logic cluster Or (unit 2, register-file module 0x02) over a pair
    // of runs, fetch and commit I32.
    // Expected: the bitwise or: bits equal.
    OrU32 = or_u32: zip (u32: U32x4)
        |a, b| self::halves(vector::__v128_or(self::words(a), self::words(b)));
    // RNGD: Xor unit (3) over a pair of runs, fetch and commit I32.
    // Expected: the bitwise exclusive or: bits equal.
    XorU32 = xor_u32: zip (u32: U32x4)
        |a, b| self::halves(vector::__v128_xor(self::words(a), self::words(b)));
    // RNGD: Lshift unit (4), the count in its scalar word, fetch and commit
    // I32.
    // Expected: each lane shifted left by the count modulo 32: bits equal.
    ShlU32 = shl_u32: shift (u32: U32x4)
        |a: U32x4, count| vector::__i32x4_shl(a.map(u32::cast_signed), count)
            .map(i32::cast_unsigned);
    // RNGD: Rshift unit (5), the count in its scalar word, fetch and commit
    // I32.
    // Expected: each lane shifted right, zero filled, by the count modulo
    // 32: bits equal.
    ShrU32 = shr_u32: shift (u32: U32x4) vector::__i32x4_shr_u;
    // RNGD: FXP Add (unit 6, register-file module 0x06) over a pair of runs,
    // fetch and commit I32.
    // Expected: the wrapping 32-bit sum: bits equal.
    AddI32 = add_i32: zip (i32: vector::I32x4) vector::__i32x4_add;
    // RNGD: FXP Mul (unit 8, register-file module 0x08) over a pair of runs,
    // fetch and commit I32.
    // Expected: the wrapping 32-bit product: bits equal.
    MulI32 = mul_i32: zip (i32: vector::I32x4) vector::__i32x4_mul;
    // RNGD: Mul0 (unit 13), the factor in its scalar word, fetch and commit
    // F32.
    // Expected: each lane times the factor, rounded once: bits equal.
    ScaleF32 = scale_f32: scale (f32: vector::F32x4) vector::__f32x4_mul;
    // RNGD: reduce unit FloatAdd (3) over each row of the run, the row width
    // in its length word, fetch F32 and commit one F32 a row.
    // Expected: the binary32 sum of each row in the order of the reduce
    // tree: equal to the fallback within the rounding of the summation
    // order, bits equal on exact sums.
    RowsSumF32 = rows_sum_f32: rows (f32) matrix::__sum_f32;
    // RNGD: reduce unit FloatMax (4) over each row, fetch F32 and commit one
    // F32 a row.
    // Expected: the maximum of each row, NaN when a lane is NaN: bits equal.
    RowsMaxF32 = rows_max_f32: rows (f32)
        |row: &[f32]| vector::__reduce_f32(Binary::Max, f32::NEG_INFINITY, row);
    // RNGD: reduce unit IntAdd (0) over each row, fetch I32 and commit one
    // I32 a row; polytime-machine-npu keeps this and rows_min_i32 on this
    // body, its Reduce fold holding F32 lanes.
    // Expected: the wrapping 32-bit sum of each row: bits equal.
    RowsSumI32 = rows_sum_i32: rows (i32) matrix::__sum_i32;
    // RNGD: reduce unit IntMin (2) over each row, fetch I32 and commit one
    // I32 a row.
    // Expected: the minimum of each row: bits equal.
    RowsMinI32 = rows_min_i32: rows (i32)
        |row: &[i32]| row
            .chunks(4)
            .fold([i32::MAX; 4], |least, chunk| {
                vector::__i32x4_min_s(least, self::lanes(chunk, i32::MAX))
            })
            .into_iter()
            .fold(i32::MAX, Ord::min);
    // RNGD: the Start of the Route form (unit mask 51), route Transpose (12):
    // the transpose engine writes the block into slice SRAM by columns.
    // Expected: element (r, c) at (c, r): bits equal.
    TransposeU16 = transpose_u16: transpose (u16);
    // RNGD: the Start of the Route form (unit mask 51), route Transpose (12),
    // 32-bit elements.
    // Expected: element (r, c) at (c, r): bits equal.
    TransposeU32 = transpose_u32: transpose (u32);
}
