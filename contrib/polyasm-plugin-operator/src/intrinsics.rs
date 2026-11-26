//! The low functions of this set: every `extern "polyasm" fn` of the
//! namespace [`NAMESPACE`](crate::consts::NAMESPACE) and the bodies it
//! runs.

use ::core::{array, slice, str::FromStr};

use ::polyasm_plugin_vector::{self as vector, F32x16, U32x16};

/// Declares the functions of this set over each element type, with the fused
/// product and sum of the type, the walk of its products and sums, the walk
/// of its other operations and the vector its walks take for each operation,
/// if any: the variants of [`Name`] and the
/// `extern "polyasm" fn` of each.
macro_rules! operator {
    ($($ty:ident $Ty:ident: $fused:path, $spread:path, $each:path [$($L:ty)?];)+) => {
        /// One function of this set.
        #[derive(Copy, Debug)]
        #[derive_const(Clone, PartialEq, Eq)]
        pub enum Name {
            $(
                ${concat(Fma, $Ty)},
                ${concat(Addcmul, $Ty)},
                ${concat(Addcdiv, $Ty)},
                ${concat(Lerp, $Ty)},
                ${concat(Clamp, $Ty)},
            )+
        }

        /// Answers the function of each name.
        impl FromStr for Name {
            type Err = ();

            fn from_str(name: &str) -> Result<Self, ()> {
                match name {
                    $(
                        concat!("fma_", stringify!($ty)) => {
                            Ok(Self::${concat(Fma, $Ty)})
                        }
                        concat!("addcmul_", stringify!($ty)) => {
                            Ok(Self::${concat(Addcmul, $Ty)})
                        }
                        concat!("addcdiv_", stringify!($ty)) => {
                            Ok(Self::${concat(Addcdiv, $Ty)})
                        }
                        concat!("lerp_", stringify!($ty)) => {
                            Ok(Self::${concat(Lerp, $Ty)})
                        }
                        concat!("clamp_", stringify!($ty)) => {
                            Ok(Self::${concat(Clamp, $Ty)})
                        }
                    )+
                    _ => Err(()),
                }
            }
        }

        $(
            /// Writes `a·b + c`, rounded once, into `y`.
            #[cfg(not(bootstrap))]
            // RNGD: f32 on the vector unit: the FMA unit over the three runs
            // the transfer engines bring at their strides, the product and the
            // sum in one step, one TUC Start of the Vector form between the
            // DMA_W commands (opcode 22) that load and commit the runs and the
            // Wait (opcode 17); f64 on this body (the unit holds no 64-bit
            // lane).
            // Expected: f32 bits equal (one rounding).
            #[::core::polyasm::extension(operator, ${concat(fma_, $ty)})]
            pub extern "polyasm" fn ${concat(__fma_, $ty)}(
                count: usize,
                strides: [usize; 4],
                a: &[$ty],
                b: &[$ty],
                c: &[$ty],
                y: &mut [$ty],
            ) {
                $spread(count, strides, [a, b, c], y, $fused $(, |a: $L, b, c| {
                    vector::Fused::<{ vector::Name::F32x16Fma }>::fused(a, b, c)
                })?);
            }

            /// Writes `c + (value·a)·b` into `y`.
            #[cfg(not(bootstrap))]
            // RNGD: f32 on the vector unit, one TUC Start of the Vector form
            // over the strided runs: Mul0 of `a` by `value` from the register
            // file, Mul1 by `b` and the FMA AddF of `c`; f64 on this body.
            // Expected: f32 each step rounded once as here.
            #[::core::polyasm::extension(operator, ${concat(addcmul_, $ty)})]
            pub extern "polyasm" fn ${concat(__addcmul_, $ty)}(
                value: $ty,
                count: usize,
                strides: [usize; 4],
                a: &[$ty],
                b: &[$ty],
                c: &[$ty],
                y: &mut [$ty],
            ) {
                $spread(count, strides, [a, b, c], y, |a, b, c| {
                    c + value * a * b
                } $(, |a: $L, b, c| {
                    let add = <F32x16 as vector::Zip<{ vector::Name::F32x16Add }>>::zip;
                    let mul = <F32x16 as vector::Zip<{ vector::Name::F32x16Mul }>>::zip;
                    add(c, mul(mul([value; 16], a), b))
                })?);
            }

            /// Writes `c + (value·a)/b` into `y`.
            #[cfg(not(bootstrap))]
            // RNGD: f32 on the vector unit, one TUC Start of the Vector form
            // over the strided runs: Mul0 of `a` by `value` from the register
            // file, the divider by `b` and the FMA AddF of `c`; f64 on this
            // body.
            // Expected: f32 each step rounded once as here.
            #[::core::polyasm::extension(operator, ${concat(addcdiv_, $ty)})]
            pub extern "polyasm" fn ${concat(__addcdiv_, $ty)}(
                value: $ty,
                count: usize,
                strides: [usize; 4],
                a: &[$ty],
                b: &[$ty],
                c: &[$ty],
                y: &mut [$ty],
            ) {
                $spread(count, strides, [a, b, c], y, |a, b, c| {
                    c + value * a / b
                } $(, |a: $L, b, c| {
                    let add = <F32x16 as vector::Zip<{ vector::Name::F32x16Add }>>::zip;
                    let div = <F32x16 as vector::Zip<{ vector::Name::F32x16Div }>>::zip;
                    add(c, div(vector::Zip::<{ vector::Name::F32x16Mul }>::zip([value; 16], a), b))
                })?);
            }

            /// Writes the value from `a` toward `b` by the weight `c` into
            /// `y`, from the nearer end.
            #[cfg(not(bootstrap))]
            // RNGD: f32 on the vector unit, one TUC Start of the Vector form
            // over the strided runs: the FMA SubF of `a` from `b`, Mul0 by the
            // weight `c` and the FMA AddF from the nearer end, the end chosen
            // by the Clip compare of the weight with one half and the Select of
            // the Logic cluster; f64 on this body.
            // Expected: f32 each step rounded once as here.
            #[::core::polyasm::extension(operator, ${concat(lerp_, $ty)})]
            pub extern "polyasm" fn ${concat(__lerp_, $ty)}(
                count: usize,
                strides: [usize; 4],
                a: &[$ty],
                b: &[$ty],
                c: &[$ty],
                y: &mut [$ty],
            ) {
                $each(count, strides, [a, b, c], y, |a, b, c| {
                    let span = b - a;
                    if c.abs() < 0.5 {
                        a + c * span
                    } else {
                        b - span * (1.0 - c)
                    }
                } $(, |a: $L, b, c| {
                    let add = <F32x16 as vector::Zip<{ vector::Name::F32x16Add }>>::zip;
                    let mul = <F32x16 as vector::Zip<{ vector::Name::F32x16Mul }>>::zip;
                    let sub = <F32x16 as vector::Zip<{ vector::Name::F32x16Sub }>>::zip;
                    let span = sub(b, a);
                    let near = vector::Map::<{ vector::Name::F32x16Abs }>::map(c);
                    let near = vector::Compare::<{ vector::Name::F32x16Lt }>::compare(near, [0.5; 16]);
                    let far = sub(b, mul(span, sub([1.0; 16], c)));
                    vector::Bitselect::<{ vector::Name::F32x16Bitselect }>::bitselect(add(a, mul(c, span)), far, near)
                })?);
            }

            /// Writes `a` clamped between `b` and `c` into `y`, `max` before
            /// `min`, and NaN where any of them is NaN.
            #[cfg(not(bootstrap))]
            // RNGD: f32 on the vector unit, one TUC Start of the Vector form
            // over the strided runs: the Clip Max unit with `b`, then the Clip
            // Min unit with `c`; f64 on this body.
            // Expected: f32 bits equal, NaN where an operand is NaN.
            #[::core::polyasm::extension(operator, ${concat(clamp_, $ty)})]
            pub extern "polyasm" fn ${concat(__clamp_, $ty)}(
                count: usize,
                strides: [usize; 4],
                a: &[$ty],
                b: &[$ty],
                c: &[$ty],
                y: &mut [$ty],
            ) {
                $each(count, strides, [a, b, c], y, |a, b, c| {
                    if a.is_nan() || b.is_nan() || c.is_nan() {
                        <$ty>::NAN
                    } else {
                        let low = if a < b { b } else { a };
                        if c < low { c } else { low }
                    }
                } $(, |a: $L, b, c| {
                    let pick = <F32x16 as vector::Bitselect<{ vector::Name::F32x16Bitselect }>>::bitselect;
                    let lt = <F32x16 as vector::Compare<{ vector::Name::F32x16Lt }>>::compare;
                    let low = pick(b, a, lt(a, b));
                    let nan = |x, it| {
                        pick([<$ty>::NAN; 16], it, vector::Compare::<{ vector::Name::F32x16Ne }>::compare(x, x))
                    };
                    nan(a, nan(b, nan(c, pick(c, low, lt(c, low)))))
                })?);
            }
        )+
    };
}

operator! {
    f32 F32: self::fused32, self::each32::<true>, self::each32::<false> [F32x16];
    f64 F64: self::fused64, self::each, self::each [];
}

/// Writes `each` of the elements of `operands` at `i` into element `i` of
/// `y`, for `count` elements at `strides`: one element at any strides and up
/// to [`crate::consts::SHORT`] dense or repeated elements in place, in the
/// caller its fallback joins, and every other walk in [`self::apart`].
fn each<T: Copy>(
    count: usize,
    strides: [usize; 4],
    operands: [&[T]; 3],
    y: &mut [T],
    each: impl Fn(T, T, T) -> T,
) {
    match (strides, count) {
        (_, 0 | 1) | ([1, 1, 1, 1] | [1, 0, 0, 1], ..=crate::consts::SHORT) => {
            self::walk(count, strides, operands, y, each);
        }
        _ => self::apart(count, strides, operands, y, each),
    }
}

/// Writes `each` of the elements of `operands` at `i` into element `i` of
/// `y` as [`self::each`] does, more than one and up to [`crate::consts::SHORT`]
/// dense or repeated elements as `lanes` of one vector of sixteen lanes, read
/// and written each in one partial load and store of the vector set; where
/// `SPREAD` holds, the longer walks through [`self::apart32`].
#[cfg(not(bootstrap))]
#[inline(always)]
fn each32<const SPREAD: bool>(
    count: usize,
    strides: [usize; 4],
    operands: [&[f32]; 3],
    y: &mut [f32],
    each: impl Fn(f32, f32, f32) -> f32,
    lanes: impl Fn(F32x16, F32x16, F32x16) -> F32x16,
) {
    let [a, b, c] = operands;
    let load = |x: &[f32], stride| match stride {
        0 => [x[0]; 16],
        _ => vector::Load::<{ vector::Name::F32x16LoadPartial }>::load(
            &x[..count],
        ),
    };
    match (strides, count) {
        ([1, 1, 1, 1] | [1, 0, 0, 1], 2..=crate::consts::SHORT) => {
            let [_, bt, ct, _] = strides;
            let answer = lanes(load(a, 1), load(b, bt), load(c, ct));
            vector::Store::<{ vector::Name::F32x16StorePartial }>::store(
                &mut y[..count],
                answer,
            );
        }
        _ if !SPREAD => self::each(count, strides, operands, y, each),
        (_, 0 | 1) => self::walk(count, strides, operands, y, each),
        _ => self::apart32(count, strides, operands, y, each, lanes),
    }
}

/// Writes the walk of [`self::each32`] in a function of its own: dense `a`
/// and `y` beside one element of `b` and of `c` as `lanes` of each sixteen
/// elements, the elements past the last sixteen in one partial load and
/// store of the vector set; `a` at a stride beside dense `b`, `c` and `y`
/// as `lanes` of each sixteen elements of `a` through the gather of the
/// vector set; every other walk through [`self::walk`].
#[cfg(not(bootstrap))]
#[inline(never)]
fn apart32(
    count: usize,
    strides: [usize; 4],
    operands: [&[f32]; 3],
    y: &mut [f32],
    each: impl Fn(f32, f32, f32) -> f32,
    lanes: impl Fn(F32x16, F32x16, F32x16) -> F32x16,
) {
    let [a, b, c] = operands;
    match (strides, b.first(), c.first()) {
        ([1, 0, 0, 1], Some(&b), Some(&c)) => {
            let (y, a) = (&mut y[..count], &a[..count]);
            let ((ys, yr), (xs, xr)) = (y.as_chunks_mut::<16>(), a.as_chunks());
            for (y, &x) in ys.iter_mut().zip(xs) {
                *y = lanes(x, [b; 16], [c; 16]);
            }
            if !xr.is_empty() {
                let x =
                    vector::Load::<{ vector::Name::F32x16LoadPartial }>::load(
                        xr,
                    );
                let answer = lanes(x, [b; 16], [c; 16]);
                vector::Store::<{ vector::Name::F32x16StorePartial }>::store(
                    yr, answer,
                );
            }
        }
        ([at, 1, 1, 1], ..) if at >= 2 && count >= 16 => {
            let whole = count / 16 * 16;
            // SAFETY: binary32 and `u32` share their size and alignment.
            let bits: &[u32] =
                unsafe { slice::from_raw_parts(a.as_ptr().cast(), a.len()) };
            let place = |k: usize| u32::try_from(k * at).unwrap_or(u32::MAX);
            let indices: U32x16 = array::from_fn(place);
            let (bs, cs) = (b[..whole].as_chunks().0, c[..whole].as_chunks().0);
            let ys = y[..whole].as_chunks_mut::<16>().0.iter_mut();
            for (k, ((y, &b), &c)) in ys.zip(bs).zip(cs).enumerate() {
                let x =
                    vector::Lookup::<{ vector::Name::U32x16Gather }>::lookup(
                        &bits[k * 16 * at..],
                        &indices,
                    );
                *y = lanes(x.map(f32::from_bits), b, c);
            }
            if count > whole {
                let operands = [&a[whole * at..], &b[whole..], &c[whole..]];
                let (rest, y) = (count - whole, &mut y[whole..]);
                self::walk(rest, strides, operands, y, each);
            }
        }
        _ => self::walk(count, strides, operands, y, each),
    }
}

/// Writes the walk of [`self::each`] in a function of its own.
#[inline(never)]
fn apart<T: Copy>(
    count: usize,
    strides: [usize; 4],
    operands: [&[T]; 3],
    y: &mut [T],
    each: impl Fn(T, T, T) -> T,
) {
    self::walk(count, strides, operands, y, each);
}

/// Writes `each` of the elements of `operands` at `i` into element `i` of
/// `y`, for `count` elements at `strides`.
#[inline(always)]
fn walk<T: Copy>(
    count: usize,
    strides: [usize; 4],
    operands: [&[T]; 3],
    y: &mut [T],
    each: impl Fn(T, T, T) -> T,
) {
    let ([a, b, c], [at, bt, ct, yt]) = (operands, strides);
    match (at, bt, ct, yt, b.first(), c.first()) {
        (1, 1, 1, 1, ..) => {
            let (y, a, b, c) =
                (&mut y[..count], &a[..count], &b[..count], &c[..count]);
            for (((y, &a), &b), &c) in y.iter_mut().zip(a).zip(b).zip(c) {
                *y = each(a, b, c);
            }
        }
        (1, 0, 0, 1, Some(&b), Some(&c)) => {
            for (y, &a) in y[..count].iter_mut().zip(&a[..count]) {
                *y = each(a, b, c);
            }
        }
        (1.., 1, 1, 1, ..) if size_of::<T>() == 4 => {
            let (y, b, c) = (&mut y[..count], &b[..count], &c[..count]);
            let a = a.iter().step_by(at);
            for (((y, &a), &b), &c) in y.iter_mut().zip(a).zip(b).zip(c) {
                *y = each(a, b, c);
            }
        }
        (1.., 1, 1, 1, ..) => {
            let (y, b, c) = (&mut y[..count], &b[..count], &c[..count]);
            let a = a.chunks(at).map(|chunk| chunk[0]);
            for (((y, a), &b), &c) in y.iter_mut().zip(a).zip(b).zip(c) {
                *y = each(a, b, c);
            }
        }
        (1.., 1.., 1.., 1.., ..) => {
            let y = y.iter_mut().step_by(yt).take(count);
            let a = a.iter().step_by(at).zip(b.iter().step_by(bt));
            for (y, ((&a, &b), &c)) in y.zip(a.zip(c.iter().step_by(ct))) {
                *y = each(a, b, c);
            }
        }
        _ => {
            for i in 0..count {
                y[i * yt] = each(a[i * at], b[i * bt], c[i * ct]);
            }
        }
    }
}

/// `a·b + c` rounded once into binary32: the product is exact in binary64,
/// the sum rounds to odd in binary64 and then to nearest binary32.
#[expect(
    clippy::as_conversions,
    reason = "`as` rounds to the nearest binary32 with ties to even"
)]
fn fused32(a: f32, b: f32, c: f32) -> f32 {
    let product = f64::from(a) * f64::from(b);
    let sum = product + f64::from(c);
    let back = sum - product;
    let lost = (product - (sum - back)) + (f64::from(c) - back);
    if lost == 0.0 || !sum.is_finite() {
        return sum as f32;
    }
    let bits = sum.to_bits();
    let odd = if bits & 1 == 1 {
        sum
    } else if (lost > 0.0) == (sum > 0.0) {
        f64::from_bits(bits + 1)
    } else {
        f64::from_bits(bits - 1)
    };
    odd as f32
}

/// `a·b + c` rounded once into binary64: the exact product split into a
/// rounded product and its error (Veltkamp's split, Dekker's product), the
/// sum's own error added back once.
fn fused64(a: f64, b: f64, c: f64) -> f64 {
    let split = |x: f64| {
        let held = 134_217_729.0 * x;
        let high = held - (held - x);
        (high, x - high)
    };
    let product = a * b;
    let (a_high, a_low) = split(a);
    let (b_high, b_low) = split(b);
    let error = ((a_high * b_high - product) + a_high * b_low + a_low * b_high)
        + a_low * b_low;
    let sum = product + c;
    if !sum.is_finite() {
        return sum;
    }
    let back = sum - product;
    let lost = (product - (sum - back)) + (c - back);
    sum + (lost + error)
}
