//! The low functions of this set: every `extern "polyasm" fn` of the
//! namespace [`NAMESPACE`](crate::consts::NAMESPACE) and the bodies it
//! runs.

use ::core::{array, str::FromStr};
use ::polyasm_plugin_memory as memory;
use ::polyasm_plugin_vector as vector;

/// The extents of one product `c = a · b`: `a` spans `rows` by `depth`
/// elements, `b` spans `depth` by `columns` elements and `c` spans `rows` by
/// `columns` elements, and `strides` holds the count of elements from the
/// start of one row to the start of the next in `a`, `b` and `c`.
#[repr(C)]
#[derive(Copy, Debug)]
#[derive_const(Clone, PartialEq, Eq)]
pub struct Shape {
    pub rows: usize,
    pub columns: usize,
    pub depth: usize,
    pub strides: [usize; 3],
}

/// Defines, for one floating-point type, the instructions of the sums of this
/// set within each relative bound class of their exact answers (one part in a
/// million for `within_micro`, one in a thousand for `within_milli`): a
/// machine answers each by any means that keeps that bound, such as its own
/// order of the sum, and the fallback answers exactly through the exact
/// instruction.
macro_rules! within {
    ($ty:ident: $($class:ident),+) => {$(
        #[doc = concat!("[`dot`](crate::Dot::dot) within the bound class `", stringify!($class), "`.")]
        #[cfg(not(bootstrap))]
        // RNGD: f32 on the vector unit, one TUC Start of the Vector form
        // between the DMA_W commands (opcode 22) that load the two runs and
        // the Wait (opcode 17): Mul0 of the two runs and the reduce unit
        // folding the products into one cell in its own order; f64 on this
        // body.
        // Expected: f32 within one part in a thousand.
        #[::core::polyasm::extension(matrix, ${concat(dot_, $ty, _, $class)})]
        pub extern "polyasm" fn ${concat(__dot_, $ty, _, $class)}(
            a: &[$ty],
            b: &[$ty],
        ) -> $ty {
            ${concat(__dot_, $ty, _exact)}(a, b)
        }

        #[doc = concat!("[`sum`](crate::Sum::sum) within the bound class `", stringify!($class), "`.")]
        #[cfg(not(bootstrap))]
        // RNGD: f32 on the vector unit: the reduce unit folds the run into
        // one cell in its own order in one TUC Start of the Vector form; f64
        // on this body.
        // Expected: f32 within one part in a thousand.
        #[::core::polyasm::extension(matrix, ${concat(sum_, $ty, _, $class)})]
        pub extern "polyasm" fn ${concat(__sum_, $ty, _, $class)}(a: &[$ty]) -> $ty {
            ${concat(__sum_, $ty, _exact)}(a)
        }
    )+};
}

/// Declares the functions of this set over each element type, with the sum
/// and the product of the type and the sum and the product of its vectors of
/// the vector set, and the partial load and store of its vectors: the
/// variants of [`Name`] and the `extern "polyasm" fn` of each.
macro_rules! matrix {
    (within $($wy:ident $Wy:ident),+; $(
        $ty:ident $Ty:ident = $tag:ident $Tag:ident: $add:path, $mul:path;
        $lanes:literal $vadd:ident $vmul:ident $fuse:expr;
        $few:literal $sadd:ident $smul:ident;
        $part:expr, $put:expr;
        $(@folds $f8:ident $f4:ident $f2:ident $f1:ident;)?
    )+) => {
        /// One function of this set.
        #[derive(Copy, Debug)]
        #[derive_const(Clone, PartialEq, Eq)]
        pub enum Name {
            $(
                ${concat(Dot, $Tag)},
                ${concat(Dots, $Tag)},
                ${concat(Axpy, $Ty)},
                ${concat(Axpys, $Ty)},
                ${concat(AxpyTo, $Ty)},
                ${concat(Sum, $Tag)},
            )+
            $(
                ${concat(Dot, $Wy, WithinMicro)},
                ${concat(Dot, $Wy, WithinMilli)},
                ${concat(Sum, $Wy, WithinMicro)},
                ${concat(Sum, $Wy, WithinMilli)},
            )+
        }

        /// Answers the function of each name.
        impl FromStr for Name {
            type Err = ();

            fn from_str(name: &str) -> Result<Self, ()> {
                match name {
                    $(
                        concat!("dot_", stringify!($tag)) => {
                            Ok(Self::${concat(Dot, $Tag)})
                        }
                        concat!("dots_", stringify!($tag)) => {
                            Ok(Self::${concat(Dots, $Tag)})
                        }
                        concat!("axpy_", stringify!($ty)) => {
                            Ok(Self::${concat(Axpy, $Ty)})
                        }
                        concat!("axpys_", stringify!($ty)) => {
                            Ok(Self::${concat(Axpys, $Ty)})
                        }
                        concat!("axpy_to_", stringify!($ty)) => {
                            Ok(Self::${concat(AxpyTo, $Ty)})
                        }
                        concat!("sum_", stringify!($tag)) => {
                            Ok(Self::${concat(Sum, $Tag)})
                        }
                    )+
                    $(
                        concat!("dot_", stringify!($wy), "_within_micro") => {
                            Ok(Self::${concat(Dot, $Wy, WithinMicro)})
                        }
                        concat!("dot_", stringify!($wy), "_within_milli") => {
                            Ok(Self::${concat(Dot, $Wy, WithinMilli)})
                        }
                        concat!("sum_", stringify!($wy), "_within_micro") => {
                            Ok(Self::${concat(Sum, $Wy, WithinMicro)})
                        }
                        concat!("sum_", stringify!($wy), "_within_milli") => {
                            Ok(Self::${concat(Sum, $Wy, WithinMilli)})
                        }
                    )+
                    _ => Err(()),
                }
            }
        }

        $(
            /// Answers the sum of the products of each pair of elements of
            /// `a` and `b`.
            #[cfg(not(bootstrap))]
            // RNGD: i32 on the vector unit, one TUC Start of the Vector form
            // between the DMA_W commands (opcode 22) that load the two runs
            // and the Wait (opcode 17): the FXP Mul of the two runs and the
            // reduce unit folding the products into one cell; f32, i64 and
            // f64 on this body (f32 on the unit through `dot_f32_within_milli`).
            // Expected: i32 bits equal.
            #[::core::polyasm::extension(matrix, ${concat(dot_, $tag)})]
            pub extern "polyasm" fn ${concat(__dot_, $tag)}(
                a: &[$ty],
                b: &[$ty],
            ) -> $ty {
                ${concat(dotted_, $tag)}(a, b)
            }

            /// Writes into each element of `out` the dot product of `a` and
            /// the row of `b` at its place, row `t` starting `t · stride`
            /// elements into `b`, over the rows whose `a.len()` elements lie
            /// in `b`: the bits of [`Dot::dot`](crate::Dot::dot) of each row,
            /// one entry for every row.
            #[cfg(not(bootstrap))]
            // RNGD: i32 on the vector unit, one TUC Start of the Vector form
            // a row between the DMA_W commands (opcode 22) that load `a` once
            // and each row, the FXP Mul and the reduce unit folding each row
            // into its cell of `out`; f32, i64 and f64 on this body.
            // Expected: i32 bits equal.
            #[::core::polyasm::extension(matrix, ${concat(dots_, $tag)})]
            pub extern "polyasm" fn ${concat(__dots_, $tag)}(
                a: &[$ty],
                b: &[$ty],
                stride: usize,
                out: &mut [$ty],
            ) {
                let width = a.len();
                let rows = match (b.len().checked_sub(width), stride) {
                    (None, _) => 0,
                    (Some(_), 0) => out.len(),
                    (Some(past), stride) => out.len().min(past / stride + 1),
                };
                // Rows of a whole count of vectors on the short wide path of
                // the dot product, sixteen at a time, the rest one by one.
                let done: usize = 0 $( + match width.is_multiple_of($lanes)
                    && width >= 2 * $lanes
                    && width < crate::consts::PAIRED * $lanes
                {
                    false => 0,
                    true => {
                        let done = rows / 16 * 16;
                        self::sixteen::<$ty>(
                            (a, b, stride),
                            &mut out[..done],
                            (&$fuse, &|x, y| vector::Zip::<{ vector::Name::$vadd }>::zip(x, y)),
                            (
                                &|x, y| vector::Zip::<{ vector::Name::$f8 }>::zip(x, y),
                                &|x, y| vector::Zip::<{ vector::Name::$f4 }>::zip(x, y),
                                &|x, y| vector::Zip::<{ vector::Name::$f2 }>::zip(x, y),
                                &|x, y| vector::Zip::<{ vector::Name::$f1 }>::zip(x, y),
                            ),
                        );
                        done
                    }
                } )?;
                for (t, out) in out[..rows].iter_mut().enumerate().skip(done) {
                    *out = ${concat(dotted_, $tag)}(a, &b[t * stride..][..width]);
                }
            }

            /// The body of [`dot`](crate::Dot::dot) and of each row of its
            /// many rows.
            #[cfg(not(bootstrap))]
            #[inline(always)]
            fn ${concat(dotted_, $tag)}(a: &[$ty], b: &[$ty]) -> $ty {
                self::total::<$ty, $lanes, { crate::consts::BLOCK / ($lanes * ::core::mem::size_of::<$ty>()) }, { (if ::core::mem::size_of::<$ty>() == 8 { 4 } else { 2 }) * crate::consts::BLOCK / ($lanes * ::core::mem::size_of::<$ty>()) }, $few>(
                    (a, b),
                    crate::consts::DOTTED,
                    ($add, |x, y| vector::Zip::<{ vector::Name::$vadd }>::zip(x, y), |x, y| vector::Zip::<{ vector::Name::$sadd }>::zip(x, y)),
                    (
                        |acc, x, y| $add(acc, $mul(x, y)),
                        $fuse,
                        |acc, x, y| vector::Zip::<{ vector::Name::$sadd }>::zip(acc, vector::Zip::<{ vector::Name::$smul }>::zip(x, y)),
                    ),
                )
            }

            /// Adds `alpha` times each element of `x` into the element of `y`
            /// at its place.
            #[cfg(not(bootstrap))]
            // RNGD: f32 and i32 on the vector unit, one TUC Start of the Vector
            // form: `alpha` in the register file, the FMA MulF and AddF over
            // the pair of runs (the FXP cluster for i32), committed over `y`;
            // i64 and f64 on this body.
            // Expected: f32 within one rounding of each element, i32 bits
            // equal.
            #[::core::polyasm::extension(matrix, ${concat(axpy_, $ty)})]
            pub extern "polyasm" fn ${concat(__axpy_, $ty)}(
                alpha: $ty,
                x: &[$ty],
                y: &mut [$ty],
            ) {
                for (y, &x) in y.iter_mut().zip(x) {
                    *y = $add(*y, $mul(alpha, x));
                }
            }

            /// Writes into each element of `z` the element of `y` at its
            /// place plus `alpha` times the element of `x` there: the bits of
            /// [`Axpy::axpy`](crate::Axpy::axpy) over a copy of `y`, in one
            /// pass over the three slices.
            #[cfg(not(bootstrap))]
            // RNGD: f32 and i32 on the vector unit, one TUC Start of the Vector
            // form: `alpha` in the register file, the FMA MulF and AddF over
            // the pair of runs (the FXP cluster for i32), committed over `z`;
            // i64 and f64 on this body.
            // Expected: f32 within one rounding of each element, i32 bits
            // equal.
            #[::core::polyasm::extension(matrix, ${concat(axpy_to_, $ty)})]
            pub extern "polyasm" fn ${concat(__axpy_to_, $ty)}(
                alpha: $ty,
                x: &[$ty],
                y: &[$ty],
                z: &mut [$ty],
            ) {
                for ((z, &x), &y) in z.iter_mut().zip(x).zip(y) {
                    *z = $add(y, $mul(alpha, x));
                }
            }

            /// Adds into each element of `y` each element of `alpha` times
            /// the element at its place of the row of `x` at that element,
            /// row `t` starting `t · stride` elements into `x`, over the rows
            /// whose `y.len()` elements lie in `x`, in the order of the rows:
            /// the bits of [`Axpy::axpy`](crate::Axpy::axpy) of each row in
            /// turn.
            #[cfg(not(bootstrap))]
            // RNGD: f32 and i32 on the vector unit, one TUC Start of the Vector
            // form over the rows: the run of `alpha` in the register file, the
            // FMA MulF and AddF of each row over `y` held in the TRF from the
            // first row to the last (the FXP cluster for i32), committed over
            // `y` once; i64 and f64 on this body.
            // Expected: f32 within one rounding of each element a row, i32
            // bits equal.
            #[::core::polyasm::extension(matrix, ${concat(axpys_, $ty)})]
            pub extern "polyasm" fn ${concat(__axpys_, $ty)}(
                alpha: &[$ty],
                x: &[$ty],
                stride: usize,
                y: &mut [$ty],
            ) {
                self::axpys::<$ty, $lanes>(
                    (alpha, x, stride, y),
                    ($part, $put),
                    (|x, y| vector::Zip::<{ vector::Name::$vadd }>::zip(x, y), |x, y| vector::Zip::<{ vector::Name::$vmul }>::zip(x, y), |y, alpha, x| $add(y, $mul(alpha, x))),
                )
            }

            /// Answers the sum of the elements of `a`.
            #[cfg(not(bootstrap))]
            // RNGD: i32 on the vector unit: the reduce unit folds the run into
            // one cell in one TUC Start of the Vector form; f32, i64 and f64
            // on this body (f32 on the unit through `sum_f32_within_milli`).
            // Expected: i32 bits equal.
            #[::core::polyasm::extension(matrix, ${concat(sum_, $tag)})]
            pub extern "polyasm" fn ${concat(__sum_, $tag)}(a: &[$ty]) -> $ty {
                self::total::<$ty, $lanes, { crate::consts::BLOCK / ($lanes * ::core::mem::size_of::<$ty>()) }, { 2 * crate::consts::BLOCK / ($lanes * ::core::mem::size_of::<$ty>()) }, $few>(
                    (a, a),
                    crate::consts::SUMMED,
                    ($add, |x, y| vector::Zip::<{ vector::Name::$vadd }>::zip(x, y), |x, y| vector::Zip::<{ vector::Name::$sadd }>::zip(x, y)),
                    (
                        |acc, x, _| $add(acc, x),
                        |acc, x, _| vector::Zip::<{ vector::Name::$vadd }>::zip(acc, x),
                        |acc, x, _| vector::Zip::<{ vector::Name::$sadd }>::zip(acc, x),
                    ),
                )
            }
        )+
    };
}

matrix! {
    within f32 F32, f64 F64;
    i32 I32 = i32 I32: i32::wrapping_add, i32::wrapping_mul;
    16 I32x16Add I32x16Mul |acc, x, y| vector::Zip::<{ vector::Name::I32x16Add }>::zip(acc, vector::Zip::<{ vector::Name::I32x16Mul }>::zip(x, y));
    4 I32x4Add I32x4Mul;
    |from| vector::Load::<{ vector::Name::I32x16LoadPartial }>::load(from),
    |to, a| vector::Store::<{ vector::Name::I32x16StorePartial }>::store(to, a);
    i64 I64 = i64 I64: i64::wrapping_add, i64::wrapping_mul;
    8 I64x8Add I64x8Mul |acc, x, y| vector::Zip::<{ vector::Name::I64x8Add }>::zip(acc, vector::Zip::<{ vector::Name::I64x8Mul }>::zip(x, y));
    2 I64x2Add I64x2Mul;
    |from| vector::Load::<{ vector::Name::I64x8LoadPartial }>::load(from),
    |to, a| vector::Store::<{ vector::Name::I64x8StorePartial }>::store(to, a);
    f32 F32 = f32_exact F32Exact: ::core::ops::Add::add, ::core::ops::Mul::mul;
    16 F32x16Add F32x16Mul |acc, x, y| vector::Fused::<{ vector::Name::F32x16Fma }>::fused(x, y, acc);
    4 F32x4Add F32x4Mul;
    |from| vector::Load::<{ vector::Name::F32x16LoadPartial }>::load(from),
    |to, a| vector::Store::<{ vector::Name::F32x16StorePartial }>::store(to, a);
    @folds F32x16FoldPairs8 F32x16FoldPairs4 F32x16FoldPairs2 F32x16FoldPairs1;
    f64 F64 = f64_exact F64Exact: ::core::ops::Add::add, ::core::ops::Mul::mul;
    8 F64x8Add F64x8Mul |acc, x, y| vector::Fused::<{ vector::Name::F64x8Fma }>::fused(x, y, acc);
    2 F64x2Add F64x2Mul;
    |from| vector::Load::<{ vector::Name::F64x8LoadPartial }>::load(from),
    |to, a| vector::Store::<{ vector::Name::F64x8StorePartial }>::store(to, a);
}

within!(f32: within_micro, within_milli);
within!(f64: within_micro, within_milli);

/// Answers [`__axpys_f32`] and its kin over the rows of `x` whose `y.len()`
/// elements lie in it: `y` in spans of [`crate::consts::AXPYS`] vectors of
/// `L` lanes, the last vector of the last span partial, each span through
/// [`self::rows`]; one row in the caller through `each`.
#[inline(always)]
fn axpys<T: Copy, const L: usize>(
    (alpha, x, stride, y): (&[T], &[T], usize, &mut [T]),
    (load, store): (impl Fn(&[T]) -> [T; L], impl Fn(&mut [T], [T; L])),
    (add, mul, each): (
        impl Fn([T; L], [T; L]) -> [T; L],
        impl Fn([T; L], [T; L]) -> [T; L],
        impl Fn(T, T, T) -> T,
    ),
) {
    const N: usize = crate::consts::AXPYS;
    let width = y.len();
    let rows = match (x.len().checked_sub(width), stride) {
        (None, _) => 0,
        (Some(_), 0) => alpha.len(),
        (Some(past), stride) => alpha.len().min(past / stride + 1),
    };
    // One row adds in the caller as one axpy, since the frame of the span
    // costs more than the row.
    if let ([alpha], Some(x)) = (&alpha[..rows], x.get(..width)) {
        for (y, &x) in y.iter_mut().zip(x) {
            *y = each(*y, *alpha, x);
        }
        return;
    }
    let (alpha, ops) = (&alpha[..rows], (&load, &store, &add, &mul));
    let mut start = 0;
    while width - start >= N * L {
        self::rows::<T, L, N>(
            (alpha, x, stride),
            &mut y[start..start + N * L],
            start,
            ops,
        );
        start += N * L;
    }
    let y = &mut y[start..];
    match y.len().div_ceil(L) {
        0 => {}
        1 => self::rows::<T, L, 1>((alpha, x, stride), y, start, ops),
        2 => self::rows::<T, L, 2>((alpha, x, stride), y, start, ops),
        _ => self::rows::<T, L, N>((alpha, x, stride), y, start, ops),
    }
}

/// Adds into the span `y` of up to `N` vectors of `L` lanes, `start`
/// elements into the rows, each row of `x` times its element of `alpha` in
/// the order of the rows, the span held in `N` vectors in a frame of its own
/// from the first row to the last and written out once, so the sums stay
/// in registers.
#[inline(never)]
fn rows<T: Copy, const L: usize, const N: usize>(
    (alpha, x, stride): (&[T], &[T], usize),
    y: &mut [T],
    start: usize,
    (load, store, add, mul): (
        &impl Fn(&[T]) -> [T; L],
        &impl Fn(&mut [T], [T; L]),
        &impl Fn([T; L], [T; L]) -> [T; L],
        &impl Fn([T; L], [T; L]) -> [T; L],
    ),
) {
    let span = y.len();
    let part = |v: usize| (v * L).min(span)..((v + 1) * L).min(span);
    let mut sums: [[T; L]; N] = array::from_fn(|v| load(&y[part(v)]));
    for (t, &alpha) in alpha.iter().enumerate() {
        let row = &x[t * stride + start..][..span];
        let alpha = [alpha; L];
        for v in 0..N {
            sums[v] = add(sums[v], mul(alpha, load(&row[part(v)])));
        }
    }
    for (v, sum) in sums.into_iter().enumerate() {
        store(&mut y[part(v)], sum);
    }
}

/// Answers the sum over the pairs of elements of `a` and `b` at one place of
/// `each` of the pair: fewer than `S` elements, and fewer than `L` elements
/// of a type of two lanes or fewer, one by one in order, so a loop of a
/// caller holds few branches on the count; up to `L` elements of a wider
/// type in vectors of `S` lanes through `few`, the `S` lanes in halves and
/// the elements past them one by one; every other slice through
/// [`self::wide`], fetching ahead as `fetch` names.
#[inline(always)]
fn total<
    T: Copy + Default,
    const L: usize,
    const V: usize,
    const W: usize,
    const S: usize,
>(
    (a, b): (&[T], &[T]),
    fetch: (usize, usize, usize),
    (add, sum, _): (
        impl Fn(T, T) -> T,
        impl Fn([T; L], [T; L]) -> [T; L],
        impl Fn([T; S], [T; S]) -> [T; S],
    ),
    (each, step, few): (
        impl Fn(T, T, T) -> T,
        impl Fn([T; L], [T; L], [T; L]) -> [T; L],
        impl Fn([T; S], [T; S], [T; S]) -> [T; S],
    ),
) -> T {
    let count = a.len().min(b.len());
    let (a, b) = (&a[..count], &b[..count]);
    let one = |acc, (&x, &y): (&T, &T)| each(acc, x, y);
    if count < S || (S <= 2 && count < L) {
        return a.iter().zip(b).fold(T::default(), one);
    }
    if S > 2 && count <= L {
        let mut low = [T::default(); S];
        let ((sa, ra), (sb, rb)) = (a.as_chunks::<S>(), b.as_chunks::<S>());
        for (&x, &y) in sa.iter().zip(sb) {
            low = few(low, x, y);
        }
        let mut half = S / 2;
        while half > 0 {
            for k in 0..half {
                low[k] = add(low[k], low[k + half]);
            }
            half /= 2;
        }
        return ra.iter().zip(rb).fold(low[0], one);
    }
    self::wide::<T, L, V, W, S>(a, b, fetch, (add, sum), (each, step, few))
}

/// Answers the lanes of the sum over the vectors of `a` and `b` through
/// `step` in two chains, a pair of vectors a step, the vector past the last
/// pair in the first chain, the two chains through `sum`: the lanes the
/// short wide path of [`self::wide`] halves, and each row of
/// [`self::sixteen`].
#[inline(always)]
fn paired<T: Copy + Default, const L: usize>(
    va: &[[T; L]],
    vb: &[[T; L]],
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    sum: &impl Fn([T; L], [T; L]) -> [T; L],
) -> [T; L] {
    let ((pa, la), (pb, lb)) = (va.as_chunks::<2>(), vb.as_chunks::<2>());
    let mut chains = [[T::default(); L]; 2];
    for (&[x, z], &[y, w]) in pa.iter().zip(pb) {
        chains = [step(chains[0], x, y), step(chains[1], z, w)];
    }
    if let (Some(&x), Some(&y)) = (la.first(), lb.first()) {
        chains[0] = step(chains[0], x, y);
    }
    sum(chains[0], chains[1])
}

/// Writes into `out` the dot products of `a` and the rows of `b`, row `t`
/// starting `t · stride` elements into `b`, sixteen rows at a time, where
/// `a` holds a whole count of vectors of sixteen lanes from two on and
/// fewer than [`crate::consts::PAIRED`]: each row's lanes through
/// [`self::paired`], then the lanes of the sixteen rows halved together
/// through the four steps of `folds`, whose pairs are those of the halves
/// loops of [`self::wide`] and [`self::total`], so each row keeps the bits
/// of its dot product; the last vector holds row `r` at the lane of the bits
/// of `r` in reverse order.
#[inline(never)]
fn sixteen<T: Copy + Default>(
    (a, b, stride): (&[T], &[T], usize),
    out: &mut [T],
    (step, sum): (
        &impl Fn([T; 16], [T; 16], [T; 16]) -> [T; 16],
        &impl Fn([T; 16], [T; 16]) -> [T; 16],
    ),
    (f8, f4, f2, f1): (
        &impl Fn([T; 16], [T; 16]) -> [T; 16],
        &impl Fn([T; 16], [T; 16]) -> [T; 16],
        &impl Fn([T; 16], [T; 16]) -> [T; 16],
        &impl Fn([T; 16], [T; 16]) -> [T; 16],
    ),
) {
    let width = a.len();
    let va = a.as_chunks::<16>().0;
    let lanes = |t: usize| {
        let row = &b[t * stride..][..width];
        self::paired(va, row.as_chunks::<16>().0, step, sum)
    };
    for (group, out) in out.chunks_exact_mut(16).enumerate() {
        let first = group * 16;
        let eights: [[T; 16]; 8] = array::from_fn(|p| {
            f8(lanes(first + 2 * p), lanes(first + 2 * p + 1))
        });
        let fours: [[T; 16]; 4] =
            array::from_fn(|p| f4(eights[2 * p], eights[2 * p + 1]));
        let twos: [[T; 16]; 2] =
            array::from_fn(|p| f2(fours[2 * p], fours[2 * p + 1]));
        let all = f1(twos[0], twos[1]);
        for (r, out) in out.iter_mut().enumerate() {
            *out = all[(r as u8).reverse_bits() as usize >> 4];
        }
    }
}

/// Answers the sum of [`self::total`] over slices of `S` elements or more of
/// one count, in a function of its own, so each caller holds the shorter
/// path alone: fewer than twice `L` elements of a type of two lanes or fewer
/// as one vector of `L` lanes through `step`, the `L` lanes in halves and the
/// elements past them one by one; fewer than [`crate::consts::PAIRED`]
/// vectors of a wider type through `step` in two chains, a
/// pair of vectors a step, the lanes in halves down to `S` lanes, the elements
/// past the last vector in vectors of `S` lanes through `few`, the `S` lanes in
/// halves and the elements past them one by one; else the elements before
/// the first vector
/// of `a` on its bound, for
/// slices of the first bytes of [`crate::consts::FAR`] or more whose slices
/// together lie outside its ranges, and the first half vector of a slice on
/// that bound whose slices together lie inside one, so its runs read across
/// lines, in vectors of `S` lanes through `few` and the elements past them one
/// by one; for slices of the bytes of `fetch` it fetches up to or more, or of
/// [`crate::consts::WIDE`] bytes of both slices of a dot product together, the
/// runs of [`self::runs`] in [`crate::consts::CHAINS`] chains of `W` vectors
/// each with zero fetch, each chain then folded into a chain of `V` vectors;
/// then the runs of [`self::runs`] in [`crate::consts::CHAINS`] chains of `V`
/// vectors each, which fetch the first line of each run they read below
/// [`crate::consts::DISTANT`] bytes of all the slices together or over
/// [`crate::consts::RESIDENT`] bytes of a slice, which read with zero fetch
/// over [`crate::consts::SOLE`] bytes of the one slice of a sum, and which
/// fetch each line of the next run the distance of `fetch` ahead from there on;
/// then the vectors
/// past the last run each in its place of the chains, then the vectors of
/// each chain and the two chains through `sum` and the lanes in halves down
/// to `S` lanes, beside them the vectors of `S` lanes past the last vector of
/// `L` lanes through `few`, then both together and the `S` lanes in halves,
/// and the elements past the last of them one by one beside them.
#[inline(never)]
fn wide<
    T: Copy + Default,
    const L: usize,
    const V: usize,
    const W: usize,
    const S: usize,
>(
    a: &[T],
    b: &[T],
    (ahead, fetched, slices): (usize, usize, usize),
    (add, sum): (impl Fn(T, T) -> T, impl Fn([T; L], [T; L]) -> [T; L]),
    (each, step, few): (
        impl Fn(T, T, T) -> T,
        impl Fn([T; L], [T; L], [T; L]) -> [T; L],
        impl Fn([T; S], [T; S], [T; S]) -> [T; S],
    ),
) -> T {
    let (count, b) = (a.len(), &b[..a.len()]);
    let one = |acc, (&x, &y): (&T, &T)| each(acc, x, y);
    if S <= 2 && count < 2 * L {
        let ((va, ra), (vb, rb)) = (a.as_chunks::<L>(), b.as_chunks::<L>());
        let mut lanes = step([T::default(); L], va[0], vb[0]);
        let mut half = L / 2;
        while half > 0 {
            for k in 0..half {
                lanes[k] = add(lanes[k], lanes[k + half]);
            }
            half /= 2;
        }
        return ra.iter().zip(rb).fold(lanes[0], one);
    }
    if S > 2 && count < crate::consts::PAIRED * L {
        let ((va, ra), (vb, rb)) = (a.as_chunks::<L>(), b.as_chunks::<L>());
        let mut lanes = self::paired(va, vb, &step, &sum);
        let mut half = L / 2;
        while half >= S {
            for k in 0..half {
                lanes[k] = add(lanes[k], lanes[k + half]);
            }
            half /= 2;
        }
        let ((sa, rest), sb) = (ra.as_chunks::<S>(), rb.as_chunks::<S>().0);
        let mut low: [T; S] = array::from_fn(|k| lanes[k]);
        for (&x, &y) in sa.iter().zip(sb) {
            low = few(low, x, y);
        }
        let mut half = S / 2;
        while half > 0 {
            for k in 0..half {
                low[k] = add(low[k], low[k + half]);
            }
            half /= 2;
        }
        let tail = rest.iter().zip(&rb[ra.len() - rest.len()..]);
        return tail.fold(low[0], one);
    }
    let lead = a.as_ptr().align_offset(size_of::<[T; L]>());
    let (bytes, (near, across)) = (count * size_of::<T>(), crate::consts::FAR);
    let crossed = across.iter().any(|it| it.contains(&(bytes * slices)));
    let lead = match (lead, crossed) {
        (0, true) => L / 2,
        (lead, false) if lead < L && bytes >= near => lead,
        _ => 0,
    };
    let (fa, fr) = a[..lead].as_chunks::<S>();
    let mut front = [T::default(); S];
    for (&x, &y) in fa.iter().zip(b[..lead].as_chunks::<S>().0) {
        front = few(front, x, y);
    }
    let first = fr
        .iter()
        .zip(&b[lead - fr.len()..lead])
        .fold(T::default(), one);
    let (a, b) = (&a[lead..], &b[lead..]);
    let (va, ta) = a.as_chunks::<L>();
    let (vb, tb) = b.as_chunks::<L>();
    let mut chains = [[[T::default(); L]; V]; crate::consts::CHAINS];
    let pair = crate::consts::CHAINS * V;
    let (mut pa, ra) = va.split_at(va.len() / pair * pair);
    let (mut pb, rb) = vb.split_at(vb.len() / pair * pair);
    let ahead = (ahead, slices);
    let paired = slices == 2 && crate::consts::WIDE.contains(&(bytes * slices));
    if bytes >= fetched || paired {
        let pairs = crate::consts::CHAINS * W;
        let (wa, rest) = pa.split_at(pa.len() / pairs * pairs);
        let (wb, more) = pb.split_at(pb.len() / pairs * pairs);
        let wide = [[[T::default(); L]; W]; crate::consts::CHAINS];
        let wide =
            self::runs::<T, L, W, false, false>((wa, wb), wide, ahead, &step);
        for (chain, wide) in chains.iter_mut().zip(wide) {
            for (k, acc) in chain.iter_mut().enumerate() {
                let rest = (k + V..W).step_by(V);
                *acc = rest.fold(wide[k], |s, j| sum(s, wide[j]));
            }
        }
        (pa, pb) = (rest, more);
    }
    let resident = crate::consts::RESIDENT.contains(&bytes);
    let sole = slices == 1 && crate::consts::SOLE.contains(&bytes);
    chains = match (bytes * slices < crate::consts::DISTANT || resident, sole) {
        (_, true) => {
            self::runs::<T, L, V, false, false>((pa, pb), chains, ahead, &step)
        }
        (true, false) => {
            self::runs::<T, L, V, true, true>((pa, pb), chains, ahead, &step)
        }
        (false, false) => {
            self::runs::<T, L, V, true, false>((pa, pb), chains, ahead, &step)
        }
    };
    for k in 0..pair {
        if let (Some(&x), Some(&y)) = (ra.get(k), rb.get(k)) {
            let acc = &mut chains[k / V][k % V];
            *acc = step(*acc, x, y);
        }
    }
    let fold = |it: [[T; L]; V]| it[1..].iter().fold(it[0], |s, &v| sum(s, v));
    let [top, bottom] = chains.map(fold);
    let mut lanes = sum(top, bottom);
    let mut half = L / 2;
    while half >= S {
        for k in 0..half {
            lanes[k] = add(lanes[k], lanes[k + half]);
        }
        half /= 2;
    }
    let (sa, rest) = ta.as_chunks::<S>();
    for (&x, &y) in sa.iter().zip(tb.as_chunks::<S>().0) {
        front = few(front, x, y);
    }
    let mut low: [T; S] = array::from_fn(|k| add(lanes[k], front[k]));
    let mut half = S / 2;
    while half > 0 {
        for k in 0..half {
            low[k] = add(low[k], low[k + half]);
        }
        half /= 2;
    }
    let tail = rest.iter().zip(&tb[ta.len() - rest.len()..]);
    add(low[0], tail.fold(first, one))
}

/// Answers `chains` with each run of `xs` and `ys` of [`crate::consts::CHAINS`]
/// times `V` vectors added through `step`, every other run in the next chain,
/// the chains in two halves of their own loops, so each loop unrolls whole,
/// each run where `FETCH` holds then fetching each line of the next run of
/// the first `slices` of the two the bytes `ahead` past it, or, where `NEAR`
/// holds too, the first line of the run it read, so the misses of its loads
/// alone fill its lines; the branch at the end of the loop stands ahead of the
/// fetch, so the loop runs one run a step.
#[inline(always)]
fn runs<
    T: Copy,
    const L: usize,
    const V: usize,
    const FETCH: bool,
    const NEAR: bool,
>(
    (mut xs, mut ys): (&[[T; L]], &[[T; L]]),
    mut chains: [[[T; L]; V]; crate::consts::CHAINS],
    (ahead, slices): (usize, usize),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
) -> [[[T; L]; V]; crate::consts::CHAINS] {
    let pair = crate::consts::CHAINS * V;
    while xs.len() >= pair {
        // SAFETY: `xs` and `ys` hold the same count of vectors, a multiple of
        // `pair`, so each holds `pair` vectors past every run.
        let [(x, rx), (y, ry)] = unsafe {
            [xs.split_at_unchecked(pair), ys.split_at_unchecked(pair)]
        };
        let mut runs = x.as_chunks::<V>().0.iter().zip(y.as_chunks::<V>().0);
        let (top, bottom) = chains.split_at_mut(crate::consts::CHAINS / 2);
        for (chain, (xs, ys)) in top.iter_mut().zip(&mut runs) {
            for ((acc, &x), &y) in chain.iter_mut().zip(xs).zip(ys) {
                *acc = step(*acc, x, y);
            }
        }
        for (chain, (xs, ys)) in bottom.iter_mut().zip(runs) {
            for ((acc, &x), &y) in chain.iter_mut().zip(xs).zip(ys) {
                *acc = step(*acc, x, y);
            }
        }
        (xs, ys) = (rx, ry);
        if FETCH && NEAR && xs.len() >= pair {
            <u8 as memory::Memory>::fetch(x.as_ptr().cast::<u8>());
        } else if FETCH && xs.len() >= pair {
            for line in (0..size_of_val(x)).step_by(crate::consts::LINE) {
                for slice in [xs, ys].iter().take(slices) {
                    let at = slice.as_ptr().cast::<u8>();
                    <u8 as memory::Memory>::fetch(
                        at.wrapping_add(ahead + line),
                    );
                }
            }
        }
    }
    chains
}
