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

#![feature(macro_metavar_expr_concat)]
#![no_std]

pub mod consts;

use ::core::{array, str::FromStr};
use ::polyasm_plugin_vector as vector;

/// The extents of one product `c = a · b`: `a` spans `rows` by `depth`
/// elements, `b` spans `depth` by `columns` elements and `c` spans `rows` by
/// `columns` elements, and `strides` holds the count of elements from the
/// start of one row to the start of the next in `a`, `b` and `c`.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Shape {
    pub rows: usize,
    pub columns: usize,
    pub depth: usize,
    pub strides: [usize; 3],
}

/// Declares the functions of this set over each element type, with the sum
/// and the product of the type and the sum and the product of its vectors of
/// the vector set: the variants of [`Name`] and the `extern "polyasm" fn` of
/// each.
macro_rules! matrix {
    ($(
        $ty:ident $Ty:ident: $add:path, $mul:path;
        $lanes:literal $vadd:ident $vmul:ident $fuse:expr;
        $few:literal $sadd:ident $smul:ident;
    )+) => {
        /// One function of this set.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum Name {
            $(
                ${concat(Dot, $Ty)},
                ${concat(Axpy, $Ty)},
                ${concat(Gemm, $Ty)},
                ${concat(Sum, $Ty)},
            )+
        }

        /// Answers the function of each name.
        impl FromStr for Name {
            type Err = ();

            fn from_str(name: &str) -> Result<Self, ()> {
                match name {
                    $(
                        concat!("dot_", stringify!($ty)) => {
                            Ok(Self::${concat(Dot, $Ty)})
                        }
                        concat!("axpy_", stringify!($ty)) => {
                            Ok(Self::${concat(Axpy, $Ty)})
                        }
                        concat!("gemm_", stringify!($ty)) => {
                            Ok(Self::${concat(Gemm, $Ty)})
                        }
                        concat!("sum_", stringify!($ty)) => {
                            Ok(Self::${concat(Sum, $Ty)})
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
            #[::core::polyasm::extension(matrix, ${concat(dot_, $ty)})]
            pub extern "polyasm" fn ${concat(__dot_, $ty)}(
                a: &[$ty],
                b: &[$ty],
            ) -> $ty {
                self::total::<$ty, $lanes, { consts::BLOCK / ($lanes * ::core::mem::size_of::<$ty>()) }, $few>(
                    (a, b),
                    ($add, |x, y| vector::$vadd(x, y), |x, y| vector::$sadd(x, y)),
                    (
                        |acc, x, y| $add(acc, $mul(x, y)),
                        $fuse,
                        |acc, x, y| vector::$sadd(acc, vector::$smul(x, y)),
                    ),
                )
            }

            /// Adds `alpha` times each element of `x` into the element of `y`
            /// at its place.
            #[cfg(not(bootstrap))]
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

            /// Writes the product `a · b` of the extents `shape` into `c`.
            #[cfg(not(bootstrap))]
            #[::core::polyasm::extension(matrix, ${concat(gemm_, $ty)})]
            pub extern "polyasm" fn ${concat(__gemm_, $ty)}(
                shape: Shape,
                a: &[$ty],
                b: &[$ty],
                c: &mut [$ty],
            ) {
                let Shape { rows, columns, depth, strides: [at, down, to] } =
                    shape;
                for row in 0..rows {
                    for column in 0..columns {
                        c[row * to + column] =
                            (0..depth).fold(<$ty>::default(), |sum, k| {
                                let x = a[row * at + k];
                                $add(sum, $mul(x, b[k * down + column]))
                            });
                    }
                }
            }

            /// Answers the sum of the elements of `a`.
            #[cfg(not(bootstrap))]
            #[::core::polyasm::extension(matrix, ${concat(sum_, $ty)})]
            pub extern "polyasm" fn ${concat(__sum_, $ty)}(a: &[$ty]) -> $ty {
                self::total::<$ty, $lanes, { consts::BLOCK / ($lanes * ::core::mem::size_of::<$ty>()) }, $few>(
                    (a, a),
                    ($add, |x, y| vector::$vadd(x, y), |x, y| vector::$sadd(x, y)),
                    (
                        |acc, x, _| $add(acc, x),
                        |acc, x, _| vector::$vadd(acc, x),
                        |acc, x, _| vector::$sadd(acc, x),
                    ),
                )
            }
        )+
    };
}

matrix! {
    i32 I32: i32::wrapping_add, i32::wrapping_mul;
    16 __i32x16_add __i32x16_mul |acc, x, y| vector::__i32x16_add(acc, vector::__i32x16_mul(x, y));
    4 __i32x4_add __i32x4_mul;
    i64 I64: i64::wrapping_add, i64::wrapping_mul;
    8 __i64x8_add __i64x8_mul |acc, x, y| vector::__i64x8_add(acc, vector::__i64x8_mul(x, y));
    2 __i64x2_add __i64x2_mul;
    f32 F32: ::core::ops::Add::add, ::core::ops::Mul::mul;
    16 __f32x16_add __f32x16_mul |acc, x, y| vector::__f32x16_fma(x, y, acc);
    4 __f32x4_add __f32x4_mul;
    f64 F64: ::core::ops::Add::add, ::core::ops::Mul::mul;
    8 __f64x8_add __f64x8_mul |acc, x, y| vector::__f64x8_fma(x, y, acc);
    2 __f64x2_add __f64x2_mul;
}

/// Answers the sum over the pairs of elements of `a` and `b` at one place of
/// `each` of the pair: fewer than `S` elements one by one in order; else the
/// elements before the first vector of `a` on its bound, for slices of
/// [`consts::NEAR`] bytes and less of four vectors or more, one by one, then
/// the vectors of `L` lanes through `step`, the runs of [`consts::BLOCK`]
/// bytes in [`consts::CHAINS`] chains of `V` vectors each, every other run
/// in the next chain, then the vectors past the last run in the first chain,
/// then the chains vector by vector through `sum` and the lanes in halves
/// down to `S` lanes, then the vectors of `S` lanes past the last vector of
/// `L` lanes through `few`, the `S` lanes in halves, and the elements past
/// the last of them one by one.
#[inline(always)]
fn total<T: Copy + Default, const L: usize, const V: usize, const S: usize>(
    (a, b): (&[T], &[T]),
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
    if count < S {
        return a.iter().zip(b).fold(T::default(), one);
    }
    let lead = a.as_ptr().align_offset(size_of::<[T; L]>());
    let near = count * size_of::<T>() <= consts::NEAR && count >= 4 * L;
    let lead = if lead < L && near { lead } else { 0 };
    let first = a[..lead].iter().zip(&b[..lead]).fold(T::default(), one);
    let (a, b) = (&a[lead..], &b[lead..]);
    let (va, ta) = a.as_chunks::<L>();
    let (vb, tb) = b.as_chunks::<L>();
    let mut chains = [[[T::default(); L]; V]; consts::CHAINS];
    let pair = consts::CHAINS * V;
    let (pa, ra) = va.split_at(va.len() / pair * pair);
    let (pb, rb) = vb.split_at(vb.len() / pair * pair);
    for (xs, ys) in pa.chunks_exact(pair).zip(pb.chunks_exact(pair)) {
        let runs = xs.as_chunks::<V>().0.iter().zip(ys.as_chunks::<V>().0);
        for (chain, (xs, ys)) in chains.iter_mut().zip(runs) {
            for ((acc, &x), &y) in chain.iter_mut().zip(xs).zip(ys) {
                *acc = step(*acc, x, y);
            }
        }
    }
    for k in 0..pair {
        if let (Some(&x), Some(&y)) = (ra.get(k), rb.get(k)) {
            let acc = &mut chains[k / V][k % V];
            *acc = step(*acc, x, y);
        }
    }
    let flat = chains.into_iter().flatten();
    let mut lanes = flat.fold([T::default(); L], &sum);
    let mut half = L / 2;
    while half >= S {
        for k in 0..half {
            lanes[k] = add(lanes[k], lanes[k + half]);
        }
        half /= 2;
    }
    let mut low: [T; S] = array::from_fn(|k| lanes[k]);
    let (sa, rest) = ta.as_chunks::<S>();
    for (&x, &y) in sa.iter().zip(tb.as_chunks::<S>().0) {
        low = few(low, x, y);
    }
    let mut half = S / 2;
    while half > 0 {
        for k in 0..half {
            low[k] = add(low[k], low[k + half]);
        }
        half /= 2;
    }
    let tail = rest.iter().zip(&tb[ta.len() - rest.len()..]);
    tail.fold(add(first, low[0]), one)
}
