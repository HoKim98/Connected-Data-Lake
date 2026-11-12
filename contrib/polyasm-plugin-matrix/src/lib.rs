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

use ::core::str::FromStr;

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
/// and the product of the type: the variants of [`Name`] and the
/// `extern "polyasm" fn` of each.
macro_rules! matrix {
    ($($ty:ident $Ty:ident: $add:path, $mul:path;)+) => {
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
                let (zero, products) = (<$ty>::default(), a.iter().zip(b));
                products.fold(zero, |sum, (&x, &y)| $add(sum, $mul(x, y)))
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
                a.iter().fold(<$ty>::default(), |sum, &x| $add(sum, x))
            }
        )+
    };
}

matrix! {
    i32 I32: i32::wrapping_add, i32::wrapping_mul;
    i64 I64: i64::wrapping_add, i64::wrapping_mul;
    f32 F32: ::core::ops::Add::add, ::core::ops::Mul::mul;
    f64 F64: ::core::ops::Add::add, ::core::ops::Mul::mul;
}
