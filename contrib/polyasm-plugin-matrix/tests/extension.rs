#![feature(macro_metavar_expr_concat)]

use ::polyasm_plugin_matrix::{Name, Shape, consts::NAMESPACE};

/// Runs the dot product, `axpy`, the product of two matrices and the sum over
/// each element type, and matches every name of the set.
macro_rules! matrix {
    ($($ty:ident $Ty:ident),+) => {
        #[test]
        fn test_matrix_functions() {
            $(
                let a = [1_u8, 2, 3].map(<$ty>::from);
                let b = [4_u8, 5].map(<$ty>::from);
                assert_eq!(
                    ::polyasm_plugin_matrix::${concat(__dot_, $ty)}(&a, &b),
                    <$ty>::from(14_u8),
                );
                let mut y = [7_u8, 8, 9].map(<$ty>::from);
                ::polyasm_plugin_matrix::${concat(__axpy_, $ty)}(
                    <$ty>::from(2_u8),
                    &a,
                    &mut y,
                );
                assert_eq!(y, [9_u8, 12, 15].map(<$ty>::from));
                let shape = Shape {
                    rows: 2,
                    columns: 2,
                    depth: 3,
                    strides: [4, 2, 3],
                };
                let a = [1_u8, 2, 3, 0, 4, 5, 6].map(<$ty>::from);
                let b = [7_u8, 8, 9, 10, 11, 12].map(<$ty>::from);
                let mut c = [<$ty>::default(); 5];
                ::polyasm_plugin_matrix::${concat(__gemm_, $ty)}(
                    shape, &a, &b, &mut c,
                );
                assert_eq!(c, [58_u8, 64, 0, 139, 154].map(<$ty>::from));
                assert_eq!(
                    ::polyasm_plugin_matrix::${concat(__sum_, $ty)}(&a),
                    <$ty>::from(21_u8),
                );
                let names = [
                    ("dot_", Name::${concat(Dot, $Ty)}),
                    ("axpy_", Name::${concat(Axpy, $Ty)}),
                    ("gemm_", Name::${concat(Gemm, $Ty)}),
                    ("sum_", Name::${concat(Sum, $Ty)}),
                ];
                for (head, function) in names {
                    let name = [head, stringify!($ty)].concat();
                    assert_eq!(name.parse(), Ok(function));
                }
            )+
            let every = |name| match name {
                $(
                    Name::${concat(Dot, $Ty)}
                    | Name::${concat(Axpy, $Ty)}
                    | Name::${concat(Gemm, $Ty)}
                    | Name::${concat(Sum, $Ty)} => stringify!($ty),
                )+
            };
            assert_eq!(every(Name::GemmF64), "f64");
            assert_eq!("gemv_f32".parse::<Name>(), Err(()));
            assert_eq!(NAMESPACE, "matrix");
        }
    };
}

matrix!(i32 I32, i64 I64, f32 F32, f64 F64);

#[test]
fn test_matrix_wrapping() {
    use ::polyasm_plugin_matrix::{__axpy_i64, __dot_i32, __sum_i64};

    assert_eq!(__dot_i32(&[i32::MAX, 2], &[2, 3]), 4);
    assert_eq!(__sum_i64(&[i64::MAX, 1]), i64::MIN);
    let mut y = [i64::MAX];
    __axpy_i64(1, &[1], &mut y);
    assert_eq!(y, [i64::MIN]);
}

#[test]
fn test_matrix_shape_layout() {
    use ::core::mem::offset_of;

    let word = size_of::<usize>();
    assert_eq!(offset_of!(Shape, rows), 0);
    assert_eq!(offset_of!(Shape, columns), word);
    assert_eq!(offset_of!(Shape, depth), 2 * word);
    assert_eq!(offset_of!(Shape, strides), 3 * word);
}

#[test]
fn test_matrix_long_slices() {
    // The dot products and the sums of slices on and off a vector from the
    // first level of the cache past the fetch bounds and the second fetch
    // distance answer the sums of their elements in order, over small whole
    // values whose sums stay exact in every order.
    use ::polyasm_plugin_matrix::{
        __dot_f32, __dot_f64, __dot_i32, __dot_i64, __sum_f32, __sum_f64,
        __sum_i32, __sum_i64,
    };

    let values: Vec<u8> = (0..600_002_u32)
        .map(|k| u8::try_from(k % 3).unwrap())
        .collect();
    for count in [4_000, 16_385, 70_000, 300_000, 600_000] {
        for skew in [0, 1] {
            let [a, b] = [&values[skew..][..count], &values[2..][..count]];
            let [x, y] = [a, b].map(|it| it.iter().map(|&k| i32::from(k)));
            let [x, y]: [Vec<i32>; 2] = [x.collect(), y.collect()];
            let dot = x.iter().zip(&y).map(|(p, q)| p * q).sum();
            assert_eq!(__dot_i32(&x, &y), dot, "{count} {skew}");
            assert_eq!(__sum_i32(&x), x.iter().sum(), "{count} {skew}");
            let [x, y] = [&x, &y].map(|it| it.iter().map(|&k| i64::from(k)));
            let [x, y]: [Vec<i64>; 2] = [x.collect(), y.collect()];
            let dot = x.iter().zip(&y).map(|(p, q)| p * q).sum();
            assert_eq!(__dot_i64(&x, &y), dot, "{count} {skew}");
            assert_eq!(__sum_i64(&x), x.iter().sum(), "{count} {skew}");
            let [x, y] = [a, b].map(|it| it.iter().map(|&k| f32::from(k)));
            let [x, y]: [Vec<f32>; 2] = [x.collect(), y.collect()];
            let dot = x.iter().zip(&y).map(|(p, q)| p * q).sum();
            assert_eq!(__dot_f32(&x, &y), dot, "{count} {skew}");
            assert_eq!(__sum_f32(&x), x.iter().sum(), "{count} {skew}");
            let [x, y] = [a, b].map(|it| it.iter().map(|&k| f64::from(k)));
            let [x, y]: [Vec<f64>; 2] = [x.collect(), y.collect()];
            let dot = x.iter().zip(&y).map(|(p, q)| p * q).sum();
            assert_eq!(__dot_f64(&x, &y), dot, "{count} {skew}");
            assert_eq!(__sum_f64(&x), x.iter().sum(), "{count} {skew}");
        }
    }
}

#[test]
fn test_matrix_short_slices() {
    // The dot products and the sums of the empty slice and of every count
    // through the vector of each element type and one past it answer the
    // sums of their elements in order.
    use ::polyasm_plugin_matrix::{
        __dot_f32, __dot_f64, __dot_i32, __dot_i64, __sum_f32, __sum_f64,
        __sum_i32, __sum_i64,
    };

    let values: Vec<u8> =
        (0..20_u32).map(|k| u8::try_from(k % 3).unwrap()).collect();
    for count in 0..=17 {
        for skew in [0, 1] {
            let [a, b] = [&values[skew..][..count], &values[2..][..count]];
            let [x, y] = [a, b].map(|it| it.iter().map(|&k| i32::from(k)));
            let [x, y]: [Vec<i32>; 2] = [x.collect(), y.collect()];
            let dot = x.iter().zip(&y).map(|(p, q)| p * q).sum();
            assert_eq!(__dot_i32(&x, &y), dot, "{count} {skew}");
            assert_eq!(__sum_i32(&x), x.iter().sum(), "{count} {skew}");
            let [x, y] = [&x, &y].map(|it| it.iter().map(|&k| i64::from(k)));
            let [x, y]: [Vec<i64>; 2] = [x.collect(), y.collect()];
            let dot = x.iter().zip(&y).map(|(p, q)| p * q).sum();
            assert_eq!(__dot_i64(&x, &y), dot, "{count} {skew}");
            assert_eq!(__sum_i64(&x), x.iter().sum(), "{count} {skew}");
            let [x, y] = [a, b].map(|it| it.iter().map(|&k| f32::from(k)));
            let [x, y]: [Vec<f32>; 2] = [x.collect(), y.collect()];
            let dot = x.iter().zip(&y).map(|(p, q)| p * q).sum();
            assert_eq!(__dot_f32(&x, &y), dot, "{count} {skew}");
            assert_eq!(__sum_f32(&x), x.iter().sum(), "{count} {skew}");
            let [x, y] = [a, b].map(|it| it.iter().map(|&k| f64::from(k)));
            let [x, y]: [Vec<f64>; 2] = [x.collect(), y.collect()];
            let dot = x.iter().zip(&y).map(|(p, q)| p * q).sum();
            assert_eq!(__dot_f64(&x, &y), dot, "{count} {skew}");
            assert_eq!(__sum_f64(&x), x.iter().sum(), "{count} {skew}");
        }
    }
}

#[test]
fn test_matrix_products() {
    // The products of every element type over blocks of rows from one to past
    // eight, runs of columns from one to past two vectors, two, four and eight
    // columns over several rows of `b` a vector, one row over runs from three
    // lanes to past sixteen vectors, rows past two blocks over one panel, one
    // deep column, a depth of zero, one column on consecutive elements over
    // rows of two, four, eight and more elements and strides past the extents
    // answer the sums of their products, over small whole values whose sums
    // stay exact in every order, and leave every element of `c` past its cells
    // as it stood.
    use ::polyasm_plugin_matrix::{
        __gemm_f32, __gemm_f64, __gemm_i32, __gemm_i64, Shape,
    };

    macro_rules! products {
        ($($gemm:ident $ty:ty),+) => {$(
            let extents = [
                [1, 1, 1],
                [7, 7, 1],
                [9, 1, 7],
                [13, 2, 0],
                [3, 17, 5],
                [12, 40, 9],
                [8, 33, 3],
                [1, 260, 9],
                [5, 1, 70],
                [17, 33, 300],
                [6, 4, 37],
                [5, 2, 70],
                [9, 8, 21],
                [1, 4, 300],
                [1, 70, 37],
                [1, 40, 13],
                [1, 3, 9],
                [6, 57, 11],
                [9, 25, 10],
                [9, 1, 8],
                [7, 1, 4],
                [11, 1, 2],
            ];
            for [rows, columns, depth] in extents {
                for skew in [0, 1] {
                    let strides =
                        [depth + skew, columns + skew, columns + 2 * skew];
                    let shape = Shape { rows, columns, depth, strides };
                    let value = |k: usize| {
                        <$ty>::from(u8::try_from(k % 5).unwrap())
                    };
                    let a: Vec<$ty> =
                        (0..rows * strides[0]).map(value).collect();
                    let b: Vec<$ty> = (0..depth.max(1) * strides[1])
                        .map(|k| value(k + 2))
                        .collect();
                    let mut c = vec![<$ty>::from(9_u8); rows * strides[2]];
                    let mut expected = c.clone();
                    for row in 0..rows {
                        for column in 0..columns {
                            let cell = (0..depth).map(|k| {
                                a[row * strides[0] + k]
                                    * b[k * strides[1] + column]
                            });
                            expected[row * strides[2] + column] =
                                cell.fold(<$ty>::from(0_u8), |x, y| x + y);
                        }
                    }
                    $gemm(shape, &a, &b, &mut c);
                    let at = [rows, columns, depth, skew];
                    assert_eq!(c, expected, "{at:?}");
                }
            }
        )+};
    }

    products!(__gemm_i32 i32, __gemm_i64 i64, __gemm_f32 f32, __gemm_f64 f64);
}
