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
