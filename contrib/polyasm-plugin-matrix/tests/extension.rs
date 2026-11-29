#![feature(macro_metavar_expr_concat)]

use ::polyasm_plugin_math::Tolerance;
use ::polyasm_plugin_matrix::{Axpy, Dot, Sum};
use ::polyasm_plugin_matrix::{Name, Shape, consts::NAMESPACE};

/// Runs the dot product, `axpy` and the sum over
/// each element type, and matches every name of the set.
macro_rules! matrix {
    ($($ty:ident $Ty:ident = $tag:ident $Tag:ident),+) => {
        #[test]
        fn test_matrix_functions() {
            $(
                let a = [1_u8, 2, 3].map(<$ty>::from);
                let b = [4_u8, 5].map(<$ty>::from);
                assert_eq!(
                    <$ty as ::polyasm_plugin_matrix::Dot<{ Tolerance::Exact }>>::dot(&a, &b),
                    <$ty>::from(14_u8),
                );
                let mut y = [7_u8, 8, 9].map(<$ty>::from);
                <$ty as ::polyasm_plugin_matrix::Axpy>::axpy(
                    <$ty>::from(2_u8),
                    &a,
                    &mut y,
                );
                assert_eq!(y, [9_u8, 12, 15].map(<$ty>::from));
                let x: Vec<$ty> = (0..9000_u32).map(|k| <$ty>::from(u8::try_from(k % 251).unwrap_or_default())).collect();
                for (rows, width, stride) in [(0, 3, 4), (1, 3, 4), (5, 8, 16), (7, 64, 128), (3, 70, 70), (4, 200, 211), (2, 5, 0)] {
                    let alpha: Vec<$ty> = (0..rows).map(|t| <$ty>::from(u8::try_from(t % 7 + 1).unwrap_or_default())).collect();
                    let mut each: Vec<$ty> = x[1..=width].to_vec();
                    let mut many = each.clone();
                    for (t, &alpha) in alpha.iter().enumerate() {
                        <$ty as ::polyasm_plugin_matrix::Axpy>::axpy(alpha, &x[t * stride..t * stride + width], &mut each);
                    }
                    <$ty as ::polyasm_plugin_matrix::Axpy>::axpys(&alpha, &x, stride, &mut many);
                    assert_eq!(each, many, "{rows} rows of {width} a stride of {stride}");
                }
                for (rows, width, stride) in [(0, 3, 4), (1, 8, 8), (9, 8, 32), (5, 64, 128), (3, 100, 100), (2, 5, 0)] {
                    let a = &x[3..3 + width];
                    let mut each = vec![<$ty>::from(0_u8); rows];
                    for (t, cell) in each.iter_mut().enumerate() {
                        *cell = <$ty as ::polyasm_plugin_matrix::Dot<{ Tolerance::Exact }>>::dot(a, &x[t * stride..t * stride + width]);
                    }
                    let mut many = vec![<$ty>::from(0_u8); rows];
                    <$ty as ::polyasm_plugin_matrix::Dots>::dots(a, &x, stride, &mut many);
                    assert_eq!(each, many, "{rows} rows of {width} a stride of {stride}");
                }
                let (a, b) = (&x[..300], &x[7..307]);
                let mut copied = b.to_vec();
                <$ty as ::polyasm_plugin_matrix::Axpy>::axpy(<$ty>::from(3_u8), a, &mut copied);
                let mut z = vec![<$ty>::from(0_u8); 300];
                <$ty as ::polyasm_plugin_matrix::Axpy>::axpy_to(<$ty>::from(3_u8), a, b, &mut z);
                assert_eq!(copied, z);
                let a = [1_u8, 2, 3, 0, 4, 5, 6].map(<$ty>::from);
                assert_eq!(
                    <$ty as ::polyasm_plugin_matrix::Sum<{ Tolerance::Exact }>>::sum(&a),
                    <$ty>::from(21_u8),
                );
                let names = [
                    (concat!("dot_", stringify!($tag)), Name::${concat(Dot, $Tag)}),
                    (concat!("axpy_", stringify!($ty)), Name::${concat(Axpy, $Ty)}),
                    (concat!("dots_", stringify!($tag)), Name::${concat(Dots, $Tag)}),
                    (concat!("axpys_", stringify!($ty)), Name::${concat(Axpys, $Ty)}),
                    (concat!("axpy_to_", stringify!($ty)), Name::${concat(AxpyTo, $Ty)}),
                    (concat!("sum_", stringify!($tag)), Name::${concat(Sum, $Tag)}),
                ];
                for (name, function) in names {
                    assert_eq!(name.parse(), Ok(function));
                }
            )+
            let every = |name| match name {
                $(
                    Name::${concat(Dot, $Tag)}
                    | Name::${concat(Axpy, $Ty)}
                    | Name::${concat(Dots, $Tag)}
                    | Name::${concat(Axpys, $Ty)}
                    | Name::${concat(AxpyTo, $Ty)}
                    | Name::${concat(Sum, $Tag)} => stringify!($ty),
                )+
                Name::DotF32WithinMicro
                | Name::DotF32WithinMilli
                | Name::SumF32WithinMicro
                | Name::SumF32WithinMilli => "f32",
                Name::DotF64WithinMicro
                | Name::DotF64WithinMilli
                | Name::SumF64WithinMicro
                | Name::SumF64WithinMilli => "f64",
            };
            assert_eq!(every(Name::SumF64Exact), "f64");
            assert_eq!(every(Name::DotF32WithinMilli), "f32");
            assert_eq!(
                "dot_f32_within_milli".parse(),
                Ok(Name::DotF32WithinMilli),
            );
            assert_eq!("sum_f64_within_micro".parse(), Ok(Name::SumF64WithinMicro));
            assert_eq!("sum_i32_within_micro".parse::<Name>(), Err(()));
            assert_eq!("gemm_f32_exact".parse::<Name>(), Err(()));
            assert_eq!(NAMESPACE, "matrix");
        }
    };
}

matrix!(i32 I32 = i32 I32, i64 I64 = i64 I64, f32 F32 = f32_exact F32Exact, f64 F64 = f64_exact F64Exact);

#[test]
fn test_matrix_classes() {
    // Each bound class of a floating-point sum answers through its own
    // instruction, whose fallback answers exactly.
    let [a, b] = [[1.0_f32, 2.0, 3.0], [4.0, 5.0, 6.0]];
    assert_eq!(<f32 as Dot<{ Tolerance::Micro }>>::dot(&a, &b), 32.0);
    assert_eq!(<f32 as Dot<{ Tolerance::Milli }>>::dot(&a, &b), 32.0);
    assert_eq!(<f32 as Sum<{ Tolerance::Micro }>>::sum(&a), 6.0);
    assert_eq!(<f64 as Sum<{ Tolerance::Milli }>>::sum(&[1.0, 2.0]), 3.0);
}

#[test]
fn test_matrix_wrapping() {
    assert_eq!(
        <i32 as Dot<{ Tolerance::Exact }>>::dot(&[i32::MAX, 2], &[2, 3]),
        4
    );
    assert_eq!(
        <i64 as Sum<{ Tolerance::Exact }>>::sum(&[i64::MAX, 1]),
        i64::MIN
    );
    let mut y = [i64::MAX];
    <i64 as Axpy>::axpy(1, &[1], &mut y);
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

    let values: Vec<u8> = (0..600_002_u32)
        .map(|k| u8::try_from(k % 3).unwrap())
        .collect();
    for count in [4_000, 16_385, 70_000, 300_000, 600_000] {
        for skew in [0, 1] {
            let [a, b] = [&values[skew..][..count], &values[2..][..count]];
            let [x, y] = [a, b].map(|it| it.iter().map(|&k| i32::from(k)));
            let [x, y]: [Vec<i32>; 2] = [x.collect(), y.collect()];
            let dot = x.iter().zip(&y).map(|(p, q)| p * q).sum();
            assert_eq!(
                <i32 as Dot<{ Tolerance::Exact }>>::dot(&x, &y),
                dot,
                "{count} {skew}"
            );
            assert_eq!(
                <i32 as Sum<{ Tolerance::Exact }>>::sum(&x),
                x.iter().sum(),
                "{count} {skew}"
            );
            let [x, y] = [&x, &y].map(|it| it.iter().map(|&k| i64::from(k)));
            let [x, y]: [Vec<i64>; 2] = [x.collect(), y.collect()];
            let dot = x.iter().zip(&y).map(|(p, q)| p * q).sum();
            assert_eq!(
                <i64 as Dot<{ Tolerance::Exact }>>::dot(&x, &y),
                dot,
                "{count} {skew}"
            );
            assert_eq!(
                <i64 as Sum<{ Tolerance::Exact }>>::sum(&x),
                x.iter().sum(),
                "{count} {skew}"
            );
            let [x, y] = [a, b].map(|it| it.iter().map(|&k| f32::from(k)));
            let [x, y]: [Vec<f32>; 2] = [x.collect(), y.collect()];
            let dot = x.iter().zip(&y).map(|(p, q)| p * q).sum();
            assert_eq!(
                <f32 as Dot<{ Tolerance::Exact }>>::dot(&x, &y),
                dot,
                "{count} {skew}"
            );
            assert_eq!(
                <f32 as Sum<{ Tolerance::Exact }>>::sum(&x),
                x.iter().sum(),
                "{count} {skew}"
            );
            let [x, y] = [a, b].map(|it| it.iter().map(|&k| f64::from(k)));
            let [x, y]: [Vec<f64>; 2] = [x.collect(), y.collect()];
            let dot = x.iter().zip(&y).map(|(p, q)| p * q).sum();
            assert_eq!(
                <f64 as Dot<{ Tolerance::Exact }>>::dot(&x, &y),
                dot,
                "{count} {skew}"
            );
            assert_eq!(
                <f64 as Sum<{ Tolerance::Exact }>>::sum(&x),
                x.iter().sum(),
                "{count} {skew}"
            );
        }
    }
}

#[test]
fn test_matrix_short_slices() {
    // The dot products and the sums of the empty slice and of every count
    // through the vector of each element type and one past it answer the
    // sums of their elements in order.

    let values: Vec<u8> =
        (0..20_u32).map(|k| u8::try_from(k % 3).unwrap()).collect();
    for count in 0..=17 {
        for skew in [0, 1] {
            let [a, b] = [&values[skew..][..count], &values[2..][..count]];
            let [x, y] = [a, b].map(|it| it.iter().map(|&k| i32::from(k)));
            let [x, y]: [Vec<i32>; 2] = [x.collect(), y.collect()];
            let dot = x.iter().zip(&y).map(|(p, q)| p * q).sum();
            assert_eq!(
                <i32 as Dot<{ Tolerance::Exact }>>::dot(&x, &y),
                dot,
                "{count} {skew}"
            );
            assert_eq!(
                <i32 as Sum<{ Tolerance::Exact }>>::sum(&x),
                x.iter().sum(),
                "{count} {skew}"
            );
            let [x, y] = [&x, &y].map(|it| it.iter().map(|&k| i64::from(k)));
            let [x, y]: [Vec<i64>; 2] = [x.collect(), y.collect()];
            let dot = x.iter().zip(&y).map(|(p, q)| p * q).sum();
            assert_eq!(
                <i64 as Dot<{ Tolerance::Exact }>>::dot(&x, &y),
                dot,
                "{count} {skew}"
            );
            assert_eq!(
                <i64 as Sum<{ Tolerance::Exact }>>::sum(&x),
                x.iter().sum(),
                "{count} {skew}"
            );
            let [x, y] = [a, b].map(|it| it.iter().map(|&k| f32::from(k)));
            let [x, y]: [Vec<f32>; 2] = [x.collect(), y.collect()];
            let dot = x.iter().zip(&y).map(|(p, q)| p * q).sum();
            assert_eq!(
                <f32 as Dot<{ Tolerance::Exact }>>::dot(&x, &y),
                dot,
                "{count} {skew}"
            );
            assert_eq!(
                <f32 as Sum<{ Tolerance::Exact }>>::sum(&x),
                x.iter().sum(),
                "{count} {skew}"
            );
            let [x, y] = [a, b].map(|it| it.iter().map(|&k| f64::from(k)));
            let [x, y]: [Vec<f64>; 2] = [x.collect(), y.collect()];
            let dot = x.iter().zip(&y).map(|(p, q)| p * q).sum();
            assert_eq!(
                <f64 as Dot<{ Tolerance::Exact }>>::dot(&x, &y),
                dot,
                "{count} {skew}"
            );
            assert_eq!(
                <f64 as Sum<{ Tolerance::Exact }>>::sum(&x),
                x.iter().sum(),
                "{count} {skew}"
            );
        }
    }
}

/// The dot products of many rows on the sixteen-row road answer the bits of
/// the dot product of each row, over fractional binary32 values whose sums
/// round, for rows of two, four and six vectors and counts past sixteen.
#[test]
fn test_matrix_dots_sixteen() {
    let x: Vec<f32> = (0..40_000_u32)
        .map(|k| {
            f32::from(u16::try_from(k * 7919 % 4093).unwrap_or(0)) * 0.001_37
                - 2.3
        })
        .collect();
    for (rows, width, stride) in [
        (16, 32, 40),
        (35, 64, 64),
        (17, 96, 130),
        (48, 64, 200),
        (16, 8, 32),
        (33, 8, 16),
        (20, 4, 9),
        (17, 12, 30),
        (16, 16, 16),
        (40, 8, 48),
    ] {
        let a = &x[11..11 + width];
        let each: Vec<u32> = (0..rows)
            .map(|t| {
                <f32 as ::polyasm_plugin_matrix::Dot<
                        { Tolerance::Exact },
                    >>::dot(
                        a, &x[t * stride..t * stride + width]
                    )
                    .to_bits()
            })
            .collect();
        let mut many = vec![0.0_f32; rows];
        <f32 as ::polyasm_plugin_matrix::Dots>::dots(a, &x, stride, &mut many);
        let many: Vec<u32> = many.iter().map(|v| v.to_bits()).collect();
        assert_eq!(each, many, "{rows} rows of {width} a stride of {stride}");
    }
}
