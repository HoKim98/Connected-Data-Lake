#![feature(macro_metavar_expr_concat)]

use ::polyasm_plugin_operator::{Name, consts::NAMESPACE};

/// Runs the fused product and sum, `addcmul`, `addcdiv`, `lerp` and `clamp`
/// over each element type, dense, broadcast and strided, and matches every
/// name of the set.
macro_rules! operator {
    ($($ty:ident $Ty:ident),+) => {
        #[test]
        fn test_operator_functions() {
            $(
                let a = [1.5_f32, -2.0, 3.25, 0.5].map(<$ty>::from);
                let b = [2.0_f32, 4.0, -1.0, 8.0].map(<$ty>::from);
                let c = [0.25_f32].map(<$ty>::from);
                let mut y = [<$ty>::default(); 4];
                ::polyasm_plugin_operator::${concat(__fma_, $ty)}(
                    4, [1, 1, 0, 1], &a, &b, &c, &mut y,
                );
                let fused = [3.25_f32, -7.75, -3.0, 4.25].map(<$ty>::from);
                assert_eq!(y, fused);
                ::polyasm_plugin_operator::${concat(__addcmul_, $ty)}(
                    <$ty>::from(2.0_f32), 2, [2, 1, 0, 2], &a, &b, &c, &mut y,
                );
                assert_eq!(y, [6.25_f32, -7.75, 26.25, 4.25].map(<$ty>::from));
                ::polyasm_plugin_operator::${concat(__addcdiv_, $ty)}(
                    <$ty>::from(2.0_f32), 4, [1, 1, 0, 1], &a, &b, &c, &mut y,
                );
                assert_eq!(y, [1.75_f32, -0.75, -6.25, 0.375].map(<$ty>::from));
                let weight = [0.25_f32, 0.75, 1.0, 0.0].map(<$ty>::from);
                ::polyasm_plugin_operator::${concat(__lerp_, $ty)}(
                    4, [1, 1, 1, 1], &a, &b, &weight, &mut y,
                );
                assert_eq!(y, [1.625_f32, 2.5, -1.0, 0.5].map(<$ty>::from));
                let low = [-1.0_f32].map(<$ty>::from);
                let high = [2.0_f32].map(<$ty>::from);
                ::polyasm_plugin_operator::${concat(__clamp_, $ty)}(
                    4, [1, 0, 0, 1], &a, &low, &high, &mut y,
                );
                assert_eq!(y, [1.5_f32, -1.0, 2.0, 0.5].map(<$ty>::from));
                let nan = [<$ty>::NAN];
                ::polyasm_plugin_operator::${concat(__clamp_, $ty)}(
                    1, [0, 0, 0, 0], &a, &nan, &high, &mut y,
                );
                assert!(y[0].is_nan());
                ::polyasm_plugin_operator::${concat(__fma_, $ty)}(
                    0, [1, 1, 1, 1], &[], &[], &[], &mut [],
                );
                let mut z = [<$ty>::default(); 4];
                ::polyasm_plugin_operator::${concat(__fma_, $ty)}(
                    2, [2, 1, 1, 2], &a, &b, &b, &mut z,
                );
                assert_eq!(z, [5.0_f32, 0.0, 17.0, 0.0].map(<$ty>::from));
                let names = [
                    ("fma_", Name::${concat(Fma, $Ty)}),
                    ("addcmul_", Name::${concat(Addcmul, $Ty)}),
                    ("addcdiv_", Name::${concat(Addcdiv, $Ty)}),
                    ("lerp_", Name::${concat(Lerp, $Ty)}),
                    ("clamp_", Name::${concat(Clamp, $Ty)}),
                ];
                for (head, function) in names {
                    let name = [head, stringify!($ty)].concat();
                    assert_eq!(name.parse(), Ok(function));
                }
            )+
            let every = |name| match name {
                $(
                    Name::${concat(Fma, $Ty)}
                    | Name::${concat(Addcmul, $Ty)}
                    | Name::${concat(Addcdiv, $Ty)}
                    | Name::${concat(Lerp, $Ty)}
                    | Name::${concat(Clamp, $Ty)} => stringify!($ty),
                )+
            };
            assert_eq!(every(Name::ClampF64), "f64");
            assert_eq!("gemm_f32".parse::<Name>(), Err(()));
            assert_eq!(NAMESPACE, "operator");
        }
    };
}

operator!(f32 F32, f64 F64);

#[test]
fn test_operator_rounding() {
    use ::polyasm_plugin_operator::{__fma_f32, __fma_f64};

    // `a·b + c` rounds once: the square of `1 + 2^-12` less one keeps the
    // `2^-24` term a rounded product loses, and the square of `1 + 2^-27`
    // less one keeps its `2^-54` term.
    let (a, c) = (1.0 + f32::EPSILON * 2048.0, -1.0_f32);
    let mut y = [0.0_f32];
    __fma_f32(1, [0, 0, 0, 0], &[a], &[a], &[c], &mut y);
    assert_eq!(y[0], f32::EPSILON * 4096.0 + f32::EPSILON / 2.0);
    let (a, c) = (1.0 + f64::EPSILON * 33_554_432.0, -1.0_f64);
    let mut y = [0.0_f64];
    __fma_f64(1, [0, 0, 0, 0], &[a], &[a], &[c], &mut y);
    assert_eq!(y[0], f64::EPSILON * 67_108_864.0 + f64::EPSILON / 4.0);
}

/// Runs `addcmul` over 21 and 13 elements of each element type: dense,
/// broadcast, and over a first operand of stride 2 beside dense ones.
macro_rules! strides {
    ($($ty:ident),+) => {
        #[test]
        fn test_operator_strides() {
            $(
                let level = |i: usize| {
                    <$ty>::from(u8::try_from(i).unwrap_or_default())
                };
                let a: [$ty; 42] = ::core::array::from_fn(level);
                let (b, c) = ([level(2); 21], [level(1); 21]);
                let mut y = [<$ty>::default(); 21];
                let each = |step: usize| -> [$ty; 21] {
                    ::core::array::from_fn(|i| level(1) + level(step * i))
                };
                ::polyasm_plugin_operator::${concat(__addcmul_, $ty)}(
                    level(3), 21, [1, 1, 1, 1], &a, &b, &c, &mut y,
                );
                assert_eq!(y, each(6));
                ::polyasm_plugin_operator::${concat(__addcmul_, $ty)}(
                    level(3), 21, [1, 0, 0, 1], &a, &b, &c, &mut y,
                );
                assert_eq!(y, each(6));
                ::polyasm_plugin_operator::${concat(__addcmul_, $ty)}(
                    level(3), 21, [2, 1, 1, 1], &a, &b, &c, &mut y,
                );
                assert_eq!(y, each(12));
                let mut z = [<$ty>::default(); 13];
                ::polyasm_plugin_operator::${concat(__addcmul_, $ty)}(
                    level(3), 13, [1, 0, 0, 1], &a, &b, &c, &mut z,
                );
                assert_eq!(z[..], each(6)[..13]);
            )+
        }
    };
}

strides!(f32, f64);
