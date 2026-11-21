use ::polyasm_plugin_math::{
    __cos_f32, __cos_f64, __cos_special_f32, __exp_f32, __exp_f64, __fma_f32,
    __fma_f64, __ldexp_f32, __ldexp_f64, __pow_f32, __pow_f64,
    __pow_special_f32, __powers_f32, __powers_f64, __sin_f32, __sin_f64,
    __sin_special_f32, __softmax_f32, __softmax_f64, Name, consts::NAMESPACE,
};

#[test]
fn test_math_exp() {
    for k in -1100..=1000_i16 {
        let x = f32::from(k) / 10.0;
        let (answer, exp) = (__exp_f32(x), x.exp());
        let ulps = answer.to_bits().abs_diff(exp.to_bits());
        assert!(ulps <= 1, "exp({x}) = {answer}, {exp}: {ulps}");
    }
    for k in -7460..=7100_i16 {
        let x = f64::from(k) / 10.0;
        let (answer, exp) = (__exp_f64(x), x.exp());
        let ulps = answer.to_bits().abs_diff(exp.to_bits());
        assert!(ulps <= 1, "exp({x}) = {answer}, {exp}: {ulps}");
    }
    let edges = [0.0, -0.0, f32::INFINITY, f32::NEG_INFINITY];
    assert_eq!(edges.map(|x| __exp_f32(x)), [1.0, 1.0, f32::INFINITY, 0.0]);
    let edges = [0.0, -0.0, f64::INFINITY, f64::NEG_INFINITY];
    assert_eq!(edges.map(|x| __exp_f64(x)), [1.0, 1.0, f64::INFINITY, 0.0]);
    assert!(__exp_f32(f32::NAN).is_nan() && __exp_f64(f64::NAN).is_nan());
}

#[test]
fn test_math_softmax() {
    let from = [1.0, 2.0, 3.0, f64::NEG_INFINITY, 1000.0, -1.0];
    let sum: f64 = from.iter().map(|x| (x - 1000.0).exp()).sum();
    let mut to = [0.0; 6];
    __softmax_f64(&mut to, &from);
    for (to, x) in to.iter().zip(from) {
        assert!((to - (x - 1000.0).exp() / sum).abs() <= f64::EPSILON);
    }
    let from = [1.0, 2.0, 3.0, f32::NEG_INFINITY, 1000.0, -1.0];
    let mut to = [0.0; 6];
    __softmax_f32(&mut to, &from);
    assert_eq!(to, [0.0, 0.0, 0.0, 0.0, 1.0, 0.0]);
    let mut to = [0.0; 3];
    __softmax_f32(&mut to, &[0.0, 1.0_f32.ln(), 2.0_f32.ln()]);
    assert_eq!(to.map(|x| (x * 4.0).round()), [1.0, 1.0, 2.0]);
}

#[test]
fn test_math_sin_cos() {
    for k in -10_000..=10_000_i16 {
        let x = f32::from(k) / 100.0;
        let pairs = [(__sin_f32(x), x.sin()), (__cos_f32(x), x.cos())];
        for (answer, expected) in pairs {
            let ulps = answer.to_bits().abs_diff(expected.to_bits());
            assert!(ulps <= 2, "{x}: {answer}, {expected}: {ulps}");
        }
        let x = f64::from(x);
        let pairs = [(__sin_f64(x), x.sin()), (__cos_f64(x), x.cos())];
        for (answer, expected) in pairs {
            let ulps = answer.to_bits().abs_diff(expected.to_bits());
            assert!(ulps <= 1, "{x}: {answer}, {expected}: {ulps}");
        }
    }
    assert!(__sin_f32(f32::INFINITY).is_nan() && __cos_f64(f64::NAN).is_nan());
    assert_eq!((__sin_f32(-0.0).to_bits(), __cos_f64(0.0)), (1 << 31, 1.0));
}

#[test]
fn test_math_pow() {
    for k in 0..=400_i16 {
        for j in -100..=100_i16 {
            let (x, y) = (f32::from(k) / 16.0, f32::from(j) / 8.0);
            let (answer, pow) = (__pow_f32(x, y), x.powf(y));
            let ulps = answer.to_bits().abs_diff(pow.to_bits());
            assert!(ulps <= 1, "pow({x}, {y}) = {answer}, {pow}: {ulps}");
            let (x, y) = (f64::from(x), f64::from(y));
            let (answer, pow) = (__pow_f64(x, y), x.powf(y));
            let ulps = answer.to_bits().abs_diff(pow.to_bits());
            assert!(ulps <= 1, "pow({x}, {y}) = {answer}, {pow}: {ulps}");
        }
    }
    let edges = [(0.0, 0.0), (-0.0, 3.0), (-2.0, 3.0), (f32::INFINITY, -1.0)];
    let answers = edges.map(|(x, y)| __pow_f32(x, y).to_bits());
    assert_eq!(answers, [1.0, -0.0, -8.0, 0.0].map(f32::to_bits));
    assert!(__pow_f32(-2.0, 0.5).is_nan() && __pow_f64(f64::NAN, 2.0).is_nan());
    assert_eq!(
        (__pow_f32(1.0, f32::NAN), __pow_f64(-1.0, f64::INFINITY)),
        (1.0, 1.0)
    );
}

#[test]
fn test_math_powers() {
    // The power over slices writes the power of each element of the base at
    // its place over the elements both slices hold.
    let base: [f32; 5] = [0.0, 1.5, 2.0, 0.25, 9.0];
    let exponent: [f32; 4] = [0.0, -2.25, 3.0, 0.5];
    let mut to = [7.0_f32; 5];
    __powers_f32(&mut to, &base, &exponent);
    let powers: [f32; 4] =
        core::array::from_fn(|k| __pow_f32(base[k], exponent[k]));
    assert_eq!(to[..4], powers);
    assert_eq!(to[4], 7.0);
    let mut to = [0.0_f64; 3];
    __powers_f64(&mut to, &[2.0, 3.0, 0.0], &[10.0, 0.5, 0.0]);
    assert_eq!(to, [1024.0, __pow_f64(3.0, 0.5), 1.0]);
}

#[test]
fn test_math_name() {
    let names = [
        ("exp_f32", Name::ExpF32),
        ("exp_f64", Name::ExpF64),
        ("softmax_f32", Name::SoftmaxF32),
        ("softmax_f64", Name::SoftmaxF64),
        ("sin_f32", Name::SinF32),
        ("cos_f32", Name::CosF32),
        ("sin_f64", Name::SinF64),
        ("cos_f64", Name::CosF64),
        ("pow_f32", Name::PowF32),
        ("pow_f64", Name::PowF64),
        ("powers_f32", Name::PowersF32),
        ("powers_f64", Name::PowersF64),
        ("pow_special_f32", Name::PowSpecialF32),
        ("pow_special_f64", Name::PowSpecialF64),
        ("sin_special_f32", Name::SinSpecialF32),
        ("sin_special_f64", Name::SinSpecialF64),
        ("cos_special_f32", Name::CosSpecialF32),
        ("cos_special_f64", Name::CosSpecialF64),
        ("fma_f32", Name::FmaF32),
        ("fma_f64", Name::FmaF64),
        ("ldexp_f32", Name::LdexpF32),
        ("ldexp_f64", Name::LdexpF64),
    ];
    for (name, function) in names {
        assert_eq!(name.parse(), Ok(function));
    }
    assert_eq!("exp".parse::<Name>(), Err(()));
    assert_eq!(NAMESPACE, "math");
}

#[test]
fn test_math_fma() {
    let tiny = f32::EPSILON;
    assert_eq!(__fma_f32(1.0 + tiny, 1.0 - tiny, -1.0), -tiny * tiny);
    let tiny = f64::EPSILON;
    assert_eq!(__fma_f64(1.0 + tiny, 1.0 - tiny, -1.0), -tiny * tiny);
    assert_eq!(__fma_f32(2.0, 3.0, 4.0), 10.0);
    assert!(__fma_f64(f64::INFINITY, 0.0, 1.0).is_nan());
}

#[test]
fn test_math_ldexp() {
    assert_eq!(__ldexp_f32(1.5, 3), 12.0);
    assert_eq!(__ldexp_f32(1.0, -149), f32::from_bits(1));
    assert_eq!(__ldexp_f64(1.0, -1074), f64::from_bits(1));
    assert_eq!(__ldexp_f64(1.0, 1024), f64::INFINITY);
}

#[test]
fn test_math_pow_special() {
    for k in 0..=400_i16 {
        for j in -100..=100_i16 {
            let (x, y) = (f32::from(k) / 16.0, f32::from(j) / 8.0);
            let answers =
                [x, -x].map(|x| [__pow_f32(x, y), __pow_special_f32(x, y)]);
            for [answer, special] in answers {
                assert!(
                    answer.to_bits() == special.to_bits()
                        || answer.is_nan() && special.is_nan(),
                    "pow({x}, {y})"
                );
            }
        }
    }
    let (inf, nan) = (f32::INFINITY, f32::NAN);
    let edges = [
        (inf, 2.0),
        (-inf, 3.0),
        (2.0, inf),
        (0.5, -inf),
        (nan, 0.0),
        (1.0, nan),
        (2.0, 300.0),
        (2.0, -300.0),
    ];
    let answers = edges.map(|(x, y)| __pow_special_f32(x, y).to_bits());
    assert_eq!(
        answers,
        [inf, -inf, inf, inf, 1.0, 1.0, inf, 0.0].map(f32::to_bits)
    );
}

#[test]
fn test_math_sin_cos_special() {
    for k in 0..=4000_u32 {
        let x = f32::from_bits(0x3000_0000 + k * 0x0005_1000);
        for x in [x, -x] {
            let answers = [
                (__sin_f32(x), __sin_special_f32(x), x.sin()),
                (__cos_f32(x), __cos_special_f32(x), x.cos()),
            ];
            for (answer, special, host) in answers {
                assert_eq!(answer.to_bits(), special.to_bits(), "{x}");
                let ulps = answer.to_bits().abs_diff(host.to_bits());
                assert!(ulps <= 2, "{x}: {answer}, {host}: {ulps}");
            }
        }
    }
    let (inf, nan) = (f32::INFINITY, f32::NAN);
    assert!(__sin_special_f32(inf).is_nan() && __cos_special_f32(nan).is_nan());
}
