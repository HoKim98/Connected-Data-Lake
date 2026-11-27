use ::core::str::FromStr;
use ::polyasm_plugin_math::Elementary;
use ::polyasm_plugin_math::{Name, Reduced, Tolerance, consts::NAMESPACE};

#[test]
fn test_math_exp() {
    for k in -1100..=1000_i16 {
        let x = f32::from(k) / 10.0;
        let (answer, exp) =
            (<f32 as Elementary<{ Tolerance::Exact }>>::exp(x), x.exp());
        let ulps = answer.to_bits().abs_diff(exp.to_bits());
        assert!(ulps <= 1, "exp({x}) = {answer}, {exp}: {ulps}");
    }
    for k in -7460..=7100_i16 {
        let x = f64::from(k) / 10.0;
        let (answer, exp) =
            (<f64 as Elementary<{ Tolerance::Exact }>>::exp(x), x.exp());
        let ulps = answer.to_bits().abs_diff(exp.to_bits());
        assert!(ulps <= 1, "exp({x}) = {answer}, {exp}: {ulps}");
    }
    let edges = [0.0, -0.0, f32::INFINITY, f32::NEG_INFINITY];
    assert_eq!(
        edges.map(<f32 as Elementary<{ Tolerance::Exact }>>::exp),
        [1.0, 1.0, f32::INFINITY, 0.0]
    );
    let edges = [0.0, -0.0, f64::INFINITY, f64::NEG_INFINITY];
    assert_eq!(
        edges.map(<f64 as Elementary<{ Tolerance::Exact }>>::exp),
        [1.0, 1.0, f64::INFINITY, 0.0]
    );
    assert!(
        <f32 as Elementary<{ Tolerance::Exact }>>::exp(f32::NAN).is_nan()
            && <f64 as Elementary<{ Tolerance::Exact }>>::exp(f64::NAN)
                .is_nan()
    );
}

#[test]
fn test_math_softmax() {
    let from = [1.0, 2.0, 3.0, f64::NEG_INFINITY, 1000.0, -1.0];
    let sum: f64 = from.iter().map(|x| (x - 1000.0).exp()).sum();
    let mut to = [0.0; 6];
    <f64 as Elementary<{ Tolerance::Exact }>>::softmax(&mut to, &from);
    for (to, x) in to.iter().zip(from) {
        assert!((to - (x - 1000.0).exp() / sum).abs() <= f64::EPSILON);
    }
    let from = [1.0, 2.0, 3.0, f32::NEG_INFINITY, 1000.0, -1.0];
    let mut to = [0.0; 6];
    <f32 as Elementary<{ Tolerance::Exact }>>::softmax(&mut to, &from);
    assert_eq!(to, [0.0, 0.0, 0.0, 0.0, 1.0, 0.0]);
    let mut to = [0.0; 3];
    <f32 as Elementary<{ Tolerance::Exact }>>::softmax(
        &mut to,
        &[0.0, 1.0_f32.ln(), 2.0_f32.ln()],
    );
    assert_eq!(to.map(|x| (x * 4.0).round()), [1.0, 1.0, 2.0]);
}

/// The binary32 softmax over runs of every length class (part of one
/// vector, one, and whole vectors with a part after them), from bits of sizes
/// below 100 and from full-range bits: each element the bits of the exact
/// exponential of the element less the largest one over the sum of those
/// exponentials in order, a not-a-number for a not-a-number.
#[test]
fn test_math_softmax_runs() {
    let mut seed = 0x2545_f491_u32;
    for count in [1_usize, 7, 8, 15, 16, 17, 33, 100] {
        for bounded in [true, false] {
            let from: Vec<f32> = (0..count)
                .map(|_| {
                    seed = seed
                        .wrapping_mul(1_664_525)
                        .wrapping_add(1_013_904_223);
                    let size = match bounded {
                        true => (seed & !(1 << 31)) % 0x42c8_0000,
                        false => seed & !(1 << 31),
                    };
                    f32::from_bits((seed & 1 << 31) | size)
                })
                .collect();
            let peak = from.iter().fold(f32::NEG_INFINITY, |p, &x| p.max(x));
            let raised: Vec<f32> = from
                .iter()
                .map(|&x| {
                    <f32 as Elementary<{ Tolerance::Exact }>>::exp(x - peak)
                })
                .collect();
            let mut sum = 0.0_f32;
            for &x in &raised {
                sum += x;
            }
            let mut to = vec![0.0_f32; count];
            <f32 as Elementary<{ Tolerance::Exact }>>::softmax(&mut to, &from);
            for (&answer, &x) in to.iter().zip(&raised) {
                let expected = x / sum;
                let missing = answer.is_nan() && expected.is_nan();
                assert!(
                    missing || answer.to_bits() == expected.to_bits(),
                    "{count} {bounded}: {answer} {expected}"
                );
            }
        }
    }
}

#[test]
fn test_math_sin_cos() {
    for k in -10_000..=10_000_i16 {
        let x = f32::from(k) / 100.0;
        let pairs = [
            (<f32 as Elementary<{ Tolerance::Exact }>>::sin(x), x.sin()),
            (<f32 as Elementary<{ Tolerance::Exact }>>::cos(x), x.cos()),
        ];
        for (answer, expected) in pairs {
            let ulps = answer.to_bits().abs_diff(expected.to_bits());
            assert!(ulps <= 2, "{x}: {answer}, {expected}: {ulps}");
        }
        let x = f64::from(x);
        let pairs = [
            (<f64 as Elementary<{ Tolerance::Exact }>>::sin(x), x.sin()),
            (<f64 as Elementary<{ Tolerance::Exact }>>::cos(x), x.cos()),
        ];
        for (answer, expected) in pairs {
            let ulps = answer.to_bits().abs_diff(expected.to_bits());
            assert!(ulps <= 1, "{x}: {answer}, {expected}: {ulps}");
        }
    }
    assert!(
        <f32 as Elementary<{ Tolerance::Exact }>>::sin(f32::INFINITY).is_nan()
            && <f64 as Elementary<{ Tolerance::Exact }>>::cos(f64::NAN)
                .is_nan()
    );
    assert_eq!(
        (
            <f32 as Elementary<{ Tolerance::Exact }>>::sin(-0.0).to_bits(),
            <f64 as Elementary<{ Tolerance::Exact }>>::cos(0.0)
        ),
        (1 << 31, 1.0)
    );
}

/// The sine of a reduced argument within 2 ulps of the sine of the host,
/// its sign word flipping it, the window of `1/π` sliding one bit a step,
/// and the sine and cosine of large arguments through both.
#[test]
fn test_math_reduced() {
    for k in -1_570..=1_570_i16 {
        let r = f32::from(k) / 1_000.0;
        let answer = <f32 as Reduced>::sine(r, 0);
        let ulps = answer.to_bits().abs_diff(r.sin().to_bits());
        assert!(ulps <= 2, "{r}: {answer}: {ulps}");
        let flipped = <f32 as Reduced>::sine(r, 1 << 31);
        assert_eq!(flipped.to_bits(), (-answer).to_bits());
    }
    for at in 0..300 {
        let [low, high] = <f32 as Reduced>::window(at);
        let [next, _] = <f32 as Reduced>::window(at + 1);
        assert_eq!(next, (low >> 1) | (high << 63), "{at}");
    }
    for k in 1..=1_000_u16 {
        let x = f32::from(k) * 65_536.0 + 0.5;
        let answers = [
            <f32 as Elementary<{ Tolerance::Exact }>>::sin(x).to_bits(),
            <f32 as Elementary<{ Tolerance::Exact }>>::cos(x).to_bits(),
        ];
        let expected = [x.sin().to_bits(), x.cos().to_bits()];
        for (answer, expected) in answers.into_iter().zip(expected) {
            assert!(answer.abs_diff(expected) <= 2, "{x}");
        }
    }
    assert_eq!(Name::from_str("sine_reduced_f32"), Ok(Name::SineReducedF32));
    assert_eq!(Name::from_str("window_f32"), Ok(Name::WindowF32));
}

#[test]
fn test_math_pow() {
    for k in 0..=400_i16 {
        for j in -100..=100_i16 {
            let (x, y) = (f32::from(k) / 16.0, f32::from(j) / 8.0);
            let (answer, pow) = (
                <f32 as Elementary<{ Tolerance::Exact }>>::pow(x, y),
                x.powf(y),
            );
            let ulps = answer.to_bits().abs_diff(pow.to_bits());
            assert!(ulps <= 1, "pow({x}, {y}) = {answer}, {pow}: {ulps}");
            let (x, y) = (f64::from(x), f64::from(y));
            let (answer, pow) = (
                <f64 as Elementary<{ Tolerance::Exact }>>::pow(x, y),
                x.powf(y),
            );
            let ulps = answer.to_bits().abs_diff(pow.to_bits());
            assert!(ulps <= 1, "pow({x}, {y}) = {answer}, {pow}: {ulps}");
        }
    }
    let edges = [(0.0, 0.0), (-0.0, 3.0), (-2.0, 3.0), (f32::INFINITY, -1.0)];
    let answers = edges.map(|(x, y)| {
        <f32 as Elementary<{ Tolerance::Exact }>>::pow(x, y).to_bits()
    });
    assert_eq!(answers, [1.0, -0.0, -8.0, 0.0].map(f32::to_bits));
    assert!(
        <f32 as Elementary<{ Tolerance::Exact }>>::pow(-2.0, 0.5).is_nan()
            && <f64 as Elementary<{ Tolerance::Exact }>>::pow(f64::NAN, 2.0)
                .is_nan()
    );
    assert_eq!(
        (
            <f32 as Elementary<{ Tolerance::Exact }>>::pow(1.0, f32::NAN),
            <f64 as Elementary<{ Tolerance::Exact }>>::pow(-1.0, f64::INFINITY)
        ),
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
    <f32 as Elementary<{ Tolerance::Exact }>>::powers(
        &mut to, &base, &exponent,
    );
    let powers: [f32; 4] = core::array::from_fn(|k| {
        <f32 as Elementary<{ Tolerance::Exact }>>::pow(base[k], exponent[k])
    });
    assert_eq!(to[..4], powers);
    assert_eq!(to[4], 7.0);
    let mut to = [0.0_f64; 3];
    <f64 as Elementary<{ Tolerance::Exact }>>::powers(
        &mut to,
        &[2.0, 3.0, 0.0],
        &[10.0, 0.5, 0.0],
    );
    assert_eq!(
        to,
        [
            1024.0,
            <f64 as Elementary<{ Tolerance::Exact }>>::pow(3.0, 0.5),
            1.0
        ]
    );
}

#[test]
fn test_math_name() {
    let names = [
        ("exp_f32_exact", Name::ExpF32Exact),
        ("exp_f64_exact", Name::ExpF64Exact),
        ("softmax_f32_exact", Name::SoftmaxF32Exact),
        ("softmax_f64_exact", Name::SoftmaxF64Exact),
        ("sin_f32_exact", Name::SinF32Exact),
        ("cos_f32_exact", Name::CosF32Exact),
        ("sin_f64_exact", Name::SinF64Exact),
        ("cos_f64_exact", Name::CosF64Exact),
        ("pow_f32_exact", Name::PowF32Exact),
        ("pow_f64_exact", Name::PowF64Exact),
        ("powers_f32_exact", Name::PowersF32Exact),
        ("powers_f64_exact", Name::PowersF64Exact),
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
    assert_eq!(
        <f32 as Elementary<{ Tolerance::Exact }>>::fma(
            1.0 + tiny,
            1.0 - tiny,
            -1.0
        ),
        -tiny * tiny
    );
    let tiny = f64::EPSILON;
    assert_eq!(
        <f64 as Elementary<{ Tolerance::Exact }>>::fma(
            1.0 + tiny,
            1.0 - tiny,
            -1.0
        ),
        -tiny * tiny
    );
    assert_eq!(
        <f32 as Elementary<{ Tolerance::Exact }>>::fma(2.0, 3.0, 4.0),
        10.0
    );
    assert!(
        <f64 as Elementary<{ Tolerance::Exact }>>::fma(f64::INFINITY, 0.0, 1.0)
            .is_nan()
    );
}

#[test]
fn test_math_ldexp() {
    assert_eq!(
        <f32 as Elementary<{ Tolerance::Exact }>>::ldexp(1.5, 3),
        12.0
    );
    assert_eq!(
        <f32 as Elementary<{ Tolerance::Exact }>>::ldexp(1.0, -149),
        f32::from_bits(1)
    );
    assert_eq!(
        <f64 as Elementary<{ Tolerance::Exact }>>::ldexp(1.0, -1074),
        f64::from_bits(1)
    );
    assert_eq!(
        <f64 as Elementary<{ Tolerance::Exact }>>::ldexp(1.0, 1024),
        f64::INFINITY
    );
}

#[test]
fn test_math_pow_special() {
    for k in 0..=400_i16 {
        for j in -100..=100_i16 {
            let (x, y) = (f32::from(k) / 16.0, f32::from(j) / 8.0);
            let answers = [x, -x].map(|x| {
                [
                    <f32 as Elementary<{ Tolerance::Exact }>>::pow(x, y),
                    <f32 as Elementary<{ Tolerance::Exact }>>::pow_special(
                        x, y,
                    ),
                ]
            });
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
    let answers = edges.map(|(x, y)| {
        <f32 as Elementary<{ Tolerance::Exact }>>::pow_special(x, y).to_bits()
    });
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
                (
                    <f32 as Elementary<{ Tolerance::Exact }>>::sin(x),
                    <f32 as Elementary<{ Tolerance::Exact }>>::sin_special(x),
                    x.sin(),
                ),
                (
                    <f32 as Elementary<{ Tolerance::Exact }>>::cos(x),
                    <f32 as Elementary<{ Tolerance::Exact }>>::cos_special(x),
                    x.cos(),
                ),
            ];
            for (answer, special, host) in answers {
                assert_eq!(answer.to_bits(), special.to_bits(), "{x}");
                let ulps = answer.to_bits().abs_diff(host.to_bits());
                assert!(ulps <= 2, "{x}: {answer}, {host}: {ulps}");
            }
        }
    }
    let (inf, nan) = (f32::INFINITY, f32::NAN);
    assert!(
        <f32 as Elementary<{ Tolerance::Exact }>>::sin_special(inf).is_nan()
            && <f32 as Elementary<{ Tolerance::Exact }>>::cos_special(nan)
                .is_nan()
    );
}

/// The exponential and the natural logarithm at their fixed points in each
/// bound class, and the names of ln.
#[test]
fn test_math_ln() {
    use ::polyasm_plugin_math::{Elementary, Tolerance};

    assert_eq!(<f64 as Elementary<{ Tolerance::Micro }>>::exp(0.0), 1.0);
    assert_eq!(<f64 as Elementary<{ Tolerance::Micro }>>::ln(1.0), 0.0);
    assert!(<f64 as Elementary<{ Tolerance::Micro }>>::ln(-1.0).is_nan());
    let round =
        <f64 as Elementary<{ Tolerance::Micro }>>::ln(<f64 as Elementary<
            { Tolerance::Micro },
        >>::exp(2.0));
    assert!((round - 2.0).abs() < 1e-14);
    assert_eq!(<f32 as Elementary<{ Tolerance::Micro }>>::ln(1.0), 0.0);
    assert_eq!(
        <f32 as Elementary<{ Tolerance::Micro }>>::ln(0.0),
        f32::NEG_INFINITY
    );
    assert_eq!(<f32 as Elementary<{ Tolerance::Exact }>>::ln(1.0), 0.0);
    let e =
        <f64 as Elementary<{ Tolerance::Exact }>>::ln(::core::f64::consts::E);
    assert!((e - 1.0).abs() < 1e-15);
    assert!(
        (<f32 as Elementary<{ Tolerance::Milli }>>::ln(8.0)
            - 3.0 * ::core::f32::consts::LN_2)
            .abs()
            < 1e-6
    );
    assert_eq!(
        "ln_f64_within_micro".parse(),
        Ok(::polyasm_plugin_math::Name::LnF64WithinMicro)
    );
}

/// Answers whether `value` lies within one unit in the last place of
/// `expected`.
fn near_single(value: f32, expected: f32) -> bool {
    (value - expected).abs() <= f32::EPSILON * expected.abs().max(1.0)
}

#[test]
fn test_math_values() {
    assert_eq!(<f32 as Elementary<{ Tolerance::Exact }>>::ln(1.0), 0.0);
    assert!(near_single(
        <f32 as Elementary<{ Tolerance::Exact }>>::ln(::core::f32::consts::E),
        1.0
    ));
    assert!(near_single(
        <f32 as Elementary<{ Tolerance::Exact }>>::ln(1024.0),
        6.931_472
    ));
    assert!(near_single(
        <f32 as Elementary<{ Tolerance::Exact }>>::ln(1.0e-40),
        -92.103_4
    ));
    assert_eq!(
        <f32 as Elementary<{ Tolerance::Exact }>>::ln(0.0),
        f32::NEG_INFINITY
    );
    assert_eq!(
        <f32 as Elementary<{ Tolerance::Exact }>>::ln(f32::INFINITY),
        f32::INFINITY
    );
    assert!(<f32 as Elementary<{ Tolerance::Exact }>>::ln(-1.0).is_nan());
    assert_eq!(<f32 as Elementary<{ Tolerance::Exact }>>::tanh(0.0), 0.0);
    assert!(near_single(
        <f32 as Elementary<{ Tolerance::Exact }>>::tanh(1.0),
        0.761_594_2
    ));
    assert!(near_single(
        <f32 as Elementary<{ Tolerance::Exact }>>::tanh(-0.5),
        -0.462_117_16
    ));
    assert_eq!(<f32 as Elementary<{ Tolerance::Exact }>>::tanh(30.0), 1.0);
    assert_eq!(<f32 as Elementary<{ Tolerance::Exact }>>::tanh(-30.0), -1.0);
    assert_eq!(<f32 as Elementary<{ Tolerance::Exact }>>::sigmoid(0.0), 0.5);
    assert!(near_single(
        <f32 as Elementary<{ Tolerance::Exact }>>::sigmoid(2.0),
        0.880_797_1
    ));
    assert_eq!(
        <f32 as Elementary<{ Tolerance::Exact }>>::sigmoid(100.0),
        1.0
    );
    assert_eq!(
        <f32 as Elementary<{ Tolerance::Exact }>>::sigmoid(-200.0),
        0.0
    );
    assert_eq!(<f32 as Elementary<{ Tolerance::Exact }>>::erf(0.0), 0.0);
    assert!(near_single(
        <f32 as Elementary<{ Tolerance::Exact }>>::erf(1.0),
        0.842_700_8
    ));
    assert!(near_single(
        <f32 as Elementary<{ Tolerance::Exact }>>::erf(-0.5),
        -0.520_499_9
    ));
    assert!(near_single(
        <f32 as Elementary<{ Tolerance::Exact }>>::erf(3.0),
        0.999_977_9
    ));
    assert_eq!(<f32 as Elementary<{ Tolerance::Exact }>>::erf(10.0), 1.0);
    assert!(<f32 as Elementary<{ Tolerance::Exact }>>::erf(f32::NAN).is_nan());
}

#[test]
fn test_math_runs() {
    let mut y = [7.0; 3];
    <f32 as Elementary<{ Tolerance::Exact }>>::exp_run(&[0.0, 1.0], &mut y);
    assert_eq!(y[0], 1.0);
    assert!(near_single(y[1], ::core::f32::consts::E));
    assert_eq!(y[2], 7.0);
    <f32 as Elementary<{ Tolerance::Exact }>>::ln_run(
        &[1.0, 0.0, -1.0],
        &mut y,
    );
    assert_eq!(y[..2], [0.0, f32::NEG_INFINITY]);
    assert!(y[2].is_nan());
    <f32 as Elementary<{ Tolerance::Exact }>>::tanh_run(
        &[0.0, 30.0, -30.0],
        &mut y,
    );
    assert_eq!(y, [0.0, 1.0, -1.0]);
    <f32 as Elementary<{ Tolerance::Exact }>>::sigmoid_run(
        &[0.0, 100.0, -200.0],
        &mut y,
    );
    assert_eq!(y, [0.5, 1.0, 0.0]);
    <f32 as Elementary<{ Tolerance::Exact }>>::erf_run(
        &[0.0, 10.0, -10.0],
        &mut y,
    );
    assert_eq!(y, [0.0, 1.0, -1.0]);
    <f32 as Elementary<{ Tolerance::Exact }>>::sin_run(&[0.0], &mut y);
    assert_eq!(y[0], 0.0);
    <f32 as Elementary<{ Tolerance::Exact }>>::cos_run(&[0.0], &mut y);
    assert_eq!(y[0], 1.0);
}

#[test]
fn test_math_function_names() {
    assert_eq!("ln_f32_exact".parse(), Ok(Name::LnF32Exact));
    assert_eq!("erf_f32_run_exact".parse(), Ok(Name::ErfF32RunExact));
    assert_eq!("exp_f32_run_exact".parse(), Ok(Name::ExpF32RunExact));
    assert_eq!("log_f32_exact".parse::<Name>(), Err(()));
}
