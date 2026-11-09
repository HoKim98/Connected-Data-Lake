use ::polyasm_plugin_math::{
    __exp_f32, __exp_f64, __softmax_f32, __softmax_f64, Name, consts::NAMESPACE,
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
fn test_math_name() {
    let names = [
        ("exp_f32", Name::ExpF32),
        ("exp_f64", Name::ExpF64),
        ("softmax_f32", Name::SoftmaxF32),
        ("softmax_f64", Name::SoftmaxF64),
    ];
    for (name, function) in names {
        assert_eq!(name.parse(), Ok(function));
    }
    assert_eq!("exp".parse::<Name>(), Err(()));
    assert_eq!(NAMESPACE, "math");
}
