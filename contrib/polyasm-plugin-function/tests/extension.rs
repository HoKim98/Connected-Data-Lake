use ::polyasm_plugin_function::{Name, consts::NAMESPACE};

/// Answers whether `value` lies within one unit in the last place of
/// `expected`.
fn near(value: f32, expected: f32) -> bool {
    (value - expected).abs() <= f32::EPSILON * expected.abs().max(1.0)
}

#[test]
fn test_function_values() {
    use ::polyasm_plugin_function::{
        __erf_f32, __log_f32, __sigmoid_f32, __tanh_f32,
    };

    assert_eq!(__log_f32(1.0), 0.0);
    assert!(near(__log_f32(::core::f32::consts::E), 1.0));
    assert!(near(__log_f32(1024.0), 6.931_472));
    assert!(near(__log_f32(1.0e-40), -92.103_4));
    assert_eq!(__log_f32(0.0), f32::NEG_INFINITY);
    assert_eq!(__log_f32(f32::INFINITY), f32::INFINITY);
    assert!(__log_f32(-1.0).is_nan());
    assert_eq!(__tanh_f32(0.0), 0.0);
    assert!(near(__tanh_f32(1.0), 0.761_594_2));
    assert!(near(__tanh_f32(-0.5), -0.462_117_16));
    assert_eq!(__tanh_f32(30.0), 1.0);
    assert_eq!(__tanh_f32(-30.0), -1.0);
    assert_eq!(__sigmoid_f32(0.0), 0.5);
    assert!(near(__sigmoid_f32(2.0), 0.880_797_1));
    assert_eq!(__sigmoid_f32(100.0), 1.0);
    assert_eq!(__sigmoid_f32(-200.0), 0.0);
    assert_eq!(__erf_f32(0.0), 0.0);
    assert!(near(__erf_f32(1.0), 0.842_700_8));
    assert!(near(__erf_f32(-0.5), -0.520_499_9));
    assert!(near(__erf_f32(3.0), 0.999_977_9));
    assert_eq!(__erf_f32(10.0), 1.0);
    assert!(__erf_f32(f32::NAN).is_nan());
}

#[test]
fn test_function_runs() {
    use ::polyasm_plugin_function::{
        __cos_f32_run, __erf_f32_run, __exp_f32_run, __log_f32_run,
        __sigmoid_f32_run, __sin_f32_run, __tanh_f32_run,
    };

    let mut y = [7.0; 3];
    __exp_f32_run(&[0.0, 1.0], &mut y);
    assert_eq!(y[0], 1.0);
    assert!(near(y[1], ::core::f32::consts::E));
    assert_eq!(y[2], 7.0);
    __log_f32_run(&[1.0, 0.0, -1.0], &mut y);
    assert_eq!(y[..2], [0.0, f32::NEG_INFINITY]);
    assert!(y[2].is_nan());
    __tanh_f32_run(&[0.0, 30.0, -30.0], &mut y);
    assert_eq!(y, [0.0, 1.0, -1.0]);
    __sigmoid_f32_run(&[0.0, 100.0, -200.0], &mut y);
    assert_eq!(y, [0.5, 1.0, 0.0]);
    __erf_f32_run(&[0.0, 10.0, -10.0], &mut y);
    assert_eq!(y, [0.0, 1.0, -1.0]);
    __sin_f32_run(&[0.0], &mut y);
    assert_eq!(y[0], 0.0);
    __cos_f32_run(&[0.0], &mut y);
    assert_eq!(y[0], 1.0);
}

#[test]
fn test_function_names() {
    assert_eq!(NAMESPACE, "function");
    assert_eq!("log_f32".parse(), Ok(Name::LogF32));
    assert_eq!("erf_f32_run".parse(), Ok(Name::ErfF32Run));
    assert_eq!("exp_f32_run".parse(), Ok(Name::ExpF32Run));
    assert_eq!("exp_f32".parse::<Name>(), Err(()));
}
