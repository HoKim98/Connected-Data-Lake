use ::polyasm_plugin_lane::{Name, consts::NAMESPACE};

#[test]
fn test_lane_forms() {
    use ::polyasm_plugin_lane::{
        __narrow_bf16, __narrow_f8e4m3, __narrow_f8e4m3_sat,
        __narrow_f8e4m3_sat_run, __narrow_f8e5m2, __narrow_f16, __narrow_i8,
        __narrow_i16, __widen_bf16, __widen_f8e4m3, __widen_f8e5m2,
        __widen_f16,
    };

    assert_eq!(__narrow_f8e4m3_sat(1000.0), 0x7e);
    assert_eq!(__narrow_f8e4m3_sat(-470.0), 0xfe);
    assert_eq!(__narrow_f8e4m3_sat(448.0), 0x7e);
    assert_eq!(__narrow_f8e4m3_sat(-1.0), 0xb8);
    assert_eq!(__narrow_f8e4m3_sat(f32::NAN) & 0x7f, 0x7f);
    let mut held = [0; 3];
    __narrow_f8e4m3_sat_run(&[500.0, 1.0, -500.0], &mut held);
    assert_eq!(held, [0x7e, 0x38, 0xfe]);

    assert_eq!(__widen_bf16(0x3f80), 1.0);
    assert_eq!(__widen_bf16(0x0001), f32::from_bits(0x0001_0000));
    assert_eq!(__narrow_bf16(1.0), 0x3f80);
    assert_eq!(__narrow_bf16(f32::from_bits(0x3f80_8000)), 0x3f80);
    assert_eq!(__narrow_bf16(f32::from_bits(0x3f81_8000)), 0x3f82);
    assert_eq!(__narrow_bf16(f32::from_bits(0x0001_8000)), 0x0002);
    assert_eq!(__narrow_bf16(f32::MAX), 0x7f80);
    assert_eq!(__narrow_bf16(-0.0), 0x8000);
    assert!(__widen_bf16(__narrow_bf16(f32::NAN)).is_nan());
    assert_eq!(__widen_f16(0x3c00), 1.0);
    assert_eq!(__widen_f16(0x0001), 5.960_464_5e-8);
    assert_eq!(__widen_f16(0xfc00), f32::NEG_INFINITY);
    assert_eq!(__narrow_f16(65504.0), 0x7bff);
    assert_eq!(__narrow_f16(65520.0), 0x7c00);
    assert_eq!(__narrow_f16(2.980_232_2e-8), 0x0000);
    assert_eq!(__narrow_f16(4.470_348_4e-8), 0x0001);
    assert_eq!(__narrow_f16(-2.5), 0xc100);
    assert_eq!(__widen_f8e4m3(0x7e), 448.0);
    assert!(__widen_f8e4m3(0x7f).is_nan());
    assert_eq!(__widen_f8e4m3(0x78), 256.0);
    assert_eq!(__widen_f8e4m3(0x01), 0.001_953_125);
    assert_eq!(__narrow_f8e4m3(448.0), 0x7e);
    assert_eq!(__narrow_f8e4m3(1000.0), 0x7f);
    assert_eq!(__narrow_f8e4m3(-1.0), 0xb8);
    assert_eq!(__narrow_f8e4m3(0.001_953_125), 0x01);
    assert_eq!(__widen_f8e5m2(0x3c), 1.0);
    assert_eq!(__widen_f8e5m2(0x7c), f32::INFINITY);
    assert_eq!(__narrow_f8e5m2(57344.0), 0x7b);
    assert_eq!(__narrow_f8e5m2(1.0e6), 0x7c);
    assert_eq!(__narrow_i8(300), 127);
    assert_eq!(__narrow_i8(-300), -128);
    assert_eq!(__narrow_i8(5), 5);
    assert_eq!(__narrow_i16(70000), i16::MAX);
}

#[test]
fn test_lane_runs() {
    use ::polyasm_plugin_lane::{
        __add_i32, __and_u32, __mul_i32, __narrow_bf16_run, __narrow_i8_run,
        __narrow_i16_run, __or_u32, __rows_max_f32, __rows_min_i32,
        __rows_sum_f32, __rows_sum_i32, __scale_f32, __shl_u32, __shr_u32,
        __transpose_u16, __transpose_u32, __widen_bf16_run, __widen_f8e4m3_run,
        __widen_i8_run, __widen_i16_run, __xor_u32,
    };

    let mut wide = [0.0; 2];
    __widen_bf16_run(&[0x3f80, 0x4000, 0x4040], &mut wide);
    assert_eq!(wide, [1.0, 2.0]);
    let mut narrow = [0; 3];
    __narrow_bf16_run(&[1.0, 2.0, 3.0], &mut narrow);
    assert_eq!(narrow, [0x3f80, 0x4000, 0x4040]);
    __widen_f8e4m3_run(&[0x38, 0x40], &mut wide);
    assert_eq!(wide, [1.0, 2.0]);
    let mut bytes = [0; 2];
    __narrow_i8_run(&[-1000, 1000], &mut bytes);
    assert_eq!(bytes, [-128, 127]);
    let mut shorts = [0; 9];
    __narrow_i16_run(&[-70000, 70000, 1, -2, 3, -4, 5, -6, 40000], &mut shorts);
    assert_eq!(shorts, [i16::MIN, i16::MAX, 1, -2, 3, -4, 5, -6, i16::MAX]);
    let mut long = [0; 5];
    __widen_i8_run(&[-128, 127, -1, 0, 5], &mut long);
    assert_eq!(long, [-128, 127, -1, 0, 5]);
    __widen_i16_run(&[i16::MIN, i16::MAX, -1], &mut long);
    assert_eq!(long, [-32768, 32767, -1, 0, 5]);
    let mut y = [0; 2];
    __and_u32(&[0b1100, 0b1010], &[0b1010, 0b0110], &mut y);
    assert_eq!(y, [0b1000, 0b0010]);
    __or_u32(&[0b1100, 0b1010], &[0b1010, 0b0110], &mut y);
    assert_eq!(y, [0b1110, 0b1110]);
    __xor_u32(&[0b1100, 0b1010], &[0b1010, 0b0110], &mut y);
    assert_eq!(y, [0b0110, 0b1100]);
    __shl_u32(&[1, 3], 33, &mut y);
    assert_eq!(y, [2, 6]);
    __shr_u32(&[8, 0x8000_0000], 3, &mut y);
    assert_eq!(y, [1, 0x1000_0000]);
    let mut integers = [0; 2];
    __add_i32(&[i32::MAX, 2], &[1, 3], &mut integers);
    assert_eq!(integers, [i32::MIN, 5]);
    __mul_i32(&[0x4000_0000, -2], &[4, 3], &mut integers);
    assert_eq!(integers, [0, -6]);
    __scale_f32(0.5, &[2.0, -6.0], &mut wide);
    assert_eq!(wide, [1.0, -3.0]);
    __rows_sum_f32(3, &[1.0, 2.0, 3.0, 4.0, 5.0, 6.0], &mut wide);
    assert_eq!(wide, [6.0, 15.0]);
    __rows_max_f32(3, &[1.0, -2.0, 3.0, -4.0, -5.0, -6.0], &mut wide);
    assert_eq!(wide, [3.0, -4.0]);
    __rows_sum_i32(2, &[i32::MAX, 1, 2, 3], &mut integers);
    assert_eq!(integers, [i32::MIN, 5]);
    __rows_min_i32(2, &[4, -1, 2, 3], &mut integers);
    assert_eq!(integers, [-1, 2]);
    let mut halves = [0; 6];
    __transpose_u16(2, 3, &[1, 2, 3, 4, 5, 6], &mut halves);
    assert_eq!(halves, [1, 4, 2, 5, 3, 6]);
    let mut words = [0; 6];
    __transpose_u32(3, 2, &[1, 2, 3, 4, 5, 6], &mut words);
    assert_eq!(words, [1, 3, 5, 2, 4, 6]);
}

#[test]
fn test_lane_names() {
    assert_eq!(NAMESPACE, "lane");
    assert_eq!("widen_bf16".parse(), Ok(Name::WidenBf16));
    assert_eq!("narrow_f8e4m3_run".parse(), Ok(Name::NarrowF8e4m3Run));
    assert_eq!("rows_max_f32".parse(), Ok(Name::RowsMaxF32));
    assert_eq!("transpose_u32".parse(), Ok(Name::TransposeU32));
    assert_eq!("scale_f32".parse(), Ok(Name::ScaleF32));
    assert_eq!("widen_i8_run".parse(), Ok(Name::WidenI8Run));
    assert_eq!("gemm_bf16".parse::<Name>(), Err(()));
}
