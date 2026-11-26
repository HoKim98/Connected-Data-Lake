use ::polyasm_plugin_lane::consts::{
    Activation, NAMESPACE, Order, Pooling, Running,
};
use ::polyasm_plugin_lane::{
    Bf16, Clamped, Compact, Dequantize, E2m1, E8m0, Encoding, F8e4m3, F8e5m2,
    F16, Fill, Gated, Normalize, Pool, Quantize, Rotate, Rows, Scale, Scan,
    Select, Top, Transpose, Words,
};
use ::polyasm_plugin_lane::{Name, Window};
use ::polyasm_plugin_math::Tolerance;

#[test]
fn test_lane_forms() {
    assert_eq!(<F8e4m3 as Encoding>::narrow_sat(1000.0), 0x7e);
    assert_eq!(<F8e4m3 as Encoding>::narrow_sat(-470.0), 0xfe);
    assert_eq!(<F8e4m3 as Encoding>::narrow_sat(448.0), 0x7e);
    assert_eq!(<F8e4m3 as Encoding>::narrow_sat(-1.0), 0xb8);
    assert_eq!(<F8e4m3 as Encoding>::narrow_sat(f32::NAN) & 0x7f, 0x7f);
    let mut held = [0; 3];
    <F8e4m3 as Encoding>::narrow_sat_run(&[500.0, 1.0, -500.0], &mut held);
    assert_eq!(held, [0x7e, 0x38, 0xfe]);

    assert_eq!(<Bf16 as Encoding>::widen(0x3f80), 1.0);
    assert_eq!(
        <Bf16 as Encoding>::widen(0x0001),
        f32::from_bits(0x0001_0000)
    );
    assert_eq!(<Bf16 as Encoding>::narrow(1.0), 0x3f80);
    assert_eq!(
        <Bf16 as Encoding>::narrow(f32::from_bits(0x3f80_8000)),
        0x3f80
    );
    assert_eq!(
        <Bf16 as Encoding>::narrow(f32::from_bits(0x3f81_8000)),
        0x3f82
    );
    assert_eq!(
        <Bf16 as Encoding>::narrow(f32::from_bits(0x0001_8000)),
        0x0002
    );
    assert_eq!(<Bf16 as Encoding>::narrow(f32::MAX), 0x7f80);
    assert_eq!(<Bf16 as Encoding>::narrow(-0.0), 0x8000);
    assert!(
        <Bf16 as Encoding>::widen(<Bf16 as Encoding>::narrow(f32::NAN))
            .is_nan()
    );
    assert_eq!(<F16 as Encoding>::widen(0x3c00), 1.0);
    assert_eq!(<F16 as Encoding>::widen(0x0001), 5.960_464_5e-8);
    assert_eq!(<F16 as Encoding>::widen(0xfc00), f32::NEG_INFINITY);
    assert_eq!(<F16 as Encoding>::narrow(65504.0), 0x7bff);
    assert_eq!(<F16 as Encoding>::narrow(65520.0), 0x7c00);
    assert_eq!(<F16 as Encoding>::narrow(2.980_232_2e-8), 0x0000);
    assert_eq!(<F16 as Encoding>::narrow(4.470_348_4e-8), 0x0001);
    assert_eq!(<F16 as Encoding>::narrow(-2.5), 0xc100);
    assert_eq!(<F8e4m3 as Encoding>::widen(0x7e), 448.0);
    assert!(<F8e4m3 as Encoding>::widen(0x7f).is_nan());
    assert_eq!(<F8e4m3 as Encoding>::widen(0x78), 256.0);
    assert_eq!(<F8e4m3 as Encoding>::widen(0x01), 0.001_953_125);
    assert_eq!(<F8e4m3 as Encoding>::narrow(448.0), 0x7e);
    assert_eq!(<F8e4m3 as Encoding>::narrow(1000.0), 0x7f);
    assert_eq!(<F8e4m3 as Encoding>::narrow(-1.0), 0xb8);
    assert_eq!(<F8e4m3 as Encoding>::narrow(0.001_953_125), 0x01);
    assert_eq!(<F8e5m2 as Encoding>::widen(0x3c), 1.0);
    assert_eq!(<F8e5m2 as Encoding>::widen(0x7c), f32::INFINITY);
    assert_eq!(<F8e5m2 as Encoding>::narrow(57344.0), 0x7b);
    assert_eq!(<F8e5m2 as Encoding>::narrow(1.0e6), 0x7c);
    assert_eq!(<i8 as Encoding>::narrow_sat(300), 127);
    assert_eq!(<i8 as Encoding>::narrow_sat(-300), -128);
    assert_eq!(<i8 as Encoding>::narrow_sat(5), 5);
    assert_eq!(<i16 as Encoding>::narrow_sat(70000), i16::MAX);
}

#[test]
fn test_lane_runs() {
    let mut wide = [0.0; 2];
    <Bf16 as Encoding>::widen_run(&[0x3f80, 0x4000, 0x4040], &mut wide);
    assert_eq!(wide, [1.0, 2.0]);
    let mut narrow = [0; 3];
    <Bf16 as Encoding>::narrow_run(&[1.0, 2.0, 3.0], &mut narrow);
    assert_eq!(narrow, [0x3f80, 0x4000, 0x4040]);
    <F8e4m3 as Encoding>::widen_run(&[0x38, 0x40], &mut wide);
    assert_eq!(wide, [1.0, 2.0]);
    let mut bytes = [0; 2];
    <i8 as Encoding>::narrow_sat_run(&[-1000, 1000], &mut bytes);
    assert_eq!(bytes, [-128, 127]);
    let mut shorts = [0; 9];
    <i16 as Encoding>::narrow_sat_run(
        &[-70000, 70000, 1, -2, 3, -4, 5, -6, 40000],
        &mut shorts,
    );
    assert_eq!(shorts, [i16::MIN, i16::MAX, 1, -2, 3, -4, 5, -6, i16::MAX]);
    let mut long = [0; 5];
    <i8 as Encoding>::widen_run(&[-128, 127, -1, 0, 5], &mut long);
    assert_eq!(long, [-128, 127, -1, 0, 5]);
    <i16 as Encoding>::widen_run(&[i16::MIN, i16::MAX, -1], &mut long);
    assert_eq!(long, [-32768, 32767, -1, 0, 5]);
    let mut y = [0; 2];
    <u32 as Words>::and(&[0b1100, 0b1010], &[0b1010, 0b0110], &mut y);
    assert_eq!(y, [0b1000, 0b0010]);
    <u32 as Words>::or(&[0b1100, 0b1010], &[0b1010, 0b0110], &mut y);
    assert_eq!(y, [0b1110, 0b1110]);
    <u32 as Words>::xor(&[0b1100, 0b1010], &[0b1010, 0b0110], &mut y);
    assert_eq!(y, [0b0110, 0b1100]);
    <u32 as Words>::shl(&[1, 3], 33, &mut y);
    assert_eq!(y, [2, 6]);
    <u32 as Words>::shr(&[8, 0x8000_0000], 3, &mut y);
    assert_eq!(y, [1, 0x1000_0000]);
    let mut integers = [0; 2];
    <i32 as Words>::add(&[i32::MAX, 2], &[1, 3], &mut integers);
    assert_eq!(integers, [i32::MIN, 5]);
    <i32 as Words>::mul(&[0x4000_0000, -2], &[4, 3], &mut integers);
    assert_eq!(integers, [0, -6]);
    <f32 as Scale>::scale(0.5, &[2.0, -6.0], &mut wide);
    assert_eq!(wide, [1.0, -3.0]);
    <f32 as Rows<{ Tolerance::Exact }>>::rows_sum(
        3,
        &[1.0, 2.0, 3.0, 4.0, 5.0, 6.0],
        &mut wide,
    );
    assert_eq!(wide, [6.0, 15.0]);
    <f32 as Rows<{ Tolerance::Exact }>>::rows_max(
        3,
        &[1.0, -2.0, 3.0, -4.0, -5.0, -6.0],
        &mut wide,
    );
    assert_eq!(wide, [3.0, -4.0]);
    let mut rows = [0.0; 4];
    <f32 as Normalize<{ Tolerance::Exact }>>::softmax(
        2,
        &[1.0, 1.0, -3.0, -3.0],
        &mut rows,
    );
    assert_eq!(rows, [0.5; 4]);
    <i32 as Rows<{ Tolerance::Exact }>>::rows_sum(
        2,
        &[i32::MAX, 1, 2, 3],
        &mut integers,
    );
    assert_eq!(integers, [i32::MIN, 5]);
    <i32 as Rows<{ Tolerance::Exact }>>::rows_min(
        2,
        &[4, -1, 2, 3],
        &mut integers,
    );
    assert_eq!(integers, [-1, 2]);
    let mut halves = [0; 6];
    <u16 as Transpose>::transpose(2, 3, &[1, 2, 3, 4, 5, 6], &mut halves);
    assert_eq!(halves, [1, 4, 2, 5, 3, 6]);
    let mut words = [0; 6];
    <u32 as Transpose>::transpose(3, 2, &[1, 2, 3, 4, 5, 6], &mut words);
    assert_eq!(words, [1, 3, 5, 2, 4, 6]);
}

#[test]
fn test_lane_names() {
    assert_eq!(NAMESPACE, "lane");
    assert_eq!("widen_bf16".parse(), Ok(Name::WidenBf16));
    assert_eq!("narrow_f8e4m3_run".parse(), Ok(Name::NarrowF8e4m3Run));
    assert_eq!("rows_max_f32_exact".parse(), Ok(Name::RowsMaxF32Exact));
    assert_eq!(
        "rows_softmax_f32_within_micro".parse(),
        Ok(Name::RowsSoftmaxF32WithinMicro)
    );
    assert_eq!("transpose_u32".parse(), Ok(Name::TransposeU32));
    assert_eq!("scale_f32".parse(), Ok(Name::ScaleF32));
    assert_eq!("widen_i8_run".parse(), Ok(Name::WidenI8Run));
    assert_eq!("fill_u32x4".parse(), Ok(Name::FillU32x4));
    assert_eq!("gemm_bf16".parse::<Name>(), Err(()));
}

#[test]
fn test_lane_fills() {
    assert_eq!([1_u32, 2].fill(7), [1, 2, 7, 7]);
    assert_eq!([-1_i32, 2, 3, 4, 5].fill(i32::MAX), [-1, 2, 3, 4]);
    assert_eq!(<[f32] as Fill>::fill(&[], 0.5), [0.5; 4]);
    assert_eq!([3_i8].fill(0)[..2], [3, 0]);
    assert_eq!([3_i16; 9].fill(0), [3; 8]);
}

#[test]
fn test_lane_rows() {
    let mut y = [0.0; 5];
    let c = [1.0, 0.0, -0.0, f32::NAN, 2.0];
    <f32 as Select>::select(&c, &[1.0, 2.0, 3.0, 4.0, 5.0], &[10.0; 5], &mut y);
    assert_eq!(y, [1.0, 10.0, 10.0, 4.0, 5.0]);
    let x = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0];
    let mut rotated = [0.0; 12];
    <f32 as Rotate>::rotate(
        6,
        4,
        0,
        &x,
        &[1.0, 0.0],
        &[0.0, 1.0],
        &mut rotated,
    );
    assert_eq!(rotated[..6], [1.0, -4.0, 3.0, 2.0, 5.0, 6.0]);
    assert_eq!(rotated[6..], rotated[..6]);
    let mut gated = [0.0; 2];
    <f32 as Gated<{ Activation::Relu }, { Tolerance::Exact }>>::gated(
        &[-1.0, 2.0],
        &[3.0, 4.0],
        &mut gated,
    );
    assert_eq!(gated, [0.0, 8.0]);
    <f32 as Gated<{ Activation::Sigmoid }, { Tolerance::Exact }>>::gated(
        &[0.0; 2], &[4.0; 2], &mut gated,
    );
    assert_eq!(gated, [2.0; 2]);
    <f32 as Gated<{ Activation::Silu }, { Tolerance::Exact }>>::gated(
        &[0.0; 2], &[5.0; 2], &mut gated,
    );
    assert_eq!(gated, [0.0; 2]);
    <f32 as Gated<{ Activation::Gelu }, { Tolerance::Exact }>>::gated(
        &[0.0; 2], &[1.0; 2], &mut gated,
    );
    assert_eq!(gated, [0.0; 2]);
    <f32 as Clamped<{ Tolerance::Exact }>>::clamped(
        0.0,
        7.0,
        &[100.0; 2],
        &[100.0, -100.0],
        &mut gated,
    );
    assert_eq!(gated, [28.0, -21.0]);
    let mut normal = [0.0; 10];
    let gain = [1.0, 2.0, 3.0, 4.0, 5.0];
    let rows = [1.0, 1.0, 1.0, 1.0, 1.0, 2.0, 2.0, 2.0, 2.0, 2.0];
    <f32 as Normalize<{ Tolerance::Exact }>>::rms_norm(
        0.0,
        5,
        &rows,
        &gain,
        &mut normal,
    );
    assert_eq!(normal[..5], gain);
    assert_eq!(normal[5..], gain);
    let mut codes = [0; 4];
    let x = [1.0, -2.5, 300.0, 0.25];
    <f32 as Quantize>::quantize(2, 1, &x, &[0.5, 1.0], &mut codes);
    assert_eq!(codes, [2, -5, 127, 0]);
    <f32 as Quantize>::quantize(1, 0, &[1.25, -1.25], &[0.5], &mut codes);
    assert_eq!(codes[..2], [3, -3]);
    let mut running = [0.0; 6];
    let x = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0];
    <f32 as Scan<{ Running::Sum }, { Tolerance::Exact }>>::scan(
        3,
        &x,
        &mut running,
    );
    assert_eq!(running, [1.0, 3.0, 6.0, 4.0, 9.0, 15.0]);
    <f32 as Scan<{ Running::Product }, { Tolerance::Exact }>>::scan(
        3,
        &x,
        &mut running,
    );
    assert_eq!(running, [1.0, 2.0, 6.0, 4.0, 20.0, 120.0]);
    let x = [1.0, 3.0, 2.0, 1.0, 3.0, 2.0];
    <f32 as Scan<{ Running::Largest }, { Tolerance::Exact }>>::scan(
        3,
        &x,
        &mut running,
    );
    assert_eq!(running, [1.0, 3.0, 3.0, 1.0, 3.0, 3.0]);
    <f32 as Scan<{ Running::Smallest }, { Tolerance::Exact }>>::scan(
        3,
        &x,
        &mut running,
    );
    assert_eq!(running, [1.0; 6]);
    <f32 as Scan<{ Running::Largest }, { Tolerance::Exact }>>::scan_reverse(
        3,
        &x,
        &mut running,
    );
    assert_eq!(running, [3.0, 3.0, 2.0, 3.0, 3.0, 2.0]);
    <f32 as Scan<{ Running::Smallest }, { Tolerance::Exact }>>::scan_reverse(
        3,
        &x,
        &mut running,
    );
    assert_eq!(running, [1.0, 2.0, 2.0, 1.0, 2.0, 2.0]);
    let x = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0];
    <f32 as Scan<{ Running::Sum }, { Tolerance::Exact }>>::scan_reverse(
        3,
        &x,
        &mut running,
    );
    assert_eq!(running, [6.0, 5.0, 3.0, 15.0, 11.0, 6.0]);
    <f32 as Scan<{ Running::Product }, { Tolerance::Exact }>>::scan_reverse(
        3,
        &x,
        &mut running,
    );
    assert_eq!(running, [6.0, 6.0, 3.0, 120.0, 30.0, 6.0]);
    let mut layered = [0.0; 8];
    let rows = [1.0, 3.0, 1.0, 3.0, 4.0, 6.0, 4.0, 6.0];
    let shift = [0.5; 4];
    <f32 as Normalize<{ Tolerance::Exact }>>::layer_norm(
        0.0,
        4,
        &rows,
        &[2.0; 4],
        &shift,
        &mut layered,
    );
    assert_eq!(layered, [-1.5, 2.5, -1.5, 2.5, -1.5, 2.5, -1.5, 2.5]);
    let mut summed = [1.5, 1.5, 1.5, 1.5, 1.0];
    let residual = [0.5, 0.5, 0.5, 0.5, 1.0];
    <f32 as Normalize<{ Tolerance::Exact }>>::residual_rms_norm(
        0.0,
        5,
        &mut summed,
        &residual,
        &gain,
        &mut normal[..5],
    );
    assert_eq!(summed, [2.0; 5]);
    assert_eq!(normal[..5], gain);
    let mut values = [0; 4];
    <Bf16 as Dequantize>::dequantize(&[0x21, 0xf7], &[128], &mut values);
    assert_eq!(values, [0x3f80, 0x4000, 0x4140, 0xc140]);
    <Bf16 as Dequantize>::dequantize(&[0x21], &[255], &mut values);
    assert!(<Bf16 as Encoding>::widen(values[0]).is_nan());
    let x = [1.0, 3.0, 3.0, 2.0, 4.0, 0.0, 4.0, -1.0];
    let mut largest = [0.0; 6];
    let mut positions = [0; 6];
    <f32 as Top<{ Order::Largest }>>::top(
        3,
        4,
        &x,
        &mut largest,
        &mut positions,
    );
    assert_eq!(largest, [3.0, 3.0, 2.0, 4.0, 4.0, 0.0]);
    assert_eq!(positions, [1, 2, 3, 0, 2, 1]);
    <f32 as Top<{ Order::Smallest }>>::top(
        2,
        4,
        &x,
        &mut largest,
        &mut positions,
    );
    assert_eq!(largest[..4], [1.0, 2.0, -1.0, 0.0]);
    assert_eq!(positions[..4], [0, 3, 3, 1]);
    let mask = [1.0, 0.0, f32::NAN, 0.0, 2.0];
    let mut packed = [0.0; 2];
    let x = [10.0, 20.0, 30.0, 40.0, 50.0];
    assert_eq!(<f32 as Compact>::compact(&mask, &x, &mut packed), 3);
    assert_eq!(packed, [10.0, 30.0]);
    let mut places = [0; 4];
    assert_eq!(<f32 as Compact>::positions(&mask, &mut places), 3);
    assert_eq!(places, [0, 2, 4, 0]);
    let window = Window {
        input: [1, 3, 3],
        output: [1, 2, 2],
        kernel: [1, 2, 2],
        stride: [1, 2, 2],
        padding: [0, 1, 1],
        dilation: [1, 1, 1],
    };
    let plane = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0];
    let mut pooled = [0.0; 4];
    <f32 as Pool<{ Pooling::Largest }>>::pool(1, window, &plane, &mut pooled);
    assert_eq!(pooled, [1.0, 3.0, 7.0, 9.0]);
    <f32 as Pool<{ Pooling::Mean }>>::pool(1, window, &plane, &mut pooled);
    assert_eq!(pooled, [1.0, 2.5, 5.5, 7.0]);
    <f32 as Pool<{ Pooling::MeanPadded }>>::pool(
        1,
        window,
        &plane,
        &mut pooled,
    );
    assert_eq!(pooled, [0.25, 1.25, 2.75, 7.0]);
    assert_eq!("select_f32".parse(), Ok(Name::SelectF32));
    assert_eq!("scan_sum_f32_exact".parse(), Ok(Name::ScanSumF32Exact));
    assert_eq!(
        "gated_clamped_silu_f32_exact".parse(),
        Ok(Name::GatedClampedSiluF32Exact)
    );
}

/// One and one and a half through every narrowing and widening of the
/// encodings the dense set reads and writes.
#[test]
fn test_lane_convert() {
    assert_eq!(<Bf16 as Encoding>::narrow(1.5), 0x3fc0);
    assert_eq!(<Bf16 as Encoding>::narrow(f32::NAN), 0x7fc0);
    assert_eq!(<F16 as Encoding>::narrow(1.5), 0x3e00);
    assert_eq!(<F16 as Encoding>::widen(0x3e00), 1.5);
    assert_eq!(<F8e4m3 as Encoding>::narrow(1.5), 0x3c);
    assert_eq!(<F8e4m3 as Encoding>::widen(0x3c), 1.5);
    assert_eq!(<F8e5m2 as Encoding>::narrow(1.5), 0x3e);
    assert_eq!(<E2m1 as Encoding>::narrow(1.5), 3);
    assert_eq!(<E2m1 as Encoding>::narrow(-1.0), 10);
    assert_eq!(<E2m1 as Encoding>::widen(10), -1.0);
    assert_eq!(<E8m0 as Encoding>::narrow(1.0), 127);
    assert_eq!(<E8m0 as Encoding>::widen(128), 2.0);
    assert!(<E8m0 as Encoding>::widen(0xff).is_nan());
    assert_eq!(<Bf16 as Encoding>::narrow_sat(f32::INFINITY), 0x7f7f);
    assert_eq!(<F16 as Encoding>::narrow_sat(1.0e6), 0x7bff);
    assert_eq!(<F8e5m2 as Encoding>::narrow_sat(-1.0e6), 0xfb);
    assert_eq!(<i8 as Encoding>::narrow(300), 44);
    assert_eq!(<i8 as Encoding>::widen(-5), -5);
    let mut held = [0_i16; 2];
    <i16 as Encoding>::narrow_run(&[70000, -1], &mut held);
    assert_eq!(held, [4464, -1]);
    for (name, value) in [
        ("narrow_bf16_sat", Name::NarrowBf16Sat),
        ("narrow_e2m1", Name::NarrowE2m1),
        ("widen_e8m0_run", Name::WidenE8m0Run),
        ("narrow_i8_wrapping", Name::NarrowI8Wrapping),
    ] {
        assert_eq!(name.parse(), Ok(value));
    }
}

/// The runs over 32-bit words of both signs: the shifts fill with zero for
/// the unsigned words and with the sign for the signed ones, and the logic
/// and the wrapping sums answer the same bits at both.
#[test]
fn test_lane_words() {
    let mut words = [0_u32; 2];
    <u32 as Words>::shr(&[0x8000_0000, 8], 3, &mut words);
    assert_eq!(words, [0x1000_0000, 1]);
    let mut signed = [0_i32; 2];
    <i32 as Words>::shr(&[i32::MIN, -8], 3, &mut signed);
    assert_eq!(signed, [i32::MIN >> 3, -1]);
    <u32 as Words>::add(&[u32::MAX, 2], &[1, 3], &mut words);
    assert_eq!(words, [0, 5]);
    <i32 as Words>::xor(&[-1, 5], &[1, 3], &mut signed);
    assert_eq!(signed, [-2, 6]);
    assert_eq!("shr_i32".parse(), Ok(Name::ShrI32));
}
