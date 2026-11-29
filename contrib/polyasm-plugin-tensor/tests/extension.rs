use ::polyasm_plugin_lane::{Bf16, F8e4m3, F8e5m2, Mxfp4, Window};
use ::polyasm_plugin_math::Tolerance;
use ::polyasm_plugin_matrix::Shape;
use ::polyasm_plugin_tensor::{
    Attend, Attention, Blocks, Convolution, Convolve, Gemm,
};
use ::polyasm_plugin_tensor::{Name, consts::NAMESPACE};

/// The BF16 bits of each whole value of `values`, each exact in BF16.
fn bf16<const N: usize>(values: [u8; N]) -> [u16; N] {
    values.map(|value| {
        let [high, low, ..] = f32::from(value).to_bits().to_be_bytes();
        u16::from_be_bytes([high, low])
    })
}

#[test]
fn test_tensor_products() {
    let shape = Shape {
        rows: 2,
        columns: 2,
        depth: 3,
        strides: [4, 2, 3],
    };
    let a = bf16([1, 2, 3, 0, 4, 5, 6]);
    let b = bf16([7, 8, 9, 10, 11, 12]);
    let mut c = [0.0; 5];
    <Bf16 as Gemm<{ Tolerance::Exact }>>::gemm(shape, &a, &b, &mut c);
    assert_eq!(c, [58.0, 64.0, 0.0, 139.0, 154.0]);
    let mut narrow = [0; 5];
    <Bf16 as Gemm<{ Tolerance::Exact }>>::gemm_narrow(
        shape,
        &a,
        &b,
        &mut narrow,
    );
    assert_eq!(narrow, [0x4268, 0x4280, 0, 0x430b, 0x431a]);
    <Bf16 as Gemm<{ Tolerance::Exact }>>::gemm_scaled(
        0.5, shape, &a, &b, &mut c,
    );
    assert_eq!(c, [29.0, 32.0, 0.0, 69.5, 77.0]);
    let one = Shape {
        rows: 1,
        columns: 1,
        depth: 2,
        strides: [2, 1, 1],
    };
    let mut wide = [0.0];
    <F8e4m3 as Gemm<{ Tolerance::Exact }>>::gemm(
        one,
        &[0x38, 0x40],
        &[0x40, 0xb8],
        &mut wide,
    );
    assert_eq!(wide, [0.0]);
    <F8e5m2 as Gemm<{ Tolerance::Exact }>>::gemm(
        one,
        &[0x3c, 0x40],
        &[0x40, 0x40],
        &mut wide,
    );
    assert_eq!(wide, [6.0]);
    let mut integer = [0];
    <i8 as Gemm<{ Tolerance::Exact }>>::gemm(
        one,
        &[1, -2],
        &[3, 4],
        &mut integer,
    );
    assert_eq!(integer, [-5]);
    let grouped = Shape {
        rows: 2,
        columns: 1,
        depth: 2,
        strides: [2, 1, 1],
    };
    let mut routed = [0.0; 2];
    <Bf16 as Gemm<{ Tolerance::Exact }>>::gemm_grouped(
        grouped,
        &[1, 0],
        &bf16([1, 2, 3, 4]),
        &bf16([1, 1, 2, 3]),
        &mut routed,
    );
    assert_eq!(routed, [8.0, 7.0]);
    let [two, three] = bf16([2, 3]);
    assert_eq!(
        <Bf16 as Gemm<{ Tolerance::Exact }>>::fused(1.0, two, three),
        7.0
    );
    assert_eq!(
        <F8e4m3 as Gemm<{ Tolerance::Exact }>>::fused(1.0, 0x40, 0xb8),
        -1.0
    );
    assert_eq!(
        <F8e5m2 as Gemm<{ Tolerance::Exact }>>::fused(0.0, 0x40, 0x40),
        4.0
    );
    assert_eq!(
        <i8 as Gemm<{ Tolerance::Exact }>>::fused(i32::MAX, 1, 1),
        i32::MIN
    );
    let blocks = Shape {
        rows: 1,
        columns: 2,
        depth: 32,
        strides: [32, 16, 1],
    };
    let mut codes = [0x22; 32];
    codes[16..].fill(0x44);
    let mut sums = [0.0; 2];
    <Mxfp4 as Gemm<{ Tolerance::Exact }>>::gemm(
        blocks,
        &[0x3f80; 32],
        Blocks {
            codes: &codes,
            exponents: &[127, 128],
            pitch: 1,
        },
        &mut sums,
    );
    assert_eq!(sums, [32.0, 128.0]);
    let mut attention = Attention {
        queries: 1,
        keys: 2,
        query_heads: 2,
        key_heads: 1,
        head: 2,
        cached: 1,
        window: 0,
    };
    let values = [0x3f80, 0x4000, 0x4040, 0x4080];
    let mut out = [0; 4];
    <Bf16 as Attend<{ Tolerance::Exact }>>::attend(
        attention, 1.0, &[0; 4], &[0; 4], &values, &mut out,
    );
    assert_eq!(out, [0x4000, 0x4040, 0x4000, 0x4040]);
    attention.cached = 0;
    <Bf16 as Attend<{ Tolerance::Exact }>>::attend(
        attention, 1.0, &[0; 4], &[0; 4], &values, &mut out,
    );
    assert_eq!(out, [0x3f80, 0x4000, 0x3f80, 0x4000]);
    attention.cached = 1;
    attention.window = 1;
    <Bf16 as Attend<{ Tolerance::Exact }>>::attend(
        attention, 1.0, &[0; 4], &[0; 4], &values, &mut out,
    );
    assert_eq!(out, [0x4040, 0x4080, 0x4040, 0x4080]);
    let mut wide = [0.0; 4];
    <Bf16 as Attend<{ Tolerance::Milli }>>::attend_wide(
        attention, 1.0, &[0; 4], &[0; 4], &values, &mut wide,
    );
    assert_eq!(wide, [3.0, 4.0, 3.0, 4.0]);
    let mut totals = [0.0; 2];
    <Bf16 as Attend<{ Tolerance::Micro }>>::attend_head(
        attention,
        1.0,
        1,
        &[0; 4],
        &[0; 4],
        &values,
        &mut totals,
    );
    assert_eq!(totals, [3.0, 4.0]);
    let convolution = Convolution {
        images: 1,
        inputs: 1,
        outputs: 2,
        groups: 1,
        window: Window {
            input: [1, 3, 3],
            output: [1, 2, 2],
            kernel: [1, 2, 2],
            stride: [1, 2, 2],
            padding: [0, 1, 1],
            dilation: [1, 1, 1],
        },
    };
    let planes = bf16([1, 2, 3, 4, 5, 6, 7, 8, 9]);
    let kernels = bf16([1, 1, 1, 1, 2, 2, 2, 2]);
    let mut convolved = [0.0; 8];
    <Bf16 as Convolve<{ Tolerance::Exact }>>::convolve(
        convolution,
        &planes,
        &kernels,
        &mut convolved,
    );
    assert_eq!(convolved, [1.0, 5.0, 11.0, 28.0, 2.0, 10.0, 22.0, 56.0]);
    <Bf16 as Convolve<{ Tolerance::Exact }>>::convolve_bias(
        convolution,
        &planes,
        &kernels,
        &[0.5, -1.0],
        &mut convolved,
    );
    assert_eq!(convolved, [1.5, 5.5, 11.5, 28.5, 1.0, 9.0, 21.0, 55.0]);
}

#[test]
fn test_tensor_names() {
    assert_eq!(NAMESPACE, "tensor");
    assert_eq!("fused_bf16".parse(), Ok(Name::FusedBf16));
    assert_eq!("fused_i8".parse(), Ok(Name::FusedI8));
    assert_eq!("gemm_bf16_exact".parse(), Ok(Name::GemmBf16Exact));
    assert_eq!(
        "gemm_grouped_bf16_exact".parse(),
        Ok(Name::GemmGroupedBf16Exact)
    );
    assert_eq!("gemm_i8".parse(), Ok(Name::GemmI8));
    assert_eq!("gemm_f32".parse::<Name>(), Err(()));
}

/// Runs the products of each wide element type: the product, its narrowed
/// form (the product itself, whose sum is its element), the scaled and the
/// grouped forms, and the names of each.
macro_rules! wide {
    ($($ty:ident $tag:literal),+) => {
        #[test]
        fn test_tensor_wide_products() {
            $(
                let shape = Shape {
                    rows: 2,
                    columns: 2,
                    depth: 3,
                    strides: [4, 2, 3],
                };
                let a = [1_u8, 2, 3, 0, 4, 5, 6].map(<$ty>::from);
                let b = [7_u8, 8, 9, 10, 11, 12].map(<$ty>::from);
                let mut c = [<$ty>::default(); 5];
                <$ty as Gemm<{ Tolerance::Exact }>>::gemm(shape, &a, &b, &mut c);
                assert_eq!(c, [58_u8, 64, 0, 139, 154].map(<$ty>::from));
                let mut narrow = [<$ty>::default(); 5];
                <$ty as Gemm<{ Tolerance::Exact }>>::gemm_narrow(
                    shape,
                    &a,
                    &b,
                    &mut narrow,
                );
                assert_eq!(narrow, c);
                <$ty as Gemm<{ Tolerance::Exact }>>::gemm_scaled(
                    <$ty>::from(2_u8),
                    shape,
                    &a,
                    &b,
                    &mut c,
                );
                assert_eq!(c, [116_u16, 128, 0, 278, 308].map(<$ty>::from));
                let grouped = Shape {
                    rows: 2,
                    columns: 1,
                    depth: 2,
                    strides: [2, 1, 1],
                };
                let mut routed = [<$ty>::default(); 2];
                <$ty as Gemm<{ Tolerance::Exact }>>::gemm_grouped(
                    grouped,
                    &[1, 0],
                    &[1_u8, 2, 3, 4].map(<$ty>::from),
                    &[1_u8, 1, 2, 3].map(<$ty>::from),
                    &mut routed,
                );
                assert_eq!(routed, [8_u8, 7].map(<$ty>::from));
                for name in [
                    concat!("gemm_", $tag),
                    concat!("gemm_scaled_", $tag),
                    concat!("gemm_grouped_", $tag),
                ] {
                    assert!(name.parse::<Name>().is_ok(), "{name}");
                }
            )+
        }
    };
}

wide!(i32 "i32", i64 "i64", f32 "f32_exact", f64 "f64_exact");

#[test]
fn test_tensor_forms() {
    // The narrowed, scaled and grouped forms of the narrow encodings and the
    // MXFP4 weights, and the bound classes of a wide float.
    let one = Shape {
        rows: 1,
        columns: 1,
        depth: 2,
        strides: [2, 1, 1],
    };
    let mut bits = [0];
    <F8e5m2 as Gemm<{ Tolerance::Exact }>>::gemm_narrow(
        one,
        &[0x3c, 0x40],
        &[0x40, 0x40],
        &mut bits,
    );
    assert_eq!(bits, [0x46]);
    let mut wide = [0.0];
    <F8e4m3 as Gemm<{ Tolerance::Milli }>>::gemm_scaled(
        2.0,
        one,
        &[0x38, 0x40],
        &[0x40, 0x40],
        &mut wide,
    );
    assert_eq!(wide, [12.0]);
    let mut small = [0_i8];
    <i8 as Gemm<{ Tolerance::Exact }>>::gemm_narrow(
        one,
        &[100, 100],
        &[100, 100],
        &mut small,
    );
    assert_eq!(small, [127]);
    let mut scaled = [0];
    <i8 as Gemm<{ Tolerance::Exact }>>::gemm_scaled(
        3,
        one,
        &[1, -2],
        &[3, 4],
        &mut scaled,
    );
    assert_eq!(scaled, [-15]);
    let blocks = Shape {
        rows: 1,
        columns: 2,
        depth: 32,
        strides: [32, 16, 1],
    };
    let mut codes = [0x22; 32];
    codes[16..].fill(0x44);
    let weights = Blocks {
        codes: &codes,
        exponents: &[127, 128],
        pitch: 1,
    };
    let mut narrow = [0_u16; 2];
    <Mxfp4 as Gemm<{ Tolerance::Exact }>>::gemm_narrow(
        blocks,
        &[0x3f80; 32],
        weights,
        &mut narrow,
    );
    assert_eq!(narrow, [0x4200, 0x4300]);
    let mut sums = [0.0; 2];
    <Mxfp4 as Gemm<{ Tolerance::Micro }>>::gemm_scaled(
        0.5,
        blocks,
        &[0x3f80; 32],
        weights,
        &mut sums,
    );
    assert_eq!(sums, [16.0, 64.0]);
    let mut routed = [0.0; 2];
    <Mxfp4 as Gemm<{ Tolerance::Exact }>>::gemm_grouped(
        blocks,
        &[0],
        &[0x3f80; 32],
        weights,
        &mut routed,
    );
    assert_eq!(routed, [32.0, 128.0]);
    let [a, b] = [[1.0_f32, 2.0, 3.0], [4.0, 5.0, 6.0]];
    let shape = Shape {
        rows: 1,
        columns: 1,
        depth: 3,
        strides: [3, 1, 1],
    };
    let mut c = [0.0_f32];
    <f32 as Gemm<{ Tolerance::Milli }>>::gemm(shape, &a, &b, &mut c);
    assert_eq!(c, [32.0]);
    assert_eq!(
        <f32 as Gemm<{ Tolerance::Exact }>>::fused(1.0, 2.0, 3.0),
        7.0
    );
    assert_eq!(
        <i64 as Gemm<{ Tolerance::Exact }>>::fused(i64::MAX, 1, 1),
        i64::MIN
    );
    assert_eq!(
        "gemm_narrow_mxfp4_bf16_within_milli".parse(),
        Ok(Name::GemmNarrowMxfp4Bf16WithinMilli)
    );
    assert_eq!(
        "gemm_f32_within_micro".parse(),
        Ok(Name::GemmF32WithinMicro)
    );
}

#[test]
fn test_tensor_wide_shapes() {
    // The products of every element type over blocks of rows from one to past
    // eight, runs of columns from one to past two vectors, two, four and eight
    // columns over several rows of `b` a vector, one row over runs from three
    // lanes to past sixteen vectors, rows past two blocks over one panel, one
    // deep column, a depth of zero, one column on consecutive elements over
    // rows of two, four, eight and more elements and strides past the extents
    // answer the sums of their products, over small whole values whose sums
    // stay exact in every order, and leave every element of `c` past its cells
    // as it stood.
    use ::polyasm_plugin_matrix::Shape;

    macro_rules! products {
        ($($ty:ty),+) => {$(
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
                    <$ty as Gemm<{ Tolerance::Exact }>>::gemm(shape, &a, &b, &mut c);
                    let at = [rows, columns, depth, skew];
                    assert_eq!(c, expected, "{at:?}");
                }
            }
        )+};
    }

    products!(i32, i64, f32, f64);
}
