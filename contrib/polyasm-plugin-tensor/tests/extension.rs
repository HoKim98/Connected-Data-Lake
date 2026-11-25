use ::polyasm_plugin_matrix::Shape;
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
    use ::polyasm_plugin_tensor::{
        __gemm_bf16, __gemm_bf16_bf16, __gemm_f8e4m3, __gemm_f8e5m2,
        __gemm_grouped_bf16, __gemm_i8, __gemm_scaled_bf16,
    };

    let shape = Shape {
        rows: 2,
        columns: 2,
        depth: 3,
        strides: [4, 2, 3],
    };
    let a = bf16([1, 2, 3, 0, 4, 5, 6]);
    let b = bf16([7, 8, 9, 10, 11, 12]);
    let mut c = [0.0; 5];
    __gemm_bf16(shape, &a, &b, &mut c);
    assert_eq!(c, [58.0, 64.0, 0.0, 139.0, 154.0]);
    let mut narrow = [0; 5];
    __gemm_bf16_bf16(shape, &a, &b, &mut narrow);
    assert_eq!(narrow, [0x4268, 0x4280, 0, 0x430b, 0x431a]);
    __gemm_scaled_bf16(0.5, shape, &a, &b, &mut c);
    assert_eq!(c, [29.0, 32.0, 0.0, 69.5, 77.0]);
    let one = Shape {
        rows: 1,
        columns: 1,
        depth: 2,
        strides: [2, 1, 1],
    };
    let mut wide = [0.0];
    __gemm_f8e4m3(one, &[0x38, 0x40], &[0x40, 0xb8], &mut wide);
    assert_eq!(wide, [0.0]);
    __gemm_f8e5m2(one, &[0x3c, 0x40], &[0x40, 0x40], &mut wide);
    assert_eq!(wide, [6.0]);
    let mut integer = [0];
    __gemm_i8(one, &[1, -2], &[3, 4], &mut integer);
    assert_eq!(integer, [-5]);
    let grouped = Shape {
        rows: 2,
        columns: 1,
        depth: 2,
        strides: [2, 1, 1],
    };
    let mut routed = [0.0; 2];
    __gemm_grouped_bf16(
        grouped,
        &[1, 0],
        &bf16([1, 2, 3, 4]),
        &bf16([1, 1, 2, 3]),
        &mut routed,
    );
    assert_eq!(routed, [8.0, 7.0]);
}

#[test]
fn test_tensor_names() {
    assert_eq!(NAMESPACE, "tensor");
    assert_eq!("gemm_bf16".parse(), Ok(Name::GemmBf16));
    assert_eq!("gemm_grouped_bf16".parse(), Ok(Name::GemmGroupedBf16));
    assert_eq!("gemm_i8".parse(), Ok(Name::GemmI8));
    assert_eq!("gemm_f32".parse::<Name>(), Err(()));
}
