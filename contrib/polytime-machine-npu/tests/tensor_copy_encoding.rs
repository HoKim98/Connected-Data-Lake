use polytime_machine_npu::arch::furiosa::rngd::{copy, task, tuc};

#[test]
fn copy_config_routes_fetch_to_commit() {
    let config = copy::configuration_32(0, 0x1000).unwrap();
    let mut map = [0; 0x528];
    map[..352].copy_from_slice(&config);
    assert_eq!(tuc::main_subunit_bitmap(&map).unwrap(), 0x23);
    assert_eq!(config[0x80], 8);
    assert_eq!(&config[0x108..0x10e], &[0, 0x10, 0, 0, 32, 32]);
    assert_eq!(&config[0x140..], &[0xff; 32]);
}

#[test]
fn copy_rejects_invalid_memory_windows() {
    for address in [1, 31, 0x3fffff, 0x400000, u32::MAX] {
        assert!(copy::configuration_32(address, 0).is_err());
        assert!(copy::configuration_32(0, address).is_err());
    }
    assert!(copy::configuration_32(0x3fffe0, 0).is_ok());
    assert!(task::tensor_copy_32(1, 0xc010400000).is_err());
    assert!(task::tensor_copy_32(0xc010300000, 1).is_err());
}

#[test]
fn copy_task_relocates_dram_descriptors_without_changing_control_code() {
    let a = task::tensor_copy_32(0xc010300000, 0xc010400000).unwrap();
    let b = task::tensor_copy_32(0xc010500000, 0xc010600000).unwrap();
    assert_eq!(&a[..512], &b[..512]);
    assert_eq!(&a[1024..1376], &b[1024..1376]);
    for (offset, source, destination) in [
        (512, 0xc010500000_u64, 0x10000000_u64),
        (768, 0x10001000, 0xc010600000),
        (1536, 0xc010600000, 0x10001000),
    ] {
        assert_eq!(&b[offset + 16..offset + 24], &source.to_le_bytes());
        assert_eq!(&b[offset + 24..offset + 32], &destination.to_le_bytes());
    }
}

#[test]
fn relu_uses_commit_conversion_and_keeps_verified_submission() {
    use polytime_machine_npu::arch::furiosa::rngd::activation;
    let copy = task::tensor_copy_32(0xc010300000, 0xc010400000).unwrap();
    let relu = task::relu_bf16_8(0xc010300000, 0xc010400000).unwrap();
    assert_eq!(&copy[..1024], &relu[..1024]);
    assert_eq!(&copy[1376..], &relu[1376..]);
    let config = activation::relu_bf16_8_configuration(0, 0x1000).unwrap();
    assert_eq!(&relu[1024..1376], &config);
    assert_eq!(config[0x100], 2);
    assert_eq!(&config[0x10c..0x10e], &[32, 16]);
    assert_eq!(&config[0x120..0x124], &16_i32.to_le_bytes());
    assert!(activation::relu_bf16_8_configuration(1, 0x1000).is_err());
}

#[test]
fn integer_vector_enables_arithmetic_and_relocates_output_initialization() {
    use polytime_machine_npu::arch::furiosa::rngd::arithmetic::{
        self, IntegerScalar,
    };
    for op in [
        IntegerScalar::Add(2),
        IntegerScalar::Multiply(2),
        IntegerScalar::Affine {
            multiplier: 2,
            bias: 2,
        },
    ] {
        let config = arithmetic::configuration_8(0, 0x1000, op).unwrap();
        assert_eq!(tuc::main_subunit_bitmap(&config).unwrap(), 0x2b);
        let bytes =
            task::integer_scalar_8(0xc010300000, 0xc010400000, op).unwrap();
        assert_eq!(&bytes[1024..2344], &config);
        assert_eq!(&bytes[2576..2584], &0xc010400000_u64.to_le_bytes());
        assert_eq!(&bytes[2584..2592], &0x10001000_u64.to_le_bytes());
        assert!(arithmetic::configuration_8(0, 0x400000, op).is_err());
    }
}
