use polytime_machine_npu::arch::furiosa::rngd::{
    addressing::TensorAddressing,
    commit::{Configuration, Conversion},
    tuc,
};

#[test]
fn complete_commit_block_has_enabled_slices_and_preserves_signed_strides() {
    let mut config = Configuration {
        addressing: TensorAddressing {
            base: 0x12345678,
            size: 8,
            limits: [1; 8],
            strides: [0; 8],
        },
        in_size: 32,
        conversion: Conversion::F32ToBf16Relu,
    };
    config.addressing.strides[0] = -32;
    let block = config.encode();
    assert_eq!(&block[..8], &[2, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&block[8..16], &[0x78, 0x56, 0x34, 0x12, 32, 8, 0, 0]);
    assert_eq!(&block[0x20..0x24], &(-32_i32).to_le_bytes());
    assert_eq!(&block[0x40..], &[255; 32]);
    let mut map = [0; 0x528];
    map[0x100..0x160].copy_from_slice(&block);
    assert_eq!(tuc::main_subunit_bitmap(&map).unwrap(), 32);
    config.addressing.limits[7] = 0;
    map[0x100..0x160].copy_from_slice(&config.encode());
    assert_eq!(tuc::main_subunit_bitmap(&map).unwrap(), 0);
}
