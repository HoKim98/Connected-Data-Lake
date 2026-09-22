use polytime_machine_npu::arch::furiosa::rngd::tuc::{self, TensorDma};

#[test]
fn main_execution_mask_requires_each_iteration_limit() {
    let mut map = [0; 0x528];
    assert_eq!(tuc::main_subunit_bitmap(&map).unwrap(), 0);
    for offset in [0x20, 0xa0, 0x110] {
        for axis in 0..8 {
            map[offset + axis * 2 + 1] = 1; // u16=256, low byte zero
        }
    }
    map[0x160] = 0xa5; // high nibble is outside the vector mode
    map[0xfa] = 128;
    assert_eq!(tuc::main_subunit_bitmap(&map).unwrap(), 63);
    for (offset, mask) in [(0x20, 3), (0xa0, 4), (0x110, 32)] {
        for axis in 0..8 {
            map[offset + axis * 2 + 1] = 0;
            assert_eq!(tuc::main_subunit_bitmap(&map).unwrap(), 63 & !mask);
            map[offset + axis * 2 + 1] = 1;
        }
    }
    for mode in 6..16 {
        map[0x160] = mode;
        assert!(tuc::main_subunit_bitmap(&map).is_err());
    }
}

#[test]
fn controller_words_match_c_bitfield_oracle() {
    // C oracle and full reproduction are in REVERSE_ENGINEERING.md.
    assert_eq!(tuc::dma_write([1, 2, 3, 4]).unwrap(), [0x88, 0x41, 8, 0x2c]);
    assert_eq!(tuc::wait_dma_zero(), [0, 0, 1, 0x22]);
    assert_eq!(tuc::interrupt(), [0, 0, 0, 0x24]);
    assert_eq!(
        tuc::dma_operand(0x1234567800, 31, true, 0xabcd).unwrap(),
        [0, 0x78, 0x56, 0x34, 0x12, 0x9f, 0xcd, 0xab]
    );
    assert!(tuc::dma_write([64, 0, 0, 0]).is_err());
    assert!(tuc::dma_operand(1 << 40, 0, false, 0).is_err());
    assert!(tuc::dma_operand(1, 0, false, 0).is_err());
    assert!(tuc::dma_operand(256, 32, false, 0).is_err());
}

#[test]
fn tensor_dma_layout_and_signed_strides() {
    let mut desc = TensorDma {
        source: 0xc000000000,
        destination: 0x10000000,
        source_limits: [1; 8],
        source_strides: [0; 8],
        destination_limits: [1; 8],
        destination_strides: [0; 8],
    };
    desc.source_limits[0] = 4;
    desc.destination_limits[0] = 4;
    desc.source_strides[0] = -32;
    desc.destination_strides[0] = 32;
    let bytes = desc.encode().unwrap();
    assert_eq!(&bytes[..16], &[0; 16]);
    assert_eq!(&bytes[16..24], &0xc000000000_u64.to_le_bytes());
    assert_eq!(&bytes[24..32], &0x10000000_u64.to_le_bytes());
    assert_eq!(&bytes[32..36], &[4, 0, 1, 0]);
    assert_eq!(&bytes[48..52], &[224, 255, 255, 255]);
    assert_eq!(&bytes[80..84], &[4, 0, 1, 0]);
    assert_eq!(&bytes[96..100], &[32, 0, 0, 0]);
    assert_eq!(&bytes[128..], &[0; 128]);
    desc.source_limits[7] = 0;
    assert!(desc.encode().is_err());
}

#[test]
fn sfr_load_uses_operand_zero() {
    assert_eq!(tuc::load_sfr_from_memory(0).unwrap(), [0, 0, 0, 8]);
    assert_eq!(tuc::load_sfr_from_memory(63).unwrap(), [0, 0, 0xf8, 9]);
    assert!(tuc::load_sfr_from_memory(64).is_err());
}

#[test]
fn execute_word_matches_recovered_serializer() {
    // Independent x86 serializer fragments produce these mixed-field cases.
    assert_eq!(tuc::execute_tensor_unit(false, 0, 0), [0, 0, 0, 0x20]);
    assert_eq!(
        tuc::execute_tensor_unit(true, 0x3c, 0xa55a),
        [0x5a, 0xa5, 0x3c, 0x21]
    );
    assert_eq!(
        tuc::execute_tensor_unit(true, 255, 65535),
        [0xff, 0xff, 0xff, 0x21]
    );
    for bit in 0..16 {
        let word =
            u32::from_le_bytes(tuc::execute_tensor_unit(false, 0, 1 << bit));
        assert_eq!(word ^ 0x2000_0000, 1 << bit);
    }
}

#[test]
fn waits_distinguish_execution_context_and_dma_tag() {
    assert_eq!(tuc::wait_tensor_unit(false), [0, 0, 0, 0x22]);
    assert_eq!(tuc::wait_tensor_unit(true), [0, 0, 0, 0x23]);
    assert_eq!(tuc::wait_dma(0).unwrap(), tuc::wait_dma_zero());
    assert_eq!(tuc::wait_dma(31).unwrap(), [31, 0, 1, 0x22]);
    assert!(tuc::wait_dma(32).is_err());
    assert!(tuc::wait_dma(255).is_err());
}

#[test]
fn stall_uses_a_register_without_claiming_tensor_completion() {
    use polytime_machine_npu::arch::furiosa::rngd::tuc::stall;
    assert_eq!(stall(9).unwrap(), 0x0e480000_u32.to_le_bytes());
    assert_eq!(stall(63).unwrap(), 0x0ff80000_u32.to_le_bytes());
    assert!(stall(64).is_err());
}
