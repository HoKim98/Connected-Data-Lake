use polytime_machine_npu::arch::furiosa::rngd::task;

#[test]
fn emits_hardware_verified_coroutine_exit() {
    assert_eq!(
        task::exit(0),
        [
            0, 0, 0x80, 0xd2, 9, 0x18, 0x82, 0x52, 0x29, 0, 0xa0, 0x72, 0x20,
            1, 0x1f, 0xd6,
        ]
    );
    // Full eight-bit status is carried in the MOVZ immediate, not the opcode.
    let code = task::exit(255);
    assert_eq!(&code[..4], &[0xe0, 0x1f, 0x80, 0xd2]);
    assert_eq!(&code[4..], &task::exit(0)[4..]);
}

#[test]
fn dma_task_relocates_descriptor_and_preserves_device_addresses() {
    let source = 0xc0_1030_0000u64;
    let destination = 0xc0_1040_0000u64;
    let bytes = task::dma_copy_32(source, destination).unwrap();
    // ADR at byte 24 addresses the appended 256-byte-aligned descriptor.
    assert_eq!(&bytes[24..28], &0x1000_0741u32.to_le_bytes());
    assert!(bytes[192..256].iter().all(|&byte| byte == 0));
    assert_eq!(&bytes[272..280], &source.to_le_bytes());
    assert_eq!(&bytes[280..288], &destination.to_le_bytes());
    for base in [288, 336] {
        for axis in 0..8 {
            assert_eq!(&bytes[base + axis * 2..base + axis * 2 + 2], &[1, 0]);
        }
    }
}

#[test]
fn dma_roundtrip_has_separate_descriptors_with_shared_intermediate() {
    let bytes =
        task::dma_copy_32_via(0xc010300000, 0x10000000, 0xc010400000).unwrap();
    for (offset, expected) in [
        (528, 0xc010300000_u64),
        (536, 0x10000000),
        (784, 0x10000000),
        (792, 0xc010400000),
    ] {
        assert_eq!(&bytes[offset..offset + 8], &expected.to_le_bytes());
    }
    assert!(bytes[0xec..512].iter().all(|&byte| byte == 0));
    // Independent GNU AArch64 assembly and Unicorn verify that these ADRs
    // address separate aligned descriptors, even when the queue wraps.
    assert_eq!(&bytes[0x14..0x18], &0x10000f61_u32.to_le_bytes());
    assert_eq!(&bytes[0x2c..0x30], &0x100016a1_u32.to_le_bytes());
}

#[test]
fn dma_diagnostics_keep_word_stride_even_for_single_iteration() {
    // Native RNGD DRAM->SRAM times out with source stride 0 at limit 1.
    let direct = task::dma_copy_32(0xc010300000, 0x10000000).unwrap();
    let via =
        task::dma_copy_32_via(0xc010300000, 0x10000000, 0xc010400000).unwrap();
    for descriptor in [&direct[256..512], &via[512..768], &via[768..1024]] {
        for offset in [48, 96] {
            assert_eq!(&descriptor[offset..offset + 4], &32_i32.to_le_bytes());
            assert!(
                descriptor[offset + 4..offset + 32].iter().all(|&b| b == 0)
            );
        }
    }
}
