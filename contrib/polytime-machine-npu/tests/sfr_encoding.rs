use polytime_machine_npu::arch::furiosa::rngd::sfr::LoadFromMemory;

#[test]
fn configuration_words_match_recovered_consumer() {
    assert_eq!(
        LoadFromMemory::configuration(0x160, 0x1000)
            .unwrap()
            .encode()
            .unwrap(),
        [0, 0, 0, 0x2c, 0, 0x10, 0xff, 0]
    );
    assert_eq!(
        LoadFromMemory::configuration(0x528, 0x1800)
            .unwrap()
            .encode()
            .unwrap(),
        [0, 0, 0, 0xa5, 0, 0x18, 0xff, 0]
    );
    assert_eq!(
        LoadFromMemory::configuration(0x7f8, 0xff00ffff)
            .unwrap()
            .encode()
            .unwrap(),
        [0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff]
    );
}

#[test]
fn invalid_sizes_and_addresses_are_rejected() {
    for n in [1, 7, 0x529, 0x800, usize::MAX] {
        assert!(LoadFromMemory::configuration(n, 0).is_err());
    }
    assert!(LoadFromMemory::configuration(8, 0xff010000).is_err());
    assert!(
        LoadFromMemory {
            address: 0x1000000,
            size: 1,
            sfr_address: 0
        }
        .encode()
        .is_err()
    );
}

#[test]
fn raw_source_field_preserves_size_and_destination() {
    assert_eq!(
        LoadFromMemory {
            address: 0xabcdef,
            size: 0x81,
            sfr_address: 0x76543210
        }
        .encode()
        .unwrap(),
        [0xef, 0xcd, 0xab, 0x81, 0x10, 0x32, 0x54, 0x76]
    );
}
