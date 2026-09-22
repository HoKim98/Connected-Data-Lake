use polytime_machine_npu::arch::furiosa::rngd::addressing::{
    COMMIT_BYTES, FETCH_BYTES, TensorAddressing,
};

const ADDRESSING: TensorAddressing = TensorAddressing {
    base: 0x12345678,
    size: 8,
    limits: [1, 2, 0x1234, 0xffff, 16, 32, 64, 128],
    strides: [i32::MIN, -32, -1, 0, 1, 8, 0x12345678, i32::MAX],
};
const DIMENSIONS: [u8; 48] = [
    1, 0, 2, 0, 0x34, 0x12, 0xff, 0xff, 16, 0, 32, 0, 64, 0, 128, 0, 0, 0, 0,
    0x80, 0xe0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 1, 0, 0,
    0, 8, 0, 0, 0, 0x78, 0x56, 0x34, 0x12, 0xff, 0xff, 0xff, 0x7f,
];

#[test]
fn fetch_dimensions_preserve_control_fields() {
    let mut block = [0xa5; FETCH_BYTES];
    ADDRESSING.write_fetch(&mut block);
    assert_eq!(&block[0x18..0x1d], &[0x78, 0x56, 0x34, 0x12, 8]);
    assert_eq!(&block[0x20..0x50], &DIMENSIONS);
    assert!(
        block[..0x18]
            .iter()
            .chain(&block[0x1d..0x20])
            .chain(&block[0x50..])
            .all(|&b| b == 0xa5)
    );
}

#[test]
fn commit_dimensions_keep_input_and_output_widths_distinct() {
    let mut block = [0x5a; COMMIT_BYTES];
    ADDRESSING.write_commit(4, &mut block);
    assert_eq!(&block[8..14], &[0x78, 0x56, 0x34, 0x12, 4, 8]);
    assert_eq!(&block[0x10..0x40], &DIMENSIONS);
    assert!(
        block[..8]
            .iter()
            .chain(&block[14..16])
            .chain(&block[0x40..])
            .all(|&b| b == 0x5a)
    );
}

#[test]
fn transfer_counts_match_isolated_getter_results() {
    use polytime_machine_npu::arch::furiosa::rngd::addressing::FetchTransfer;
    // Selected elements, packet elements, bits, channels, expected flits/words.
    for (volume, packet, bits, channels, flits, words) in [
        (1024, 64, 8, 1, 32, 8),
        (1024, 64, 8, 2, 16, 8),
        (1024, 16, 32, 1, 128, 8),
        (128, 15, 4, 2, 1, 1),
        (0, 8, 16, 1, 0, 2),
        (32, 524280, 8, 1, 1, 65535),
    ] {
        let counts = FetchTransfer::from_element_counts(
            volume, packet, bits, channels, 32, 8,
        )
        .unwrap();
        assert_eq!(counts.flit_count, flits);
        assert_eq!(counts.words_per_packet, words);
        let mut block = [0xa5; FETCH_BYTES];
        counts.write_fetch(&mut block);
        assert_eq!(
            u32::from_le_bytes(block[0x50..0x54].try_into().unwrap()),
            flits
        );
        assert_eq!(
            u16::from_le_bytes(block[0x54..0x56].try_into().unwrap()),
            words
        );
        assert!(
            block[..0x50]
                .iter()
                .chain(&block[0x56..])
                .all(|&b| b == 0xa5)
        );
    }
}

#[test]
fn transfer_geometry_rejects_partial_flits_and_overflow() {
    use polytime_machine_npu::arch::furiosa::rngd::addressing::FetchTransfer;
    for args in [
        (1, 32, 8, 1, 32, 8),         // Partial flit.
        (32, 7, 8, 1, 32, 8),         // Partial access word.
        (32, 0, 8, 1, 32, 8),         // Empty packet.
        (32, 524288, 8, 1, 32, 8),    // Too many packet words.
        (1 << 40, 32, 8, 1, 32, 8),   // Count exceeds the SFR u32.
        (32, u64::MAX, 64, 1, 32, 8), // Byte-count overflow.
        (32, 32, 8, 0, 32, 8),
        (32, 32, 8, 3, 32, 8),
        (32, 32, 8, 1, 0, 8),
        (32, 32, 8, 1, 32, 0),
        (32, 32, 3, 1, 32, 8),
        (32, 32, 64, 1, 1, 8),
    ] {
        assert!(
            FetchTransfer::from_element_counts(
                args.0, args.1, args.2, args.3, args.4, args.5
            )
            .is_err()
        );
    }
}

#[test]
fn last_dimension_matches_recovered_layout_and_empty_branch() {
    use polytime_machine_npu::arch::furiosa::rngd::addressing::LastDimension;
    let initial = LastDimension::without_special_dimension();
    assert_eq!(initial.encode().unwrap(), [0, 0, 0, 0, 0x80, 0, 0, 0]);
    let fields = LastDimension {
        pad_value: 0x12345678,
        dimension: 5,
        pad_order: true,
        rightmost_valid_count_dimension: 10,
        left_pad_size: 0x65,
        type_conversion: 11,
        left_pad_mode: true,
        zero_point_dimensions: 0xd3,
    };
    assert_eq!(
        fields.encode().unwrap(),
        [0x78, 0x56, 0x34, 0x12, 0xad, 0x65, 0x4b, 0xd3]
    );
    for invalid in [
        LastDimension {
            dimension: 8,
            ..initial
        },
        LastDimension {
            rightmost_valid_count_dimension: 16,
            ..initial
        },
        LastDimension {
            left_pad_size: 128,
            ..initial
        },
        LastDimension {
            type_conversion: 15,
            ..initial
        },
    ] {
        assert!(invalid.encode().is_err());
    }
}

#[test]
fn named_bfloat_fetch_conversion_preserves_dimension_controls() {
    use polytime_machine_npu::arch::furiosa::rngd::{
        addressing::LastDimension, fetch::Conversion,
    };
    let control = LastDimension::without_special_dimension()
        .with_conversion(Conversion::Bfloat16ToFloat32);
    // Original enum formatter identifies code 8; extraction locates bits
    // 48..51.
    assert_eq!(
        u64::from_le_bytes(control.encode().unwrap()),
        0x0008_0080_0000_0000
    );
    assert_eq!(
        control.with_conversion(Conversion::None).encode().unwrap(),
        LastDimension::without_special_dimension().encode().unwrap()
    );
}
