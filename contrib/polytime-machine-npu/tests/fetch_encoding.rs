use polytime_machine_npu::arch::furiosa::rngd::fetch::{
    Mode, ModeIndirectTable,
};

const FIELDS: ModeIndirectTable = ModeIndirectTable {
    mode: Mode::TensorLoopWithZeropoints,
    num_zero_points: 2,
    zero_points: [0x12, 0x34],
    entry_size: 5,
    tables: 10,
    table_base: 0x234567,
    access_dimension: 6,
    table_base_mode: true,
    pointer_size: 2,
    zero_point_tail_mode: true,
};

#[test]
fn direct_network_replaces_broadcast_metadata_without_touching_addressing() {
    use polytime_machine_npu::arch::furiosa::rngd::fetch::{
        Channels, write_direct_network,
    };
    let mut map = [0xa5; 0x528];
    write_direct_network(&mut map, Channels::Two, 64).unwrap();
    // Recovered Direct metadata and original aggregate store output.
    assert_eq!(&map[0x58..0x60], &[0x10, 6, 0, 0, 1, 0, 0, 0]);
    assert_eq!(&map[0x60..0x80], &[0; 32]);
    assert_eq!(map[0x80], 0);
    assert_eq!(map[0x84], 1);
    assert_eq!(&map[..0x58], &[0xa5; 0x58]);
    assert_eq!(&map[0x81..0x84], &[0xa5; 3]);
    assert!(map[0x85..].iter().all(|&v| v == 0xa5));
    let before = map;
    for count in [0, 3, 63, 65, u32::MAX] {
        assert!(write_direct_network(&mut map, Channels::One, count).is_err());
        assert_eq!(map, before);
    }
}

#[test]
fn fetch_mode_fields_match_recovered_bit_positions() {
    assert_eq!(
        FIELDS.encode().unwrap(),
        [0x23, 0x12, 0x34, 0xa5, 0x67, 0x45, 0x23, 0xae]
    );
    for (mode, tag) in [
        (Mode::TensorLoop, 0),
        (Mode::IndirectLoop, 1),
        (Mode::TableLookUp, 2),
        (Mode::TensorLoopWithZeropoints, 3),
    ] {
        let bytes = ModeIndirectTable { mode, ..FIELDS }.encode().unwrap();
        assert_eq!(bytes[0], 0x20 | tag);
        assert_eq!(&bytes[1..], &FIELDS.encode().unwrap()[1..]);
    }
}

#[test]
fn fetch_mode_rejects_field_overflow() {
    for fields in [
        ModeIndirectTable {
            num_zero_points: 4,
            ..FIELDS
        },
        ModeIndirectTable {
            entry_size: 8,
            ..FIELDS
        },
        ModeIndirectTable {
            tables: 16,
            ..FIELDS
        },
        ModeIndirectTable {
            table_base: 0x400000,
            ..FIELDS
        },
        ModeIndirectTable {
            access_dimension: 8,
            ..FIELDS
        },
        ModeIndirectTable {
            pointer_size: 4,
            ..FIELDS
        },
    ] {
        assert!(fields.encode().is_err());
    }
}
#[test]
fn routing_keeps_fetch_and_main_channel_fields_consistent() {
    use polytime_machine_npu::arch::furiosa::rngd::fetch::{
        Channels, write_main_routing,
    };
    for (channels, expected) in
        [(Channels::One, [9, 0, 0]), (Channels::Two, [25, 0, 1])]
    {
        let mut map = [0xa5; 0x528];
        write_main_routing(&mut map, 9, channels).unwrap();
        // Original getter/store fragments produce these three field bytes.
        for (offset, value) in [0x58, 0x80, 0x84].into_iter().zip(expected) {
            assert_eq!(map[offset], value);
            map[offset] = 0xa5;
        }
        assert_eq!(map, [0xa5; 0x528]);
        assert!(write_main_routing(&mut map, 16, channels).is_err());
        assert_eq!(map, [0xa5; 0x528]);
    }
}
