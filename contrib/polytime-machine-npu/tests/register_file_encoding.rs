use polytime_machine_npu::arch::furiosa::rngd::register_file::WriteRows;

#[test]
fn recovered_write_rows_match_c_layout() {
    let rows = WriteRows {
        row_base: 0xabc,
        row_count: 0xdef,
        mac_rows: 5,
        flits_per_period: 0x123,
        valid_flits_per_period: 0x456,
    };
    assert_eq!(
        rows.encode().unwrap(),
        [0xbc, 0x0a, 0xef, 0x5d, 0x23, 1, 0x56, 4]
    );
    let max = WriteRows {
        row_base: 4095,
        row_count: 4095,
        mac_rows: 15,
        flits_per_period: 4095,
        valid_flits_per_period: 4095,
    };
    assert_eq!(max.encode().unwrap(), [255, 15, 255, 255, 255, 15, 255, 15]);
    for invalid in [
        WriteRows {
            row_base: 4096,
            ..rows
        },
        WriteRows {
            row_count: 4096,
            ..rows
        },
        WriteRows {
            mac_rows: 16,
            ..rows
        },
        WriteRows {
            flits_per_period: 4096,
            ..rows
        },
        WriteRows {
            valid_flits_per_period: 4096,
            ..rows
        },
    ] {
        assert!(invalid.encode().is_err());
    }
}
