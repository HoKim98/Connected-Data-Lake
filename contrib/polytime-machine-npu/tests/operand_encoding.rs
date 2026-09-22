//! Compare direct encoders with fields extracted by original Debug formatters.
use polytime_machine_npu::arch::furiosa::rngd::operand::*;
use serde_json::Value;

fn encoded(
    name: &str,
    values: &std::collections::BTreeMap<String, u64>,
) -> [u8; 8] {
    let field = |key: &str| *values.get(key).unwrap_or(&0);
    match name {
        "RegisterFileWriteMode" => RegisterFileWriteMode {
            branch_write_mode: field("branch_write_mode"),
            branch_write_base: field("branch_write_base"),
            branch_write_limit: field("branch_write_limit"),
            write_cmp_op: field("write_cmp_op"),
            write_execution_id: field("write_execution_id"),
            write_execution_id_mask: field("write_execution_id_mask"),
        }
        .encode()
        .unwrap(),
        "FxpFpConvert" => FxpFpConvert {
            enable: field("enable"),
            integer_width: field("integer_width"),
        }
        .encode()
        .unwrap(),
        "ReduceLayerMode" => ReduceLayerMode {
            data_path: field("data_path"),
            num_rows: field("num_rows"),
            depth: field("depth"),
            accumulation_mode: field("accumulation_mode"),
            acc_indexer_proceed: field("acc_indexer_proceed"),
            fxp_shift_rounding_mode: field("fxp_shift_rounding_mode"),
            row0_op_mode: field("row0_op_mode"),
            row1_op_mode: field("row1_op_mode"),
            accumulation_limit: field("accumulation_limit"),
            acc_indexer_base: field("acc_indexer_base"),
        }
        .encode()
        .unwrap(),
        "ParallelMemSetArg1" => ParallelMemSetArg1 {
            immediate_value: field("immediate_value"),
            dim1_size_log: field("dim1_size_log"),
        }
        .encode()
        .unwrap(),
        "ParallelCopyArg1" => ParallelCopyArg1 {
            destination_address: field("destination_address"),
            slice_size_log: field("slice_size_log"),
            dim1_size_log: field("dim1_size_log"),
            words_per_packet: field("words_per_packet"),
        }
        .encode()
        .unwrap(),
        "LoadTableArg0" => LoadTableArg0 {
            fetch_base: field("fetch_base"),
            fetch_limit: field("fetch_limit"),
            table_lookup_width: field("table_lookup_width"),
            table_banks: field("table_banks"),
        }
        .encode()
        .unwrap(),
        "LoadTableArg1" => LoadTableArg1 {
            commit_base: field("commit_base"),
            topology: field("topology"),
            slice_dim: field("slice_dim"),
            dim0_size: field("dim0_size"),
            dim1_size: field("dim1_size"),
            words_per_packet: field("words_per_packet"),
        }
        .encode()
        .unwrap(),
        "ParallelMemSetArg2" => ParallelMemSetArg2 {
            limit1: field("limit1"),
            stride1: field("stride1"),
        }
        .encode()
        .unwrap(),
        "ParallelCopyArg0" => ParallelCopyArg0 {
            source_address_begin: field("source_address_begin"),
            source_address_end: field("source_address_end"),
        }
        .encode()
        .unwrap(),
        "LoadRegisterFileArg0" => LoadRegisterFileArg0 {
            fetch_base: field("fetch_base"),
            fetch_size: field("fetch_size"),
            rx_flit_count: field("rx_flit_count"),
            type_conversion: field("type_conversion"),
            register_file_write_mode: field("register_file_write_mode"),
            fetch_sequencer_mode: field("fetch_sequencer_mode"),
            write_mac_row_interleaving: field("write_mac_row_interleaving"),
            zeropoint: field("zeropoint"),
        }
        .encode()
        .unwrap(),
        "LoadRegisterFileArg3" => LoadRegisterFileArg3 {
            limit1: field("limit1"),
            limit2: field("limit2"),
            limit3: field("limit3"),
            limit4: field("limit4"),
            stride1: field("stride1"),
            stride2: field("stride2"),
            stride3: field("stride3"),
            stride4: field("stride4"),
        }
        .encode()
        .unwrap(),
        "LoadVectorRegisterFileArg0" => LoadVectorRegisterFileArg0 {
            fetch_base: field("fetch_base"),
            fetch_size: field("fetch_size"),
            rx_flit_count: field("rx_flit_count"),
            type_conversion: field("type_conversion"),
            fetch_sequencer_mode: field("fetch_sequencer_mode"),
        }
        .encode()
        .unwrap(),
        "LoadVectorRegisterFileArg1" => LoadVectorRegisterFileArg1 {
            topology: field("topology"),
            slice_dim: field("slice_dim"),
            dim0_size: field("dim0_size"),
            dim1_size: field("dim1_size"),
            words_per_packet: field("words_per_packet"),
            register_file_write_skip_flit_count: field(
                "register_file_write_skip_flit_count",
            ),
        }
        .encode()
        .unwrap(),
        "LoadRegisterFileArg1" => LoadRegisterFileArg1 {
            topology: field("topology"),
            slice_dim: field("slice_dim"),
            dim0_size: field("dim0_size"),
            dim1_size: field("dim1_size"),
            flits_per_packet: field("flits_per_packet"),
            dim0_chunk_size: field("dim0_chunk_size"),
            register_file_write_skip_flit_count: field(
                "register_file_write_skip_flit_count",
            ),
            interleaving_flit_count_high: field("interleaving_flit_count_high"),
        }
        .encode()
        .unwrap(),
        "LoadRegisterFileArg2" => LoadRegisterFileArg2 {
            register_file_write_row_base: field("register_file_write_row_base"),
            register_file_write_row_count: field(
                "register_file_write_row_count",
            ),
            register_file_write_mac_rows: field("register_file_write_mac_rows"),
            register_file_write_flits_per_period: field(
                "register_file_write_flits_per_period",
            ),
            register_file_write_valid_flits_per_period: field(
                "register_file_write_valid_flits_per_period",
            ),
            interleaving_flit_count_low: field("interleaving_flit_count_low"),
        }
        .encode()
        .unwrap(),
        "LoadVectorRegisterFileArg2" => LoadVectorRegisterFileArg2 {
            register_file_write_row_base: field("register_file_write_row_base"),
            register_file_write_row_count: field(
                "register_file_write_row_count",
            ),
            register_file_write_row_stride: field(
                "register_file_write_row_stride",
            ),
        }
        .encode()
        .unwrap(),
        "LoadVectorRegisterFileArg3" => LoadVectorRegisterFileArg3 {
            limit1: field("limit1"),
            limit2: field("limit2"),
            limit3: field("limit3"),
            limit4: field("limit4"),
            stride1: field("stride1"),
            stride2: field("stride2"),
            stride3: field("stride3"),
            stride4: field("stride4"),
        }
        .encode()
        .unwrap(),
        "LoadSfrArg0" => LoadSfrArg0 {
            fetch_base: field("fetch_base"),
            fetch_limit: field("fetch_limit"),
            sfr_address: field("sfr_address"),
        }
        .encode()
        .unwrap(),
        "LoadSfrArg1" => LoadSfrArg1 {
            topology: field("topology"),
            slice_log_size: field("slice_log_size"),
            dim0_log_size: field("dim0_log_size"),
            dim1_log_size: field("dim1_log_size"),
            data_offset: field("data_offset"),
            size: field("size"),
            words_per_packet: field("words_per_packet"),
        }
        .encode()
        .unwrap(),
        "ParallelMemSetArg0" => ParallelMemSetArg0 {
            source_address_begin: field("source_address_begin"),
            source_address_end: field("source_address_end"),
        }
        .encode()
        .unwrap(),
        "LoadSfrFromMemoryArg" => LoadSfrFromMemoryArg {
            address: field("address"),
            size: field("size"),
            sfr_address: field("sfr_address"),
        }
        .encode()
        .unwrap(),
        "CastCompactionMode" => CastCompactionMode {
            mode: field("mode"),
            count: field("count"),
        }
        .encode()
        .unwrap(),
        "VectorUnitOpMode" => VectorUnitOpMode {
            op_mode: field("op_mode"),
            arg_mode: field("arg_mode"),
            reg0_cmp_op: field("reg0_cmp_op"),
            reg1_cmp_op: field("reg1_cmp_op"),
            reg2_cmp_op: field("reg2_cmp_op"),
            rhs_or_rf_cmp_op: field("rhs_or_rf_cmp_op"),
            acc_cmp_op: field("acc_cmp_op"),
            reg0_execution_id: field("reg0_execution_id"),
            reg0_execution_id_mask: field("reg0_execution_id_mask"),
            reg1_execution_id: field("reg1_execution_id"),
            reg1_execution_id_mask: field("reg1_execution_id_mask"),
            reg2_execution_id: field("reg2_execution_id"),
            reg2_execution_id_mask: field("reg2_execution_id_mask"),
            rhs_or_rf_execution_id: field("rhs_or_rf_execution_id"),
            rhs_or_rf_execution_id_mask: field("rhs_or_rf_execution_id_mask"),
            acc_execution_id: field("acc_execution_id"),
            acc_execution_id_mask: field("acc_execution_id_mask"),
        }
        .encode()
        .unwrap(),
        "MainFetchLastDimInfo" => MainFetchLastDimInfo {
            last_dim_pad_value: field("last_dim_pad_value"),
            last_dim: field("last_dim"),
            pad_order: field("pad_order"),
            last_dim_rightmost_valid_count_dim: field(
                "last_dim_rightmost_valid_count_dim",
            ),
            last_dim_left_pad_size: field("last_dim_left_pad_size"),
            type_conversion: field("type_conversion"),
            last_dim_left_pad_mode: field("last_dim_left_pad_mode"),
            zero_point_dims: field("zero_point_dims"),
        }
        .encode()
        .unwrap(),
        "MainFetchModeIndirectTableInfo" => MainFetchModeIndirectTableInfo {
            fetch_mode: field("fetch_mode"),
            num_zero_points: field("num_zero_points"),
            zero_point0: field("zero_point0"),
            zero_point1: field("zero_point1"),
            indirect_pointers_table_entry_size: field(
                "indirect_pointers_table_entry_size",
            ),
            tables: field("tables"),
            indirect_pointer_table_base: field("indirect_pointer_table_base"),
            indirect_access_dim: field("indirect_access_dim"),
            table_base_mode: field("table_base_mode"),
            indirect_table_pointer_size: field("indirect_table_pointer_size"),
            zero_point_tail_mode: field("zero_point_tail_mode"),
        }
        .encode()
        .unwrap(),
        "DotProductEngineAccInfo" => DotProductEngineAccInfo {
            acc_limit: field("acc_limit"),
            acc_cols: field("acc_cols"),
            acc_reset: field("acc_reset"),
            acc_major: field("acc_major"),
        }
        .encode()
        .unwrap(),
        "RegisterFileInterleaving" => RegisterFileInterleaving {
            write_interleaving_flit_count: field(
                "write_interleaving_flit_count",
            ),
        }
        .encode()
        .unwrap(),
        "RegisterFileFetch" => RegisterFileFetch {
            write_mode: field("write_mode"),
            write_mac_rows: field("write_mac_rows"),
            write_skip_flit_count: field("write_skip_flit_count"),
            write_row_base: field("write_row_base"),
            write_mac_row_interleaving: field("write_mac_row_interleaving"),
            write_row_count: field("write_row_count"),
            write_flits_per_period: field("write_flits_per_period"),
            write_valid_flits_per_period: field("write_valid_flits_per_period"),
        }
        .encode()
        .unwrap(),
        _ => panic!("unknown argument {name}"),
    }
}

#[test]
fn original_formatter_bit_positions() {
    let reference: Value =
        serde_json::from_str(include_str!("reference/rngd-packed-fields.json"))
            .unwrap();
    let mut cases = 0;
    for row in reference["layouts"].as_array().unwrap() {
        let Some(name) = row["name"].as_str() else {
            continue;
        };
        if row.get("error").is_some() {
            continue;
        }
        for effect in row["bit_effects"].as_array().unwrap() {
            let mut values = std::collections::BTreeMap::new();
            for change in effect["changes"].as_array().unwrap() {
                let field = change["name"].as_str().unwrap();
                if field.starts_with("reserved") {
                    continue;
                }
                let raw = change["after"].as_str().unwrap();
                let mut bytes = [0_u8; 8];
                for (i, pair) in raw.as_bytes().chunks_exact(2).enumerate() {
                    bytes[i] = u8::from_str_radix(
                        std::str::from_utf8(pair).unwrap(),
                        16,
                    )
                    .unwrap();
                }
                values.insert(field.to_owned(), u64::from_le_bytes(bytes));
            }
            if values.is_empty() {
                continue;
            }
            assert_eq!(
                u64::from_le_bytes(encoded(name, &values)),
                1 << effect["bit"].as_u64().unwrap(),
                "{name}: {effect}"
            );
            cases += 1;
        }
    }
    assert!(cases > 1300);
}

#[test]
fn mixed_words_match_original_formatters() {
    let reference: Value =
        serde_json::from_str(include_str!("reference/rngd-packed-fields.json"))
            .unwrap();
    for row in reference["layouts"].as_array().unwrap() {
        let name = row["name"].as_str().unwrap();
        let mut mask = 0_u64;
        for effect in row["bit_effects"].as_array().unwrap() {
            if effect["changes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| !v["name"].as_str().unwrap().starts_with("reserved"))
            {
                mask |= 1 << effect["bit"].as_u64().unwrap();
            }
        }
        for example in row["mixed_examples"].as_array().unwrap() {
            let values = example["decoded"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), v.as_u64().unwrap()))
                .collect();
            assert_eq!(
                u64::from_le_bytes(encoded(name, &values)),
                example["word"].as_u64().unwrap() & mask,
                "{name}"
            );
        }
    }
}

#[test]
fn packed_fields_reject_overflow() {
    assert!(
        RegisterFileWriteMode {
            branch_write_mode: 1 << 1,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        RegisterFileWriteMode {
            branch_write_base: 1 << 16,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        RegisterFileWriteMode {
            branch_write_limit: 1 << 16,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        RegisterFileWriteMode {
            write_cmp_op: 1 << 2,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        RegisterFileWriteMode {
            write_execution_id: 1 << 4,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        RegisterFileWriteMode {
            write_execution_id_mask: 1 << 4,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        FxpFpConvert {
            enable: 1 << 1,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        FxpFpConvert {
            integer_width: 1 << 5,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        ReduceLayerMode {
            data_path: 1 << 1,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        ReduceLayerMode {
            num_rows: 1 << 2,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        ReduceLayerMode {
            depth: 1 << 2,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        ReduceLayerMode {
            accumulation_mode: 1 << 3,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        ReduceLayerMode {
            acc_indexer_proceed: 1 << 1,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        ReduceLayerMode {
            fxp_shift_rounding_mode: 1 << 2,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        ReduceLayerMode {
            row0_op_mode: 1 << 3,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        ReduceLayerMode {
            row1_op_mode: 1 << 3,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        ReduceLayerMode {
            accumulation_limit: 1 << 16,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        ReduceLayerMode {
            acc_indexer_base: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        ParallelMemSetArg1 {
            immediate_value: 1 << 32,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        ParallelMemSetArg1 {
            dim1_size_log: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        ParallelCopyArg1 {
            destination_address: 1 << 32,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        ParallelCopyArg1 {
            slice_size_log: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        ParallelCopyArg1 {
            dim1_size_log: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        ParallelCopyArg1 {
            words_per_packet: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadTableArg0 {
            fetch_base: 1 << 24,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadTableArg0 {
            fetch_limit: 1 << 24,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadTableArg0 {
            table_lookup_width: 1 << 4,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadTableArg0 {
            table_banks: 1 << 12,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadTableArg1 {
            commit_base: 1 << 24,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadTableArg1 {
            topology: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadTableArg1 {
            slice_dim: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadTableArg1 {
            dim0_size: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadTableArg1 {
            dim1_size: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadTableArg1 {
            words_per_packet: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        ParallelMemSetArg2 {
            limit1: 1 << 16,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        ParallelMemSetArg2 {
            stride1: 1 << 16,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        ParallelCopyArg0 {
            source_address_begin: 1 << 32,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        ParallelCopyArg0 {
            source_address_end: 1 << 32,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg0 {
            fetch_base: 1 << 24,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg0 {
            fetch_size: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg0 {
            rx_flit_count: 1 << 16,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg0 {
            type_conversion: 1 << 4,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg0 {
            register_file_write_mode: 1 << 2,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg0 {
            fetch_sequencer_mode: 1 << 1,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg0 {
            write_mac_row_interleaving: 1 << 1,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg0 {
            zeropoint: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg3 {
            limit1: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg3 {
            limit2: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg3 {
            limit3: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg3 {
            limit4: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg3 {
            stride1: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg3 {
            stride2: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg3 {
            stride3: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg3 {
            stride4: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadVectorRegisterFileArg0 {
            fetch_base: 1 << 24,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadVectorRegisterFileArg0 {
            fetch_size: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadVectorRegisterFileArg0 {
            rx_flit_count: 1 << 16,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadVectorRegisterFileArg0 {
            type_conversion: 1 << 4,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadVectorRegisterFileArg0 {
            fetch_sequencer_mode: 1 << 1,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadVectorRegisterFileArg1 {
            topology: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadVectorRegisterFileArg1 {
            slice_dim: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadVectorRegisterFileArg1 {
            dim0_size: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadVectorRegisterFileArg1 {
            dim1_size: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadVectorRegisterFileArg1 {
            words_per_packet: 1 << 16,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadVectorRegisterFileArg1 {
            register_file_write_skip_flit_count: 1 << 16,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg1 {
            topology: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg1 {
            slice_dim: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg1 {
            dim0_size: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg1 {
            dim1_size: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg1 {
            flits_per_packet: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg1 {
            dim0_chunk_size: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg1 {
            register_file_write_skip_flit_count: 1 << 10,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg1 {
            interleaving_flit_count_high: 1 << 6,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg2 {
            register_file_write_row_base: 1 << 12,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg2 {
            register_file_write_row_count: 1 << 12,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg2 {
            register_file_write_mac_rows: 1 << 4,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg2 {
            register_file_write_flits_per_period: 1 << 12,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg2 {
            register_file_write_valid_flits_per_period: 1 << 12,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadRegisterFileArg2 {
            interleaving_flit_count_low: 1 << 4,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadVectorRegisterFileArg2 {
            register_file_write_row_base: 1 << 16,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadVectorRegisterFileArg2 {
            register_file_write_row_count: 1 << 16,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadVectorRegisterFileArg2 {
            register_file_write_row_stride: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadVectorRegisterFileArg3 {
            limit1: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadVectorRegisterFileArg3 {
            limit2: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadVectorRegisterFileArg3 {
            limit3: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadVectorRegisterFileArg3 {
            limit4: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadVectorRegisterFileArg3 {
            stride1: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadVectorRegisterFileArg3 {
            stride2: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadVectorRegisterFileArg3 {
            stride3: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadVectorRegisterFileArg3 {
            stride4: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadSfrArg0 {
            fetch_base: 1 << 24,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadSfrArg0 {
            fetch_limit: 1 << 24,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadSfrArg0 {
            sfr_address: 1 << 16,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadSfrArg1 {
            topology: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadSfrArg1 {
            slice_log_size: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadSfrArg1 {
            dim0_log_size: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadSfrArg1 {
            dim1_log_size: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadSfrArg1 {
            data_offset: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadSfrArg1 {
            size: 1 << 16,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadSfrArg1 {
            words_per_packet: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        ParallelMemSetArg0 {
            source_address_begin: 1 << 32,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        ParallelMemSetArg0 {
            source_address_end: 1 << 32,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadSfrFromMemoryArg {
            address: 1 << 24,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadSfrFromMemoryArg {
            size: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        LoadSfrFromMemoryArg {
            sfr_address: 1 << 32,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        CastCompactionMode {
            mode: 1 << 3,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        CastCompactionMode {
            count: 1 << 4,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        VectorUnitOpMode {
            op_mode: 1 << 4,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        VectorUnitOpMode {
            arg_mode: 1 << 4,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        VectorUnitOpMode {
            reg0_cmp_op: 1 << 2,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        VectorUnitOpMode {
            reg1_cmp_op: 1 << 2,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        VectorUnitOpMode {
            reg2_cmp_op: 1 << 2,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        VectorUnitOpMode {
            rhs_or_rf_cmp_op: 1 << 2,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        VectorUnitOpMode {
            acc_cmp_op: 1 << 2,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        VectorUnitOpMode {
            reg0_execution_id: 1 << 4,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        VectorUnitOpMode {
            reg0_execution_id_mask: 1 << 4,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        VectorUnitOpMode {
            reg1_execution_id: 1 << 4,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        VectorUnitOpMode {
            reg1_execution_id_mask: 1 << 4,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        VectorUnitOpMode {
            reg2_execution_id: 1 << 4,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        VectorUnitOpMode {
            reg2_execution_id_mask: 1 << 4,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        VectorUnitOpMode {
            rhs_or_rf_execution_id: 1 << 4,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        VectorUnitOpMode {
            rhs_or_rf_execution_id_mask: 1 << 4,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        VectorUnitOpMode {
            acc_execution_id: 1 << 4,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        VectorUnitOpMode {
            acc_execution_id_mask: 1 << 4,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        MainFetchLastDimInfo {
            last_dim_pad_value: 1 << 32,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        MainFetchLastDimInfo {
            last_dim: 1 << 3,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        MainFetchLastDimInfo {
            pad_order: 1 << 1,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        MainFetchLastDimInfo {
            last_dim_rightmost_valid_count_dim: 1 << 4,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        MainFetchLastDimInfo {
            last_dim_left_pad_size: 1 << 7,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        MainFetchLastDimInfo {
            type_conversion: 1 << 4,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        MainFetchLastDimInfo {
            last_dim_left_pad_mode: 1 << 1,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        MainFetchLastDimInfo {
            zero_point_dims: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        MainFetchModeIndirectTableInfo {
            fetch_mode: 1 << 2,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        MainFetchModeIndirectTableInfo {
            num_zero_points: 1 << 2,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        MainFetchModeIndirectTableInfo {
            zero_point0: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        MainFetchModeIndirectTableInfo {
            zero_point1: 1 << 8,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        MainFetchModeIndirectTableInfo {
            indirect_pointers_table_entry_size: 1 << 3,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        MainFetchModeIndirectTableInfo {
            tables: 1 << 4,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        MainFetchModeIndirectTableInfo {
            indirect_pointer_table_base: 1 << 22,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        MainFetchModeIndirectTableInfo {
            indirect_access_dim: 1 << 3,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        MainFetchModeIndirectTableInfo {
            table_base_mode: 1 << 1,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        MainFetchModeIndirectTableInfo {
            indirect_table_pointer_size: 1 << 2,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        MainFetchModeIndirectTableInfo {
            zero_point_tail_mode: 1 << 1,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        DotProductEngineAccInfo {
            acc_limit: 1 << 16,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        DotProductEngineAccInfo {
            acc_cols: 1 << 6,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        DotProductEngineAccInfo {
            acc_reset: 1 << 1,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        DotProductEngineAccInfo {
            acc_major: 1 << 1,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        RegisterFileInterleaving {
            write_interleaving_flit_count: 1 << 10,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        RegisterFileFetch {
            write_mode: 1 << 2,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        RegisterFileFetch {
            write_mac_rows: 1 << 4,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        RegisterFileFetch {
            write_skip_flit_count: 1 << 10,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        RegisterFileFetch {
            write_row_base: 1 << 11,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        RegisterFileFetch {
            write_mac_row_interleaving: 1 << 1,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        RegisterFileFetch {
            write_row_count: 1 << 12,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        RegisterFileFetch {
            write_flits_per_period: 1 << 12,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        RegisterFileFetch {
            write_valid_flits_per_period: 1 << 12,
            ..Default::default()
        }
        .encode()
        .is_err()
    );
}
