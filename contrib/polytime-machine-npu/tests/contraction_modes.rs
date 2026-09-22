//! The pinned native contraction sweep must agree with an independent
//! recomputation of the precision model, and the encoder must place the four
//! main-map fields that select an arithmetic precision: the fetch
//! `type_conversion` nibble in byte `0x0e` and the `DotProductEngine`
//! element-type bytes `feed_data_type` at `0x97`, `mac_tree_types` at `0xea`
//! and `reg_types` at `0xf0`.
use polytime_machine_npu::arch::furiosa::rngd::{
    dot::{
        self, CONTRACTION_MODES, ConversionCode, DpeTypes, Precision,
        TYPE_FIELD_VALUES, Widened,
    },
    fetch,
};

const LANES: usize = 8;
const INPUTS: [i32; 16] =
    [1, -1, 2, -2, 3, -3, 4, -4, 6, -6, 1, -1, 2, -2, 3, -3];
const WEIGHT_ROWS: [[i32; 16]; 8] = [
    [3, -2, 2, -6, -6, -3, -6, -6, -2, -2, -8, -4, -2, -4, 0, 4],
    [4, -4, -3, -2, 0, 2, -1, -3, -1, 0, -8, 4, 0, 2, 2, -3],
    [6, 4, 1, -8, -6, -4, -1, -8, -3, 4, 6, -2, 3, 3, 1, 4],
    [1, 2, -4, 1, -4, -2, 0, 0, -3, -4, -8, -2, 3, -2, -1, -4],
    [-2, 3, 1, -2, 2, -2, 2, 3, 0, 2, 2, 6, 4, 0, 0, 1],
    [4, -4, -3, 1, -4, -2, 0, 6, 4, 6, -3, -4, 4, 0, 4, -8],
    [-8, 6, -6, -3, -1, -1, -6, 2, 1, -4, -1, 1, 6, -6, 1, 2],
    [3, -2, -8, -6, 6, -2, -1, -1, -8, -2, 6, -6, 6, 3, -2, -1],
];

fn evidence() -> serde_json::Value {
    serde_json::from_str(include_str!("reference/rngd-contraction.json"))
        .expect("pinned contraction evidence")
}

/// True once one native sweep has been pinned into the evidence file.
fn pinned() -> bool {
    evidence()["contraction_verified"].as_bool() == Some(true)
}

fn rows() -> Vec<serde_json::Value> {
    evidence()["cases"].as_array().cloned().unwrap_or_default()
}

/// Independent bfloat16 reference: a pattern names the high half of a
/// binary32, and a small integer keeps an exact bfloat16 form.
fn bfloat16_value(bits: u32) -> f32 {
    f32::from_bits(bits << 16)
}

fn bfloat16_bits(value: i32) -> u32 {
    let small = i16::try_from(value).expect("a fixture value is small");
    let word = f32::from(small).to_bits();
    assert_eq!(word & 0xffff, 0, "{value} is exact in bfloat16");
    word >> 16
}

/// Independent contraction of one output row in bfloat16 inputs with a
/// binary32 sum, returning the lane word the commit unit writes.
fn bfloat16_lane(row: usize) -> u32 {
    let mut total = 0.0_f32;
    for column in 0..16 {
        total += bfloat16_value(bfloat16_bits(INPUTS[column]))
            * bfloat16_value(bfloat16_bits(WEIGHT_ROWS[row][column]));
    }
    total.to_bits()
}

/// Read one raw element of `bits` width from a packed block.
fn element(block: &[u8], slot: usize, bits: u32) -> u32 {
    match bits {
        4 => {
            let pair = u32::from(block[slot / 2]);
            if slot % 2 == 0 { pair & 0xf } else { pair >> 4 }
        }
        8 => u32::from(block[slot]),
        16 => u32::from(u16::from_le_bytes([block[slot * 2], block[slot * 2 + 1]])),
        _ => u32::from_le_bytes([
            block[slot * 4],
            block[slot * 4 + 1],
            block[slot * 4 + 2],
            block[slot * 4 + 3],
        ]),
    }
}

#[test]
fn the_type_conversion_nibble_carries_one_mode_for_every_value_it_encodes() {
    assert_eq!(
        ConversionCode::VALUES,
        16,
        "the pinned decoder gives the field four bits"
    );
    assert_eq!(
        CONTRACTION_MODES.len(),
        usize::from(ConversionCode::VALUES),
        "one mode stands for every value the field encodes"
    );
    let mut codes: Vec<u8> =
        CONTRACTION_MODES.iter().map(|mode| mode.conversion.code()).collect();
    codes.sort_unstable();
    assert_eq!(
        codes,
        (0..16_u8).collect::<Vec<u8>>(),
        "the sweep reaches every value of the four-bit field"
    );
    assert!(
        ConversionCode::new(16).is_err(),
        "a value beyond four bits leaves the field"
    );
    assert_eq!(
        ConversionCode::new(15).map(ConversionCode::code).ok(),
        Some(15)
    );
    assert_eq!(ConversionCode::NONE.code(), 0);
    // The pinned `FetchTypeConversion` table, restated here: every named code
    // carries one source encoding into one feed width, and code 15 stays open.
    let table: [(u8, &str, Option<&str>); 16] = [
        (0, "bfloat16", Some("float32")),
        (1, "int4", Some("int5")),
        (2, "int4", Some("int32")),
        (3, "int8", Some("int9")),
        (4, "int8", Some("int32")),
        (5, "int16", Some("int32")),
        (6, "float8e4m3", Some("float32")),
        (7, "float8e5m2", Some("float32")),
        (8, "bfloat16", Some("float32")),
        (9, "float16", Some("float32")),
        (10, "float32", Some("bfloat16")),
        (11, "int4", Some("int9")),
        (12, "int16", Some("int9")),
        (13, "float8e4m3", Some("bfloat16")),
        (14, "float8e5m2", Some("bfloat16")),
        (15, "bfloat16", None),
    ];
    for (code, source, feed) in table {
        let mode = CONTRACTION_MODES
            .into_iter()
            .find(|mode| mode.conversion.code() == code)
            .expect("the code names a contraction mode");
        assert_eq!(mode.precision.name(), source, "code {code} source");
        assert_eq!(
            mode.widened.map(Widened::name),
            feed,
            "code {code} feed width"
        );
        let Some(widened) = mode.widened else {
            continue;
        };
        let integer_source = matches!(
            mode.precision,
            Precision::Int4 | Precision::Int8 | Precision::Int16
        );
        assert_eq!(
            integer_source,
            widened.is_integer(),
            "{} keeps its own number domain",
            mode.name
        );
    }
    for conversion in fetch::CONVERSIONS {
        assert!(
            CONTRACTION_MODES.iter().any(|mode| {
                mode.conversion == ConversionCode::named(conversion)
            }),
            "every named fetch conversion carries a contraction mode"
        );
    }
    for precision in [
        Precision::Bfloat16,
        Precision::Float8e4m3,
        Precision::Float8e5m2,
        Precision::Int8,
        Precision::Int4,
    ] {
        assert!(
            CONTRACTION_MODES
                .iter()
                .any(|mode| mode.precision == precision),
            "{} carries a contraction mode",
            precision.name()
        );
    }
}

#[test]
fn every_element_type_byte_holds_the_whole_byte_the_component_gives_it() {
    assert_eq!(
        TYPE_FIELD_VALUES, 256,
        "the formatter reads each element type as one whole byte"
    );
    // The pinned component table places `dot_product_engine` at main-map
    // offset 136, and the formatter reads `feed_data_type` from component
    // byte 0x0f, `mac_tree_types` from 0x62 and `reg_types` from 0x68, each
    // one byte wide between its neighbours.
    assert_eq!(dot::DOT_PRODUCT_ENGINE_OFFSET, 136);
    assert_eq!(dot::FEED_DATA_TYPE_OFFSET, 136 + 0x0f);
    assert_eq!(dot::MAC_TREE_TYPES_OFFSET, 136 + 0x62);
    assert_eq!(dot::REG_TYPES_OFFSET, 136 + 0x68);
    assert_eq!(dot::FEED_DATA_TYPE_OFFSET, 0x97);
    assert_eq!(dot::MAC_TREE_TYPES_OFFSET, 0xea);
    assert_eq!(dot::REG_TYPES_OFFSET, 0xf0);
}

#[test]
fn the_configuration_places_every_probed_precision_field() {
    let verified = dot::configuration(0, 0x1000).expect("pinned BF16 map");
    let carried = dot::contraction_configuration(
        0,
        0x1000,
        ConversionCode::NONE,
        DpeTypes::BFLOAT16,
    )
    .expect("the verified triple");
    assert_eq!(
        verified, carried,
        "the verified triple reproduces the pinned BF16 map"
    );
    assert_eq!(verified[dot::FEED_DATA_TYPE_OFFSET], 3);
    assert_eq!(verified[dot::MAC_TREE_TYPES_OFFSET], 4);
    assert_eq!(verified[dot::REG_TYPES_OFFSET], 3);
    assert_eq!(verified[dot::TYPE_CONVERSION_OFFSET], 0);
    for mode in CONTRACTION_MODES {
        let map = dot::contraction_configuration(
            0,
            0x1000,
            mode.conversion,
            DpeTypes::BFLOAT16,
        )
        .expect("a mode configuration");
        assert_eq!(
            map[dot::TYPE_CONVERSION_OFFSET] & 0x0f,
            mode.conversion.code(),
            "{} carries its conversion code",
            mode.name
        );
        assert_eq!(
            map[dot::TYPE_CONVERSION_OFFSET] & 0xf0,
            verified[dot::TYPE_CONVERSION_OFFSET] & 0xf0,
            "{} keeps the rest of the byte",
            mode.name
        );
        let mut restored = map;
        restored[dot::TYPE_CONVERSION_OFFSET] =
            verified[dot::TYPE_CONVERSION_OFFSET];
        assert_eq!(
            restored, verified,
            "{} leaves the rest of the map alone",
            mode.name
        );
    }
    for value in 0..=u8::MAX {
        for (offset, types) in [
            (
                dot::FEED_DATA_TYPE_OFFSET,
                DpeTypes { feed_data_type: value, ..DpeTypes::BFLOAT16 },
            ),
            (
                dot::MAC_TREE_TYPES_OFFSET,
                DpeTypes { mac_tree_types: value, ..DpeTypes::BFLOAT16 },
            ),
            (
                dot::REG_TYPES_OFFSET,
                DpeTypes { reg_types: value, ..DpeTypes::BFLOAT16 },
            ),
        ] {
            let map = dot::contraction_configuration(
                0,
                0x1000,
                ConversionCode::NONE,
                types,
            )
            .expect("a swept element type");
            assert_eq!(map[offset], value, "byte {offset:#x} carries {value}");
            let mut restored = map;
            restored[offset] = verified[offset];
            assert_eq!(
                restored, verified,
                "sweeping one element type leaves the map alone"
            );
        }
    }
}

#[test]
fn the_emitted_task_carries_its_mode_at_the_pinned_map_offset() {
    const MAP: usize = 1536;
    for mode in CONTRACTION_MODES {
        let types = DpeTypes { feed_data_type: 200, ..DpeTypes::BFLOAT16 };
        let bytes = dot::contraction_task(
            0xc010_9000_00,
            0xc010_9010_00,
            0xc010_9020_00,
            mode.conversion,
            types,
        )
        .expect("a mode task");
        assert_eq!(
            bytes[MAP + dot::TYPE_CONVERSION_OFFSET] & 0x0f,
            mode.conversion.code(),
            "{} reaches the task image",
            mode.name
        );
        assert_eq!(bytes[MAP + dot::FEED_DATA_TYPE_OFFSET], 200);
        assert_eq!(bytes[MAP + dot::MAC_TREE_TYPES_OFFSET], 4);
        assert_eq!(bytes[MAP + dot::REG_TYPES_OFFSET], 3);
    }
}

#[test]
fn packing_places_every_element_at_its_own_width() {
    for precision in Precision::ALL {
        let columns = precision.columns();
        let bits = precision.element_bits();
        let mut inputs = [0_u32; 16];
        let mut weights = [[0_u32; 16]; 8];
        for column in 0..columns {
            let pattern = u32::try_from(column + 1).expect("a slot index");
            inputs[column] = pattern;
            for (row, packed) in weights.iter_mut().enumerate() {
                let tag = u32::try_from(row * 16 + column).expect("a tag");
                packed[column] = tag;
            }
        }
        let mask = if bits >= 32 { u32::MAX } else { (1_u32 << bits) - 1 };
        let window =
            dot::pack_precision_inputs(precision, &inputs).expect("inputs");
        for column in 0..columns {
            assert_eq!(
                element(&window, column, bits),
                inputs[column] & mask,
                "{} keeps input {column}",
                precision.name()
            );
        }
        let image =
            dot::pack_precision_weights(precision, &weights).expect("weights");
        for row in 0..LANES {
            let block = &image[row * 64..row * 64 + 32];
            for physical in 0..columns {
                let column = physical / 2 + (columns / 2) * (physical % 2);
                assert_eq!(
                    element(block, physical, bits),
                    weights[row][column] & mask,
                    "{} keeps row {row} slot {physical}",
                    precision.name()
                );
            }
        }
        // Odd logical slices carry no weights in the verified layout.
        assert!(
            image[32..64].iter().all(|byte| *byte == 0),
            "{} leaves the odd slice clear",
            precision.name()
        );
    }
}

#[test]
fn the_pinned_sweep_covers_every_value_of_every_precision_field() {
    if !pinned() {
        return;
    }
    let cases = rows();
    for (group, expected) in [
        ("feed_data_type", TYPE_FIELD_VALUES),
        ("mac_tree_types", TYPE_FIELD_VALUES),
        ("reg_types", TYPE_FIELD_VALUES),
        ("type_conversion", CONTRACTION_MODES.len()),
    ] {
        let found: Vec<&serde_json::Value> = cases
            .iter()
            .filter(|row| row["group"] == serde_json::json!(group))
            .collect();
        assert_eq!(found.len(), expected, "{group} sweeps its whole field");
    }
    assert_eq!(
        cases.len(),
        3 * TYPE_FIELD_VALUES + usize::from(ConversionCode::VALUES),
        "one run covers the whole mode space"
    );
    for value in 0..=u8::MAX {
        for field in ["feed-data-type", "mac-tree-types", "reg-types"] {
            let name = format!("{field}-{value}");
            assert!(
                cases.iter().any(|row| row["case"] == serde_json::json!(name)),
                "{name} carries its own row"
            );
        }
    }
    for mode in CONTRACTION_MODES {
        let name = format!("type-conversion-{}", mode.name);
        let row = cases
            .iter()
            .find(|row| row["case"] == serde_json::json!(name))
            .expect("the run records this mode");
        assert_eq!(
            row["type_conversion"].as_u64(),
            Some(u64::from(mode.conversion.code()))
        );
        assert_eq!(
            row["packed_precision"].as_str(),
            Some(mode.precision.name())
        );
        assert_eq!(
            row["named_widened_feed"].as_str(),
            mode.widened.map(Widened::name)
        );
    }
}

#[test]
fn the_verified_triple_contracts_bfloat16_into_binary32_lanes() {
    if !pinned() {
        return;
    }
    let cases = rows();
    let model: Vec<u64> =
        (0..LANES).map(|row| u64::from(bfloat16_lane(row))).collect();
    for name in [
        "feed-data-type-3",
        "mac-tree-types-4",
        "reg-types-3",
        "type-conversion-none-bfloat16-float32",
    ] {
        let row = cases
            .iter()
            .find(|row| row["case"] == serde_json::json!(name))
            .expect("the run records this case");
        assert_eq!(row["required"].as_bool(), Some(true));
        assert_eq!(row["outcome"].as_str(), Some("retired"), "{name}");
        assert_eq!(row["matches_model"].as_bool(), Some(true), "{name}");
        let observed: Vec<u64> = row["observed_lanes"]
            .as_array()
            .expect("lanes")
            .iter()
            .map(|word| word.as_u64().expect("lane word"))
            .collect();
        assert_eq!(observed, model, "{name} reaches the independent model");
        let expected: Vec<u64> = row["expected_lanes"]
            .as_array()
            .expect("the model the run carried")
            .iter()
            .map(|word| word.as_u64().expect("lane word"))
            .collect();
        assert_eq!(expected, model, "{name} carries the model it was judged on");
        assert_eq!(
            row["identified_reading"].as_str(),
            Some("bfloat16/binary32"),
            "{name} identifies the bfloat16 binary32 reading"
        );
    }
    assert_eq!(
        cases.iter().filter(|row| row["required"] == serde_json::json!(true)).count(),
        4,
        "the pinned BF16 kernel fixes four rows"
    );
}

#[test]
fn every_pinned_mode_names_the_reading_the_engine_answers_with() {
    if !pinned() {
        return;
    }
    let mut readings: Vec<String> = vec!["cleared".to_owned()];
    for precision in Precision::ALL {
        for rendering in ["binary32", "bfloat16", "twos-complement"] {
            readings.push(format!("{}/{rendering}", precision.name()));
        }
    }
    for row in rows() {
        let name = row["case"].as_str().unwrap_or_default().to_owned();
        assert_eq!(
            row["matches_model"].as_bool(),
            Some(true),
            "{name} answers the enumeration"
        );
        let exact = row["exact_contraction"].as_array().expect("exact values");
        assert_eq!(exact.len(), LANES, "every lane carries its exact value");
        let offered = row["expected_readings"].as_array().expect("readings");
        assert!(
            offered.iter().all(|reading| readings
                .iter()
                .any(|known| serde_json::json!(known) == *reading)),
            "{name} offers the enumerated readings"
        );
        match row["outcome"].as_str() {
            Some("held") => {
                assert!(row["error"].is_string(), "{name} names why it holds");
                assert_eq!(
                    row["required"].as_bool(),
                    Some(false),
                    "{name} stays open in the pinned evidence"
                );
            }
            Some("retired") => {
                let observed =
                    row["observed_lanes"].as_array().expect("lane words");
                assert_eq!(observed.len(), LANES, "every lane is recorded");
                let found = row["identified_reading"]
                    .as_str()
                    .expect("a retired mode names its reading");
                assert!(
                    readings.iter().any(|known| known == found),
                    "{found} is an enumerated reading"
                );
            }
            _ => panic!("{name} carries an outcome"),
        }
    }
}

#[test]
fn the_fixture_rows_separate_every_output_lane() {
    // Each output row contracts to its own small integer, so a lane word
    // names its own row and a permuted or duplicated lane shows up as a miss.
    let sums: Vec<i64> = (0..LANES)
        .map(|row| {
            (0..16)
                .map(|column| {
                    i64::from(INPUTS[column]) * i64::from(WEIGHT_ROWS[row][column])
                })
                .sum()
        })
        .collect();
    assert_eq!(sums, vec![0, 1, -1, 2, -2, 3, -3, 4]);
    let mut seen = sums.clone();
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), LANES, "every lane carries its own value");
    // Every fixture value keeps an exact form in the narrowest probed
    // encodings, so a miss names a different reading of the bytes.
    for value in INPUTS.iter().chain(WEIGHT_ROWS.iter().flatten()) {
        assert!(
            (-8..=7).contains(value),
            "{value} fits the four-bit two's complement range"
        );
        let magnitude = value.unsigned_abs();
        assert!(
            magnitude == 0 || magnitude.count_ones() <= 2,
            "{value} fits the two-bit Float8e5m2 mantissa"
        );
    }
}
