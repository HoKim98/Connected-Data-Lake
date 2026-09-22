//! The pinned native fetch-mode run must agree with an independent
//! recomputation of every named conversion, of the fetch mode word and of the
//! table geometry the `LoadTable` argument registers carry. The encoders must
//! place each field where the pinned formatters read it.
use polytime_machine_npu::arch::furiosa::rngd::{
    fetch::{
        self, CONVERSION_BYTE, CONVERSION_CODES, CONVERSIONS, Conversion, Mode,
        ModeIndirectTable, UNNAMED_CONVERSION_CODE,
    },
    instruction::Instruction,
    operand::{LoadTableArg0, LoadTableArg1},
};

const ELEMENTS: usize = 8;
const WINDOW: usize = 32;
const FILL: u8 = 0xa5;
const INTEGERS: [i32; ELEMENTS] = [-8, -3, -1, 0, 1, 2, 3, 7];
const FLOATS: [f32; ELEMENTS] = [-2.0, -1.0, -0.5, 0.0, 0.5, 1.0, 2.0, 4.0];
/// Byte values the probe reaches in every eight-bit mode-word field.
const BYTE_EDGES: [u64; 5] = [0x00, 0x01, 0x7f, 0x80, 0xff];
/// Conversion cases the run prints.
const CONVERSION_CASES: usize = 16;
/// Fetch mode task cases the run prints.
const MODE_CASES: usize = 13;
/// Mode-word readback cases the run prints.
const LOOKUP_CASES: usize = 64;
/// LoadTable geometry cases the run prints.
const TABLE_CASES: usize = 91;

fn evidence() -> serde_json::Value {
    serde_json::from_str(include_str!("reference/rngd-fetch-modes.json"))
        .expect("pinned fetch mode evidence")
}

fn verified() -> bool {
    evidence()["fetch_modes_verified"].as_bool() == Some(true)
}

fn recorded(case: &str) -> serde_json::Value {
    evidence()["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|row| row["case"] == serde_json::json!(case))
        .unwrap_or_else(|| panic!("the run records {case}"))
        .clone()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Encode a float into a narrow format by rebuilding its fields from the
/// exponent and the retained mantissa bits.
fn narrow(value: f32, exponent_bits: u32, mantissa_bits: u32) -> u32 {
    let bits = value.to_bits();
    let sign = bits >> 31;
    let biased = (bits >> 23) & 0xff;
    let width = exponent_bits + mantissa_bits;
    if biased == 0 {
        return sign << width;
    }
    let bias = (1 << (exponent_bits - 1)) - 1;
    let exponent = i64::from(biased) - 127 + i64::from(bias);
    let exponent = u32::try_from(exponent).expect("the probed values fit");
    let mantissa = (bits & 0x007f_ffff) >> (23 - mantissa_bits);
    (sign << width) | (exponent << mantissa_bits) | mantissa
}

fn little<T: Into<u64>>(width: usize, values: [T; ELEMENTS]) -> Vec<u8> {
    values
        .into_iter()
        .flat_map(|value| value.into().to_le_bytes()[..width].to_vec())
        .collect()
}

fn nibbles() -> Vec<u8> {
    (0..ELEMENTS / 2)
        .map(|pair| {
            let low = INTEGERS[pair * 2].cast_unsigned() & 0xf;
            let high = INTEGERS[pair * 2 + 1].cast_unsigned() & 0xf;
            u8::try_from(low | (high << 4)).expect("a packed nibble pair")
        })
        .collect()
}

fn signed<const WIDTH: usize>() -> Vec<u8> {
    INTEGERS
        .iter()
        .flat_map(|value| value.to_le_bytes()[..WIDTH].to_vec())
        .collect()
}

fn floats_as(exponent_bits: u32, mantissa_bits: u32, width: usize) -> Vec<u8> {
    let encoded =
        FLOATS.map(|value| narrow(value, exponent_bits, mantissa_bits));
    little(width, encoded)
}

/// Source bytes the named conversion reads for the probed values.
fn source(conversion: Conversion) -> Vec<u8> {
    match conversion {
        Conversion::None | Conversion::Float32ToBfloat16 => {
            little(4, FLOATS.map(f32::to_bits))
        }
        Conversion::Int4ToInt5
        | Conversion::Int4ToInt32
        | Conversion::Int4ToInt9 => nibbles(),
        Conversion::Int8ToInt9 | Conversion::Int8ToInt32 => signed::<1>(),
        Conversion::Int16ToInt32 | Conversion::Int16ToInt9 => signed::<2>(),
        Conversion::Float8e4m3ToFloat32 | Conversion::Float8e4m3ToBfloat16 => {
            floats_as(4, 3, 1)
        }
        Conversion::Float8e5m2ToFloat32 | Conversion::Float8e5m2ToBfloat16 => {
            floats_as(5, 2, 1)
        }
        Conversion::Bfloat16ToFloat32 => floats_as(8, 7, 2),
        Conversion::Float16ToFloat32 => floats_as(5, 10, 2),
    }
}

/// Committed bytes the named conversion produces for the probed values.
fn committed(conversion: Conversion) -> Vec<u8> {
    match conversion {
        Conversion::None => source(conversion),
        Conversion::Int4ToInt5 => signed::<1>(),
        Conversion::Int4ToInt9
        | Conversion::Int8ToInt9
        | Conversion::Int16ToInt9 => signed::<2>(),
        Conversion::Int4ToInt32
        | Conversion::Int8ToInt32
        | Conversion::Int16ToInt32 => signed::<4>(),
        Conversion::Float8e4m3ToFloat32
        | Conversion::Float8e5m2ToFloat32
        | Conversion::Bfloat16ToFloat32
        | Conversion::Float16ToFloat32 => little(4, FLOATS.map(f32::to_bits)),
        Conversion::Float32ToBfloat16
        | Conversion::Float8e4m3ToBfloat16
        | Conversion::Float8e5m2ToBfloat16 => floats_as(8, 7, 2),
    }
}

fn window(bytes: &[u8]) -> Vec<u8> {
    let mut window = vec![FILL; WINDOW];
    let kept = bytes.len().min(WINDOW);
    window[..kept].copy_from_slice(&bytes[..kept]);
    window
}

fn case_name(code: u8) -> String {
    format!("conversion-code-{code:02}")
}

/// Committed window the model holds for one raw `type_conversion` code. The
/// unnamed code keeps the pinned 32-byte copy geometry, which moves the
/// float32 window unchanged.
fn expected_window(code: u8) -> Vec<u8> {
    match Conversion::from_code(code) {
        Ok(conversion) => window(&committed(conversion)),
        Err(_) => window(&source(Conversion::None)),
    }
}

/// Source window the model uploads for one raw `type_conversion` code.
fn source_window(code: u8) -> Vec<u8> {
    match Conversion::from_code(code) {
        Ok(conversion) => window(&source(conversion)),
        Err(_) => window(&source(Conversion::None)),
    }
}

/// Every `mode_indirect_table` enumeration point the run prints, as the case
/// name and the word the model packs for it.
fn lookup_points() -> Vec<(String, u64)> {
    let mut points = Vec::new();
    let mut axis = |name: &str, values: Vec<u64>, word: fn(u64) -> u64| {
        for value in values {
            points.push((format!("lookup-{name}-{value:#x}"), word(value)));
        }
    };
    axis("fetch-mode", (0..4).collect(), |value| value);
    axis("num-zero-points", (0..4).collect(), |value| 2 | (value << 4));
    axis("zero-point0", BYTE_EDGES.to_vec(), |value| 2 | (value << 8));
    axis("zero-point1", BYTE_EDGES.to_vec(), |value| 2 | (value << 16));
    axis("entry-size", (0..8).collect(), |value| 2 | (value << 24));
    axis("tables", (0..16).collect(), |value| 2 | (value << 28));
    axis(
        "table-base",
        vec![0, 1, 0x20, 0x1000, 0x20_0000, 0x3f_ffff],
        |value| 2 | (value << 32),
    );
    axis("access-dimension", (0..8).collect(), |value| 2 | (value << 56));
    axis("base-mode", (0..2).collect(), |value| 2 | (value << 59));
    axis("pointer-size", (0..4).collect(), |value| 2 | (value << 60));
    axis("tail-mode", (0..2).collect(), |value| 2 | (value << 63));
    points
}

#[test]
fn every_named_conversion_states_its_source_and_target_element_width() {
    let widths = [
        (Conversion::None, 32, 32),
        (Conversion::Int4ToInt5, 4, 8),
        (Conversion::Int4ToInt32, 4, 32),
        (Conversion::Int8ToInt9, 8, 16),
        (Conversion::Int8ToInt32, 8, 32),
        (Conversion::Int16ToInt32, 16, 32),
        (Conversion::Float8e4m3ToFloat32, 8, 32),
        (Conversion::Float8e5m2ToFloat32, 8, 32),
        (Conversion::Bfloat16ToFloat32, 16, 32),
        (Conversion::Float16ToFloat32, 16, 32),
        (Conversion::Float32ToBfloat16, 32, 16),
        (Conversion::Int4ToInt9, 4, 16),
        (Conversion::Int16ToInt9, 16, 16),
        (Conversion::Float8e4m3ToBfloat16, 8, 16),
        (Conversion::Float8e5m2ToBfloat16, 8, 16),
    ];
    assert_eq!(widths.len(), CONVERSIONS.len());
    for (index, (conversion, source_bits, committed_bits)) in
        widths.into_iter().enumerate()
    {
        assert_eq!(CONVERSIONS[index], conversion, "code order");
        assert_eq!(conversion.source_bits(), source_bits);
        assert_eq!(conversion.committed_bits(), committed_bits);
        assert_eq!(
            usize::from(conversion.source_packet_bytes().expect("packet")) * 8,
            usize::from(source_bits) * ELEMENTS,
            "one packet carries eight source elements"
        );
        assert_eq!(
            usize::from(
                conversion.committed_packet_bytes().expect("packet")
            ) * 8,
            usize::from(committed_bits) * ELEMENTS,
            "one packet commits eight containers"
        );
    }
}

#[test]
fn probed_values_encode_in_every_named_source_format() {
    // Byte patterns recovered for the eight probed floats in each format.
    assert_eq!(
        floats_as(4, 3, 1),
        vec![0xc0, 0xb8, 0xb0, 0x00, 0x30, 0x38, 0x40, 0x48],
        "e4m3"
    );
    assert_eq!(
        floats_as(5, 2, 1),
        vec![0xc0, 0xbc, 0xb8, 0x00, 0x38, 0x3c, 0x40, 0x44],
        "e5m2"
    );
    assert_eq!(
        floats_as(5, 10, 2),
        little(
            2,
            [0xc000_u32, 0xbc00, 0xb800, 0, 0x3800, 0x3c00, 0x4000, 0x4400]
        ),
        "float16"
    );
    assert_eq!(
        floats_as(8, 7, 2),
        little(
            2,
            [0xc000_u32, 0xbf80, 0xbf00, 0, 0x3f00, 0x3f80, 0x4000, 0x4080]
        ),
        "bfloat16"
    );
    assert_eq!(nibbles(), vec![0xd8, 0x0f, 0x21, 0x73], "packed int4");
}

#[test]
fn load_table_reads_argument_registers_one_and_two() {
    let word = Instruction::LoadTable([1, 2]).encode().expect("command");
    assert_eq!(u32::from_le_bytes(word), 0x1608_4000);
    // Independent packing of both argument words from the pinned bit table.
    let geometry = LoadTableArg0 {
        fetch_base: 0x1000,
        fetch_limit: 0x2000,
        table_lookup_width: 1,
        table_banks: 1,
    }
    .encode()
    .expect("first argument");
    assert_eq!(
        u64::from_le_bytes(geometry),
        0x1000 | (0x2000 << 24) | (1 << 48) | (1 << 52)
    );
    let layout = LoadTableArg1 {
        commit_base: 0x1000,
        topology: 0,
        slice_dim: 6,
        dim0_size: 0,
        dim1_size: 0,
        words_per_packet: 1,
    }
    .encode()
    .expect("second argument");
    assert_eq!(u64::from_le_bytes(layout), 0x1000 | (6 << 32) | (1 << 56));
}

#[test]
fn table_lookup_mode_word_places_the_lookup_geometry() {
    // The formatter reads entry size at 24, tables at 28, table base at 32,
    // access dimension at 56, base mode at 59 and pointer size at 60.
    let fields = ModeIndirectTable {
        mode: Mode::TableLookUp,
        num_zero_points: 0,
        zero_points: [0, 0],
        entry_size: 7,
        tables: 15,
        table_base: 0x3f_ffff,
        access_dimension: 7,
        table_base_mode: true,
        pointer_size: 3,
        zero_point_tail_mode: false,
    };
    let word = u64::from_le_bytes(fields.encode().expect("mode word"));
    assert_eq!(
        word,
        2 | (7 << 24)
            | (15 << 28)
            | (0x3f_ffff << 32)
            | (7 << 56)
            | (1 << 59)
            | (3 << 60)
    );
}

#[test]
fn the_conversion_field_holds_sixteen_codes_and_names_fifteen() {
    assert_eq!(usize::from(CONVERSION_CODES), CONVERSIONS.len() + 1);
    for code in 0..CONVERSION_CODES {
        let named = Conversion::from_code(code);
        assert_eq!(
            named.is_ok(),
            code < UNNAMED_CONVERSION_CODE,
            "code {code} sits inside the named conversions"
        );
    }
    // The unnamed code keeps the pinned copy and reaches the field byte.
    let source = 0xc010_9000_00;
    let destination = 0xc010_9001_00;
    let raw =
        fetch::raw_conversion_task(source, destination, UNNAMED_CONVERSION_CODE)
            .expect("the unnamed code emits a task");
    assert_eq!(
        raw[fetch::CONFIGURATION_OFFSET + CONVERSION_BYTE],
        UNNAMED_CONVERSION_CODE,
        "the unnamed code reaches the type_conversion byte"
    );
    assert!(
        fetch::raw_conversion_task(source, destination, CONVERSION_CODES)
            .is_err(),
        "a code beyond the four-bit field reports a refusal"
    );
}

#[test]
fn the_table_geometry_encoders_refuse_a_value_beyond_a_field_width() {
    assert!(
        LoadTableArg0 {
            fetch_base: 0x100_0000,
            ..LoadTableArg0::default()
        }
        .encode()
        .is_err(),
        "fetch_base occupies 24 bits"
    );
    assert!(
        LoadTableArg0 {
            table_banks: 0x1000,
            ..LoadTableArg0::default()
        }
        .encode()
        .is_err(),
        "table_banks occupies 12 bits"
    );
    assert!(
        LoadTableArg1 {
            words_per_packet: 0x100,
            ..LoadTableArg1::default()
        }
        .encode()
        .is_err(),
        "words_per_packet occupies eight bits"
    );
    // The saturated geometry fills every field and stays inside the pair.
    let first = LoadTableArg0 {
        fetch_base: 0xff_ffff,
        fetch_limit: 0xff_ffff,
        table_lookup_width: 0xf,
        table_banks: 0xfff,
    }
    .encode()
    .expect("the saturated first argument");
    assert_eq!(u64::from_le_bytes(first), u64::MAX);
    let second = LoadTableArg1 {
        commit_base: 0xff_ffff,
        topology: 0xff,
        slice_dim: 0xff,
        dim0_size: 0xff,
        dim1_size: 0xff,
        words_per_packet: 0xff,
    }
    .encode()
    .expect("the saturated second argument");
    assert_eq!(u64::from_le_bytes(second), u64::MAX);
}

#[test]
fn the_mode_word_field_space_holds_sixty_four_enumeration_points() {
    let points = lookup_points();
    assert_eq!(points.len(), LOOKUP_CASES);
    let names: std::collections::BTreeSet<_> =
        points.iter().map(|(name, _)| name.clone()).collect();
    assert_eq!(names.len(), LOOKUP_CASES, "each point carries its own name");
    // Every field the pinned formatter names reaches the word it owns.
    let word = |case: &str| {
        points
            .iter()
            .find(|(name, _)| name == case)
            .map(|(_, word)| *word)
            .expect("the point")
    };
    assert_eq!(word("lookup-fetch-mode-0x3"), 3, "fetch_mode at bit 0");
    assert_eq!(word("lookup-num-zero-points-0x3"), 2 | (3 << 4));
    assert_eq!(word("lookup-zero-point0-0xff"), 2 | (0xff << 8));
    assert_eq!(word("lookup-zero-point1-0xff"), 2 | (0xff << 16));
    assert_eq!(word("lookup-entry-size-0x7"), 2 | (7 << 24));
    assert_eq!(word("lookup-tables-0xf"), 2 | (15 << 28));
    assert_eq!(word("lookup-table-base-0x3fffff"), 2 | (0x3f_ffff << 32));
    assert_eq!(word("lookup-access-dimension-0x7"), 2 | (7 << 56));
    assert_eq!(word("lookup-base-mode-0x1"), 2 | (1 << 59));
    assert_eq!(word("lookup-pointer-size-0x3"), 2 | (3 << 60));
    assert_eq!(word("lookup-tail-mode-0x1"), 2 | (1 << 63));
    assert_eq!(
        CONVERSION_CASES + MODE_CASES + LOOKUP_CASES + TABLE_CASES,
        184,
        "one session run covers 184 modes"
    );
}

#[test]
fn pinned_run_converts_every_source_type_into_its_target_type() {
    if !verified() {
        return;
    }
    for code in 0..CONVERSION_CODES {
        let row = recorded(&case_name(code));
        let expected = expected_window(code);
        assert_eq!(
            row["input"],
            serde_json::json!(hex(&source_window(code))),
            "code {code} reads its source packet"
        );
        assert_eq!(
            row["expected"],
            serde_json::json!(hex(&expected)),
            "code {code} models its committed packet"
        );
        assert_eq!(
            row["observed"],
            serde_json::json!(hex(&expected)),
            "code {code} commits the modeled bytes"
        );
        assert_eq!(row["matches_model"].as_bool(), Some(true));
    }
    let group: Vec<_> = evidence()["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .filter(|row| row["group"] == serde_json::json!("conversion"))
        .cloned()
        .collect();
    assert_eq!(group.len(), CONVERSION_CASES, "the conversion code space");
}

#[test]
fn pinned_run_keeps_the_linear_copy_for_the_tensor_loop_modes() {
    if !verified() {
        return;
    }
    let identity = hex(&window(&source(Conversion::None)));
    let row = recorded("mode-tensor-loop");
    assert_eq!(row["observed"], serde_json::json!(identity));
    assert_eq!(row["matches_model"].as_bool(), Some(true));
    for points in 0..4 {
        for tail in [false, true] {
            let row =
                recorded(&format!("mode-zero-points-{points}-tail-{tail}"));
            assert_eq!(
                row["observed"],
                serde_json::json!(identity),
                "zero points without a zero-point dimension keep the stream"
            );
            assert_eq!(row["matches_model"].as_bool(), Some(true));
        }
    }
    for edge in ["0x00", "0xff"] {
        let row = recorded(&format!("mode-zero-point-bytes-{edge}"));
        assert_eq!(
            row["observed"],
            serde_json::json!(identity),
            "zero-point bytes at their range ends keep the stream"
        );
        assert_eq!(row["matches_model"].as_bool(), Some(true));
    }
    for case in ["mode-indirect-loop", "mode-table-lookup"] {
        let row = recorded(case);
        assert_eq!(row["expected_linear_copy"].as_bool(), Some(false));
        assert_eq!(row["matches_model"].as_bool(), Some(true));
        assert_ne!(
            row["observed"],
            serde_json::json!(identity),
            "{case} leaves the linear loop"
        );
        assert!(
            row["error"].is_null(),
            "{case} reaches the chip instead of counting a launch error"
        );
    }
    let group: Vec<_> = evidence()["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .filter(|row| row["group"] == serde_json::json!("fetch-mode"))
        .cloned()
        .collect();
    assert_eq!(group.len(), MODE_CASES, "the fetch mode word space");
}

#[test]
fn pinned_run_reads_back_every_lookup_geometry_field() {
    if !verified() {
        return;
    }
    let points = lookup_points();
    assert_eq!(
        points.len(),
        LOOKUP_CASES,
        "every value of every mode_indirect_table field"
    );
    for (case, word) in points {
        let row = recorded(&case);
        let text = format!("{word:#018x}");
        assert_eq!(row["expected_word"], serde_json::json!(text));
        assert_eq!(
            row["encoded_word"],
            serde_json::json!(text),
            "{case} encodes into the modeled bit positions"
        );
        assert_eq!(
            row["observed_word"],
            serde_json::json!(text),
            "{case} returns its own word"
        );
        assert_eq!(row["response"], serde_json::json!("Retired"));
        assert_eq!(row["matches_model"].as_bool(), Some(true));
    }
    // The encoder reproduces the same word for one sampled geometry.
    let sampled = ModeIndirectTable {
        mode: Mode::TableLookUp,
        num_zero_points: 0,
        zero_points: [0, 0],
        entry_size: 5,
        tables: 0,
        table_base: 0,
        access_dimension: 0,
        table_base_mode: false,
        pointer_size: 0,
        zero_point_tail_mode: false,
    };
    assert_eq!(
        u64::from_le_bytes(sampled.encode().expect("word")),
        2 | (5 << 24)
    );
}

#[test]
fn pinned_run_returns_every_table_geometry_through_the_register_file() {
    if !verified() {
        return;
    }
    let rows = evidence()["cases"].as_array().expect("cases").clone();
    let tables: Vec<_> = rows
        .iter()
        .filter(|row| row["group"] == serde_json::json!("table-lookup"))
        .collect();
    assert_eq!(tables.len(), TABLE_CASES, "the table geometry case space");
    for row in &tables {
        assert_eq!(row["command_word"], serde_json::json!("0x16084000"));
        assert_eq!(
            row["observed_registers"],
            row["expected_registers"],
            "{} returns its own argument words",
            row["case"]
        );
        assert_eq!(
            row["expected_response"],
            serde_json::json!("Pending"),
            "{} models the response the pinned opcode sweep establishes",
            row["case"]
        );
        assert_eq!(
            row["response"],
            row["expected_response"],
            "{} answers the modeled response",
            row["case"]
        );
        assert_eq!(row["matches_model"].as_bool(), Some(true));
    }
    let zero = recorded("table-zero-geometry");
    assert_eq!(
        zero["expected_registers"],
        serde_json::json!(["0x0000000000000000", "0x0000000000000000"]),
        "the empty table geometry carries two zero argument words"
    );
    let saturated = recorded("table-saturated-geometry");
    assert_eq!(
        saturated["expected_registers"],
        serde_json::json!(["0xffffffffffffffff", "0xffffffffffffffff"]),
        "the saturated geometry fills both argument words"
    );
}

#[test]
fn the_run_prints_one_line_for_every_enumerated_mode() {
    if !verified() {
        return;
    }
    let rows = evidence()["cases"].as_array().expect("cases").len();
    assert_eq!(
        rows,
        CONVERSION_CASES + MODE_CASES + LOOKUP_CASES + TABLE_CASES,
        "the run covers 184 modes in one session"
    );
    assert_eq!(
        evidence()["cases_missing_their_model"],
        serde_json::json!([]),
        "every case meets its model"
    );
}
