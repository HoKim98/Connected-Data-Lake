//! The pinned native contraction sweep must agree with an independent
//! recomputation of the precision model, and the encoder must place the four
//! main-map fields that select an arithmetic precision: the fetch
//! `type_conversion` nibble in byte `0x0e` and the `DotProductEngine`
//! element-type bytes `feed_data_type` at `0x97`, `mac_tree_types` at `0xea`
//! and `reg_types` at `0xf0`.
//!
//! One run covers two families: the verified-carrier family sweeps each
//! field alone while every other precision field holds the verified BF16
//! 8x16 carrier, and the matched-precision family sweeps the same fields
//! while the whole precision state follows the decoded code.
//!
//! Recovered rules shape the model. The engine decodes
//! `feed_data_type` from two bits, `mac_tree_types` from three and
//! `reg_types` from two, so a byte value above its field width reaches the
//! outcome of the value it shares those bits with. An element-type code names
//! one widened feed width in the order the pinned `FetchTypeConversion` table
//! gives the widths, and the MAC tree publishes the rendering the pinned
//! sweep shows its code reaches.
//! A mode holds its precision state as one set, and three recovered rules
//! give the outcome that set reaches. The fetch `type_conversion` code alone
//! decides the launch, a retiring integer mode contracts the sign-extended
//! feed element against the zero-extended low nibble of the TRF weight byte
//! over eight columns, and the bfloat16 carrier contracts all sixteen columns
//! exactly.
use polytime_machine_npu::arch::furiosa::rngd::{
    dot::{
        self, CONTRACTION_MODES, ConversionCode, DpeTypes, LaneRendering,
        Precision, TYPE_FIELD_VALUES, WIDENED_MODES, Widened,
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

/// Names the probe carries for the rules its rows apply.
const RULES: [&str; 9] = [
    "verified-carrier-lane-evidence",
    "precision-state-travels-together",
    "feed-data-type-bits-0-1",
    "mac-tree-types-bits-0-2",
    "reg-types-bits-0-1",
    "mac-tree-code-beyond-named-widths-holds",
    "conversion-code-stays-open-holds",
    "fetch-conversion-retires-codes-0-1-3",
    "integer-feed-reads-the-weight-low-nibble",
];

/// Rules a matched-precision row anchors on when its byte value equals its
/// own decoded code.
const ANCHOR_RULES: [&str; 4] = [
    "verified-carrier-lane-evidence",
    "precision-state-travels-together",
    "mac-tree-code-beyond-named-widths-holds",
    "fetch-conversion-retires-codes-0-1-3",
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

/// Exact contraction of one fixture row over the columns one precision holds.
fn exact_row(precision: Precision, row: usize) -> i64 {
    (0..precision.columns())
        .map(|column| {
            i64::from(INPUTS[column]) * i64::from(WEIGHT_ROWS[row][column])
        })
        .sum()
}

/// Independent lane word one rendering publishes for one exact contraction.
fn lane_word(rendering: LaneRendering, exact: i64) -> u32 {
    let value = i32::try_from(exact).expect("a fixture contraction fits");
    match rendering {
        LaneRendering::TwosComplement => {
            u32::from_le_bytes(value.to_le_bytes())
        }
        LaneRendering::Bfloat16 => {
            let bits = f32::from(
                i16::try_from(value).expect("a fixture contraction is small"),
            )
            .to_bits();
            assert_eq!(bits & 0xffff, 0, "{value} is exact in bfloat16");
            bits
        }
        LaneRendering::Binary32 => f32::from(
            i16::try_from(value).expect("a fixture contraction is small"),
        )
        .to_bits(),
    }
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

/// Logical weight column the packer places at one physical weight slot.
fn spatial_column(slot: usize) -> usize {
    slot / 2 + 8 * (slot % 2)
}

/// Products one retiring integer conversion forms, as pairs of the logical
/// weight column the TRF byte carries and the source element index the feed
/// presents at the same column. `Int8ToInt9` keeps the source byte pitch, so
/// column `term` pairs weight byte `term` with source byte `term`.
/// `Int4ToInt5` widens each nibble into a byte and clears the byte after it,
/// so the four even columns pair weight byte `2 * term` with source nibble
/// `term`.
fn low_nibble_products(precision: Precision) -> Vec<(usize, usize)> {
    match precision {
        Precision::Int4 => (0..4).map(|term| (2 * term, term)).collect(),
        _ => (0..8).map(|term| (spatial_column(term), term)).collect(),
    }
}

/// Lane words the recovered integer semantics publish, recomputed from the
/// fixture values alone: the zero-extended low nibble of each TRF weight byte
/// against the sign-extended source element of the same column.
fn low_nibble_lanes(precision: Precision) -> [u32; LANES] {
    let mut lanes = [0; LANES];
    for (row, lane) in lanes.iter_mut().enumerate() {
        let total: i32 = low_nibble_products(precision)
            .into_iter()
            .map(|(column, element)| {
                (WEIGHT_ROWS[row][column] & 0xf) * INPUTS[element]
            })
            .sum();
        *lane = u32::from_le_bytes(total.to_le_bytes());
    }
    lanes
}

/// Images one packed precision uploads, from the fixture the probe carries.
fn packed_images(
    precision: Precision,
) -> ([u8; 32], [u8; dot::PACKED_WEIGHT_BYTES]) {
    let mut inputs = [0_u32; 16];
    let mut weights = [[0_u32; 16]; 8];
    let mask = (1_u32 << precision.element_bits()) - 1;
    for column in 0..precision.columns() {
        let value = u32::from_le_bytes(INPUTS[column].to_le_bytes());
        inputs[column] = value & mask;
        for (row, packed) in weights.iter_mut().enumerate() {
            let weight =
                u32::from_le_bytes(WEIGHT_ROWS[row][column].to_le_bytes());
            packed[column] = weight & mask;
        }
    }
    (
        dot::pack_precision_inputs(precision, &inputs).expect("the window"),
        dot::pack_precision_weights(precision, &weights).expect("the image"),
    )
}

/// Outcome the recovered semantics give one matched-precision mode: the lane
/// words it publishes, or `None` when the controller holds it.
fn matched_outcome(
    conversion: ConversionCode,
    types: DpeTypes,
    packed: Precision,
) -> Option<[u32; LANES]> {
    if !dot::conversion_retires(conversion) {
        return None;
    }
    let rendering = dot::rendering_for_code(types.mac_code())?;
    if let Some(precision) = dot::integer_conversion_precision(conversion) {
        assert_eq!(precision, packed, "an integer conversion packs its own");
        return Some(low_nibble_lanes(precision));
    }
    let mut lanes = [0; LANES];
    for (row, lane) in lanes.iter_mut().enumerate() {
        *lane = lane_word(rendering, exact_row(packed, row));
    }
    Some(lanes)
}

#[test]
fn the_recovered_integer_semantics_read_the_uploaded_images() {
    // The module recomputes the recovered lane words from the uploaded
    // window and weight image, and the fixture values reach the same words
    // through the logical column pairs the recovery names.
    for (precision, conversion) in [
        (Precision::Int4, dot::ConversionCode::named(fetch::Conversion::Int4ToInt5)),
        (Precision::Int8, dot::ConversionCode::named(fetch::Conversion::Int8ToInt9)),
    ] {
        assert!(dot::conversion_retires(conversion), "{}", precision.name());
        assert_eq!(
            dot::integer_conversion_precision(conversion),
            Some(precision),
            "{} names its own conversion",
            precision.name()
        );
        let (window, image) = packed_images(precision);
        let lanes = dot::integer_contraction_lanes(conversion, &window, &image)
            .expect("a retiring integer conversion");
        assert_eq!(
            lanes,
            low_nibble_lanes(precision),
            "{} reaches the recovered lane words",
            precision.name()
        );
        // The feed presents one element per column at the source byte pitch,
        // and the Int4 conversion clears the byte after each widened nibble.
        for column in 0..dot::INTEGER_CONTRACTION_COLUMNS {
            let feed = dot::integer_feed_element(conversion, &window, column)
                .expect("a feed column");
            let model = if precision == Precision::Int4 {
                if column % 2 == 0 { INPUTS[column / 2] } else { 0 }
            } else {
                INPUTS[column]
            };
            assert_eq!(feed, model, "{} column {column}", precision.name());
            let weight = dot::integer_weight_element(&image, 0, column)
                .expect("a weight column");
            let carried = if precision == Precision::Int4 {
                WEIGHT_ROWS[0][2 * (column / 2)] & 0xf
            } else {
                WEIGHT_ROWS[0][spatial_column(column)] & 0xf
            };
            if precision == Precision::Int8 || column % 2 == 0 {
                assert_eq!(weight, carried, "{} weight {column}", precision.name());
            }
        }
    }
    // Every other conversion code leaves the integer feed.
    for value in 0..ConversionCode::VALUES {
        let conversion = ConversionCode::new(value).expect("a field value");
        let retires = dot::RETIRING_CONVERSIONS.contains(&value);
        assert_eq!(dot::conversion_retires(conversion), retires, "code {value}");
        let integer = dot::integer_conversion_precision(conversion);
        assert_eq!(integer.is_some(), value == 1 || value == 3, "code {value}");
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
fn the_engine_decodes_each_element_type_byte_from_its_own_low_bits() {
    // A sweep of all 256 values of each byte answers with four distinct lane
    // sets for `feed_data_type`, eight outcomes for `mac_tree_types` and four
    // lane sets for `reg_types`, so the fields are two, three and two bits.
    assert_eq!(dot::FEED_DATA_TYPE_BITS, 2);
    assert_eq!(dot::MAC_TREE_TYPES_BITS, 3);
    assert_eq!(dot::REG_TYPES_BITS, 2);
    for value in 0..=u8::MAX {
        let feed = DpeTypes { feed_data_type: value, ..DpeTypes::BFLOAT16 };
        let mac = DpeTypes { mac_tree_types: value, ..DpeTypes::BFLOAT16 };
        let reg = DpeTypes { reg_types: value, ..DpeTypes::BFLOAT16 };
        assert_eq!(feed.feed_code(), value & 0x03, "feed byte {value}");
        assert_eq!(mac.mac_code(), value & 0x07, "mac byte {value}");
        assert_eq!(reg.reg_code(), value & 0x03, "reg byte {value}");
        assert!(feed.feed_code() <= value, "the code keeps the low bits");
        let carried = DpeTypes {
            feed_data_type: value,
            mac_tree_types: value,
            reg_types: value,
        };
        assert_eq!(
            carried.decoded(),
            DpeTypes {
                feed_data_type: value & 0x03,
                mac_tree_types: value & 0x07,
                reg_types: value & 0x03,
            },
            "byte {value} decodes to its low bits"
        );
        assert_eq!(
            carried.decoded().decoded(),
            carried.decoded(),
            "a decoded triple keeps its codes"
        );
    }
    assert_eq!(DpeTypes::BFLOAT16.decoded(), DpeTypes::BFLOAT16);
}

#[test]
fn every_element_type_code_names_one_widened_feed_width() {
    // The pinned conversion table names five widened feed widths, and the
    // five element-type codes 0 through 4 carry them in that order.
    assert_eq!(Widened::ALL.len(), 5);
    for (index, widened) in Widened::ALL.into_iter().enumerate() {
        let code = u8::try_from(index).expect("a code fits a byte");
        assert_eq!(widened.code(), code, "{} carries code {code}", widened.name());
        assert_eq!(Widened::from_code(code), Some(widened));
    }
    for code in 5..=u8::MAX {
        assert_eq!(
            Widened::from_code(code),
            None,
            "code {code} reaches past the named widths"
        );
        assert!(dot::mode_for_code(code).is_none());
    }
    // The two operand bytes hold two bits, so the operand codes stop at
    // Bfloat16 and the MAC tree alone reaches Float32.
    for widened in Widened::ALL {
        assert_eq!(
            widened.fits_operand_byte(),
            widened != Widened::Float32,
            "{} fits the operand bytes",
            widened.name()
        );
    }
    // One hardware sweep of the `mac_tree_types` byte over the verified
    // carrier pins the rendering each code reaches: codes 0 and 1 answer with
    // two's complement lanes, code 2 with binary32 lanes, code 3 with a
    // bfloat16 word in the high half, and code 4 with binary32 lanes.
    assert_eq!(
        dot::MAC_CODE_RENDERINGS,
        [
            LaneRendering::TwosComplement,
            LaneRendering::TwosComplement,
            LaneRendering::Binary32,
            LaneRendering::Bfloat16,
            LaneRendering::Binary32,
        ]
    );
    for (index, rendering) in dot::MAC_CODE_RENDERINGS.into_iter().enumerate() {
        let code = u8::try_from(index).expect("a code fits a byte");
        assert_eq!(dot::rendering_for_code(code), Some(rendering));
    }
    for code in 5..=u8::MAX {
        assert_eq!(dot::rendering_for_code(code), None, "code {code} holds");
    }
    // The pinned lanes of each `mac_tree_types` code carry the rendering the
    // table names: an integer code clears no float exponent, the bfloat16
    // code clears the low half of every lane, and the binary32 codes keep it.
    for outcome in dot::VERIFIED_CARRIER_MAC {
        let Some(lanes) = outcome.lanes else {
            assert!(outcome.code >= 5, "code {} retires", outcome.code);
            continue;
        };
        let rendering = dot::rendering_for_code(outcome.code)
            .expect("a retiring code names its rendering");
        if rendering == LaneRendering::Bfloat16 {
            assert!(
                lanes.iter().all(|word| word & 0xffff == 0),
                "code {} clears the low half of every lane",
                outcome.code
            );
        }
        if rendering == LaneRendering::TwosComplement {
            assert!(
                lanes.iter().all(|word| {
                    let value = i32::from_le_bytes(word.to_le_bytes());
                    value.abs() < 1 << 20
                }),
                "code {} publishes a small integer in every lane",
                outcome.code
            );
        }
    }
    assert_eq!(LaneRendering::TwosComplement.name(), "twos-complement");
    assert_eq!(LaneRendering::Bfloat16.name(), "bfloat16");
    assert_eq!(LaneRendering::Binary32.name(), "binary32");
    // A bfloat16 lane clears its low half, which the evidence rows show for
    // every lane of the `mac_tree_types` code that names Bfloat16.
    for row in 0..LANES {
        let word =
            lane_word(LaneRendering::Bfloat16, exact_row(Precision::Int4, row));
        assert_eq!(word & 0xffff, 0, "row {row} clears the low half");
    }
}

#[test]
fn every_widened_mode_carries_one_whole_precision_state() {
    assert_eq!(WIDENED_MODES.len(), Widened::ALL.len());
    for (mode, widened) in WIDENED_MODES.into_iter().zip(Widened::ALL) {
        assert_eq!(mode.widened, widened, "the modes follow the code order");
        assert_eq!(mode.types, DpeTypes::for_widened(widened));
        assert_eq!(mode.types.mac_code(), widened.code(), "{}", mode.name);
        assert_eq!(
            mode.types.feed_code(),
            mode.types.reg_code(),
            "{} feeds and reads one operand width",
            mode.name
        );
        let operand = if widened.fits_operand_byte() {
            widened
        } else {
            Widened::Bfloat16
        };
        assert_eq!(mode.types.feed_code(), operand.code(), "{}", mode.name);
        // The conversion the mode carries targets the mode's own width.
        let named = CONTRACTION_MODES
            .into_iter()
            .find(|named| named.conversion == mode.conversion)
            .expect("the mode carries a named conversion");
        assert_eq!(named.widened, Some(widened), "{} targets its width", mode.name);
        assert_eq!(
            named.precision, mode.precision,
            "{} packs the conversion source",
            mode.name
        );
        assert_eq!(
            dot::mode_for_code(widened.code()),
            Some(mode),
            "{} answers its own code",
            mode.name
        );
    }
    // The Float32 row is the verified BF16 8x16 kernel.
    let verified = WIDENED_MODES[WIDENED_MODES.len() - 1];
    assert_eq!(verified.widened, Widened::Float32);
    assert_eq!(verified.types, DpeTypes::BFLOAT16);
    assert_eq!(verified.conversion, ConversionCode::NONE);
    assert_eq!(verified.precision, Precision::Bfloat16);
    // Operand code 3 names bfloat16 operands and reaches the verified mode.
    assert_eq!(dot::mode_for_operand_code(3), Some(verified));
    for code in 0..3_u8 {
        assert_eq!(
            dot::mode_for_operand_code(code),
            dot::mode_for_code(code),
            "operand code {code} names its own width"
        );
    }
    for code in 4..=u8::MAX {
        assert_eq!(
            dot::mode_for_operand_code(code),
            None,
            "operand code {code} reaches past the two-bit field"
        );
    }
    // Every named conversion reaches the precision state its target names.
    for named in CONTRACTION_MODES {
        let mode = dot::mode_for_conversion(named.conversion);
        match named.widened {
            Some(widened) => {
                let mode = mode.expect("a named conversion carries a mode");
                assert_eq!(mode.widened, widened, "{}", named.name);
                assert_eq!(mode.precision, named.precision, "{}", named.name);
                assert_eq!(
                    mode.types,
                    DpeTypes::for_widened(widened),
                    "{} sets the whole triple",
                    named.name
                );
            }
            None => assert_eq!(mode, None, "{} stays open", named.name),
        }
    }
}

#[test]
fn the_sweep_gives_every_mode_one_precision_state_and_one_model() {
    // The probe selects one widened mode per case: an operand byte through
    // its decoded operand code, the MAC byte through its decoded code, and a
    // conversion case through the width its code targets. Each selection
    // supplies the whole precision state and one lane model.
    let mut modes = 0_usize;
    let mut fixed = 0_usize;
    let mut held = 0_usize;
    for value in 0..=u8::MAX {
        for (bits, operand) in [
            (dot::FEED_DATA_TYPE_BITS, true),
            (dot::MAC_TREE_TYPES_BITS, false),
            (dot::REG_TYPES_BITS, true),
        ] {
            let code = value & ((1_u8 << bits) - 1);
            let mode = if operand {
                dot::mode_for_operand_code(code)
            } else {
                dot::mode_for_code(code)
            };
            modes += 1;
            let carrier = mode.unwrap_or(WIDENED_MODES[WIDENED_MODES.len() - 1]);
            let types = if operand {
                carrier.types
            } else {
                DpeTypes { mac_tree_types: value, ..carrier.types }
            };
            match matched_outcome(carrier.conversion, types, carrier.precision) {
                Some(_) => {
                    if value == code
                        && carrier.conversion.code() == 0
                        && carrier.types == DpeTypes::BFLOAT16
                    {
                        fixed += 1;
                    }
                }
                None => held += 1,
            }
        }
    }
    for named in CONTRACTION_MODES {
        modes += 1;
        let mode = dot::mode_for_conversion(named.conversion);
        let carrier = mode.unwrap_or(WIDENED_MODES[WIDENED_MODES.len() - 1]);
        match matched_outcome(named.conversion, carrier.types, carrier.precision)
        {
            Some(_) => {
                if named.conversion.code() == 0 {
                    fixed += 1;
                }
            }
            None => held += 1,
        }
    }
    let family = 3 * TYPE_FIELD_VALUES + usize::from(ConversionCode::VALUES);
    assert_eq!(modes, family, "the matched family covers the mode space");
    assert_eq!(fixed, 4, "the pinned BF16 kernel fixes four rows");
    // The fetch conversion code alone decides the outcome, so every mode
    // whose conversion leaves the retiring trio holds: the 161 Int16 modes,
    // the 33 Float8e4m3 modes and the ten conversion values the matched
    // conversion sweep carries, next to the 96 `mac_tree_types` values that
    // reach past the named widths and conversion code 15.
    assert_eq!(held, 301);
    // The verified-carrier family sweeps the same fields while every other
    // precision field holds the verified BF16 8x16 carrier, so one run covers
    // both families.
    let mut carrier = 0_usize;
    let mut carrier_held = 0_usize;
    for value in 0..=u8::MAX {
        for (bits, table) in [
            (dot::FEED_DATA_TYPE_BITS, &dot::VERIFIED_CARRIER_FEED[..]),
            (dot::MAC_TREE_TYPES_BITS, &dot::VERIFIED_CARRIER_MAC[..]),
            (dot::REG_TYPES_BITS, &dot::VERIFIED_CARRIER_REG[..]),
        ] {
            let code = value & ((1_u8 << bits) - 1);
            let outcome = dot::carrier_outcome(table, code)
                .expect("the pinned sweep covers every decoded code");
            carrier += 1;
            if outcome.lanes.is_none() {
                carrier_held += 1;
            }
        }
    }
    for named in CONTRACTION_MODES {
        let outcome = dot::carrier_outcome(
            &dot::VERIFIED_CARRIER_CONVERSION,
            named.conversion.code(),
        )
        .expect("the pinned sweep covers every conversion code");
        carrier += 1;
        if outcome.lanes.is_none() {
            carrier_held += 1;
        }
    }
    assert_eq!(carrier, family, "the carrier family covers the mode space");
    // Ninety-six `mac_tree_types` values hold the queue, and thirteen of the
    // sixteen fetch conversion codes hold it under the bfloat16 triple.
    assert_eq!(carrier_held, 3 * TYPE_FIELD_VALUES / 8 + 13);
    assert_eq!(modes + carrier, 2 * family, "one run covers both families");
}

#[test]
fn the_pinned_carrier_sweep_names_one_outcome_for_every_decoded_code() {
    // Each table carries one entry per decoded code, in code order, and the
    // codes the verified BF16 8x16 triple names carry the verified lanes.
    for (table, bits) in [
        (&dot::VERIFIED_CARRIER_FEED[..], dot::FEED_DATA_TYPE_BITS),
        (&dot::VERIFIED_CARRIER_MAC[..], dot::MAC_TREE_TYPES_BITS),
        (&dot::VERIFIED_CARRIER_REG[..], dot::REG_TYPES_BITS),
    ] {
        assert_eq!(table.len(), 1 << bits, "the table covers its field");
        for (index, outcome) in table.iter().enumerate() {
            let code = u8::try_from(index).expect("a code fits a byte");
            assert_eq!(outcome.code, code, "the table follows code order");
        }
    }
    assert_eq!(
        dot::VERIFIED_CARRIER_CONVERSION.len(),
        usize::from(ConversionCode::VALUES)
    );
    let verified = dot::VERIFIED_CARRIER_LANES;
    let model: Vec<u32> = (0..LANES).map(bfloat16_lane).collect();
    assert_eq!(verified.to_vec(), model, "the carrier lanes are the BF16 kernel");
    for (table, code) in [
        (&dot::VERIFIED_CARRIER_FEED[..], DpeTypes::BFLOAT16.feed_code()),
        (&dot::VERIFIED_CARRIER_MAC[..], DpeTypes::BFLOAT16.mac_code()),
        (&dot::VERIFIED_CARRIER_REG[..], DpeTypes::BFLOAT16.reg_code()),
        (&dot::VERIFIED_CARRIER_CONVERSION[..], 0),
    ] {
        let outcome = dot::carrier_outcome(table, code)
            .expect("the verified code carries an outcome");
        assert_eq!(
            outcome.lanes,
            Some(verified),
            "code {code} reaches the verified BF16 lanes"
        );
    }
    // Every other lane set differs from the verified one, so a code that
    // reaches the verified lanes names the verified kernel alone.
    for outcome in dot::VERIFIED_CARRIER_MAC {
        if outcome.code != DpeTypes::BFLOAT16.mac_code() {
            assert_ne!(outcome.lanes, Some(verified), "code {}", outcome.code);
        }
    }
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
    // Every widened mode reaches the map as one whole precision state.
    for mode in WIDENED_MODES {
        let map = dot::contraction_configuration(
            0,
            0x1000,
            mode.conversion,
            mode.types,
        )
        .expect("a widened mode configuration");
        assert_eq!(
            map[dot::TYPE_CONVERSION_OFFSET] & 0x0f,
            mode.conversion.code(),
            "{}",
            mode.name
        );
        assert_eq!(map[dot::FEED_DATA_TYPE_OFFSET], mode.types.feed_data_type);
        assert_eq!(map[dot::MAC_TREE_TYPES_OFFSET], mode.types.mac_tree_types);
        assert_eq!(map[dot::REG_TYPES_OFFSET], mode.types.reg_types);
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
        // Byte 200 decodes to the code the low two bits hold.
        assert_eq!(types.feed_code(), 0);
    }
    for mode in WIDENED_MODES {
        let bytes = dot::contraction_task(
            0xc010_9000_00,
            0xc010_9010_00,
            0xc010_9020_00,
            mode.conversion,
            mode.types,
        )
        .expect("a widened mode task");
        assert_eq!(
            bytes[MAP + dot::MAC_TREE_TYPES_OFFSET],
            mode.widened.code(),
            "{} carries its MAC width",
            mode.name
        );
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
        ("feed_data_type_matched", TYPE_FIELD_VALUES),
        ("mac_tree_types_matched", TYPE_FIELD_VALUES),
        ("reg_types_matched", TYPE_FIELD_VALUES),
        ("type_conversion_matched", CONTRACTION_MODES.len()),
    ] {
        let found: Vec<&serde_json::Value> = cases
            .iter()
            .filter(|row| row["group"] == serde_json::json!(group))
            .collect();
        assert_eq!(found.len(), expected, "{group} sweeps its whole field");
    }
    assert_eq!(
        cases.len(),
        2 * (3 * TYPE_FIELD_VALUES + usize::from(ConversionCode::VALUES)),
        "one run covers both families of the whole mode space"
    );
    for value in 0..=u8::MAX {
        for field in ["feed-data-type", "mac-tree-types", "reg-types"] {
            for name in [format!("{field}-{value}"), format!("{field}-{value}-matched")]
            {
                assert!(
                    cases
                        .iter()
                        .any(|row| row["case"] == serde_json::json!(name)),
                    "{name} carries its own row"
                );
            }
        }
    }
    for mode in CONTRACTION_MODES {
        let name = format!("type-conversion-{}-matched", mode.name);
        let row = cases
            .iter()
            .find(|row| row["case"] == serde_json::json!(name))
            .expect("the run records this mode");
        assert_eq!(
            row["type_conversion"].as_u64(),
            Some(u64::from(mode.conversion.code()))
        );
        assert_eq!(
            row["widened_feed"].as_str(),
            mode.widened.map(Widened::name),
            "{name} carries the width its conversion targets"
        );
        if let Some(carried) = dot::mode_for_conversion(mode.conversion) {
            assert_eq!(
                row["packed_precision"].as_str(),
                Some(carried.precision.name())
            );
            assert_eq!(
                row["feed_code"].as_u64(),
                Some(u64::from(carried.types.feed_code()))
            );
            assert_eq!(
                row["mac_code"].as_u64(),
                Some(u64::from(carried.types.mac_code()))
            );
            assert_eq!(
                row["reg_code"].as_u64(),
                Some(u64::from(carried.types.reg_code()))
            );
        }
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
        assert_eq!(row["expected_outcome"].as_str(), Some("retired"), "{name}");
        assert_eq!(row["matches_model"].as_bool(), Some(true), "{name}");
        assert_eq!(
            row["rule"].as_str(),
            Some("verified-carrier-lane-evidence"),
            "{name} stands on the pinned carrier evidence"
        );
        assert_eq!(row["type_conversion"].as_u64(), Some(0), "{name}");
        assert_eq!(row["feed_code"].as_u64(), Some(3), "{name}");
        assert_eq!(row["mac_code"].as_u64(), Some(4), "{name}");
        assert_eq!(row["reg_code"].as_u64(), Some(3), "{name}");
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
            row["model"].as_str(),
            Some("bfloat16/binary32"),
            "{name} names the bfloat16 binary32 model"
        );
    }
    assert_eq!(
        cases.iter().filter(|row| row["required"] == serde_json::json!(true)).count(),
        4,
        "the pinned BF16 kernel fixes four rows"
    );
}

/// Precision one evidence row names for the images the run uploads.
fn packed_of(row: &serde_json::Value) -> Precision {
    let name = row["packed_precision"].as_str().expect("a packed precision");
    Precision::ALL
        .into_iter()
        .find(|precision| precision.name() == name)
        .expect("the run names a known precision")
}

/// Mode one evidence row carries: its fetch conversion code and the three
/// element-type bytes the encoder placed.
fn mode_of(row: &serde_json::Value) -> (ConversionCode, DpeTypes) {
    let byte = |field: &str| {
        u8::try_from(row[field].as_u64().expect("a field value"))
            .expect("a field value fits a byte")
    };
    (
        ConversionCode::new(byte("type_conversion")).expect("a field value"),
        DpeTypes {
            feed_data_type: byte("feed_data_type"),
            mac_tree_types: byte("mac_tree_types"),
            reg_types: byte("reg_types"),
        },
    )
}

/// Lane words one evidence row publishes.
fn observed_of(row: &serde_json::Value, field: &str) -> Vec<u64> {
    row[field]
        .as_array()
        .expect("lane words")
        .iter()
        .map(|word| word.as_u64().expect("a lane word"))
        .collect()
}

#[test]
fn every_matched_mode_publishes_the_recovered_model() {
    if !pinned() {
        return;
    }
    // The matched-precision family carries the recovered semantics: the
    // fetch conversion code alone decides the outcome, a retiring integer
    // mode publishes the low-nibble contraction of the uploaded images, and
    // the bfloat16 carrier contracts all sixteen columns exactly. Each row
    // publishes exactly the lane words the module computes.
    let mut supplied = 0_usize;
    let mut retired = 0_usize;
    let mut held = 0_usize;
    for row in rows() {
        let group = row["group"].as_str().unwrap_or_default().to_owned();
        if !group.ends_with("_matched") {
            continue;
        }
        let name = row["case"].as_str().unwrap_or_default().to_owned();
        let (conversion, types) = mode_of(&row);
        let packed = packed_of(&row);
        let model = matched_outcome(conversion, types, packed);
        // An integer row carries the window the probe uploaded, which the
        // module packs from the same fixture the model contracts.
        if matches!(packed, Precision::Int4 | Precision::Int8) {
            let window: Vec<u64> = packed_images(packed)
                .0
                .into_iter()
                .map(u64::from)
                .collect();
            assert_eq!(
                observed_of(&row, "source_window"),
                window,
                "{name} uploads the window its precision packs"
            );
        }
        if row["matches_model"].as_bool() == Some(false) {
            supplied += 1;
        }
        match model {
            Some(lanes) => {
                retired += 1;
                assert_eq!(
                    row["outcome"].as_str(),
                    Some("retired"),
                    "{name} retires under the recovered semantics"
                );
                let words: Vec<u64> =
                    lanes.into_iter().map(u64::from).collect();
                assert_eq!(
                    observed_of(&row, "observed_lanes"),
                    words,
                    "{name} publishes the recovered lane words"
                );
                let rendering =
                    dot::rendering_for_code(types.mac_code()).expect("a code");
                assert_eq!(
                    row["lane_rendering"].as_str(),
                    Some(rendering.name()),
                    "{name} renders the way its MAC code publishes"
                );
            }
            None => {
                held += 1;
                assert_eq!(
                    row["outcome"].as_str(),
                    Some("held"),
                    "{name} holds under the recovered semantics"
                );
                assert!(row["error"].is_string(), "{name} names why it holds");
                assert_eq!(row["required"].as_bool(), Some(false), "{name}");
            }
        }
    }
    let family = 3 * TYPE_FIELD_VALUES + usize::from(ConversionCode::VALUES);
    assert_eq!(retired + held, family, "the matched family covers its space");
    assert_eq!(held, 301, "the holding conversion codes carry 301 modes");
    // The 322 integer modes and the 204 holding modes are the rows the
    // recovered semantics supply, which the evidence file counts.
    assert_eq!(supplied, 526, "the recovered semantics supply 526 modes");
    assert_eq!(
        evidence()["modes_the_recovered_semantics_supply"].as_u64(),
        Some(526),
        "the evidence counts the modes the recovery supplies"
    );
    // Each recovered lane model reaches exactly the rows its precision names.
    let models = evidence()["recovered_lane_models"].clone();
    for precision in [Precision::Int4, Precision::Int8] {
        let words: Vec<u64> =
            low_nibble_lanes(precision).into_iter().map(u64::from).collect();
        let named = format!("{}/twos-complement", precision.name());
        assert_eq!(
            observed_of(&models, &named),
            words,
            "{named} carries the recovered lane words"
        );
    }
}

#[test]
fn every_pinned_mode_carries_one_model_and_names_its_rule() {
    if !pinned() {
        return;
    }
    for row in rows() {
        let name = row["case"].as_str().unwrap_or_default().to_owned();
        let group = row["group"].as_str().unwrap_or_default().to_owned();
        if !group.ends_with("_matched") {
            assert_eq!(
                row["matches_model"].as_bool(),
                Some(true),
                "{name} reaches its model"
            );
        }
        let rule = row["rule"].as_str().expect("every row names its rule");
        assert!(RULES.contains(&rule), "{name} names the known rule {rule}");
        assert!(
            row["rule_statement"]
                .as_str()
                .is_some_and(|statement| statement.len() > 16),
            "{name} states the rule it applies"
        );
        let exact = row["exact_contraction"].as_array().expect("exact values");
        assert_eq!(exact.len(), LANES, "every lane carries its exact value");
        let models = row["candidate_models"]
            .as_object()
            .expect("every row carries its model map");
        // The run judges each mode against the prediction it carried, and
        // the flag says whether the prediction and the hardware agree.
        let carried = match row["expected_outcome"].as_str() {
            Some("held") => {
                assert!(models.is_empty(), "{name} holds without a lane model");
                None
            }
            Some("retired") => {
                assert_eq!(models.len(), 1, "{name} carries exactly one model");
                let expected =
                    row["expected_lanes"].as_array().expect("lane model");
                assert_eq!(expected.len(), LANES, "{name} models every lane");
                let named = row["model"].as_str().expect("the model name");
                assert_eq!(
                    models.get(named),
                    Some(&row["expected_lanes"]),
                    "{name} names the model it carries"
                );
                Some(observed_of(&row, "expected_lanes"))
            }
            _ => panic!("{name} carries an expected outcome"),
        };
        let reached = match row["outcome"].as_str() {
            Some("held") => {
                assert!(row["error"].is_string(), "{name} names why it holds");
                assert_eq!(
                    row["required"].as_bool(),
                    Some(false),
                    "{name} stays open in the pinned evidence"
                );
                None
            }
            Some("retired") => Some(observed_of(&row, "observed_lanes")),
            _ => panic!("{name} carries an outcome"),
        };
        assert_eq!(
            row["matches_model"].as_bool(),
            Some(carried == reached),
            "{name} names whether its prediction reaches the hardware"
        );
        // The module predicts the hardware bits of every matched mode, and
        // the pinned carrier outcome predicts the rest.
        if group.ends_with("_matched") {
            let (conversion, types) = mode_of(&row);
            let recovered = matched_outcome(conversion, types, packed_of(&row))
                .map(|lanes| lanes.into_iter().map(u64::from).collect());
            assert_eq!(recovered, reached, "{name} publishes the recovery");
        } else {
            assert_eq!(carried, reached, "{name} publishes its model");
        }
    }
}

#[test]
fn the_pinned_sweep_reads_every_element_type_byte_from_its_low_bits() {
    if !pinned() {
        return;
    }
    let cases = rows();
    for (group, field, bits) in [
        ("feed_data_type", "feed_data_type", dot::FEED_DATA_TYPE_BITS),
        ("mac_tree_types", "mac_tree_types", dot::MAC_TREE_TYPES_BITS),
        ("reg_types", "reg_types", dot::REG_TYPES_BITS),
        ("feed_data_type_matched", "feed_data_type", dot::FEED_DATA_TYPE_BITS),
        ("mac_tree_types_matched", "mac_tree_types", dot::MAC_TREE_TYPES_BITS),
        ("reg_types_matched", "reg_types", dot::REG_TYPES_BITS),
    ] {
        let mask = u64::from((1_u32 << bits) - 1);
        let alias = match field {
            "feed_data_type" => "feed-data-type-bits-0-1",
            "mac_tree_types" => "mac-tree-types-bits-0-2",
            _ => "reg-types-bits-0-1",
        };
        let mut anchors: std::collections::BTreeMap<u64, &serde_json::Value> =
            std::collections::BTreeMap::new();
        for row in cases
            .iter()
            .filter(|row| row["group"] == serde_json::json!(group))
        {
            let value = row[field].as_u64().expect("the swept byte value");
            let code = value & mask;
            let anchor = anchors.entry(code).or_insert(row);
            assert_eq!(
                row["outcome"], anchor["outcome"],
                "{group} byte {value} shares the outcome of code {code}"
            );
            assert_eq!(
                row["observed_lanes"], anchor["observed_lanes"],
                "{group} byte {value} shares the lanes of code {code}"
            );
            // A byte value above the field width applies the alias rule, and
            // a value that equals its own code applies an anchor rule.
            if value == code {
                let rule = row["rule"].as_str().expect("the row names a rule");
                assert!(
                    ANCHOR_RULES.contains(&rule)
                        || rule == "integer-feed-reads-the-weight-low-nibble",
                    "{group} code {code} anchors on {rule}"
                );
            } else {
                assert_eq!(
                    row["rule"].as_str(),
                    Some(alias),
                    "{group} byte {value} applies the alias rule"
                );
            }
        }
        let codes = usize::try_from(mask + 1).expect("a small field");
        assert_eq!(anchors.len(), codes, "{group} decodes {codes} codes");
    }
}

#[test]
fn the_fixture_rows_separate_every_output_lane() {
    // Each output row contracts to its own small integer, so a lane word
    // names its own row and a permuted or duplicated lane shows up as a miss.
    let sums: Vec<i64> = (0..LANES)
        .map(|row| exact_row(Precision::Bfloat16, row))
        .collect();
    assert_eq!(sums, vec![0, 1, -1, 2, -2, 3, -3, 4]);
    let mut seen = sums.clone();
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), LANES, "every lane carries its own value");
    // The eight-column Float32 geometry also separates its lanes.
    let wide: Vec<i64> =
        (0..LANES).map(|row| exact_row(Precision::Float32, row)).collect();
    let mut distinct = wide.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), LANES, "the wide geometry separates its lanes");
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
    // Every rendering holds every fixture contraction exactly, so one mode
    // carries one lane model.
    for mode in WIDENED_MODES {
        let rendering = dot::rendering_for_code(mode.types.mac_code())
            .expect("a named width names its rendering");
        for row in 0..LANES {
            let exact = exact_row(mode.precision, row);
            let word = lane_word(rendering, exact);
            match rendering {
                LaneRendering::TwosComplement => {
                    let value = i32::from_le_bytes(word.to_le_bytes());
                    assert_eq!(i64::from(value), exact, "{}", mode.name);
                }
                _ => {
                    let value = f32::from_bits(word);
                    let restored = i64::from(
                        i32::try_from(exact).expect("a small contraction"),
                    );
                    assert_eq!(
                        f64::from(value),
                        f64::from(
                            i32::try_from(restored).expect("a small value")
                        ),
                        "{}",
                        mode.name
                    );
                }
            }
        }
    }
}
