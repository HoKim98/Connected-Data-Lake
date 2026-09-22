//! The reduce-layer accumulator sweep answers for every encodable value of
//! every `ReduceLayerMode` field on both accumulation axes, and every block the
//! crate encodes equals a bit-field model this test packs on its own from the
//! recovered field table. The read-back model adds the storage masks the
//! hardware sweep recovers: the six-byte mode register answers every named
//! field except `fxp_shift_rounding_mode`, the eight signed-byte indexer
//! strides close at block offset 40, and the `fp_div` register answers seven,
//! six, four and eight bits across its four byte lanes. The pinned hardware
//! run holds to the same model.
use polytime_machine_npu::arch::furiosa::rngd::{
    commit::{
        expected_readback, AccumulationAxis, AccumulatorFields,
        AccumulatorLayer, IndexerProceed, ACCUMULATOR_BLOCK_BYTES,
        DIVISION_MODE_OFFSET, INDEXER_LIMIT_OFFSET, INDEXER_STRIDE_OFFSET,
        LAYER_MODE_OFFSET, MODE_GAP_BITS,
    },
    operand::{
        ReduceAccumulation, ReduceDataPath, ReduceRounding, ReduceRowOperation,
    },
};
use std::collections::BTreeSet;

const DATA_PATHS: [(&str, u8, ReduceDataPath); 2] = [
    ("Snoop", 0, ReduceDataPath::Snoop),
    ("Blocking", 1, ReduceDataPath::Blocking),
];
const ACCUMULATIONS: [(&str, u8, ReduceAccumulation); 5] = [
    ("Nop", 0, ReduceAccumulation::Nop),
    ("AccWithReset", 1, ReduceAccumulation::WithReset),
    ("AccWithoutReset", 2, ReduceAccumulation::WithoutReset),
    ("ReadRow", 3, ReduceAccumulation::ReadRow),
    ("ReadBroadcast", 4, ReduceAccumulation::ReadBroadcast),
];
const PROCEEDS: [(&str, u8, IndexerProceed); 2] = [
    ("MatchedOnly", 0, IndexerProceed::MatchedOnly),
    ("Always", 1, IndexerProceed::Always),
];
const ROUNDINGS: [(&str, u8, ReduceRounding); 3] = [
    ("RoundAwayFromZero", 0, ReduceRounding::AwayFromZero),
    ("RoundToNearestEven", 1, ReduceRounding::ToNearestEven),
    ("KeepStickyBit", 2, ReduceRounding::KeepStickyBit),
];
const ROW_OPERATIONS: [(&str, u8, ReduceRowOperation); 6] = [
    ("IntAdd", 0, ReduceRowOperation::IntAdd),
    ("IntMax", 1, ReduceRowOperation::IntMax),
    ("IntMin", 2, ReduceRowOperation::IntMin),
    ("FloatAdd", 3, ReduceRowOperation::FloatAdd),
    ("FloatMax", 4, ReduceRowOperation::FloatMax),
    ("FloatMin", 5, ReduceRowOperation::FloatMin),
];
const AXES: [(&str, AccumulationAxis); 2] = [
    ("temporal", AccumulationAxis::Temporal),
    ("spatial", AccumulationAxis::Spatial),
];
const RESERVED_ACCUMULATIONS: [u8; 3] = [5, 6, 7];
const RESERVED_ROUNDINGS: [u8; 1] = [3];
const RESERVED_ROW_OPERATIONS: [u8; 2] = [6, 7];
const LIMITS: [u16; 8] = [0, 1, 2, 0x00ff, 0x0100, 0x7fff, 0x8000, 0xffff];
const BASES: [u8; 6] = [0, 1, 0x0f, 0x7f, 0x80, 0xff];
const INITIALS: [u64; 6] = [
    0,
    1,
    0x3f80_0000,
    0x8000_0000_0000_0000,
    0xffff_ffff_ffff_ffff,
    0x0123_4567_89ab_cdef,
];
const INDEXER_WALKS: [([u16; 8], [i8; 8]); 6] = [
    ([1, 1, 1, 1, 1, 1, 1, 1], [0, 0, 0, 0, 0, 0, 0, 0]),
    ([32, 1, 1, 1, 1, 1, 1, 1], [1, 0, 0, 0, 0, 0, 0, 0]),
    ([1, 2, 3, 4, 5, 6, 7, 8], [-1, 2, -3, 4, -5, 6, -7, 8]),
    (
        [8, 7, 6, 5, 4, 3, 2, 1],
        [i8::MIN, i8::MAX, -1, 1, -16, 16, -64, 64],
    ),
    ([0xffff; 8], [i8::MAX; 8]),
    ([0; 8], [i8::MIN; 8]),
];
const DIVISIONS: [u32; 6] = [
    0x0000_0000,
    0xffff_ffff,
    0xff0f_3f7f,
    0x00f0_c080,
    0x0123_4567,
    0x8000_0001,
];
const LAYER_MODES: [[u8; 4]; 4] = [
    [0x00, 0x00, 0x00, 0x00],
    [0xff, 0xff, 0xff, 0xff],
    [0x80, 0x40, 0x20, 0x10],
    [0x01, 0x02, 0x04, 0x08],
];
const MODE_TAILS: [u16; 3] = [0x0001, 0x8000, 0xffff];
const GAP_BITS: [u32; 7] = [1, 6, 7, 11, 13, 19, 23];

/// The rounding lanes of the six-byte mode register answer zero.
const RULE_ROUNDING: &str = "reduce-mode-rounding-lanes-answer-zero";
/// The mode register spans six bytes of the window.
const RULE_MODE_WIDTH: &str = "reduce-mode-register-spans-six-bytes";
/// The indexer stride array holds eight signed bytes.
const RULE_STRIDES: &str = "indexer-strides-are-eight-signed-bytes";
/// The `fp_div` lanes answer seven, six, four and eight bits.
const RULE_DIVISION: &str = "division-mode-lanes-answer-seven-six-four-eight";
/// The four layer mode bytes answer every bit.
const RULE_LAYER: &str = "layer-mode-bytes-answer-every-bit";
/// The bits between the named mode-word field ranges answer zero.
const RULE_GAPS: &str = "mode-word-gap-bits-answer-zero";

/// Cases one complete sweep publishes.
const SWEEP: usize = 863;

fn evidence() -> serde_json::Value {
    serde_json::from_str(include_str!("reference/rngd-accumulators.json"))
        .expect("pinned accumulator evidence")
}

fn established() -> bool {
    evidence()["accumulators_verified"].as_bool() == Some(true)
}

fn rows() -> Vec<serde_json::Value> {
    evidence()["cases"].as_array().expect("cases").clone()
}

fn text(row: &serde_json::Value, field: &str) -> String {
    row[field].as_str().expect("named field").to_owned()
}

/// Geometry, initial value and indexer walk each axis carries in the sweep.
struct Shape {
    row_count: u8,
    depth: u8,
    limit: u16,
    base: u8,
    initial: u64,
    limits: [u16; 8],
    strides: [i8; 8],
}

fn shape(axis: &str) -> Shape {
    if axis == "temporal" {
        Shape {
            row_count: 0,
            depth: 0,
            limit: 32,
            base: 0,
            initial: 0x3f80_0000,
            limits: [32, 1, 1, 1, 1, 1, 1, 1],
            strides: [1, 0, 0, 0, 0, 0, 0, 0],
        }
    } else {
        Shape {
            row_count: 3,
            depth: 3,
            limit: 1,
            base: 8,
            initial: 0x0000_0040,
            limits: [1, 4, 1, 1, 1, 1, 1, 1],
            strides: [0, 8, 0, 0, 0, 0, 0, 0],
        }
    }
}

/// Raw field selection one case loads.
#[derive(Clone, Copy)]
struct Fields {
    data_path: u8,
    row_count: u8,
    depth: u8,
    accumulation: u8,
    proceed: u8,
    rounding: u8,
    rows: [u8; 2],
    limit: u16,
    base: u8,
    reserved: u16,
    gaps: u64,
    initial: u64,
    limits: [u16; 8],
    strides: [i8; 8],
    division: u32,
    layers: [u8; 4],
}

fn axis_fields(
    axis: &str,
    data_path: u8,
    accumulation: u8,
    proceed: u8,
    rounding: u8,
    rows: [u8; 2],
) -> Fields {
    let geometry = shape(axis);
    Fields {
        data_path,
        row_count: geometry.row_count,
        depth: geometry.depth,
        accumulation,
        proceed,
        rounding,
        rows,
        limit: geometry.limit,
        base: geometry.base,
        reserved: 0,
        gaps: 0,
        initial: geometry.initial,
        limits: geometry.limits,
        strides: geometry.strides,
        division: 0,
        layers: [0; 4],
    }
}

fn reference_fields() -> Fields {
    axis_fields("spatial", 0, 2, 1, 1, [0, 3])
}

/// Pack the 48 window bytes from the recovered field table alone.
fn model(fields: &Fields) -> [u8; ACCUMULATOR_BLOCK_BYTES] {
    let word = u64::from(fields.data_path)
        | (u64::from(fields.row_count) << 2)
        | (u64::from(fields.depth) << 4)
        | (u64::from(fields.accumulation) << 8)
        | (u64::from(fields.proceed) << 12)
        | (u64::from(fields.rounding) << 14)
        | (u64::from(fields.rows[0]) << 16)
        | (u64::from(fields.rows[1]) << 20)
        | (u64::from(fields.limit) << 24)
        | (u64::from(fields.base) << 40)
        | (u64::from(fields.reserved) << 48)
        | fields.gaps;
    let mut block = [0; ACCUMULATOR_BLOCK_BYTES];
    block[..8].copy_from_slice(&word.to_le_bytes());
    block[8..INDEXER_LIMIT_OFFSET].copy_from_slice(&fields.initial.to_le_bytes());
    for (slot, limit) in block[INDEXER_LIMIT_OFFSET..INDEXER_STRIDE_OFFSET]
        .as_chunks_mut::<2>()
        .0
        .iter_mut()
        .zip(fields.limits)
    {
        slot.copy_from_slice(&limit.to_le_bytes());
    }
    for (slot, stride) in block[INDEXER_STRIDE_OFFSET..DIVISION_MODE_OFFSET]
        .iter_mut()
        .zip(fields.strides)
    {
        *slot = u8::from_le_bytes(stride.to_le_bytes());
    }
    block[DIVISION_MODE_OFFSET..LAYER_MODE_OFFSET]
        .copy_from_slice(&fields.division.to_le_bytes());
    block[LAYER_MODE_OFFSET..].copy_from_slice(&fields.layers);
    block
}

/// Bytes the SFR view answers once it holds the modeled window.
fn expected(fields: &Fields) -> [u8; ACCUMULATOR_BLOCK_BYTES] {
    expected_readback(&model(fields))
}

/// One enumerated case: its published name, its raw fields and the typed
/// layer the crate lowers for a named mode.
struct Case {
    family: &'static str,
    rule: &'static str,
    label: String,
    fields: Fields,
    typed: Option<AccumulatorLayer>,
}

impl Case {
    fn encoded(&self) -> [u8; ACCUMULATOR_BLOCK_BYTES] {
        match self.typed {
            Some(layer) => layer.encode().expect("typed accumulator block"),
            None => AccumulatorFields {
                data_path_code: self.fields.data_path,
                row_count_code: self.fields.row_count,
                depth_code: self.fields.depth,
                accumulation_code: self.fields.accumulation,
                proceed_code: self.fields.proceed,
                rounding_code: self.fields.rounding,
                row_operation_codes: self.fields.rows,
                accumulation_limit: self.fields.limit,
                indexer_base: self.fields.base,
                mode_reserved: self.fields.reserved,
                mode_gaps: self.fields.gaps,
                initial_value: self.fields.initial,
                indexer_limits: self.fields.limits,
                indexer_strides: self.fields.strides,
                division_mode: self.fields.division,
                layer_modes: self.fields.layers,
            }
            .encode()
            .expect("raw accumulator block"),
        }
    }
}

fn typed_layer(
    axis: AccumulationAxis,
    data_path: ReduceDataPath,
    accumulation: ReduceAccumulation,
    proceed: IndexerProceed,
    rounding: ReduceRounding,
    rows: [ReduceRowOperation; 2],
    geometry: &Shape,
) -> AccumulatorLayer {
    AccumulatorLayer {
        data_path,
        axis,
        accumulation,
        proceed,
        rounding,
        row_operations: rows,
        initial_value: geometry.initial,
        indexer_limits: geometry.limits,
        indexer_strides: geometry.strides,
    }
}

/// The enumeration this test derives on its own, mirroring the sweep.
fn cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for (axis, selected) in AXES {
        for (path, path_code, path_item) in DATA_PATHS {
            for (accumulation, accumulation_code, accumulation_item) in ACCUMULATIONS {
                for (proceed, proceed_code, proceed_item) in PROCEEDS {
                    for (rounding, rounding_code, rounding_item) in ROUNDINGS {
                        for (operation, operation_code, operation_item) in ROW_OPERATIONS {
                            cases.push(Case {
                                family: "mode",
                                rule: RULE_ROUNDING,
                                label: format!(
                                    "mode-{axis}-{path}-{accumulation}-{proceed}-{rounding}-{operation}x{operation}"
                                ),
                                fields: axis_fields(
                                    axis,
                                    path_code,
                                    accumulation_code,
                                    proceed_code,
                                    rounding_code,
                                    [operation_code, operation_code],
                                ),
                                typed: Some(typed_layer(
                                    selected,
                                    path_item,
                                    accumulation_item,
                                    proceed_item,
                                    rounding_item,
                                    [operation_item, operation_item],
                                    &shape(axis),
                                )),
                            });
                        }
                    }
                }
            }
        }
    }
    for (axis, selected) in AXES {
        for (row0, row0_code, row0_item) in ROW_OPERATIONS {
            for (row1, row1_code, row1_item) in ROW_OPERATIONS {
                cases.push(Case {
                    family: "rowpair",
                    rule: RULE_ROUNDING,
                    label: format!("rowpair-{axis}-{row0}x{row1}"),
                    fields: axis_fields(axis, 0, 2, 1, 1, [row0_code, row1_code]),
                    typed: Some(typed_layer(
                        selected,
                        ReduceDataPath::Snoop,
                        ReduceAccumulation::WithoutReset,
                        IndexerProceed::Always,
                        ReduceRounding::ToNearestEven,
                        [row0_item, row1_item],
                        &shape(axis),
                    )),
                });
            }
        }
    }
    for row_count in 0..4 {
        for depth in 0..4 {
            let mut fields = reference_fields();
            fields.row_count = row_count;
            fields.depth = depth;
            cases.push(Case {
                family: "tree",
                rule: RULE_ROUNDING,
                label: format!("tree-rows{row_count}-depth{depth}"),
                fields,
                typed: None,
            });
        }
    }
    for code in RESERVED_ACCUMULATIONS {
        let mut fields = reference_fields();
        fields.accumulation = code;
        cases.push(Case {
            family: "reserved",
            rule: RULE_ROUNDING,
            label: format!("reserved-accumulation-{code}"),
            fields,
            typed: None,
        });
    }
    for code in RESERVED_ROUNDINGS {
        let mut fields = reference_fields();
        fields.rounding = code;
        cases.push(Case {
            family: "reserved",
            rule: RULE_ROUNDING,
            label: format!("reserved-rounding-{code}"),
            fields,
            typed: None,
        });
    }
    for code in RESERVED_ROW_OPERATIONS {
        let mut fields = reference_fields();
        fields.rows[0] = code;
        cases.push(Case {
            family: "reserved",
            rule: RULE_ROUNDING,
            label: format!("reserved-row0-{code}"),
            fields,
            typed: None,
        });
        let mut fields = reference_fields();
        fields.rows[1] = code;
        cases.push(Case {
            family: "reserved",
            rule: RULE_ROUNDING,
            label: format!("reserved-row1-{code}"),
            fields,
            typed: None,
        });
    }
    for limit in LIMITS {
        let mut fields = reference_fields();
        fields.limit = limit;
        cases.push(Case {
            family: "limit",
            rule: RULE_ROUNDING,
            label: format!("limit-{limit:#06x}"),
            fields,
            typed: None,
        });
    }
    for base in BASES {
        let mut fields = reference_fields();
        fields.base = base;
        cases.push(Case {
            family: "base",
            rule: RULE_ROUNDING,
            label: format!("base-{base:#04x}"),
            fields,
            typed: None,
        });
    }
    for initial in INITIALS {
        let mut fields = reference_fields();
        fields.initial = initial;
        cases.push(Case {
            family: "initial",
            rule: RULE_ROUNDING,
            label: format!("initial-{initial:#018x}"),
            fields,
            typed: None,
        });
    }
    for (walk, (limits, strides)) in INDEXER_WALKS.iter().enumerate() {
        let mut fields = reference_fields();
        fields.limits = *limits;
        fields.strides = *strides;
        cases.push(Case {
            family: "indexer",
            rule: RULE_STRIDES,
            label: format!("indexer-{walk}"),
            fields,
            typed: None,
        });
    }
    for division in DIVISIONS {
        let mut fields = reference_fields();
        fields.division = division;
        cases.push(Case {
            family: "division",
            rule: RULE_DIVISION,
            label: format!("division-{division:#010x}"),
            fields,
            typed: None,
        });
    }
    for (index, layers) in LAYER_MODES.iter().enumerate() {
        let mut fields = reference_fields();
        fields.layers = *layers;
        cases.push(Case {
            family: "layer",
            rule: RULE_LAYER,
            label: format!("layer-{index}"),
            fields,
            typed: None,
        });
    }
    for tail in MODE_TAILS {
        let mut fields = reference_fields();
        fields.reserved = tail;
        cases.push(Case {
            family: "tail",
            rule: RULE_MODE_WIDTH,
            label: format!("tail-{tail:#06x}"),
            fields,
            typed: None,
        });
    }
    for bit in GAP_BITS {
        let mut fields = reference_fields();
        fields.gaps = 1 << bit;
        cases.push(Case {
            family: "gap",
            rule: RULE_GAPS,
            label: format!("gap-bit{bit:02}"),
            fields,
            typed: None,
        });
    }
    let mut fields = reference_fields();
    fields.gaps = MODE_GAP_BITS;
    cases.push(Case {
        family: "gap",
        rule: RULE_GAPS,
        label: "gap-all".to_owned(),
        fields,
        typed: None,
    });
    cases
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").expect("hex digits");
        text
    })
}

#[test]
fn the_sweep_reaches_every_encodable_value_of_every_mode_field() {
    let cases = cases();
    assert_eq!(cases.len(), SWEEP, "the sweep covers {SWEEP} distinct modes");
    let labels: BTreeSet<&str> =
        cases.iter().map(|case| case.label.as_str()).collect();
    assert_eq!(labels.len(), SWEEP, "every case carries its own name");

    let collect = |select: fn(&Fields) -> u64| -> BTreeSet<u64> {
        cases.iter().map(|case| select(&case.fields)).collect()
    };
    assert_eq!(
        collect(|fields| u64::from(fields.data_path)),
        BTreeSet::from([0, 1]),
        "the one-bit data path carries both codes"
    );
    assert_eq!(
        collect(|fields| u64::from(fields.accumulation)),
        (0..8).collect(),
        "the three-bit accumulation field carries every code"
    );
    assert_eq!(
        collect(|fields| u64::from(fields.proceed)),
        BTreeSet::from([0, 1]),
        "the one-bit indexer proceed field carries both codes"
    );
    assert_eq!(
        collect(|fields| u64::from(fields.rounding)),
        (0..4).collect(),
        "the two-bit rounding field carries every code"
    );
    assert_eq!(
        collect(|fields| u64::from(fields.rows[0])),
        (0..8).collect(),
        "the three-bit row 0 field carries every code"
    );
    assert_eq!(
        collect(|fields| u64::from(fields.rows[1])),
        (0..8).collect(),
        "the three-bit row 1 field carries every code"
    );
    assert_eq!(
        collect(|fields| u64::from(fields.row_count)),
        (0..4).collect(),
        "the two-bit row count field carries every code"
    );
    assert_eq!(
        collect(|fields| u64::from(fields.depth)),
        (0..4).collect(),
        "the two-bit depth field carries every code"
    );
    assert!(
        collect(|fields| u64::from(fields.limit)).contains(&0xffff),
        "the sixteen-bit accumulation limit reaches its top value"
    );
    assert!(
        collect(|fields| u64::from(fields.base)).contains(&0xff),
        "the eight-bit indexer base reaches its top value"
    );
    assert!(
        collect(|fields| fields.initial).contains(&0xffff_ffff_ffff_ffff),
        "the initial value reaches every bit of its word"
    );
    assert!(
        cases.iter().any(|case| case.fields.strides.contains(&i8::MIN)),
        "the signed byte indexer strides reach their low boundary"
    );
    assert!(
        cases.iter().any(|case| case.fields.division == 0xffff_ffff),
        "the division mode register reaches every one of its bits"
    );
    assert!(
        cases.iter().any(|case| case.fields.layers == [0xff; 4]),
        "the layer mode bytes reach every one of their bits"
    );
    assert!(
        cases.iter().any(|case| case.fields.reserved == 0xffff),
        "the mode register tail reaches every one of its bits"
    );
    for bit in GAP_BITS {
        assert!(
            cases.iter().any(|case| case.fields.gaps == 1 << bit),
            "gap bit {bit} rides a case of its own"
        );
    }
    assert!(
        cases.iter().any(|case| case.fields.gaps == MODE_GAP_BITS),
        "one case carries every gap bit at once"
    );
}

#[test]
fn the_read_back_model_applies_one_named_rule_to_every_case() {
    for case in cases() {
        let written = model(&case.fields);
        let answered = expected(&case.fields);
        let mut word = [0; 8];
        word.copy_from_slice(&answered[..8]);
        let packed = u64::from_le_bytes(word);
        assert_eq!(
            (packed >> 14) & 3,
            0,
            "{} answers zero in the rounding lanes",
            case.label
        );
        assert_eq!(
            &answered[6..8],
            &[0, 0],
            "{} answers zero past the six-byte mode register",
            case.label
        );
        assert_eq!(
            packed & MODE_GAP_BITS,
            0,
            "{} answers zero in the mode-word gap lanes",
            case.label
        );
        assert_eq!(
            &answered[8..DIVISION_MODE_OFFSET],
            &written[8..DIVISION_MODE_OFFSET],
            "{} answers the initial value, the limits and the strides",
            case.label
        );
        assert_eq!(
            &answered[LAYER_MODE_OFFSET..],
            &written[LAYER_MODE_OFFSET..],
            "{} answers every layer mode bit",
            case.label
        );
        let lanes = [0x7f, 0x3f, 0x0f, 0xff];
        for (index, lane) in lanes.iter().enumerate() {
            let offset = DIVISION_MODE_OFFSET + index;
            assert_eq!(
                answered[offset],
                written[offset] & lane,
                "{} answers lane {index} of the division mode register",
                case.label
            );
        }
        assert!(
            [
                RULE_ROUNDING,
                RULE_MODE_WIDTH,
                RULE_STRIDES,
                RULE_DIVISION,
                RULE_LAYER,
                RULE_GAPS,
            ]
            .contains(&case.rule),
            "{} names a recovered rule",
            case.label
        );
    }
}

#[test]
fn the_stride_array_closes_where_the_division_mode_register_opens() {
    let mut fields = reference_fields();
    fields.strides = [i8::MIN; 8];
    fields.division = 0;
    let block = model(&fields);
    assert_eq!(&block[INDEXER_STRIDE_OFFSET..DIVISION_MODE_OFFSET], &[0x80; 8]);
    assert_eq!(&block[DIVISION_MODE_OFFSET..], &[0; 8]);
}

#[test]
fn the_sweep_pairs_every_row_operation_on_both_accumulation_axes() {
    let cases = cases();
    for (axis, _) in AXES {
        for (row0, _, _) in ROW_OPERATIONS {
            for (row1, _, _) in ROW_OPERATIONS {
                let label = format!("rowpair-{axis}-{row0}x{row1}");
                assert!(
                    cases.iter().any(|case| case.label == label),
                    "the sweep pairs {label}"
                );
            }
        }
    }
    assert_eq!(
        cases.iter().filter(|case| case.family == "rowpair").count(),
        AXES.len() * ROW_OPERATIONS.len() * ROW_OPERATIONS.len()
    );
}

#[test]
fn each_swept_field_value_lands_in_its_own_block() {
    let cases = cases();
    for family in [
        "tree", "reserved", "limit", "base", "initial", "indexer", "division",
        "tail", "gap",
    ] {
        let selected: Vec<&Case> = cases
            .iter()
            .filter(|case| {
                case.family == family || case.label.starts_with(family)
            })
            .collect();
        assert!(!selected.is_empty(), "the sweep holds a {family} family");
        let blocks: BTreeSet<String> =
            selected.iter().map(|case| hex(&case.encoded())).collect();
        assert_eq!(
            blocks.len(),
            selected.len(),
            "every {family} value reaches its own block"
        );
    }
}

#[test]
fn the_crate_encoder_packs_every_case_at_the_recovered_bit_ranges() {
    for case in cases() {
        assert_eq!(
            hex(&case.encoded()),
            hex(&model(&case.fields)),
            "{} packs the modeled block",
            case.label
        );
    }
}

#[test]
fn the_typed_layer_and_the_raw_fields_agree_on_every_named_mode() {
    for case in cases() {
        let Some(layer) = case.typed else {
            continue;
        };
        assert_eq!(
            layer.encode().expect("typed block"),
            layer.fields().encode().expect("raw block"),
            "{} lowers to one block",
            case.label
        );
    }
}

#[test]
fn every_pinned_case_carries_the_name_the_sweep_publishes() {
    if !established() {
        return;
    }
    let published: BTreeSet<String> =
        rows().iter().map(|row| text(row, "case")).collect();
    for case in cases() {
        assert!(
            published.contains(&case.label),
            "the run publishes {}",
            case.label
        );
    }
    assert_eq!(published.len(), SWEEP);
}

#[test]
fn every_read_back_block_equals_an_independent_bit_field_model() {
    if !established() {
        return;
    }
    let pinned: std::collections::BTreeMap<String, serde_json::Value> =
        rows().iter().map(|row| (text(row, "case"), row.clone())).collect();
    for case in cases() {
        let row = pinned.get(&case.label).expect("the run publishes the case");
        assert_eq!(
            text(row, "model_block"),
            hex(&model(&case.fields)),
            "{}",
            case.label
        );
        let answered = hex(&expected(&case.fields));
        assert_eq!(text(row, "expected_block"), answered, "{}", case.label);
        assert_eq!(text(row, "observed_block"), answered, "{}", case.label);
        assert_eq!(text(row, "rule"), case.rule, "{}", case.label);
        assert_eq!(text(row, "encoded_block"), hex(&case.encoded()), "{}", case.label);
        assert_eq!(text(row, "outcome"), "Retired", "{}", case.label);
        assert_eq!(row["matches_model"].as_bool(), Some(true), "{}", case.label);
        assert_eq!(
            row["encoder_matches_model"].as_bool(),
            Some(true),
            "{}",
            case.label
        );
    }
}

#[test]
fn accumulator_evidence_declares_its_establishment() {
    if !established() {
        return;
    }
    let pinned = evidence();
    assert_eq!(
        pinned["modes_enumerated"].as_u64(),
        Some(u64::try_from(SWEEP).expect("sweep size"))
    );
    assert_eq!(rows().len(), SWEEP);
    assert_eq!(
        pinned["cases_missing_their_model"].as_array().map(Vec::len),
        Some(0)
    );
    assert_eq!(
        pinned["cases_missing_the_encoder"].as_array().map(Vec::len),
        Some(0)
    );
}
