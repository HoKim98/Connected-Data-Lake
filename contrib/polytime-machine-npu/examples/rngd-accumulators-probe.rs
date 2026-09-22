//! Enumerate the whole reduce-layer accumulator mode space on hardware in one
//! run. The pinned formatter `ReduceLayerMode` at `0x6c7a320` reads six bytes
//! and places `data_path` at bit 0, `num_rows` at bit 2, `depth` at bit 4,
//! `accumulation_mode` at bit 8, `acc_indexer_proceed` at bit 12,
//! `fxp_shift_rounding_mode` at bit 14, `row0_op_mode` at bit 16,
//! `row1_op_mode` at bit 20, `accumulation_limit` at bit 24 and
//! `acc_indexer_base` at bit 40. The branch tables name accumulation codes
//! 0..=4 Nop, AccWithReset, AccWithoutReset, ReadRow and ReadBroadcast,
//! rounding codes 0..=2 RoundAwayFromZero, RoundToNearestEven and
//! KeepStickyBit, indexer-proceed codes 0..=1 MatchedOnly and Always, row
//! operation codes 0..=5 IntAdd, IntMax, IntMin, FloatAdd, FloatMax and
//! FloatMin, and data-path codes 0..=1 Snoop and Blocking.
//!
//! The `VectorArithmeticUnit` field order at `0x6ca4d00` continues
//! `reduce_mode` with `accumulation_init`, `acc_indexer_limits`,
//! `acc_indexer_strides`, `fp_div`, `fxp_to_fp_mode`, `fp_to_fxp_mode`,
//! `split_layer_mode` and `concat_layer_mode`. Their pinned writers advance
//! the object cursor by four bytes for each of the two initial-value halves,
//! by two bytes for each of the eight indexer limits and by one byte for each
//! of the eight indexer strides, so the 48-byte window holds the six-byte
//! mode register, an eight-byte initial value, sixteen limit bytes, eight
//! signed stride bytes, the four-byte `fp_div` register and four one-byte
//! layer mode registers.
//!
//! The sweep answers for every encodable value of each field. The named codes
//! run on both accumulation axes and on both data paths, the three-bit
//! accumulation and row-operation fields and the two-bit rounding field also
//! carry the codes the name tables leave open, the two-bit `num_rows` and
//! `depth` fields carry all sixteen tree shapes, and the sixteen-bit
//! accumulation limit, the eight-bit indexer base, the initial value, the
//! eight signed byte strides, the mode-register tail, the `fp_div` register
//! and the four layer mode bytes carry their range boundaries, and each bit
//! the packed mode word carries between its named field ranges rides one case
//! of its own.
//!
//! Each case loads one complete 48-byte accumulator window into the reduce
//! layer SFR through LOAD_SFR_FROM_MEMORY and reads the same 48 bytes back
//! through the PE slice-0 SFR view. The expected block comes from a bit-field
//! model this example packs on its own, together with the read-back storage
//! masks the hardware sweep recovers, so the run compares hardware retention
//! against the recovered field table alone. Every record names the rule its
//! expectation applies, so the next run either matches or names a new rule.
//! The temporal shape holds one row and walks 32 accumulator iterations, and
//! the spatial shape opens the four-row tree at full depth for one iteration.
//!
//! `--enumerate` prints the whole case list and its models without touching a
//! chip, so an operator confirms the sweep ahead of a hardware run.
use polytime_machine_npu::arch::furiosa::rngd::{
    commit::{
        accumulator_probe, expected_readback, AccumulationAxis,
        AccumulatorFields, AccumulatorLayer, AccumulatorOutcome,
        IndexerProceed, ACCUMULATOR_BLOCK_BYTES, ACCUMULATOR_RECORD_BYTES,
        DIVISION_MODE_OFFSET, INDEXER_LIMIT_OFFSET, INDEXER_STRIDE_OFFSET,
        LAYER_MODE_OFFSET, MODE_GAP_BITS,
    },
    operand::{
        ReduceAccumulation, ReduceDataPath, ReduceRounding, ReduceRowOperation,
    },
    runtime::Session,
};
use std::{error::Error, thread::sleep, time::Duration};

/// Record window inside the probe's own 64-KiB reachable DRAM range
/// `0xc010960000..0xc010970000`, which stands clear of the training window at
/// `0xc010940000` and of every other probe window.
const RECORD: u64 = 0xc010_9600_00;
const REOPEN_ATTEMPTS: u32 = 40;
const REOPEN_PAUSE: Duration = Duration::from_millis(1500);
const SETTLE_PAUSE: Duration = Duration::from_millis(200);

/// The six-byte `ReduceLayerMode` register answers every named field except
/// the rounding selection, so bits 14 and 15 answer zero for every code.
const RULE_ROUNDING: &str = "reduce-mode-rounding-lanes-answer-zero";
/// The mode register spans six bytes, so the window's two trailing mode bytes
/// answer zero.
const RULE_MODE_WIDTH: &str = "reduce-mode-register-spans-six-bytes";
/// `acc_indexer_strides` holds one signed byte for each of the eight
/// indexers, so the array closes at block offset 40.
const RULE_STRIDES: &str = "indexer-strides-are-eight-signed-bytes";
/// The four-byte `fp_div` register answers seven bits in its first lane, six
/// in its second, four in its third and eight in its fourth.
const RULE_DIVISION: &str = "division-mode-lanes-answer-seven-six-four-eight";
/// `fxp_to_fp_mode`, `fp_to_fxp_mode`, `split_layer_mode` and
/// `concat_layer_mode` each answer every bit of their one byte.
const RULE_LAYER: &str = "layer-mode-bytes-answer-every-bit";
/// The mode register implements the lanes its named fields occupy, so every
/// bit between those ranges answers zero.
const RULE_GAPS: &str = "mode-word-gap-bits-answer-zero";
/// Every rule the read-back model applies to one 48-byte window.
const RULES: [&str; 6] = [
    RULE_ROUNDING,
    RULE_MODE_WIDTH,
    RULE_STRIDES,
    RULE_DIVISION,
    RULE_LAYER,
    RULE_GAPS,
];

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
/// Accumulation codes the three-bit field encodes past the named table.
const RESERVED_ACCUMULATIONS: [u8; 3] = [5, 6, 7];
/// Rounding code the two-bit field encodes past the named table.
const RESERVED_ROUNDINGS: [u8; 1] = [3];
/// Row-operation codes the three-bit field encodes past the named table.
const RESERVED_ROW_OPERATIONS: [u8; 2] = [6, 7];
/// Accumulation-limit boundaries the sixteen-bit field carries.
const LIMITS: [u16; 8] = [0, 1, 2, 0x00ff, 0x0100, 0x7fff, 0x8000, 0xffff];
/// Indexer-base boundaries the eight-bit field carries.
const BASES: [u8; 6] = [0, 1, 0x0f, 0x7f, 0x80, 0xff];
/// Initial-value patterns the sixty-four-bit word carries across its two
/// thirty-two-bit halves.
const INITIALS: [u64; 6] = [
    0,
    1,
    0x3f80_0000,
    0x8000_0000_0000_0000,
    0xffff_ffff_ffff_ffff,
    0x0123_4567_89ab_cdef,
];
/// Indexer limit and stride walks, including the signed byte stride
/// boundaries.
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
/// Patterns the four-byte `fp_div` register carries, reaching every one of
/// its thirty-two bits across the sweep.
const DIVISIONS: [u32; 6] = [
    0x0000_0000,
    0xffff_ffff,
    0xff0f_3f7f,
    0x00f0_c080,
    0x0123_4567,
    0x8000_0001,
];
/// Patterns the four one-byte layer mode registers carry, reaching every one
/// of their thirty-two bits across the sweep.
const LAYER_MODES: [[u8; 4]; 4] = [
    [0x00, 0x00, 0x00, 0x00],
    [0xff, 0xff, 0xff, 0xff],
    [0x80, 0x40, 0x20, 0x10],
    [0x01, 0x02, 0x04, 0x08],
];
/// Halfword patterns the window carries past the six-byte mode register.
const MODE_TAILS: [u16; 3] = [0x0001, 0x8000, 0xffff];
/// Bits the packed mode word carries between its named field ranges.
const GAP_BITS: [u32; 7] = [1, 6, 7, 11, 13, 19, 23];

fn open(chip: u8, boot: &[u8], firmware: &[u8]) -> Result<Session, Box<dyn Error>> {
    let mut last = None;
    for attempt in 0..REOPEN_ATTEMPTS {
        match Session::open(chip, boot, firmware, Duration::from_secs(5)) {
            Ok(session) => return Ok(session),
            Err(error) => {
                eprintln!("chip {chip} reopen attempt {attempt}: {error}");
                last = Some(error);
                sleep(REOPEN_PAUSE);
            }
        }
    }
    Err(last.map_or_else(|| "no reopen attempt ran".into(), Box::<dyn Error>::from))
}

/// Geometry, initial value and indexer walk one accumulation axis carries.
struct AxisShape {
    row_count: u8,
    depth: u8,
    limit: u16,
    base: u8,
    initial: u64,
    limits: [u16; 8],
    strides: [i8; 8],
}

/// Axis geometry this example models on its own from the recovered table.
fn axis_shape(axis: &str) -> AxisShape {
    if axis == "temporal" {
        AxisShape {
            row_count: 0,
            depth: 0,
            limit: 32,
            base: 0,
            initial: 0x3f80_0000,
            limits: [32, 1, 1, 1, 1, 1, 1, 1],
            strides: [1, 0, 0, 0, 0, 0, 0, 0],
        }
    } else {
        AxisShape {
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

/// Raw field selection one case loads, as this example reads the table.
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

/// Field selection the width families vary one field at a time: the spatial
/// tree with named codes on every other field.
fn reference_fields() -> Fields {
    let shape = axis_shape("spatial");
    Fields {
        data_path: 0,
        row_count: shape.row_count,
        depth: shape.depth,
        accumulation: 2,
        proceed: 1,
        rounding: 1,
        rows: [0, 3],
        limit: shape.limit,
        base: shape.base,
        reserved: 0,
        gaps: 0,
        initial: shape.initial,
        limits: shape.limits,
        strides: shape.strides,
        division: 0,
        layers: [0; 4],
    }
}

/// Pack the 48 window bytes straight from the recovered field table. This
/// model stands apart from the crate encoder, so agreement between the two is
/// evidence and disagreement names a defect.
fn model_block(fields: &Fields) -> [u8; ACCUMULATOR_BLOCK_BYTES] {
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

/// Bytes the SFR view answers once it holds the modeled window. The read-back
/// storage masks come from the hardware sweep and stand in the crate beside
/// the field table.
fn expected_block(fields: &Fields) -> [u8; ACCUMULATOR_BLOCK_BYTES] {
    expected_readback(&model_block(fields))
}

/// One enumerated reduce-layer accumulator mode.
struct Case {
    family: &'static str,
    rule: &'static str,
    label: String,
    fields: Fields,
    typed: Option<AccumulatorLayer>,
}

impl Case {
    /// Block the crate encoder produces for this case. Named-mode cases take
    /// the typed layer, so the run also checks the name-to-code mapping;
    /// width cases take the raw field encoder.
    fn encoded(&self) -> polytime_machine_npu::Result<[u8; ACCUMULATOR_BLOCK_BYTES]> {
        match self.typed {
            Some(layer) => layer.encode(),
            None => self.raw().encode(),
        }
    }

    /// Raw field selection the crate encoder reads for this case.
    fn raw(&self) -> AccumulatorFields {
        AccumulatorFields {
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
    }
}

/// Field selection an axis carries with one named mode on every mode field.
fn axis_fields(axis: &str, data_path: u8, accumulation: u8, proceed: u8,
               rounding: u8, rows: [u8; 2]) -> Fields {
    let shape = axis_shape(axis);
    Fields {
        data_path,
        row_count: shape.row_count,
        depth: shape.depth,
        accumulation,
        proceed,
        rounding,
        rows,
        limit: shape.limit,
        base: shape.base,
        reserved: 0,
        gaps: 0,
        initial: shape.initial,
        limits: shape.limits,
        strides: shape.strides,
        division: 0,
        layers: [0; 4],
    }
}

/// Typed layer the crate encodes for one named-mode case.
fn typed_layer(axis: AccumulationAxis, data_path: ReduceDataPath,
               accumulation: ReduceAccumulation, proceed: IndexerProceed,
               rounding: ReduceRounding, rows: [ReduceRowOperation; 2],
               shape: &AxisShape) -> AccumulatorLayer {
    AccumulatorLayer {
        data_path,
        axis,
        accumulation,
        proceed,
        rounding,
        row_operations: rows,
        initial_value: shape.initial,
        indexer_limits: shape.limits,
        indexer_strides: shape.strides,
    }
}

/// The complete enumeration. Named modes run on both axes and both data paths,
/// the row tree carries its whole operation pairing, the tree shape carries
/// all sixteen row-count and depth codes, the mode fields carry the codes the
/// name tables leave open, and the limit, base, initial-value, indexer,
/// mode-tail, division and layer mode fields carry their range boundaries.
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
                                    axis, path_code, accumulation_code,
                                    proceed_code, rounding_code,
                                    [operation_code, operation_code],
                                ),
                                typed: Some(typed_layer(
                                    selected, path_item, accumulation_item,
                                    proceed_item, rounding_item,
                                    [operation_item, operation_item],
                                    &axis_shape(axis),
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
                        &axis_shape(axis),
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
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Identity every record carries, so a listing and a run name one case the
/// same way.
fn identity(index: usize, case: &Case) -> serde_json::Value {
    serde_json::json!({
        "case": case.label,
        "index": index,
        "family": case.family,
        "rule": case.rule,
        "rules": RULES,
        "data_path_code": case.fields.data_path,
        "row_count_code": case.fields.row_count,
        "depth_code": case.fields.depth,
        "accumulation_code": case.fields.accumulation,
        "indexer_proceed_code": case.fields.proceed,
        "rounding_code": case.fields.rounding,
        "row0_operation_code": case.fields.rows[0],
        "row1_operation_code": case.fields.rows[1],
        "accumulation_limit": case.fields.limit,
        "indexer_base": case.fields.base,
        "mode_reserved": case.fields.reserved,
        "division_mode": case.fields.division,
        "model_block": hex(&model_block(&case.fields)),
        "expected_block": hex(&expected_block(&case.fields)),
        "typed_encoder": case.typed.is_some(),
    })
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--enumerate") {
        for (index, case) in cases().iter().enumerate() {
            println!("{}", identity(index, case));
        }
        return Ok(());
    }
    if args.len() != 3 {
        return Err(
            "usage: rngd-accumulators-probe CHIP BOOT FIRMWARE | --enumerate"
                .into(),
        );
    }
    let chip = args[0].parse()?;
    let boot = std::fs::read(&args[1])?;
    let firmware = std::fs::read(&args[2])?;
    let mut session = open(chip, &boot, &firmware)?;
    let mut missed = 0_u32;
    let mut encoder_missed = 0_u32;
    for (index, case) in cases().iter().enumerate() {
        let slot = u16::try_from(index).expect("case index fits a halfword");
        let model = model_block(&case.fields);
        let expected = expected_block(&case.fields);
        let mut row = identity(index, case);
        // Every failure below records a miss and reopens the session, so one
        // held command leaves the rest of the sweep running.
        let mut healthy = false;
        let mut matched = false;
        match case.encoded() {
            Err(error) => {
                row["outcome"] = serde_json::json!("EncodeFailed");
                row["error"] = serde_json::json!(error.to_string());
                row["encoder_matches_model"] = serde_json::json!(false);
                encoder_missed += 1;
            }
            Ok(encoded) => {
                row["encoded_block"] = serde_json::json!(hex(&encoded));
                row["encoder_matches_model"] = serde_json::json!(encoded == model);
                encoder_missed += u32::from(encoded != model);
                match accumulator_probe(slot, &encoded, RECORD) {
                    Err(error) => {
                        row["outcome"] = serde_json::json!("TaskRejected");
                        row["error"] = serde_json::json!(error.to_string());
                    }
                    Ok(task) => {
                        let zeros = [0_u8; ACCUMULATOR_RECORD_BYTES];
                        let mut record = [0_u8; ACCUMULATOR_RECORD_BYTES];
                        let launched = unsafe {
                            session.execute_task(
                                &task, &[(RECORD, &zeros)], RECORD, &mut record,
                            )
                        };
                        match launched {
                            Err(error) => {
                                row["outcome"] = serde_json::json!("LaunchFailed");
                                row["error"] = serde_json::json!(error.to_string());
                            }
                            Ok(()) => match AccumulatorOutcome::decode(&record) {
                                Err(error) => {
                                    row["outcome"] =
                                        serde_json::json!("UndecodableRecord");
                                    row["error"] =
                                        serde_json::json!(error.to_string());
                                }
                                Ok((reported, outcome, observed)) => {
                                    healthy = reported == slot
                                        && outcome == AccumulatorOutcome::Retired;
                                    matched = healthy && observed == expected;
                                    row["outcome"] =
                                        serde_json::json!(outcome.name());
                                    row["reported_index"] =
                                        serde_json::json!(reported);
                                    row["observed_block"] =
                                        serde_json::json!(hex(&observed));
                                }
                            },
                        }
                    }
                }
            }
        }
        row["matches_model"] = serde_json::json!(matched);
        missed += u32::from(!matched);
        println!("{row}");
        if healthy {
            continue;
        }
        // A held SFR load occupies the queue, so the chip reboots before the
        // next mode publishes its command word.
        drop(session);
        sleep(SETTLE_PAUSE);
        session = open(chip, &boot, &firmware)?;
    }
    if missed > 0 || encoder_missed > 0 {
        return Err(format!(
            "{missed} accumulator modes miss their model and \
             {encoder_missed} miss the crate encoder"
        )
        .into());
    }
    Ok(())
}
