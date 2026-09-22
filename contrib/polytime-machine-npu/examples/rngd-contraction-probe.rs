//! Enumerate every arithmetic precision the RNGD dot-product engine encodes,
//! in one session run. Four main-map fields select a contraction precision:
//! the fetch `type_conversion` field in the low nibble of byte `0x0e`, which
//! the pinned `MainFetchLastDimInfo` decoder places at bit 48 with a width of
//! four, and the three `DotProductEngine` element-type bytes `feed_data_type`
//! at `0x97`, `mac_tree_types` at `0xea` and `reg_types` at `0xf0`, each of
//! which the pinned `DotProductEngine` formatter reads as a whole byte of the
//! component that starts at main-map offset 136. This run sweeps all sixteen
//! values of the conversion nibble and all 256 values of each element-type
//! byte, in two families, so one run covers 1568 modes.
//!
//! The verified-carrier family sweeps each field alone while every other
//! precision field holds the verified BF16 8x16 carrier: the triple (3, 4,
//! 3), fetch conversion 0 and a bfloat16 fetch window, with the conversion
//! sweep packing the source encoding its own code names. One hardware sweep
//! pins the outcome each decoded code reaches there, and the pinned outcome
//! is the model, so every one of these 784 modes carries an exact bit
//! prediction.
//!
//! The matched-precision family sweeps the same fields while the whole
//! precision state follows the decoded code, which supplies the state a
//! mixed mode leaves unset.
//!
//! Three rules shape the model each mode of that second family carries.
//!
//! The engine decodes `feed_data_type` from two bits, `mac_tree_types` from
//! three and `reg_types` from two. Every byte value above its field width
//! reaches the lane words of the value it shares its low bits with, so the
//! sweep keeps all 256 values of each byte and a value above the field width
//! carries the model of its decoded code.
//!
//! An element-type code names one widened feed width, in the order the pinned
//! `FetchTypeConversion` table gives the widths: code 0 Int5, 1 Int9, 2
//! Int32, 3 Bfloat16 and 4 Float32. The `mac_tree_types` byte reaches all
//! five, and the two operand bytes reach the first four. The MAC tree
//! publishes two's complement lanes at the integer widths, bfloat16 lanes in
//! the high half at Bfloat16, and binary32 lanes at Float32. Codes 5 through
//! 7 reach past the named widths, and the controller holds those tasks.
//!
//! A mode holds its precision state as one set, and three recovered rules
//! give the outcome that set reaches. The fetch `type_conversion` code alone
//! decides the launch: codes 0, 1 and 3 reach a retiring task and the other
//! thirteen hold the queue whatever the element-type bytes carry. A retiring
//! integer mode sums eight products of the sign-extended feed element and the
//! zero-extended low nibble of the TRF weight byte at the same column, with
//! `Int8ToInt9` keeping the source byte pitch and `Int4ToInt5` widening each
//! nibble into a byte that leaves the byte after it clear. The bfloat16
//! carrier contracts all sixteen columns exactly. The MAC tree renders each
//! lane the way the pinned sweep of the `mac_tree_types` byte shows its code
//! renders.
//!
//! Each case therefore carries one expected outcome, one lane model, and the
//! name of the rule that produces it, so the next run either matches the lane
//! words exactly or names a rule this enumeration lacks.
use polytime_machine_npu::arch::furiosa::rngd::{
    dot::{
        self, CONTRACTION_MODES, ConversionCode, DpeTypes, LaneRendering,
        Precision, TYPE_FIELD_VALUES, Widened, WidenedMode,
    },
    runtime::Session,
};
use std::{error::Error, thread::sleep, time::Duration};

/// Caller-owned 64 KiB probe window, distinct from every other probe.
const SOURCE: u64 = 0xc010_9000_00;
const WEIGHTS: u64 = 0xc010_9010_00;
const DESTINATION: u64 = 0xc010_9020_00;
const LANES: usize = 8;
const OUTPUT_BYTES: usize = 32;
const REOPEN_ATTEMPTS: u32 = 40;
const REOPEN_PAUSE: Duration = Duration::from_millis(1500);

/// Sixteen contraction inputs, exactly representable in every probed
/// precision: every value is a small integer whose binary significand fits
/// the two-bit Float8e5m2 mantissa and the four-bit Int4 range.
const INPUTS: [i32; 16] = [1, -1, 2, -2, 3, -3, 4, -4, 6, -6, 1, -1, 2, -2, 3, -3];

/// Eight weight rows over the same exactly representable value set. Each row
/// contracts with `INPUTS` to a small integer, so every probed feed width
/// holds the exact result and a mismatch names a different reading of the
/// same bytes.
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

/// Exact value of one raw element under one precision. Every encoding the
/// contraction fields name is decoded from its own bit fields, so the result
/// is the value the format itself holds.
fn decode(precision: Precision, bits: u32) -> f64 {
    match precision {
        Precision::Int4 => signed(bits, 4),
        Precision::Int8 => signed(bits, 8),
        Precision::Int16 => signed(bits, 16),
        Precision::Float8e4m3 => ieee(bits, 4, 3, true),
        Precision::Float8e5m2 => ieee(bits, 5, 2, false),
        Precision::Bfloat16 => ieee(bits, 8, 7, false),
        Precision::Float16 => ieee(bits, 5, 10, false),
        Precision::Float32 => ieee(bits, 8, 23, false),
    }
}

/// Exact value of a two's complement field of `width` bits.
fn signed(bits: u32, width: u32) -> f64 {
    let span = i64::from(1_u32 << width);
    let masked = i64::from(bits & (1_u32 << width).wrapping_sub(1));
    let value = if masked >= span / 2 { masked - span } else { masked };
    let narrow = i32::try_from(value).expect("a probed field fits a word");
    f64::from(narrow)
}

/// Exact value of an IEEE-shaped float field. `finite_top` names the
/// Float8e4m3 form, whose all-ones exponent keeps finite values and whose
/// all-ones exponent with an all-ones mantissa alone reads as NaN.
fn ieee(bits: u32, exponent_bits: u32, mantissa_bits: u32, finite_top: bool) -> f64 {
    let mantissa_mask = (1_u32 << mantissa_bits) - 1;
    let exponent_mask = (1_u32 << exponent_bits) - 1;
    let mantissa = bits & mantissa_mask;
    let exponent = (bits >> mantissa_bits) & exponent_mask;
    let negative = (bits >> (mantissa_bits + exponent_bits)) & 1 == 1;
    let bias = i32::try_from(exponent_mask >> 1).expect("a bias fits a word");
    let scale = f64::from(mantissa_mask) + 1.0;
    let fraction = f64::from(mantissa) / scale;
    let magnitude = if exponent == exponent_mask
        && (!finite_top || mantissa == mantissa_mask)
    {
        f64::NAN
    } else if exponent == 0 {
        fraction * 2.0_f64.powi(1 - bias)
    } else {
        let power = i32::try_from(exponent).expect("an exponent fits a word");
        (1.0 + fraction) * 2.0_f64.powi(power - bias)
    };
    if negative { -magnitude } else { magnitude }
}

/// Bit pattern one exactly representable fixture value carries in one
/// precision, found by decoding every pattern the element width holds.
fn encode(precision: Precision, value: i32) -> u32 {
    let target = f64::from(value);
    let bits = precision.element_bits();
    if bits >= 32 {
        let small = i16::try_from(value).expect("a fixture value is small");
        return f32::from(small).to_bits();
    }
    (0..1_u32 << bits)
        .find(|&pattern| decode(precision, pattern) == target)
        .expect("a fixture value is exactly representable in this precision")
}

/// Round one exact value to binary32 with ties to even and return its bits.
fn narrow(value: f64) -> u32 {
    let bits = value.to_bits();
    let sign = u32::try_from(bits >> 63).expect("one sign bit") << 31;
    let exponent = i64::try_from((bits >> 52) & 0x7ff).expect("an exponent");
    let mantissa = bits & 0x000f_ffff_ffff_ffff;
    if exponent == 0x7ff {
        let payload = if mantissa == 0 { 0 } else { 0x0040_0000 };
        return sign | 0x7f80_0000 | payload;
    }
    if exponent == 0 {
        return sign;
    }
    let significand = mantissa | 0x0010_0000_0000_0000;
    let unbiased = exponent - 1023;
    if unbiased < -126 {
        let rounded = round_shift(significand, 29 + (-126 - unbiased));
        let field = u32::try_from(rounded).expect("a subnormal field fits");
        return sign | field;
    }
    let rounded = round_shift(significand, 29);
    let (kept, power) = if rounded >= 1 << 24 {
        (rounded >> 1, unbiased + 1)
    } else {
        (rounded, unbiased)
    };
    if power > 127 {
        return sign | 0x7f80_0000;
    }
    let field = u32::try_from(power + 127).expect("an exponent field fits");
    let fraction = u32::try_from(kept & 0x7f_ffff).expect("a mantissa fits");
    sign | (field << 23) | fraction
}

/// Shift one significand right with round-to-nearest-even.
fn round_shift(value: u64, shift: i64) -> u64 {
    let shift = u32::try_from(shift).expect("a positive shift");
    if shift >= 64 {
        return 0;
    }
    let kept = value >> shift;
    if shift == 0 {
        return kept;
    }
    let rest = value & ((1_u64 << shift) - 1);
    let half = 1_u64 << (shift - 1);
    if rest > half || (rest == half && kept & 1 == 1) { kept + 1 } else { kept }
}

/// Round one binary32 pattern to bfloat16 with ties to even and widen it
/// back into the 32-bit lane the commit unit writes.
fn to_bfloat16(bits: u32) -> u32 {
    if bits & 0x7f80_0000 == 0x7f80_0000 && bits & 0x007f_ffff != 0 {
        return bits;
    }
    bits.saturating_add(0x7fff + ((bits >> 16) & 1)) & 0xffff_0000
}

/// Lane word one rendering publishes for one exact contraction. Every fixture
/// row contracts to a small integer, so each rendering holds the value and
/// the lane word states the whole result.
fn lane_word(rendering: LaneRendering, exact: i64) -> u32 {
    let narrow_exact =
        i32::try_from(exact).expect("a fixture contraction fits a word");
    match rendering {
        LaneRendering::TwosComplement => {
            u32::from_le_bytes(narrow_exact.to_le_bytes())
        }
        LaneRendering::Bfloat16 => to_bfloat16(narrow(f64::from(narrow_exact))),
        LaneRendering::Binary32 => narrow(f64::from(narrow_exact)),
    }
}

/// Read one raw element of `bits` width from a packed block.
fn read(block: &[u8], slot: usize, bits: u32) -> u32 {
    let byte = |index: usize| u32::from(block.get(index).copied().unwrap_or(0));
    match bits {
        4 => {
            let pair = byte(slot / 2);
            if slot % 2 == 0 { pair & 0xf } else { pair >> 4 }
        }
        8 => byte(slot),
        16 => byte(slot * 2) | (byte(slot * 2 + 1) << 8),
        _ => {
            byte(slot * 4)
                | (byte(slot * 4 + 1) << 8)
                | (byte(slot * 4 + 2) << 16)
                | (byte(slot * 4 + 3) << 24)
        }
    }
}

/// Exact contraction of one fixture row, in the integers the fixture holds.
fn exact_row(precision: Precision, row: usize) -> i64 {
    (0..precision.columns())
        .map(|column| i64::from(INPUTS[column]) * i64::from(WEIGHT_ROWS[row][column]))
        .sum()
}

/// Eight lane words the hardware writes, read back from the output window.
fn lanes(output: &[u8; OUTPUT_BYTES]) -> [u32; LANES] {
    let mut words = [0; LANES];
    for (index, word) in words.iter_mut().enumerate() {
        *word = read(output, index, 32);
    }
    words
}

/// Uploaded fixture for one packed precision. One fixture serves every mode
/// that packs its precision, so the reference runs once for each of the eight
/// element encodings.
struct Fixture {
    /// Thirty-two byte fetch window the probe uploads.
    window: [u8; OUTPUT_BYTES],
    /// Packed TRF weight image the probe uploads.
    image: [u8; dot::PACKED_WEIGHT_BYTES],
    /// Exact integer contraction of each output row.
    exact: Vec<i64>,
}

/// Build the fixture one packed precision uploads.
fn fixture(precision: Precision) -> Result<Fixture, Box<dyn Error>> {
    let mut inputs = [0; 16];
    let mut weights = [[0; 16]; 8];
    for column in 0..precision.columns() {
        inputs[column] = encode(precision, INPUTS[column]);
        for (row, packed) in weights.iter_mut().enumerate() {
            packed[column] = encode(precision, WEIGHT_ROWS[row][column]);
        }
    }
    let window = dot::pack_precision_inputs(precision, &inputs)?;
    let image = dot::pack_precision_weights(precision, &weights)?;
    let exact = (0..LANES).map(|row| exact_row(precision, row)).collect();
    Ok(Fixture { window, image, exact })
}

/// Rule one case applies to reach its model.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Rule {
    /// The four precision fields and the packed element encoding name the
    /// bfloat16 carrier, and the engine contracts all sixteen columns of the
    /// fixture exactly.
    PrecisionStateTravelsTogether,
    /// The engine decodes `feed_data_type` from bits 0 and 1, so this value
    /// reaches the lane words of its decoded code.
    FeedDataTypeBits,
    /// The engine decodes `mac_tree_types` from bits 0 through 2.
    MacTreeTypesBits,
    /// The engine decodes `reg_types` from bits 0 and 1.
    RegTypesBits,
    /// One hardware sweep pins the outcome this decoded code reaches while
    /// every other precision field holds the verified BF16 8x16 carrier.
    VerifiedCarrierEvidence,
    /// The `mac_tree_types` code reaches past the five named feed widths, and
    /// the controller holds the task.
    MacTreeCodeBeyondNamedWidths,
    /// The fetch `type_conversion` code alone decides the outcome, and this
    /// code holds the queue.
    FetchConversionRetiresCodes013,
    /// A retiring integer contraction reads the zero-extended low nibble of
    /// each TRF weight byte against the sign-extended feed element of the
    /// same column.
    IntegerFeedReadsTheWeightLowNibble,
    /// The fetch `type_conversion` code stays open in the pinned table, and
    /// the controller holds the task.
    ConversionCodeStaysOpen,
}

impl Rule {
    /// Name the evidence rows carry for this rule.
    fn name(self) -> &'static str {
        match self {
            Self::PrecisionStateTravelsTogether => {
                "precision-state-travels-together"
            }
            Self::FeedDataTypeBits => "feed-data-type-bits-0-1",
            Self::MacTreeTypesBits => "mac-tree-types-bits-0-2",
            Self::RegTypesBits => "reg-types-bits-0-1",
            Self::VerifiedCarrierEvidence => "verified-carrier-lane-evidence",
            Self::MacTreeCodeBeyondNamedWidths => {
                "mac-tree-code-beyond-named-widths-holds"
            }
            Self::FetchConversionRetiresCodes013 => {
                "fetch-conversion-retires-codes-0-1-3"
            }
            Self::IntegerFeedReadsTheWeightLowNibble => {
                "integer-feed-reads-the-weight-low-nibble"
            }
            Self::ConversionCodeStaysOpen => "conversion-code-stays-open-holds",
        }
    }

    /// One sentence stating the rule the case applies.
    fn statement(self) -> &'static str {
        match self {
            Self::PrecisionStateTravelsTogether => {
                "The fetch conversion code, the three element-type codes and \
                 the packed element encoding name one widened feed width \
                 together, and the bfloat16 carrier contracts all sixteen \
                 columns of the fixture exactly into the lane rendering that \
                 width publishes."
            }
            Self::FeedDataTypeBits => {
                "The engine decodes feed_data_type from bits 0 and 1, so a \
                 byte value above three reaches the lane words of the value \
                 it shares those bits with."
            }
            Self::MacTreeTypesBits => {
                "The engine decodes mac_tree_types from bits 0 through 2, so \
                 a byte value above seven reaches the outcome of the value it \
                 shares those bits with."
            }
            Self::RegTypesBits => {
                "The engine decodes reg_types from bits 0 and 1, so a byte \
                 value above three reaches the lane words of the value it \
                 shares those bits with."
            }
            Self::VerifiedCarrierEvidence => {
                "One hardware sweep pins the outcome each decoded code \
                 reaches while every other precision field holds the \
                 verified BF16 8x16 carrier, and the mode reaches that \
                 outcome again bit for bit."
            }
            Self::MacTreeCodeBeyondNamedWidths => {
                "The five element-type codes 0 through 4 name the five \
                 widened feed widths Int5, Int9, Int32, Bfloat16 and Float32, \
                 and codes 5 through 7 reach past them, so the controller \
                 holds the task."
            }
            Self::FetchConversionRetiresCodes013 => {
                "The fetch type_conversion code alone decides the outcome of \
                 a contraction task: codes 0, 1 and 3, which name no \
                 conversion, Int4ToInt5 and Int8ToInt9, reach a retiring \
                 task, and the other thirteen codes hold the queue whatever \
                 the three element-type bytes carry."
            }
            Self::IntegerFeedReadsTheWeightLowNibble => {
                "A retiring integer contraction sums eight products of the \
                 sign-extended feed element and the zero-extended low nibble \
                 of the TRF weight byte at the same column, with Int8ToInt9 \
                 keeping the source byte pitch and Int4ToInt5 widening each \
                 nibble into a byte that leaves the byte after it clear."
            }
            Self::ConversionCodeStaysOpen => {
                "The pinned FetchTypeConversion table names codes 0 through \
                 14, and code 15 stays open, so the controller holds the task."
            }
        }
    }
}

/// Outcome and lane words one case expects.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Expectation {
    /// The task retires and publishes these lane words.
    Lanes([u32; LANES]),
    /// The controller holds the task.
    Held,
}

impl Expectation {
    /// Name the evidence rows carry for the outcome this expectation names.
    fn outcome(self) -> &'static str {
        match self {
            Self::Lanes(_) => "retired",
            Self::Held => "held",
        }
    }
}

/// One probed contraction mode.
struct Case {
    name: String,
    group: &'static str,
    conversion: ConversionCode,
    types: DpeTypes,
    /// Precision the uploaded source and weight images are packed in.
    packed: Precision,
    /// Width the MAC tree forms products and sums in, for a mode the named
    /// widths cover.
    widened: Option<Widened>,
    /// Rendering the mode publishes into the 32-bit lane word.
    rendering: Option<LaneRendering>,
    /// Name the evidence rows carry for the single lane model the mode holds.
    model: Option<String>,
    /// Outcome and lane words the mode expects.
    expectation: Expectation,
    /// Rule the case applies to reach its model.
    rule: Rule,
    /// True when the pinned BF16 evidence fixes the answer.
    required: bool,
}

/// Outcome, rendering and rule the recovered semantics give one
/// matched-precision mode. The fetch conversion code alone decides whether
/// the task retires; a retiring integer conversion publishes the low-nibble
/// contraction of the uploaded images; and the bfloat16 carrier contracts all
/// sixteen columns exactly into the rendering its MAC code names.
fn matched_outcome(
    fixtures: &[(Precision, Fixture)],
    conversion: ConversionCode,
    types: DpeTypes,
    packed: Precision,
) -> Result<(Expectation, Option<LaneRendering>, Rule), Box<dyn Error>> {
    if !dot::conversion_retires(conversion) {
        return Ok((
            Expectation::Held,
            None,
            Rule::FetchConversionRetiresCodes013,
        ));
    }
    let Some(rendering) = dot::rendering_for_code(types.mac_code()) else {
        return Ok((
            Expectation::Held,
            None,
            Rule::MacTreeCodeBeyondNamedWidths,
        ));
    };
    if let Some(precision) = dot::integer_conversion_precision(conversion) {
        if precision != packed {
            return Err("a retiring integer conversion packs its own encoding"
                .into());
        }
        let model = fixture_for(fixtures, precision)?;
        let lanes = dot::integer_contraction_lanes(
            conversion,
            &model.window,
            &model.image,
        )?;
        return Ok((
            Expectation::Lanes(lanes),
            Some(rendering),
            Rule::IntegerFeedReadsTheWeightLowNibble,
        ));
    }
    Ok((
        Expectation::Lanes(rendered(packed, rendering)),
        Some(rendering),
        Rule::PrecisionStateTravelsTogether,
    ))
}

/// Fixture one packed precision uploads, from the table the run builds once.
fn fixture_for(
    fixtures: &[(Precision, Fixture)],
    precision: Precision,
) -> Result<&Fixture, Box<dyn Error>> {
    fixtures
        .iter()
        .find(|(packed, _)| *packed == precision)
        .map(|(_, model)| model)
        .ok_or_else(|| "every packed precision carries a fixture".into())
}

/// The mode the verified BF16 8x16 kernel carries: bfloat16 operands,
/// binary32 products and sums, and the conversion that keeps the encoding.
fn verified() -> WidenedMode {
    dot::WIDENED_MODES[dot::WIDENED_MODES.len() - 1]
}

/// Rendering one mode publishes, through the `mac_tree_types` code its
/// element-type triple carries.
fn rendering_of(types: DpeTypes) -> Option<LaneRendering> {
    dot::rendering_for_code(types.mac_code())
}

/// Name the evidence rows carry for the lane model one retiring mode holds.
fn model_name(packed: Precision, rendering: LaneRendering) -> String {
    format!("{}/{}", packed.name(), rendering.name())
}

/// Lane words one rendering of the fixture one precision packs produces.
fn rendered(packed: Precision, rendering: LaneRendering) -> [u32; LANES] {
    let mut words = [0; LANES];
    for (row, word) in words.iter_mut().enumerate() {
        *word = lane_word(rendering, exact_row(packed, row));
    }
    words
}

/// Name the evidence rows carry for the lane words one carrier code reaches.
/// A reading of the uploaded bytes that reproduces the pinned words names the
/// model, and the pinned code names it otherwise.
fn carrier_model(
    packed: Precision,
    lanes: [u32; LANES],
    field: &str,
    code: u8,
) -> String {
    for rendering in [
        LaneRendering::Binary32,
        LaneRendering::Bfloat16,
        LaneRendering::TwosComplement,
    ] {
        if rendered(packed, rendering) == lanes {
            return model_name(packed, rendering);
        }
    }
    format!("carrier/{field}-{code}")
}

/// One case of the matched-precision family for one element-type byte value.
/// The widened mode its decoded code names supplies the whole precision
/// state, and the probed byte carries the value the sweep reaches.
fn element_case(
    fixtures: &[(Precision, Fixture)],
    group: &'static str,
    field: &'static str,
    value: u8,
    code: u8,
    mode: Option<WidenedMode>,
    alias: Rule,
    place: fn(DpeTypes, u8) -> DpeTypes,
) -> Result<Case, Box<dyn Error>> {
    let carrier = mode.unwrap_or_else(verified);
    let types = place(carrier.types, value);
    let (expectation, rendering, anchor) = matched_outcome(
        fixtures,
        carrier.conversion,
        types,
        carrier.precision,
    )?;
    let rule = if value == code { anchor } else { alias };
    Ok(Case {
        name: format!("{field}-{value}-matched"),
        group,
        conversion: carrier.conversion,
        types,
        packed: carrier.precision,
        widened: mode.map(|mode| mode.widened),
        rendering,
        model: rendering.map(|rendering| model_name(carrier.precision, rendering)),
        expectation,
        rule,
        required: false,
    })
}

/// One case of the verified-carrier family for one element-type byte value.
/// Every other precision field holds the verified BF16 8x16 carrier, and the
/// pinned sweep gives the outcome the decoded code reaches.
fn carrier_case(
    group: &'static str,
    field: &'static str,
    value: u8,
    bits: u32,
    table: &'static [dot::CarrierOutcome],
    alias: Rule,
    place: fn(DpeTypes, u8) -> DpeTypes,
) -> Result<Case, Box<dyn Error>> {
    let code = value & ((1_u8 << bits) - 1);
    let outcome = dot::carrier_outcome(table, code)
        .ok_or("the pinned carrier sweep covers every decoded code")?;
    let types = place(DpeTypes::BFLOAT16, value);
    let expectation = match outcome.lanes {
        Some(lanes) => Expectation::Lanes(lanes),
        None => Expectation::Held,
    };
    let rendering = match expectation {
        Expectation::Lanes(_) => rendering_of(types),
        Expectation::Held => None,
    };
    Ok(Case {
        name: format!("{field}-{value}"),
        group,
        conversion: ConversionCode::NONE,
        types,
        packed: Precision::Bfloat16,
        widened: Widened::from_code(types.mac_code()),
        rendering,
        model: match expectation {
            Expectation::Lanes(lanes) => {
                Some(carrier_model(Precision::Bfloat16, lanes, field, code))
            }
            Expectation::Held => None,
        },
        expectation,
        rule: if value == code {
            Rule::VerifiedCarrierEvidence
        } else {
            alias
        },
        required: value == code && types == DpeTypes::BFLOAT16,
    })
}

/// One case of the verified-carrier family for one fetch conversion code. The
/// three element-type bytes hold the verified triple, the fetch window packs
/// the source encoding the code names, and the pinned sweep gives the
/// outcome.
fn carrier_conversion_case(
    named: dot::ContractionMode,
) -> Result<Case, Box<dyn Error>> {
    let outcome =
        dot::carrier_outcome(&dot::VERIFIED_CARRIER_CONVERSION, named.conversion.code())
            .ok_or("the pinned carrier sweep covers every conversion code")?;
    let expectation = match outcome.lanes {
        Some(lanes) => Expectation::Lanes(lanes),
        None => Expectation::Held,
    };
    let rendering = match expectation {
        Expectation::Lanes(_) => rendering_of(DpeTypes::BFLOAT16),
        Expectation::Held => None,
    };
    let code = named.conversion.code();
    Ok(Case {
        name: format!("type-conversion-{}", named.name),
        group: "type_conversion",
        conversion: named.conversion,
        types: DpeTypes::BFLOAT16,
        packed: named.precision,
        widened: named.widened,
        rendering,
        model: match expectation {
            Expectation::Lanes(lanes) => Some(carrier_model(
                named.precision,
                lanes,
                "type-conversion",
                code,
            )),
            Expectation::Held => None,
        },
        expectation,
        rule: Rule::VerifiedCarrierEvidence,
        required: code == 0,
    })
}

/// Every mode the four precision fields encode, in two families. The
/// verified-carrier family sweeps each field alone while every other
/// precision field holds the verified BF16 8x16 carrier, which is the family
/// the pinned hardware evidence covers. The matched-precision family sweeps
/// the same fields while the whole precision state follows the decoded code.
/// Each family carries sixteen conversion values and 256 values of each
/// element-type byte, so one run covers 1568 modes.
fn cases(
    fixtures: &[(Precision, Fixture)],
) -> Result<Vec<Case>, Box<dyn Error>> {
    let mut cases = Vec::new();
    let feed_mask = (1_u8 << dot::FEED_DATA_TYPE_BITS) - 1;
    let mac_mask = (1_u8 << dot::MAC_TREE_TYPES_BITS) - 1;
    let reg_mask = (1_u8 << dot::REG_TYPES_BITS) - 1;
    for value in 0..=u8::MAX {
        cases.push(carrier_case(
            "feed_data_type",
            "feed-data-type",
            value,
            dot::FEED_DATA_TYPE_BITS,
            &dot::VERIFIED_CARRIER_FEED,
            Rule::FeedDataTypeBits,
            |types, value| DpeTypes { feed_data_type: value, ..types },
        )?);
    }
    for value in 0..=u8::MAX {
        cases.push(carrier_case(
            "mac_tree_types",
            "mac-tree-types",
            value,
            dot::MAC_TREE_TYPES_BITS,
            &dot::VERIFIED_CARRIER_MAC,
            Rule::MacTreeTypesBits,
            |types, value| DpeTypes { mac_tree_types: value, ..types },
        )?);
    }
    for value in 0..=u8::MAX {
        cases.push(carrier_case(
            "reg_types",
            "reg-types",
            value,
            dot::REG_TYPES_BITS,
            &dot::VERIFIED_CARRIER_REG,
            Rule::RegTypesBits,
            |types, value| DpeTypes { reg_types: value, ..types },
        )?);
    }
    for named in CONTRACTION_MODES {
        cases.push(carrier_conversion_case(named)?);
    }
    for value in 0..=u8::MAX {
        let code = value & feed_mask;
        cases.push(element_case(
            fixtures,
            "feed_data_type_matched",
            "feed-data-type",
            value,
            code,
            dot::mode_for_operand_code(code),
            Rule::FeedDataTypeBits,
            |types, value| DpeTypes { feed_data_type: value, ..types },
        )?);
    }
    for value in 0..=u8::MAX {
        let code = value & mac_mask;
        cases.push(element_case(
            fixtures,
            "mac_tree_types_matched",
            "mac-tree-types",
            value,
            code,
            dot::mode_for_code(code),
            Rule::MacTreeTypesBits,
            |types, value| DpeTypes { mac_tree_types: value, ..types },
        )?);
    }
    for value in 0..=u8::MAX {
        let code = value & reg_mask;
        cases.push(element_case(
            fixtures,
            "reg_types_matched",
            "reg-types",
            value,
            code,
            dot::mode_for_operand_code(code),
            Rule::RegTypesBits,
            |types, value| DpeTypes { reg_types: value, ..types },
        )?);
    }
    for named in CONTRACTION_MODES {
        let mode = dot::mode_for_conversion(named.conversion);
        let carrier = mode.unwrap_or_else(verified);
        let (expectation, rendering, recovered) = matched_outcome(
            fixtures,
            named.conversion,
            carrier.types,
            carrier.precision,
        )?;
        cases.push(Case {
            name: format!("type-conversion-{}-matched", named.name),
            group: "type_conversion_matched",
            conversion: named.conversion,
            types: carrier.types,
            packed: carrier.precision,
            widened: mode.map(|mode| mode.widened),
            rendering,
            model: rendering
                .map(|rendering| model_name(carrier.precision, rendering)),
            expectation,
            rule: if mode.is_some() {
                recovered
            } else {
                Rule::ConversionCodeStaysOpen
            },
            required: false,
        });
    }
    Ok(cases)
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 3 {
        return Err("usage: rngd-contraction-probe CHIP BOOT FIRMWARE".into());
    }
    let chip = args[0].parse()?;
    let boot = std::fs::read(&args[1])?;
    let firmware = std::fs::read(&args[2])?;
    // The model the example computes from the uploaded bytes alone, before
    // any launch publishes anything.
    let mut fixtures = Vec::new();
    for precision in Precision::ALL {
        fixtures.push((precision, fixture(precision)?));
    }
    let family = usize::from(ConversionCode::VALUES) + 3 * TYPE_FIELD_VALUES;
    let total = 2 * family;
    let table = cases(&fixtures)?;
    if table.len() != total {
        return Err(format!("{} cases cover {total} modes", table.len()).into());
    }
    let fixed = table.iter().filter(|case| case.required).count();
    if fixed != 4 {
        return Err(
            format!("{fixed} rows stand on the pinned BF16 evidence").into()
        );
    }
    let mut session = open(chip, &boot, &firmware)?;
    let mut missed = 0_u32;
    for case in table {
        let model = fixture_for(&fixtures, case.packed)?;
        let window = model.window;
        let image = model.image;
        let exact = &model.exact;
        let expectation = case.expectation;
        let rendering = case.rendering;
        let model_name = case.model.clone();
        let mut candidates = serde_json::Map::new();
        if let (Some(name), Expectation::Lanes(words)) =
            (model_name.clone(), expectation)
        {
            candidates.insert(name, serde_json::json!(words));
        }
        let mut row = serde_json::json!({
            "case": case.name,
            "group": case.group,
            "required": case.required,
            "rule": case.rule.name(),
            "rule_statement": case.rule.statement(),
            "type_conversion": case.conversion.code(),
            "feed_data_type": case.types.feed_data_type,
            "mac_tree_types": case.types.mac_tree_types,
            "reg_types": case.types.reg_types,
            "feed_code": case.types.feed_code(),
            "mac_code": case.types.mac_code(),
            "reg_code": case.types.reg_code(),
            "packed_precision": case.packed.name(),
            "widened_feed": case.widened.map(Widened::name),
            "lane_rendering": rendering.map(LaneRendering::name),
            "contraction_columns": case.packed.columns(),
            "exact_contraction": exact,
            "source_window": window,
            "expected_outcome": expectation.outcome(),
            "model": model_name,
            "candidate_models": serde_json::Value::Object(candidates),
        });
        if let Expectation::Lanes(words) = expectation {
            row["expected_lanes"] = serde_json::json!(words);
        }
        let code = dot::contraction_task(
            SOURCE,
            WEIGHTS,
            DESTINATION,
            case.conversion,
            case.types,
        )?;
        let cleared = [0_u8; OUTPUT_BYTES];
        let mut output = [0_u8; OUTPUT_BYTES];
        let launched = unsafe {
            session.execute_task(
                &code,
                &[
                    (SOURCE, &window),
                    (WEIGHTS, &image),
                    (DESTINATION, &cleared),
                ],
                DESTINATION,
                &mut output,
            )
        };
        match launched {
            Ok(()) => {
                let observed = lanes(&output);
                let matched = expectation == Expectation::Lanes(observed);
                row["outcome"] = serde_json::json!("retired");
                row["observed_lanes"] = serde_json::json!(observed);
                row["matches_model"] = serde_json::json!(matched);
                if !matched {
                    missed += 1;
                }
            }
            Err(error) => {
                let matched = expectation == Expectation::Held;
                row["outcome"] = serde_json::json!("held");
                row["error"] = serde_json::json!(error.to_string());
                row["matches_model"] = serde_json::json!(matched);
                if !matched {
                    missed += 1;
                }
            }
        }
        let clean = row.get("error").is_none();
        println!("{row}");
        if !clean {
            // A held task occupies the queue, so the chip reboots before the
            // next mode publishes its own configuration.
            drop(session);
            session = open(chip, &boot, &firmware)?;
        }
    }
    eprintln!("{total} contraction modes swept");
    if missed > 0 {
        return Err(format!("{missed} contraction modes miss their model").into());
    }
    Ok(())
}
