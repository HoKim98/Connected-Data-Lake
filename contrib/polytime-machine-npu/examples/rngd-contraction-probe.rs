//! Enumerate every arithmetic precision the RNGD dot-product engine encodes,
//! in one session run. Four main-map fields select a contraction precision:
//! the fetch `type_conversion` field in the low nibble of byte `0x0e`, which
//! the pinned `MainFetchLastDimInfo` decoder places at bit 48 with a width of
//! four, and the three `DotProductEngine` element-type bytes `feed_data_type`
//! at `0x97`, `mac_tree_types` at `0xea` and `reg_types` at `0xf0`, each of
//! which the pinned `DotProductEngine` formatter reads as a whole byte of the
//! component that starts at main-map offset 136. This run sweeps all sixteen
//! values of the conversion nibble and all 256 values of each element-type
//! byte while the other three fields hold the values the verified BF16 8x16
//! kernel carries, so one run covers 784 modes.
//!
//! An exact software reference inside this example decodes every element
//! encoding from its own bit fields, forms every product and sums it in a
//! width that holds the exact result, and renders each sum into the 32-bit
//! lane word under binary32, bfloat16 and two's complement. The resulting 25
//! candidate readings of the same uploaded bytes form the model: the four
//! rows the pinned BF16 evidence fixes reach the bfloat16 binary32 reading
//! exactly, and every other mode either holds the queue or answers with one
//! of the enumerated readings. A lane word outside that closed set names a
//! reading the enumeration lacks, which the run reports as a miss.
use polytime_machine_npu::arch::furiosa::rngd::{
    dot::{
        self, CONTRACTION_MODES, ConversionCode, DpeTypes, Precision,
        TYPE_FIELD_VALUES, Widened,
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
/// contracts with `INPUTS` to a small integer, so every candidate feed width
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

/// Exact integer one value holds, read from the binary64 bit fields so the
/// conversion stays exact and rejects every value with a fractional part.
fn integral(value: f64) -> Option<i64> {
    let bits = value.to_bits();
    let negative = bits >> 63 == 1;
    let exponent = i64::try_from((bits >> 52) & 0x7ff).ok()?;
    let mantissa = bits & 0x000f_ffff_ffff_ffff;
    if exponent == 0 {
        return if mantissa == 0 { Some(0) } else { None };
    }
    if exponent == 0x7ff {
        return None;
    }
    let power = exponent - 1023;
    if power < 0 || power > 62 {
        return None;
    }
    let significand = mantissa | 0x0010_0000_0000_0000;
    let magnitude = if power <= 52 {
        let shift = u32::try_from(52 - power).ok()?;
        if significand & ((1_u64 << shift) - 1) != 0 {
            return None;
        }
        i64::try_from(significand >> shift).ok()?
    } else {
        let shift = u32::try_from(power - 52).ok()?;
        i64::try_from(significand).ok()?.checked_mul(1_i64 << shift)?
    };
    Some(if negative { -magnitude } else { magnitude })
}

/// Rendering of one exact contraction into the 32-bit lane word the commit
/// unit publishes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Rendering {
    /// IEEE 754 binary32 bits.
    Binary32,
    /// Bfloat16 bits widened into the 32-bit lane.
    Bfloat16,
    /// Two's complement integer bits.
    TwosComplement,
}

/// Every rendering the enumeration covers, with the name evidence rows carry.
const RENDERINGS: [(Rendering, &str); 3] = [
    (Rendering::Binary32, "binary32"),
    (Rendering::Bfloat16, "bfloat16"),
    (Rendering::TwosComplement, "twos-complement"),
];

/// Lane word one rendering produces for one exact value, when the rendering
/// holds that value.
fn render(rendering: Rendering, value: f64) -> Option<u32> {
    match rendering {
        Rendering::Binary32 => Some(narrow(value)),
        Rendering::Bfloat16 => Some(to_bfloat16(narrow(value))),
        Rendering::TwosComplement => integral(value)
            .and_then(|exact| i32::try_from(exact).ok())
            .map(|exact| u32::from_le_bytes(exact.to_le_bytes())),
    }
}

/// Read one raw element from a packed block.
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

/// Elements the 32-byte fetch window holds when read as `precision`.
fn window_elements(window: &[u8; OUTPUT_BYTES], precision: Precision) -> [u32; 16] {
    let mut elements = [0; 16];
    for (slot, element) in
        elements.iter_mut().enumerate().take(precision.columns())
    {
        *element = read(window, slot, precision.element_bits());
    }
    elements
}

/// Weights of one output row when the packed TRF image is read as
/// `precision`, with the verified spatial permutation undone.
fn row_elements(packed: &[u8], row: usize, precision: Precision) -> [u32; 16] {
    let mut elements = [0; 16];
    let columns = precision.columns();
    let start = row * 2 * 32;
    let block = packed.get(start..start + 32).unwrap_or(&[]);
    for physical in 0..columns {
        let column = physical / 2 + (columns / 2) * (physical % 2);
        if let Some(slot) = elements.get_mut(column) {
            *slot = read(block, physical, precision.element_bits());
        }
    }
    elements
}

/// Exact contraction of one row under one precision.
fn contract(precision: Precision, inputs: &[u32; 16], weights: &[u32; 16]) -> f64 {
    (0..precision.columns())
        .map(|column| {
            decode(precision, inputs[column]) * decode(precision, weights[column])
        })
        .sum()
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

/// Lane words the exact reference predicts when the engine reads the uploaded
/// bytes as `precision` and publishes each sum through `rendering`.
fn candidate(
    precision: Precision,
    rendering: Rendering,
    window: &[u8; OUTPUT_BYTES],
    packed: &[u8],
) -> Option<[u32; LANES]> {
    let inputs = window_elements(window, precision);
    let mut words = [0; LANES];
    for (row, word) in words.iter_mut().enumerate() {
        let weights = row_elements(packed, row, precision);
        *word = render(rendering, contract(precision, &inputs, &weights))?;
    }
    Some(words)
}

/// Every reading of the uploaded bytes the enumeration covers: the cleared
/// window the caller writes before each launch, and each precision paired
/// with each rendering the commit unit publishes.
fn candidates(
    window: &[u8; OUTPUT_BYTES],
    packed: &[u8],
) -> Vec<(String, [u32; LANES])> {
    let mut readings = vec![("cleared".to_owned(), [0; LANES])];
    for precision in Precision::ALL {
        for (rendering, label) in RENDERINGS {
            if let Some(words) = candidate(precision, rendering, window, packed)
            {
                readings.push((format!("{}/{label}", precision.name()), words));
            }
        }
    }
    readings
}

/// Uploaded fixture for one packed precision, with the model it fixes. One
/// fixture serves every mode that packs its precision, so the reference runs
/// once for each of the eight element encodings.
struct Fixture {
    /// Thirty-two byte fetch window the probe uploads.
    window: [u8; OUTPUT_BYTES],
    /// Packed TRF weight image the probe uploads.
    image: [u8; dot::PACKED_WEIGHT_BYTES],
    /// Every reading of those bytes the enumeration covers.
    readings: Vec<(String, [u32; LANES])>,
    /// Lane words the packed precision names under binary32.
    expected: [u32; LANES],
    /// Exact integer contraction of each output row.
    exact: Vec<i64>,
}

/// Build the fixture one packed precision uploads and the model it fixes.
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
    let readings = candidates(&window, &image);
    let expected = candidate(precision, Rendering::Binary32, &window, &image)
        .ok_or("the packed precision names a lane word")?;
    let exact = (0..LANES).map(|row| exact_row(precision, row)).collect();
    Ok(Fixture { window, image, readings, expected, exact })
}

/// One probed contraction mode.
struct Case {
    name: String,
    group: &'static str,
    conversion: ConversionCode,
    types: DpeTypes,
    /// Precision the uploaded source and weight images are packed in.
    packed: Precision,
    /// Feed width the pinned conversion table names for this mode.
    named_widened: Option<Widened>,
    /// True when the pinned BF16 evidence fixes the answer.
    required: bool,
}

/// Every mode the four precision fields encode, in one list: sixteen values
/// of the fetch conversion nibble and 256 values of each element-type byte.
fn cases() -> Vec<Case> {
    let verified = DpeTypes::BFLOAT16;
    let mut cases = Vec::new();
    for value in 0..=u8::MAX {
        cases.push(Case {
            name: format!("feed-data-type-{value}"),
            group: "feed_data_type",
            conversion: ConversionCode::NONE,
            types: DpeTypes { feed_data_type: value, ..verified },
            packed: Precision::Bfloat16,
            named_widened: Some(Widened::Float32),
            required: value == verified.feed_data_type,
        });
    }
    for value in 0..=u8::MAX {
        cases.push(Case {
            name: format!("mac-tree-types-{value}"),
            group: "mac_tree_types",
            conversion: ConversionCode::NONE,
            types: DpeTypes { mac_tree_types: value, ..verified },
            packed: Precision::Bfloat16,
            named_widened: Some(Widened::Float32),
            required: value == verified.mac_tree_types,
        });
    }
    for value in 0..=u8::MAX {
        cases.push(Case {
            name: format!("reg-types-{value}"),
            group: "reg_types",
            conversion: ConversionCode::NONE,
            types: DpeTypes { reg_types: value, ..verified },
            packed: Precision::Bfloat16,
            named_widened: Some(Widened::Float32),
            required: value == verified.reg_types,
        });
    }
    for mode in CONTRACTION_MODES {
        cases.push(Case {
            name: format!("type-conversion-{}", mode.name),
            group: "type_conversion",
            conversion: mode.conversion,
            types: verified,
            packed: mode.precision,
            named_widened: mode.widened,
            required: mode.conversion.code() == 0,
        });
    }
    cases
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
    let mut session = open(chip, &boot, &firmware)?;
    let mut missed = 0_u32;
    for case in cases() {
        let model = &fixtures
            .iter()
            .find(|(precision, _)| *precision == case.packed)
            .ok_or("every packed precision carries a fixture")?
            .1;
        let window = model.window;
        let image = model.image;
        let readings = &model.readings;
        let expected = model.expected;
        let exact = &model.exact;
        let code = dot::contraction_task(
            SOURCE,
            WEIGHTS,
            DESTINATION,
            case.conversion,
            case.types,
        )?;
        let mut models = serde_json::Map::new();
        for (name, words) in readings {
            models.insert(name.clone(), serde_json::json!(words));
        }
        let mut row = serde_json::json!({
            "case": case.name,
            "group": case.group,
            "required": case.required,
            "type_conversion": case.conversion.code(),
            "feed_data_type": case.types.feed_data_type,
            "mac_tree_types": case.types.mac_tree_types,
            "reg_types": case.types.reg_types,
            "packed_precision": case.packed.name(),
            "named_widened_feed": case.named_widened.map(Widened::name),
            "contraction_columns": case.packed.columns(),
            "exact_contraction": exact,
            "source_window": window,
            "expected_lanes": expected,
            "expected_readings": readings
                .iter()
                .map(|(name, _)| name.clone())
                .collect::<Vec<String>>(),
            "candidate_models": serde_json::Value::Object(models),
        });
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
                let identified = readings
                    .iter()
                    .find(|(_, words)| *words == observed)
                    .map(|(name, _)| name.clone());
                // A row the pinned BF16 evidence fixes reaches one exact lane
                // set; every other row answers with one of the enumerated
                // readings, which is what the sweep establishes.
                let matched = if case.required {
                    observed == expected
                } else {
                    identified.is_some()
                };
                row["outcome"] = serde_json::json!("retired");
                row["observed_lanes"] = serde_json::json!(observed);
                row["identified_reading"] = serde_json::json!(identified);
                row["matches_model"] = serde_json::json!(matched);
                if !matched {
                    missed += 1;
                }
            }
            Err(error) => {
                // A held launch answers the enumeration for every mode the
                // pinned evidence leaves open.
                let matched = !case.required;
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
    let total = usize::from(ConversionCode::VALUES) + 3 * TYPE_FIELD_VALUES;
    eprintln!("{total} contraction modes swept");
    if missed > 0 {
        return Err(format!("{missed} contraction modes miss their model").into());
    }
    Ok(())
}
