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

const PROBED: usize = 8;
/// Bytes one conversion case uploads: the widest source packet.
const SOURCE_WINDOW: usize = 64;
/// Bytes one commit access carries.
const COMMIT_WINDOW: usize = 32;
/// Bytes the fetch mode cases move.
const MODE_WINDOW: usize = 32;
/// Bytes one fetch access carries at most.
const FETCH_ACCESS_WINDOW: usize = 32;
const FILL: u8 = 0xa5;
const INTEGERS: [i32; PROBED] = [-8, -3, -1, 0, 1, 2, 3, 7];
const FLOATS: [f32; PROBED] = [-2.0, -1.0, -0.5, 0.0, 0.5, 1.0, 2.0, 4.0];
/// Rule each conversion case applies once the commit access keeps its width.
const RULE_COMMIT_ACCESS: &str = "commit-access-holds-thirty-two-bytes";
/// Rule the control conversion applies.
const RULE_PINNED_COPY: &str = "conversion-none-keeps-the-pinned-copy";
/// Rule the one unnamed conversion code applies.
const RULE_UNNAMED_CODE: &str = "unnamed-conversion-code-rejects-the-task";
/// Rule the six conversions apply whose source encoding and committed
/// container both stay narrower than the 32-bit main data-path lane.
const RULE_ONE_STEP: &str = "conversion-holds-one-step-against-the-main-lane";
/// Rule every zero-point fetch mode applies.
const RULE_ZERO_POINTS: &str = "zero-point-mode-belongs-to-renegade-s";
/// Width in bits of the main data-path lane, packed here independently of
/// the crate.
const MAIN_LANE: usize = 32;
/// Rejection the RNGD launch answers with when the fetch unit refuses the
/// task image. A case whose model holds that outcome names this text, and
/// the hardware answers the same text.
const REFUSED: &str = "RNGD task launch failed";
/// Rule every fetch mode SFR readback applies.
const RULE_MODE_READBACK: &str =
    "mode-sfr-latches-bits-zero-through-fifty-eight-and-sixty";
/// Rule every table geometry applies.
const RULE_TABLE_RETIRES: &str =
    "load-table-retires-from-a-quiesced-controller";
/// Response every table geometry answers from a freshly booted controller.
const TABLE_RESPONSE: &str = "Retired";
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

/// Message each pinned-run test carries. The pinned run answers every case
/// with the model the probe computes, so the flag stays true and each
/// pinned test reads the hardware bits the run recorded.
const PINNED: &str =
    "the pinned fetch-mode run answers every case with its model";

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

/// One probed integer for the element at `index`, repeating the probed list.
fn integer(index: usize) -> i32 {
    INTEGERS[index % PROBED]
}

/// One probed float for the element at `index`, repeating the probed list.
fn float(index: usize) -> f32 {
    FLOATS[index % PROBED]
}

fn little<T: Into<u64>, F: Fn(usize) -> T>(
    elements: usize,
    width: usize,
    value: F,
) -> Vec<u8> {
    (0..elements)
        .flat_map(|index| value(index).into().to_le_bytes()[..width].to_vec())
        .collect()
}

fn nibbles(elements: usize) -> Vec<u8> {
    (0..elements / 2)
        .map(|pair| {
            let low = integer(pair * 2).cast_unsigned() & 0xf;
            let high = integer(pair * 2 + 1).cast_unsigned() & 0xf;
            u8::try_from(low | (high << 4)).expect("a packed nibble pair")
        })
        .collect()
}

fn signed<const WIDTH: usize>(elements: usize) -> Vec<u8> {
    (0..elements)
        .flat_map(|index| integer(index).to_le_bytes()[..WIDTH].to_vec())
        .collect()
}

fn floats_as(
    elements: usize,
    exponent_bits: u32,
    mantissa_bits: u32,
    width: usize,
) -> Vec<u8> {
    little(elements, width, |index| {
        narrow(float(index), exponent_bits, mantissa_bits)
    })
}

fn float_bits(elements: usize) -> Vec<u8> {
    little(elements, 4, |index| float(index).to_bits())
}

/// Elements one commit access holds for the named conversion.
fn elements(conversion: Conversion) -> usize {
    usize::from(conversion.packet_elements())
}

/// Source bytes the named conversion reads for the probed values.
fn source(conversion: Conversion) -> Vec<u8> {
    let count = elements(conversion);
    match conversion {
        Conversion::None | Conversion::Float32ToBfloat16 => float_bits(count),
        Conversion::Int4ToInt5
        | Conversion::Int4ToInt32
        | Conversion::Int4ToInt9 => nibbles(count),
        Conversion::Int8ToInt9 | Conversion::Int8ToInt32 => signed::<1>(count),
        Conversion::Int16ToInt32 | Conversion::Int16ToInt9 => {
            signed::<2>(count)
        }
        Conversion::Float8e4m3ToFloat32 | Conversion::Float8e4m3ToBfloat16 => {
            floats_as(count, 4, 3, 1)
        }
        Conversion::Float8e5m2ToFloat32 | Conversion::Float8e5m2ToBfloat16 => {
            floats_as(count, 5, 2, 1)
        }
        Conversion::Bfloat16ToFloat32 => floats_as(count, 8, 7, 2),
        Conversion::Float16ToFloat32 => floats_as(count, 5, 10, 2),
    }
}

/// Committed bytes the named conversion produces for the probed values.
/// Every conversion fills one 32-byte commit access.
fn committed(conversion: Conversion) -> Vec<u8> {
    let count = elements(conversion);
    match conversion {
        Conversion::None => source(conversion),
        Conversion::Int4ToInt5 => signed::<1>(count),
        Conversion::Int4ToInt9
        | Conversion::Int8ToInt9
        | Conversion::Int16ToInt9 => signed::<2>(count),
        Conversion::Int4ToInt32
        | Conversion::Int8ToInt32
        | Conversion::Int16ToInt32 => signed::<4>(count),
        Conversion::Float8e4m3ToFloat32
        | Conversion::Float8e5m2ToFloat32
        | Conversion::Bfloat16ToFloat32
        | Conversion::Float16ToFloat32 => float_bits(count),
        Conversion::Float32ToBfloat16
        | Conversion::Float8e4m3ToBfloat16
        | Conversion::Float8e5m2ToBfloat16 => floats_as(count, 8, 7, 2),
    }
}

fn window(bytes: &[u8], width: usize) -> Vec<u8> {
    let mut window = vec![FILL; width];
    let kept = bytes.len().min(width);
    window[..kept].copy_from_slice(&bytes[..kept]);
    window
}

fn case_name(code: u8) -> String {
    format!("conversion-code-{code:02}")
}

/// Report whether one raw `type_conversion` code holds one conversion step
/// against the main data-path lane, recomputed here from [`WIDTHS`] alone.
fn one_step(code: u8) -> bool {
    usize::from(code) < WIDTHS.len()
        && (WIDTHS[usize::from(code)].0 == MAIN_LANE
            || WIDTHS[usize::from(code)].1 == MAIN_LANE)
}

/// Commit window the model holds for one raw `type_conversion` code.
///
/// A code that holds one conversion step fills one 32-byte commit access.
/// The six codes that keep a narrow encoding on both sides, and the code the
/// formatter leaves unnamed, reach the fetch unit and return the rejection
/// the fetch unit answers with.
fn expected_window(code: u8) -> Option<Vec<u8>> {
    Conversion::from_code(code)
        .ok()
        .filter(|_| one_step(code))
        .map(|conversion| window(&committed(conversion), COMMIT_WINDOW))
}

/// Source window the model uploads for one raw `type_conversion` code.
fn source_window(code: u8) -> Vec<u8> {
    let conversion = Conversion::from_code(code).unwrap_or(Conversion::None);
    window(&source(conversion), SOURCE_WINDOW)
}

/// Rule the model applies to one raw `type_conversion` code.
fn conversion_rule(code: u8) -> &'static str {
    match Conversion::from_code(code) {
        Ok(Conversion::None) => RULE_PINNED_COPY,
        Ok(_) if one_step(code) => RULE_COMMIT_ACCESS,
        Ok(_) => RULE_ONE_STEP,
        Err(_) => RULE_UNNAMED_CODE,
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

/// Word the fetch mode SFR returns for one written `mode_indirect_table`
/// value, packed here independently of the crate.
fn latched(written: u64) -> u64 {
    written & (((1 << 59) - 1) | (1 << 60))
}

/// Element widths each named code carries, packed here independently of the
/// crate: the source width and the committed container width in bits.
const WIDTHS: [(usize, usize); 15] = [
    (32, 32),
    (4, 8),
    (4, 32),
    (8, 16),
    (8, 32),
    (16, 32),
    (8, 32),
    (8, 32),
    (16, 32),
    (16, 32),
    (32, 16),
    (4, 16),
    (16, 16),
    (8, 16),
    (8, 16),
];

/// Element count, source packet bytes, fetch access bytes and fetch accesses
/// one named code carries, derived here from [`WIDTHS`] alone.
fn geometry(code: u8) -> (usize, usize, usize, usize) {
    let (source_bits, committed_bits) = WIDTHS[usize::from(code)];
    let count = COMMIT_WINDOW * 8 / committed_bits;
    let packet = count * source_bits / 8;
    let access = packet.min(FETCH_ACCESS_WINDOW);
    (count, packet, access, packet / access)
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
            WIDTHS[index],
            (usize::from(source_bits), usize::from(committed_bits)),
            "the packed widths carry the same code order"
        );
        let code = u8::try_from(index).expect("conversion code");
        let (count, packet, access, accesses) = geometry(code);
        assert_eq!(
            usize::from(conversion.fetch_access_bytes().expect("access")),
            access,
            "one access stays inside the fetch network width"
        );
        assert_eq!(
            usize::from(conversion.fetch_accesses().expect("accesses")),
            accesses,
            "the accesses carry the whole packet"
        );
        assert_eq!(access * accesses, packet);
        assert_eq!(
            elements(conversion),
            count,
            "the crate carries the same element count"
        );
        assert_eq!(
            count * usize::from(committed_bits),
            COMMIT_WINDOW * 8,
            "one commit access holds the whole packet"
        );
        assert_eq!(
            usize::from(conversion.source_packet_bytes().expect("packet")) * 8,
            usize::from(source_bits) * count,
            "the source packet carries the same element count"
        );
        assert!(
            usize::from(conversion.source_packet_bytes().expect("packet"))
                <= SOURCE_WINDOW,
            "the source packet fits the uploaded window"
        );
        assert_eq!(
            usize::from(conversion.committed_packet_bytes()),
            COMMIT_WINDOW,
            "the commit access keeps its pinned width"
        );
        assert_eq!(
            source(conversion).len() * 8,
            usize::from(source_bits) * count
        );
        assert_eq!(committed(conversion).len(), COMMIT_WINDOW);
    }
}

#[test]
fn probed_values_encode_in_every_named_source_format() {
    // Byte patterns recovered for the eight probed floats in each format.
    let pattern = |values: [u32; PROBED]| {
        little(PROBED, 2, |index| values[index % PROBED])
    };
    assert_eq!(
        floats_as(PROBED, 4, 3, 1),
        vec![0xc0, 0xb8, 0xb0, 0x00, 0x30, 0x38, 0x40, 0x48],
        "e4m3"
    );
    assert_eq!(
        floats_as(PROBED, 5, 2, 1),
        vec![0xc0, 0xbc, 0xb8, 0x00, 0x38, 0x3c, 0x40, 0x44],
        "e5m2"
    );
    assert_eq!(
        floats_as(PROBED, 5, 10, 2),
        pattern([0xc000, 0xbc00, 0xb800, 0, 0x3800, 0x3c00, 0x4000, 0x4400]),
        "float16"
    );
    assert_eq!(
        floats_as(PROBED, 8, 7, 2),
        pattern([0xc000, 0xbf80, 0xbf00, 0, 0x3f00, 0x3f80, 0x4000, 0x4080]),
        "bfloat16"
    );
    assert_eq!(nibbles(PROBED), vec![0xd8, 0x0f, 0x21, 0x73], "packed int4");
    // A packet longer than the probed list repeats it from the start.
    assert_eq!(
        nibbles(32),
        [0xd8, 0x0f, 0x21, 0x73].repeat(4),
        "the int4 packet repeats the probed values"
    );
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

/// The fetch conversion stage holds one step against the 32-bit main
/// data-path lane: it widens a narrow source encoding into the lane or
/// narrows the lane into a narrow container. The six codes that name a
/// narrow encoding on both sides ask for two steps, so the fetch unit
/// rejects the task image that selects one of them.
#[test]
fn the_conversion_stage_holds_one_step_against_the_main_lane() {
    let two_step = [
        Conversion::Int4ToInt5,
        Conversion::Int8ToInt9,
        Conversion::Int4ToInt9,
        Conversion::Int16ToInt9,
        Conversion::Float8e4m3ToBfloat16,
        Conversion::Float8e5m2ToBfloat16,
    ];
    assert_eq!(
        fetch::TWO_STEP_CONVERSIONS.len(),
        two_step.len(),
        "six named codes keep both sides narrower than the main lane"
    );
    for conversion in two_step {
        assert!(
            fetch::TWO_STEP_CONVERSIONS.contains(&conversion),
            "{conversion:?} keeps both sides narrower than the main lane"
        );
    }
    assert_eq!(usize::from(fetch::MAIN_LANE_BITS), MAIN_LANE);
    for code in 0..u8::try_from(CONVERSIONS.len()).expect("code") {
        let conversion = CONVERSIONS[usize::from(code)];
        assert_eq!(
            conversion.crosses_main_lane(),
            one_step(code),
            "{conversion:?} states the lane it converts against"
        );
        assert_eq!(
            conversion.retires(),
            one_step(code),
            "{conversion:?} retires with one conversion step"
        );
        assert_eq!(
            two_step.contains(&conversion),
            !one_step(code),
            "{conversion:?} needs a second step exactly when both sides \
             stay narrow"
        );
    }
    // Nine named codes reach the lane and six keep both sides narrow.
    let reaching = CONVERSIONS.iter().filter(|c| c.retires()).count();
    assert_eq!(reaching, 9, "nine named codes reach the main lane");
    assert_eq!(CONVERSIONS.len() - reaching, 6);
}

/// The RNGD fetch sequencer drives the linear loop, the indirect loop and
/// the table lookup. The zero-point mode ships on renegade-s, so an RNGD
/// task image that selects it answers with a launch rejection, and the
/// fetch mode SFR latches every bit of the word.
#[test]
fn the_zero_point_fetch_mode_belongs_to_the_renegade_s_sequencer() {
    assert_eq!(fetch::RENEGADE_S_MODE, Mode::TensorLoopWithZeropoints);
    assert_eq!(fetch::RENEGADE_S_MODE.code(), 3);
    for mode in [Mode::TensorLoop, Mode::IndirectLoop, Mode::TableLookUp] {
        assert!(mode.retires(), "{mode:?} drives an RNGD fetch");
    }
    assert!(!Mode::TensorLoopWithZeropoints.retires());
    // The mode word carries its zero points into the SFR, and the fetch
    // map names one word per zero point.
    for points in 0..4 {
        assert_eq!(
            fetch::zero_point_fetch_limit(points),
            u16::from(points.max(1)),
            "the sequencer reads one word per named zero point"
        );
        let word = ModeIndirectTable {
            mode: Mode::TensorLoopWithZeropoints,
            num_zero_points: points,
            zero_points: [0x5a, 0xa5],
            entry_size: 0,
            tables: 0,
            table_base: 0,
            access_dimension: 0,
            table_base_mode: false,
            pointer_size: 0,
            zero_point_tail_mode: false,
        }
        .encode()
        .expect("mode word");
        let written = u64::from_le_bytes(word);
        assert_eq!(
            written,
            3 | (u64::from(points) << 4) | (0x5a << 8) | (0xa5 << 16)
        );
        assert_eq!(fetch::mode_readback_word(written), latched(written));
    }
}

#[test]
fn pinned_run_converts_every_source_type_into_its_target_type() {
    assert!(verified(), "{PINNED}");
    for code in 0..CONVERSION_CODES {
        let row = recorded(&case_name(code));
        assert_eq!(
            row["rule"],
            serde_json::json!(conversion_rule(code)),
            "code {code} names the rule its model applies"
        );
        assert_eq!(
            row["input"],
            serde_json::json!(hex(&source_window(code))),
            "code {code} reads its source packet"
        );
        match expected_window(code) {
            Some(expected) => {
                assert_eq!(
                    row["expected_outcome"],
                    serde_json::json!("committed-window")
                );
                assert_eq!(
                    row["conversion_steps"],
                    serde_json::json!(1),
                    "code {code} holds one step against the main lane"
                );
                let (elements, packet, access, accesses) = geometry(code);
                assert_eq!(row["packet_elements"], serde_json::json!(elements));
                assert_eq!(
                    row["source_packet_bytes"],
                    serde_json::json!(packet),
                    "code {code} carries its packet at the source width"
                );
                assert_eq!(
                    row["fetch_access_bytes"],
                    serde_json::json!(access),
                    "code {code} reads inside the fetch network width"
                );
                assert_eq!(
                    row["fetch_accesses"],
                    serde_json::json!(accesses),
                    "code {code} reads its packet in whole accesses"
                );
                assert_eq!(
                    row["commit_access_bytes"],
                    serde_json::json!(COMMIT_WINDOW)
                );
                assert_eq!(
                    row["expected"],
                    serde_json::json!(hex(&expected)),
                    "code {code} models one 32-byte commit access"
                );
                assert_eq!(
                    row["observed"],
                    serde_json::json!(hex(&expected)),
                    "code {code} commits the modeled bytes"
                );
                assert!(
                    row["expected_error"].is_null(),
                    "code {code} models a commit window and no rejection"
                );
                assert!(
                    row["error"].is_null(),
                    "code {code} commits the window it models"
                );
            }
            None => {
                assert_eq!(
                    row["expected_outcome"],
                    serde_json::json!("launch-rejected"),
                    "code {code} models the rejection it answers with"
                );
                assert_eq!(
                    row["error"],
                    serde_json::json!(REFUSED),
                    "code {code} returns the rejection it models"
                );
                assert_eq!(
                    row["expected_error"],
                    serde_json::json!(REFUSED),
                    "code {code} names the rejection it models"
                );
                assert!(
                    row["expected"].is_null(),
                    "code {code} models no commit window"
                );
                assert!(
                    row["observed"].is_null(),
                    "code {code} publishes no commit window"
                );
                if Conversion::from_code(code).is_ok() {
                    assert_eq!(
                        row["conversion_steps"],
                        serde_json::json!(2),
                        "code {code} asks the conversion stage for a second \
                         step"
                    );
                    assert_eq!(
                        row["rule"],
                        serde_json::json!(RULE_ONE_STEP),
                        "code {code} names the one-step rule"
                    );
                }
            }
        }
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
    assert!(verified(), "{PINNED}");
    let identity =
        hex(&window(&source(Conversion::None), MODE_WINDOW));
    let row = recorded("mode-tensor-loop");
    assert_eq!(row["observed"], serde_json::json!(identity));
    assert_eq!(row["expected_outcome"], serde_json::json!("fetched-window"));
    assert_eq!(row["matches_model"].as_bool(), Some(true));
    for points in 0..4 {
        for tail in [false, true] {
            let row =
                recorded(&format!("mode-zero-points-{points}-tail-{tail}"));
            assert_eq!(
                row["expected_outcome"],
                serde_json::json!("launch-rejected"),
                "the zero-point mode belongs to the renegade-s sequencer"
            );
            assert_eq!(
                row["error"],
                serde_json::json!(REFUSED),
                "the zero-point mode returns the rejection it models"
            );
            assert_eq!(
                row["expected_error"],
                serde_json::json!(REFUSED),
                "the zero-point mode names the rejection it models"
            );
            assert_eq!(row["expected_linear_copy"].as_bool(), Some(false));
            assert!(row["observed"].is_null());
            assert_eq!(row["matches_model"].as_bool(), Some(true));
        }
    }
    for edge in ["0x00", "0xff"] {
        let row = recorded(&format!("mode-zero-point-bytes-{edge}"));
        assert_eq!(
            row["expected_outcome"],
            serde_json::json!("launch-rejected"),
            "zero-point bytes at their range ends reach the same sequencer"
        );
        assert_eq!(row["error"], serde_json::json!(REFUSED));
        assert_eq!(row["expected_error"], serde_json::json!(REFUSED));
        assert_eq!(row["matches_model"].as_bool(), Some(true));
    }
    for case in ["mode-indirect-loop", "mode-table-lookup"] {
        let row = recorded(case);
        assert_eq!(row["expected_linear_copy"].as_bool(), Some(false));
        assert_eq!(
            row["expected_outcome"],
            serde_json::json!("fetched-window"),
            "{case} reaches the RNGD fetch sequencer"
        );
        assert_eq!(row["matches_model"].as_bool(), Some(true));
        assert_ne!(
            row["observed"],
            serde_json::json!(identity),
            "{case} leaves the linear loop"
        );
        assert!(
            row["error"].is_null(),
            "{case} reaches the chip and returns a window"
        );
    }
    // The table-lookup mode reads through a table a preceding LoadTable
    // publishes, and names that table in its own mode word.
    let lookup = recorded("mode-table-lookup");
    assert_eq!(
        lookup["rule"],
        serde_json::json!("table-lookup-follows-a-published-table")
    );
    assert_eq!(lookup["table_precondition"], serde_json::json!("Retired"));
    assert_eq!(lookup["tables"], serde_json::json!(1));
    assert_eq!(lookup["table_base"], serde_json::json!(0x2000));
    // Every zero-point mode names one zero-point dimension and the words the
    // fetch sequencer reads for it.
    for points in 0..4 {
        for tail in [false, true] {
            let row =
                recorded(&format!("mode-zero-points-{points}-tail-{tail}"));
            assert_eq!(row["rule"], serde_json::json!(RULE_ZERO_POINTS));
            assert_eq!(
                row["zero_point_fetch_limit"],
                serde_json::json!(points.max(1)),
                "the sequencer reads one word per named zero point"
            );
        }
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
    assert!(verified(), "{PINNED}");
    let points = lookup_points();
    assert_eq!(
        points.len(),
        LOOKUP_CASES,
        "every value of every mode_indirect_table field"
    );
    for (case, word) in points {
        let row = recorded(&case);
        let written = format!("{word:#018x}");
        let returned = format!("{:#018x}", latched(word));
        assert_eq!(
            row["rule"],
            serde_json::json!(RULE_MODE_READBACK),
            "{case} names the rule its model applies"
        );
        assert_eq!(row["written_word"], serde_json::json!(written));
        assert_eq!(
            row["encoded_word"],
            serde_json::json!(written),
            "{case} encodes into the modeled bit positions"
        );
        assert_eq!(
            row["expected_word"],
            serde_json::json!(returned),
            "{case} models the bits the SFR latches"
        );
        assert_eq!(
            row["observed_word"],
            serde_json::json!(returned),
            "{case} returns the bits the SFR latches"
        );
        assert_eq!(row["response"], serde_json::json!("Retired"));
        assert_eq!(row["matches_model"].as_bool(), Some(true));
    }
    // The SFR keeps bits 0 through 58 and bit 60, and returns zero at
    // table_base_mode, at the high pointer-size bit and at the tail flag.
    assert_eq!(latched(2 | (1 << 59)), 2, "table_base_mode returns zero");
    assert_eq!(latched(2 | (1 << 63)), 2, "the tail flag returns zero");
    assert_eq!(latched(2 | (2 << 60)), 2, "pointer size bit 61 returns zero");
    assert_eq!(
        latched(2 | (3 << 60)),
        2 | (1 << 60),
        "pointer size bit 60 returns"
    );
    assert_eq!(
        latched(2 | (7 << 56)),
        2 | (7 << 56),
        "the access dimension returns whole"
    );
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
    assert!(verified(), "{PINNED}");
    let rows = evidence()["cases"].as_array().expect("cases").clone();
    let tables: Vec<_> = rows
        .iter()
        .filter(|row| row["group"] == serde_json::json!("table-lookup"))
        .collect();
    assert_eq!(tables.len(), TABLE_CASES, "the table geometry case space");
    for row in &tables {
        assert_eq!(row["command_word"], serde_json::json!("0x16084000"));
        assert_eq!(
            row["rule"],
            serde_json::json!(RULE_TABLE_RETIRES),
            "{} names the rule its model applies",
            row["case"]
        );
        assert_eq!(
            row["observed_registers"],
            row["expected_registers"],
            "{} returns its own argument words",
            row["case"]
        );
        assert_eq!(
            row["expected_response"],
            serde_json::json!(TABLE_RESPONSE),
            "{} models the response a quiesced controller answers",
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
    assert!(verified(), "{PINNED}");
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
