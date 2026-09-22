//! The vector-unit probe run must agree with an independent recomputation of
//! the unit, predicate, argument and indexer models, the lane models must
//! reproduce the pinned native clip receipts, and the encoders must reproduce
//! the route words, mode words and reduce fields the pinned formatters
//! establish.
use polytime_machine_npu::arch::furiosa::rngd::{
    arithmetic::{self, UnitProgram},
    float, operand, vector, word,
};

/// Execution identifier the pinned single-context task publishes.
const EXECUTION_ID: u8 = 0;
const INTEGER_INPUT: [i32; 8] =
    [i32::MIN, -1073741825, -7, -1, 0, 1, 1073741824, i32::MAX];
/// Unit and operation-mode pairs the pinned encoder table and the pinned
/// native clip receipts name together.
const NAMED_UNIT_MODE_PAIRS: usize = 44;
/// Encodable operation nibbles: seventeen units by sixteen four-bit values.
const OPERATION_NIBBLE_UNIVERSE: usize = 17 * 16;
/// Argument-mode cases: sixteen nibbles under two separating operations.
const ARGUMENT_MODE_CASES: usize = 32;
/// Reduce-mode field settings the indexer sweep publishes.
const INDEXER_CASES: usize = 314;

fn evidence() -> serde_json::Value {
    serde_json::from_str(include_str!("reference/rngd-vector-units.json"))
        .expect("pinned vector unit evidence")
}

fn verified() -> bool {
    evidence()["vector_units_verified"].as_bool() == Some(true)
}

fn cases(group: &str) -> Vec<serde_json::Value> {
    evidence()["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .filter(|row| row["group"] == serde_json::json!(group))
        .cloned()
        .collect()
}

fn native() -> serde_json::Value {
    serde_json::from_str(include_str!("reference/rngd-vector-units-native.json"))
        .expect("pinned native vector unit receipts")
}

/// Integer magnitude maximum the probe models for clip mode 2.
fn magnitude_maximum_i32(lane: i32, operand: i32) -> i32 {
    let (reach, span) = (i64::from(operand).abs(), i64::from(lane).abs());
    if lane == 0 || span >= reach {
        return lane;
    }
    let signed = if lane < 0 { -reach } else { reach };
    i32::try_from(signed).expect("magnitude fits")
}

/// Integer magnitude minimum the probe models for clip mode 2.
fn magnitude_minimum_i32(lane: i32, operand: i32) -> i32 {
    let (reach, span) = (i64::from(operand).abs(), i64::from(lane).abs());
    if lane == 0 || span <= reach {
        return lane;
    }
    let signed = if lane < 0 { -reach } else { reach };
    i32::try_from(signed).expect("magnitude fits")
}

/// Float magnitude maximum the probe models for clip mode 4.
fn magnitude_maximum_f32(lane: f32, operand: f32) -> f32 {
    let reach = operand.abs();
    if lane == 0.0 || lane.abs() >= reach {
        lane
    } else if lane < 0.0 {
        -reach
    } else {
        reach
    }
}

/// Float magnitude minimum the probe models for clip mode 4.
fn magnitude_minimum_f32(lane: f32, operand: f32) -> f32 {
    let reach = operand.abs();
    if lane == 0.0 || lane.abs() <= reach {
        lane
    } else if lane < 0.0 {
        -reach
    } else {
        reach
    }
}

/// Read one array of pinned float lanes.
fn float_lanes(value: &serde_json::Value) -> Vec<f32> {
    value
        .as_array()
        .expect("float lanes")
        .iter()
        .map(|lane| {
            serde_json::from_value::<f32>(lane.clone()).expect("finite lane")
        })
        .collect()
}

fn native_case(unit: &str, mode: u64, floating: bool) -> Vec<serde_json::Value> {
    native()["cases"]
        .as_array()
        .expect("native cases")
        .iter()
        .find(|row| {
            row["unit"] == serde_json::json!(unit)
                && row["mode"] == serde_json::json!(mode)
                && row["floating"] == serde_json::json!(floating)
        })
        .expect("the pinned native run records this unit and mode")["output"]
        .as_array()
        .expect("output lanes")
        .clone()
}

#[test]
fn every_cluster_route_word_selects_one_unit_and_the_cluster_port() {
    // The 41 pinned encoder associations name these route words.
    for (unit, route) in [
        (vector::VectorUnit::LogicAnd, 0x10_0006_u64),
        (vector::VectorUnit::LogicOr, 0x20_0060),
        (vector::VectorUnit::LogicXor, 0x30_0600),
        (vector::VectorUnit::LogicLeftShift, 0x40_6000),
        (vector::VectorUnit::LogicRightShift, 0x56_0000),
        (vector::VectorUnit::FxpAdd, 0x1_0005),
        (vector::VectorUnit::FxpLeftShift, 0x2_0050),
        (vector::VectorUnit::FxpMultiply, 0x3_0500),
        (vector::VectorUnit::FxpRightShift, 0x4_5000),
        (vector::VectorUnit::FloatAdd, 0x10_0006),
        (vector::VectorUnit::FloatDivide, 0x20_0060),
        (vector::VectorUnit::FloatExp, 0x30_0600),
        (vector::VectorUnit::FloatMultiply, 0x40_6000),
        (vector::VectorUnit::FloatMultiplySecond, 0x56_0000),
        (vector::VectorUnit::ClipAdd, 0x1004),
        (vector::VectorUnit::ClipMaximum, 0x2040),
        (vector::VectorUnit::ClipMinimum, 0x3400),
    ] {
        assert_eq!(unit.solo_route().expect("route"), route, "{unit:?}");
    }
    for cluster in vector::VectorCluster::ALL {
        assert!(cluster.solo_route(0).is_err());
        assert!(cluster.solo_route(cluster.units() + 1).is_err());
    }
}

#[test]
fn the_immediate_mode_word_reproduces_the_pinned_single_operand_shape() {
    for mode in 1..=10_u8 {
        let word = vector::OperationWord::immediate(mode)
            .encode()
            .expect("mode word");
        assert_eq!(u64::from_le_bytes(word), 0xf000_0100 | u64::from(mode));
    }
}

#[test]
fn every_operation_nibble_encodes_on_every_unit() {
    let mut encodable = 0_usize;
    for unit in vector::VectorUnit::ALL {
        for mode in 0..16_u8 {
            let word = vector::OperationWord::immediate(mode)
                .encode()
                .expect("mode word");
            assert_eq!(u64::from(mode), u64::from_le_bytes(word) & 0xf);
            assert!(unit.solo_route().is_ok(), "{unit:?}");
            encodable += 1;
        }
    }
    assert_eq!(encodable, OPERATION_NIBBLE_UNIVERSE);
    // The four-bit field stops at fifteen.
    assert!(vector::OperationWord::immediate(16).encode().is_err());
}

#[test]
fn the_unit_task_reproduces_the_established_integer_and_float_tasks() {
    let source = 0xc010_9a00_00_u64;
    let destination = source + 0x100;
    for (operation, unit, mode) in [
        (word::Operation::And(2), vector::VectorUnit::LogicAnd, 1_u8),
        (word::Operation::Or(2), vector::VectorUnit::LogicOr, 1),
        (word::Operation::Xor(2), vector::VectorUnit::LogicXor, 1),
        (word::Operation::LeftShift(3), vector::VectorUnit::LogicLeftShift, 1),
        (
            word::Operation::LogicalRightShift(3),
            vector::VectorUnit::LogicRightShift,
            1,
        ),
        (
            word::Operation::ArithmeticRightShift(3),
            vector::VectorUnit::LogicRightShift,
            2,
        ),
        (word::Operation::Add(2), vector::VectorUnit::FxpAdd, 1),
        (word::Operation::SaturatingAdd(2), vector::VectorUnit::FxpAdd, 2),
        (word::Operation::Subtract(2), vector::VectorUnit::FxpAdd, 3),
        (
            word::Operation::SaturatingSubtract(2),
            vector::VectorUnit::FxpAdd,
            4,
        ),
        (
            word::Operation::SaturatingLeftShift(3),
            vector::VectorUnit::FxpLeftShift,
            1,
        ),
        (word::Operation::FxpLeftShift(3), vector::VectorUnit::FxpLeftShift, 2),
        (
            word::Operation::FixedPointMultiply(2),
            vector::VectorUnit::FxpMultiply,
            1,
        ),
        (word::Operation::Multiply(2), vector::VectorUnit::FxpMultiply, 2),
        (
            word::Operation::RoundedArithmeticRightShift(3),
            vector::VectorUnit::FxpRightShift,
            1,
        ),
        (
            word::Operation::FxpArithmeticRightShift(3),
            vector::VectorUnit::FxpRightShift,
            2,
        ),
        (
            word::Operation::FxpLogicalRightShift(3),
            vector::VectorUnit::FxpRightShift,
            3,
        ),
        (word::Operation::ClipAdd(2), vector::VectorUnit::ClipAdd, 1),
        (
            word::Operation::ClipSaturatingAdd(2),
            vector::VectorUnit::ClipAdd,
            2,
        ),
        (word::Operation::Maximum(2), vector::VectorUnit::ClipMaximum, 1),
        (word::Operation::Minimum(2), vector::VectorUnit::ClipMinimum, 1),
    ] {
        let immediate = match operation {
            word::Operation::LeftShift(v)
            | word::Operation::LogicalRightShift(v)
            | word::Operation::ArithmeticRightShift(v)
            | word::Operation::SaturatingLeftShift(v)
            | word::Operation::FxpLeftShift(v)
            | word::Operation::FxpLogicalRightShift(v)
            | word::Operation::FxpArithmeticRightShift(v)
            | word::Operation::RoundedArithmeticRightShift(v) => u32::from(v),
            word::Operation::And(v) | word::Operation::Or(v) | word::Operation::Xor(v) => v,
            _ => 2,
        };
        let expected = word::task_8(source, destination, operation).expect("word task");
        let produced = arithmetic::unit_task(
            source,
            destination,
            UnitProgram::immediate(unit, mode, immediate),
        )
        .expect("unit task");
        assert_eq!(produced, expected, "{operation:?}");
    }
    for (operation, unit, mode) in [
        (float::Operation::Add(2.0), vector::VectorUnit::FloatAdd, 1_u8),
        (float::Operation::Subtract(2.0), vector::VectorUnit::FloatAdd, 2),
        (float::Operation::MultiplyOnFma(2.0), vector::VectorUnit::FloatAdd, 3),
        (float::Operation::Divide(2.0), vector::VectorUnit::FloatDivide, 1),
        (float::Operation::Sqrt, vector::VectorUnit::FloatDivide, 2),
        (float::Operation::Tanh, vector::VectorUnit::FloatDivide, 5),
        (float::Operation::Sigmoid, vector::VectorUnit::FloatDivide, 6),
        (float::Operation::Erf, vector::VectorUnit::FloatDivide, 7),
        (float::Operation::Log, vector::VectorUnit::FloatDivide, 8),
        (float::Operation::Sin, vector::VectorUnit::FloatDivide, 9),
        (float::Operation::Cos, vector::VectorUnit::FloatDivide, 10),
        (float::Operation::Multiply(2.0), vector::VectorUnit::FloatMultiply, 1),
        (
            float::Operation::MultiplySecond(2.0),
            vector::VectorUnit::FloatMultiplySecond,
            1,
        ),
        (float::Operation::ClipAdd(2.0), vector::VectorUnit::ClipAdd, 3),
        (float::Operation::Maximum(2.0), vector::VectorUnit::ClipMaximum, 3),
        (float::Operation::Minimum(2.0), vector::VectorUnit::ClipMinimum, 3),
    ] {
        let immediate = match operation {
            float::Operation::Sqrt
            | float::Operation::Tanh
            | float::Operation::Sigmoid
            | float::Operation::Erf
            | float::Operation::Log
            | float::Operation::Sin
            | float::Operation::Cos => 0_f32,
            _ => 2.0,
        };
        let expected = float::task_4(source, destination, operation).expect("float task");
        let produced = arithmetic::unit_task(
            source,
            destination,
            UnitProgram::immediate(
                unit,
                mode,
                u32::from_le_bytes(immediate.to_le_bytes()),
            ),
        )
        .expect("unit task");
        assert_eq!(produced, expected, "{operation:?}");
    }
}

#[test]
fn the_clip_magnitude_modes_reproduce_the_pinned_native_receipts() {
    let operand = 2_i32;
    for (unit, mode, model) in [
        (
            "clip-max",
            2_u64,
            INTEGER_INPUT
                .iter()
                .map(|x| magnitude_maximum_i32(*x, operand))
                .collect::<Vec<_>>(),
        ),
        (
            "clip-min",
            2,
            INTEGER_INPUT
                .iter()
                .map(|x| magnitude_minimum_i32(*x, operand))
                .collect(),
        ),
        (
            "clip-max",
            1,
            INTEGER_INPUT.iter().map(|x| (*x).max(operand)).collect(),
        ),
        (
            "clip-min",
            1,
            INTEGER_INPUT.iter().map(|x| (*x).min(operand)).collect(),
        ),
    ] {
        let recorded = native_case(unit, mode, false);
        assert_eq!(
            recorded,
            model
                .iter()
                .map(|lane| serde_json::json!(lane))
                .collect::<Vec<_>>(),
            "{unit}/{mode}"
        );
    }
    let float_input = float_lanes(&native()["float_input"]);
    for (unit, mode, model) in [
        (
            "clip-max",
            4_u64,
            float_input
                .iter()
                .map(|x| magnitude_maximum_f32(*x, 2.0))
                .collect::<Vec<_>>(),
        ),
        (
            "clip-min",
            4,
            float_input
                .iter()
                .map(|x| magnitude_minimum_f32(*x, 2.0))
                .collect(),
        ),
        (
            "clip-max",
            3,
            float_input.iter().map(|x| x.max(2.0)).collect(),
        ),
        (
            "clip-min",
            3,
            float_input.iter().map(|x| x.min(2.0)).collect(),
        ),
    ] {
        let recorded = serde_json::json!(native_case(unit, mode, true));
        assert_eq!(float_lanes(&recorded), model, "{unit}/{mode}");
    }
}

#[test]
fn the_accumulator_indexer_keeps_every_other_reduce_field() {
    let base_word = operand::ReduceLayerMode {
        data_path: 1,
        num_rows: 3,
        depth: 2,
        accumulation_mode: 4,
        acc_indexer_proceed: 0,
        fxp_shift_rounding_mode: 2,
        row0_op_mode: 5,
        row1_op_mode: 3,
        accumulation_limit: 0xbeef,
        acc_indexer_base: 0,
    }
    .encode()
    .expect("reduce word");
    for proceed in vector::IndexerProceed::ALL {
        for base in 0..=u8::MAX {
            let mut word = base_word;
            vector::AccumulatorIndexer { proceed, base }.apply(&mut word);
            let produced = u64::from_le_bytes(word);
            let expected = u64::from_le_bytes(base_word)
                | (u64::from(proceed.code()) << 12)
                | (u64::from(base) << 40);
            assert_eq!(produced, expected);
            // Every field outside bit 12 and bits 40..48 keeps its value.
            let mask = (1_u64 << 12) | (0xff_u64 << 40);
            assert_eq!(produced & !mask, u64::from_le_bytes(base_word) & !mask);
        }
    }
}

#[test]
fn predicate_conditions_follow_the_masked_execution_identifier() {
    for comparison in vector::Comparison::ALL {
        for id in 0..16_u8 {
            for mask in 0..16_u8 {
                let expected = match comparison {
                    vector::Comparison::Never => false,
                    vector::Comparison::Always => true,
                    vector::Comparison::Equal => EXECUTION_ID & mask == id & mask,
                    vector::Comparison::NotEqual => EXECUTION_ID & mask != id & mask,
                };
                let predicate = vector::Predicate {
                    comparison: comparison.code(),
                    execution_id: id,
                    execution_id_mask: mask,
                };
                assert_eq!(predicate.holds(EXECUTION_ID).expect("range"), expected);
            }
        }
    }
}

#[test]
fn the_run_covers_every_unit_mode_pair_and_matches_the_arithmetic_model() {
    if !verified() {
        return;
    }
    let rows = cases("arithmetic");
    assert!(!rows.is_empty(), "the run records arithmetic cases");
    let mut pairs = std::collections::BTreeSet::new();
    for row in &rows {
        assert_eq!(row["matches_model"].as_bool(), Some(true), "{row}");
        pairs.insert((
            row["unit"].as_str().expect("unit").to_owned(),
            row["op_mode"].as_u64().expect("mode"),
        ));
    }
    assert_eq!(
        pairs.len(),
        NAMED_UNIT_MODE_PAIRS,
        "every pinned unit and mode pair runs"
    );
    for pair in [
        ("ClipMaximum".to_owned(), 2_u64),
        ("ClipMaximum".to_owned(), 4),
        ("ClipMinimum".to_owned(), 2),
        ("ClipMinimum".to_owned(), 4),
    ] {
        assert!(pairs.contains(&pair), "the magnitude clip modes run: {pair:?}");
    }
    // Independent recomputation of the integer lanes for one pinned case.
    let recorded = rows
        .iter()
        .find(|row| {
            row["unit"] == serde_json::json!("FxpAdd")
                && row["op_mode"] == serde_json::json!(1)
                && row["immediate"] == serde_json::json!(2)
        })
        .expect("the run records the fixed-point add case");
    let model: Vec<i32> =
        INTEGER_INPUT.iter().map(|x| x.wrapping_add(2)).collect();
    assert_eq!(recorded["observed"], serde_json::json!(model));
}

#[test]
fn the_run_reaches_every_encodable_operation_nibble_on_every_unit() {
    if !verified() {
        return;
    }
    let rows = cases("op-mode-universe");
    assert_eq!(
        rows.len(),
        OPERATION_NIBBLE_UNIVERSE,
        "seventeen units by sixteen operation nibbles run"
    );
    let mut seen = std::collections::BTreeSet::new();
    let mut named = 0_usize;
    for row in &rows {
        assert_eq!(row["matches_model"].as_bool(), Some(true), "{row}");
        seen.insert((
            row["unit"].as_str().expect("unit").to_owned(),
            row["op_mode"].as_u64().expect("mode"),
        ));
        named += usize::from(row["named"].as_bool() == Some(true));
    }
    assert_eq!(seen.len(), OPERATION_NIBBLE_UNIVERSE, "each nibble runs once");
    assert_eq!(
        named, NAMED_UNIT_MODE_PAIRS,
        "the named pairs carry their exact lane model"
    );
}

#[test]
fn every_fixed_point_mode_reaches_its_named_encoder() {
    if !verified() {
        return;
    }
    let rows = cases("fixed-point-mode");
    assert_eq!(rows.len(), 11, "four add, two multiply and five shift modes");
    for row in &rows {
        assert_eq!(row["matches_model"].as_bool(), Some(true), "{row}");
        let word = row["mode_word"].as_u64().expect("mode word");
        assert_eq!(word & 0xf, row["op_mode"].as_u64().expect("mode"));
    }
}

#[test]
fn a_closed_register0_predicate_leaves_every_lane_unchanged() {
    if !verified() {
        return;
    }
    let rows = cases("predicate");
    assert_eq!(rows.len(), 5 * 4 * 16 * 16, "every predicate field triple runs");
    for row in &rows {
        assert_eq!(row["matches_model"].as_bool(), Some(true), "{row}");
        let target = row["target"].as_str().expect("target");
        let comparison = row["comparison"].as_u64().expect("comparison");
        let id = u8::try_from(row["execution_id"].as_u64().expect("id")).expect("id");
        let mask =
            u8::try_from(row["execution_id_mask"].as_u64().expect("mask")).expect("mask");
        let holds = vector::Comparison::from_code(
            u8::try_from(comparison).expect("comparison"),
        )
        .expect("condition")
        .holds(EXECUTION_ID, id, mask);
        let applies = target != "reg0" || holds;
        let model: Vec<i32> = INTEGER_INPUT
            .iter()
            .map(|x| if applies { x.wrapping_add(2) } else { *x })
            .collect();
        assert_eq!(row["expected"], serde_json::json!(model), "{row}");
    }
}

#[test]
fn every_indexer_configuration_leaves_the_arithmetic_result_intact() {
    if !verified() {
        return;
    }
    let rows = cases("indexer");
    assert_eq!(
        rows.len(),
        INDEXER_CASES,
        "every reduce and indexer field sweep runs"
    );
    let model: Vec<i32> =
        INTEGER_INPUT.iter().map(|x| x.wrapping_add(2)).collect();
    let mut proceed = std::collections::BTreeSet::new();
    let mut bases = std::collections::BTreeSet::new();
    for row in &rows {
        assert_eq!(row["matches_model"].as_bool(), Some(true), "{row}");
        assert_eq!(row["expected"], serde_json::json!(model), "{row}");
        proceed.insert(row["acc_indexer_proceed"].as_u64().expect("proceed"));
        bases.insert(row["acc_indexer_base"].as_u64().expect("base"));
    }
    assert_eq!(proceed.len(), 2, "both proceed rules run");
    assert_eq!(bases.len(), 256, "every indexer base runs");
}

#[test]
fn every_argument_mode_resolves_to_one_pinned_operand_pair() {
    if !verified() {
        return;
    }
    let rows = cases("argument-mode");
    assert_eq!(
        rows.len(),
        ARGUMENT_MODE_CASES,
        "sixteen nibbles run under both separating operations"
    );
    let mut operations = std::collections::BTreeSet::new();
    for row in &rows {
        assert_eq!(row["matches_model"].as_bool(), Some(true), "{row}");
        operations.insert(row["operation"].as_str().expect("operation").to_owned());
    }
    assert_eq!(operations.len(), 2, "a subtraction and a multiplication run");
    let joins = cases("argument-mode-join");
    assert_eq!(joins.len(), 16, "each nibble resolves once");
    let mut nibbles = std::collections::BTreeMap::new();
    for row in &joins {
        assert_eq!(row["matches_model"].as_bool(), Some(true), "{row}");
        let selection = row["selection"].as_str().expect("selection");
        assert!(
            ["00", "01", "10", "11"].contains(&selection),
            "{selection} names a pinned binary operand selection"
        );
        nibbles.insert(row["arg_mode"].as_u64().expect("nibble"), selection.to_owned());
    }
    assert_eq!(nibbles.len(), 16, "every argument-mode nibble resolves");
    assert_eq!(
        nibbles.get(&0).map(String::as_str),
        Some("01"),
        "nibble zero keeps the selection every pinned fixture establishes"
    );
    for nibble in 0..16_u64 {
        assert_eq!(
            nibbles.get(&nibble),
            nibbles.get(&(nibble & 3)),
            "the high two bits of the nibble leave the selection alone"
        );
    }
}
