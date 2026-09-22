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
/// Rejection the RNGD launch answers with when the firmware refuses a task
/// image naming state the image leaves unpublished.
const REFUSED: &str = "RNGD task launch failed";
/// Field triples on the rhs_or_rf port whose condition holds, each reading
/// the vector register file: half of the four conditions by sixteen
/// identifiers by sixteen masks that port sweeps.
const REJECTED_TRIPLES: usize = 4 * 16 * 16 / 2;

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
fn predicate_conditions_read_the_whole_execution_identifier() {
    for comparison in vector::Comparison::ALL {
        for id in 0..16_u8 {
            let expected = match comparison {
                vector::Comparison::Never => false,
                vector::Comparison::Always => true,
                vector::Comparison::Equal => EXECUTION_ID == id,
                vector::Comparison::NotEqual => EXECUTION_ID != id,
            };
            for mask in 0..16_u8 {
                let predicate = vector::Predicate {
                    comparison: comparison.code(),
                    execution_id: id,
                    execution_id_mask: mask,
                };
                // The mask field keeps its value and leaves the outcome
                // alone, so all sixteen masks reach one outcome.
                assert_eq!(predicate.holds(EXECUTION_ID).expect("range"), expected);
            }
        }
    }
}

#[test]
fn the_float_cluster_commits_four_lanes_and_the_others_commit_eight() {
    for unit in vector::VectorUnit::ALL {
        let expected = match unit.cluster() {
            vector::VectorCluster::Float => 4,
            _ => 8,
        };
        assert_eq!(unit.committed_lanes(), expected, "{unit:?}");
        assert_eq!(unit.cluster().committed_lanes(), expected, "{unit:?}");
    }
    // The clipping cluster carries the FP32 modes that commit eight lanes.
    for unit in [
        vector::VectorUnit::ClipAdd,
        vector::VectorUnit::ClipMaximum,
        vector::VectorUnit::ClipMinimum,
    ] {
        assert_eq!(unit.committed_lanes(), 8, "{unit:?}");
    }
}

#[test]
fn the_rhs_port_reads_the_source_its_argument_mode_stages() {
    // Bit 1 of the nibble sends the right-hand port to the left operand and
    // bit 0 gives the right operand the left operand's source, so three of
    // the four binary pairs stage the port and the pair reading the
    // mainstream stream twice stages nothing.
    for selection in vector::OperandSelection::ALL {
        let staged = matches!(
            selection,
            vector::OperandSelection::LeftRight
                | vector::OperandSelection::RightLeft
                | vector::OperandSelection::RightRight
        );
        assert_eq!(selection.stages_the_rhs_port(), staged, "{selection:?}");
    }
    for nibble in 0..16_u8 {
        let selection = vector::OperandSelection::from_argument_mode(nibble);
        let staged = nibble & 4 == 0 && nibble & 3 != 1;
        assert_eq!(selection.stages_the_rhs_port(), staged, "nibble {nibble}");
    }
    // A single-unit task publishes the scalar register SRAM alone: the three
    // remaining sources arrive through their own commands.
    for source in vector::RhsSource::ALL {
        assert_eq!(
            source.published_by_a_unit_task(),
            source == vector::RhsSource::ScalarRegisterSram,
            "{source:?}"
        );
    }
    assert_eq!(vector::RhsSource::ScalarRegisterSram.name(), "scalar_reg_sram");
    assert_eq!(
        vector::RhsSource::VectorRegisterFile { row: 0 }.name(),
        "vrf"
    );
}

#[test]
fn the_rhs_condition_selects_between_the_two_sources_the_port_names() {
    // The rhs_or_rf port carries the two sources its name lists, and its own
    // condition selects between them. The four remaining ports each carry one
    // source and gate the operand that source delivers.
    for target in vector::PredicateTarget::ALL {
        assert_eq!(
            target.selects_the_port_source(),
            target == vector::PredicateTarget::RhsOrRegisterFile,
            "{target:?}"
        );
    }
    assert_eq!(
        vector::rhs_source_under(false),
        vector::RhsSource::ScalarRegisterSram
    );
    assert_eq!(
        vector::rhs_source_under(true),
        vector::RhsSource::VectorRegisterFile { row: 0 }
    );
    // A unit task carries one arithmetic block and one immediate slot, so it
    // retires while the rhs_or_rf condition keeps that slot and meets the
    // firmware rejection while the condition takes the register file.
    for comparison in vector::Comparison::ALL {
        for id in 0..16_u8 {
            for mask in 0..16_u8 {
                let predicate = vector::Predicate {
                    comparison: comparison.code(),
                    execution_id: id,
                    execution_id_mask: mask,
                };
                let holds = comparison.holds(EXECUTION_ID, id);
                let mut program =
                    UnitProgram::immediate(vector::VectorUnit::FxpAdd, 1, 2);
                program.word = program
                    .word
                    .with(vector::PredicateTarget::RhsOrRegisterFile, predicate);
                assert_eq!(
                    program.rhs_source(EXECUTION_ID).expect("source"),
                    vector::rhs_source_under(holds),
                    "{comparison:?} {id} {mask}"
                );
                assert_eq!(
                    program.retires(EXECUTION_ID).expect("outcome"),
                    !holds,
                    "{comparison:?} {id} {mask}"
                );
                assert_eq!(
                    program
                        .word
                        .reads_the_vector_register_file(EXECUTION_ID)
                        .expect("route"),
                    holds,
                    "{comparison:?} {id} {mask}"
                );
                // The four remaining ports leave the rhs_or_rf condition
                // closed, so the port keeps the staged immediate slot.
                for target in vector::PredicateTarget::ALL {
                    if target.selects_the_port_source() {
                        continue;
                    }
                    let mut other =
                        UnitProgram::immediate(vector::VectorUnit::FxpAdd, 1, 2);
                    other.word = other.word.with(target, predicate);
                    assert!(other.retires(EXECUTION_ID).expect("outcome"));
                    assert_eq!(
                        other.rhs_source(EXECUTION_ID).expect("source"),
                        vector::RhsSource::ScalarRegisterSram,
                        "{target:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn the_fixed_point_cluster_rounds_and_saturates_its_named_modes() {
    // The Q31 multiply rounds the sixty-third product bit to nearest with
    // ties going up, and the pair of minima saturates to the maximum.
    assert_eq!(vector::fxp_q31_product(i32::MIN, i32::MIN), i32::MAX);
    assert_eq!(vector::fxp_q31_product(i32::MIN, 2), -2);
    assert_eq!(vector::fxp_q31_product(-1073741825, 2), -1);
    assert_eq!(vector::fxp_q31_product(-7, 2), 0);
    assert_eq!(vector::fxp_q31_product(1073741824, 2), 1);
    assert_eq!(vector::fxp_q31_product(i32::MAX, 2), 2);
    for lane in INTEGER_INPUT {
        let product = i128::from(lane) * 2;
        let rounded = i32::try_from((product + (1 << 30)) >> 31)
            .unwrap_or(i32::MAX);
        assert_eq!(vector::fxp_q31_product(lane, 2), rounded, "{lane}");
    }
    // The rounded right shift keeps the sign bit and rounds the dropped bits
    // half away from zero.
    for lane in INTEGER_INPUT {
        for count in 0..32_u32 {
            let rounded = vector::fxp_right_shift_rounded(lane, count);
            let exact = i128::from(lane);
            let step = 1_i128 << count;
            let half = exact.rem_euclid(step) * 2;
            let toward = if half > step || (half == step && lane >= 0) {
                1
            } else {
                0
            };
            let model = i32::try_from((exact >> count) + toward)
                .unwrap_or(i32::MAX);
            assert_eq!(rounded, model, "lane {lane} count {count}");
        }
    }
    // The five-bit count domain wraps, so every mode reads the same lane at
    // a count and at that count plus thirty-two.
    assert_eq!(
        vector::fxp_right_shift_rounded(-7, 33),
        vector::fxp_right_shift_rounded(-7, 1),
    );
}

#[test]
fn the_argument_nibble_names_one_operand_selection() {
    // Bit 1 names the source the left operand reads, bit 0 gives the right
    // operand that same source, bit 2 reaches the zero pair and bit 3 leaves
    // the selection alone.
    for nibble in 0..16_u8 {
        let selection = vector::OperandSelection::from_argument_mode(nibble);
        let expected = match (nibble & 4 == 4, nibble & 2 == 2, nibble & 1 == 1)
        {
            (true, _, _) => vector::OperandSelection::Zero,
            (false, false, false) => vector::OperandSelection::LeftRight,
            (false, false, true) => vector::OperandSelection::LeftLeft,
            (false, true, false) => vector::OperandSelection::RightLeft,
            (false, true, true) => vector::OperandSelection::RightRight,
        };
        assert_eq!(selection, expected, "nibble {nibble}");
        assert_eq!(
            selection,
            vector::OperandSelection::from_argument_mode(nibble & 7),
            "bit 3 leaves the selection alone: {nibble}"
        );
    }
    for selection in vector::OperandSelection::ALL {
        assert_eq!(
            vector::OperandSelection::from_argument_mode(selection.argument_mode()),
            selection,
        );
    }
    assert_eq!(vector::OperandSelection::Zero.operands(7, 3), (0, 0));
    assert_eq!(vector::OperandSelection::LeftRight.operands(7, 3), (7, 3));
    assert_eq!(vector::OperandSelection::RightLeft.operands(7, 3), (3, 7));
    assert_eq!(vector::OperandSelection::LeftLeft.operands(7, 3), (7, 7));
    assert_eq!(vector::OperandSelection::RightRight.operands(7, 3), (3, 3));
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
fn every_float_cluster_row_commits_four_lanes_and_zeroes_the_rest() {
    if !verified() {
        return;
    }
    let mut float_rows = 0_usize;
    for row in evidence()["cases"].as_array().expect("cases") {
        let Some(cluster) = row["cluster"].as_str() else {
            continue;
        };
        let Some(committed) = row["committed_lanes"].as_u64() else {
            continue;
        };
        let expected = if cluster == "Float" { 4 } else { 8 };
        assert_eq!(committed, expected, "{row}");
        if cluster != "Float" {
            continue;
        }
        float_rows += 1;
        let Some(observed) = row["observed"].as_array() else {
            continue;
        };
        assert_eq!(observed.len(), 8, "{row}");
        for word in &observed[4..] {
            let zero = word == &serde_json::json!(0)
                || word == &serde_json::json!(0.0);
            assert!(zero, "an uncommitted float word reads zero: {row}");
        }
    }
    assert!(float_rows > 0, "the run records float cluster rows");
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
fn the_rhs_condition_selects_the_source_and_the_others_gate_their_operand() {
    // The four ports carrying one source deliver lanes for every field
    // triple. The rhs_or_rf port selects between the staged immediate slot
    // and the vector register file, so half of its triples read a file the
    // unit task leaves unpublished and meet the firmware rejection.

    if !verified() {
        return;
    }
    let rows = cases("predicate");
    assert_eq!(rows.len(), 5 * 4 * 16 * 16, "every predicate field triple runs");
    let mut masks: std::collections::BTreeMap<
        (String, u64, u64),
        std::collections::BTreeSet<u64>,
    > = std::collections::BTreeMap::new();
    let mut rejected = 0_usize;
    for row in &rows {
        assert_eq!(row["matches_model"].as_bool(), Some(true), "{row}");
        let target = row["target"].as_str().expect("target");
        let comparison = row["comparison"].as_u64().expect("comparison");
        let id = u8::try_from(row["execution_id"].as_u64().expect("id")).expect("id");
        let holds = vector::Comparison::from_code(
            u8::try_from(comparison).expect("comparison"),
        )
        .expect("condition")
        .holds(EXECUTION_ID, id);
        assert_eq!(row["predicate_holds"], serde_json::json!(holds), "{row}");
        // Every port sweep publishes the pair that stages the unit's
        // immediate slot on the right-hand port, so that port's condition
        // selects between the staged slot and the register file.
        let selection = vector::OperandSelection::LeftRight;
        assert!(selection.stages_the_rhs_port());
        assert_eq!(
            row["operand_selection"],
            serde_json::json!(selection.name()),
            "{row}"
        );
        assert_eq!(row["stages_the_rhs_port"], serde_json::json!(true), "{row}");
        assert_eq!(
            row["rhs_source"],
            serde_json::json!(vector::RhsSource::ScalarRegisterSram.name()),
            "{row}"
        );
        let selects = target == "rhs_or_rf";
        assert_eq!(
            row["selects_the_port_source"],
            serde_json::json!(selects),
            "{row}"
        );
        let source = vector::rhs_source_under(selects && holds);
        assert_eq!(row["port_source"], serde_json::json!(source.name()), "{row}");
        assert_eq!(
            row["port_source_published"],
            serde_json::json!(source.published_by_a_unit_task()),
            "{row}"
        );
        if source.published_by_a_unit_task() {
            assert_eq!(row["error"], serde_json::Value::Null, "{row}");
            assert_eq!(
                row["expected_outcome"],
                serde_json::json!("committed-lanes"),
                "{row}"
            );
            assert_eq!(row["observed"], row["expected"], "{row}");
            let applies = target != "reg0" || holds;
            let model: Vec<i32> = INTEGER_INPUT
                .iter()
                .map(|x| {
                    let (left, right) = selection.operands(*x, 2);
                    if applies {
                        left.wrapping_add(right)
                    } else {
                        *x
                    }
                })
                .collect();
            assert_eq!(row["expected"], serde_json::json!(model), "{row}");
        } else {
            // The vector register file arrives through its own load command,
            // so the image naming it meets the launch rejection the model
            // names and the case matches on that text.
            rejected += 1;
            assert_eq!(
                row["expected_outcome"],
                serde_json::json!("launch-rejected"),
                "{row}"
            );
            assert_eq!(row["expected"], serde_json::Value::Null, "{row}");
            assert_eq!(
                row["gate"],
                serde_json::json!("vector register file"),
                "{row}"
            );
            assert_eq!(row["error"], row["expected_error"], "{row}");
            assert_eq!(
                row["error"],
                serde_json::json!(REFUSED),
                "{row}"
            );
        }
        masks
            .entry((target.to_owned(), comparison, u64::from(id)))
            .or_default()
            .insert(row["execution_id_mask"].as_u64().expect("mask"));
    }
    assert_eq!(
        rejected,
        REJECTED_TRIPLES,
        "half of the rhs_or_rf triples read the register file"
    );
    assert_eq!(masks.len(), 5 * 4 * 16, "each port, condition and identifier runs");
    let every_mask: std::collections::BTreeSet<u64> = (0..16).collect();
    for (key, seen) in &masks {
        assert_eq!(*seen, every_mask, "all sixteen masks run for {key:?}");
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
        let nibble =
            u8::try_from(row["arg_mode"].as_u64().expect("nibble")).expect("nibble");
        let selection = vector::OperandSelection::from_argument_mode(nibble);
        assert_eq!(
            row["operand_selection"],
            serde_json::json!(selection.name()),
            "{row}"
        );
        // The class names every selection this operation holds together, so
        // it carries the selection the nibble table names and the join
        // resolves the two classes to that one selection.
        let class = row["selection"].as_str().expect("class");
        assert!(
            class.split('|').any(|code| code == selection.name()),
            "the observed class carries the named selection: {row}"
        );
        let outcomes = row["outcomes"].as_array().expect("outcomes");
        let covered: std::collections::BTreeSet<String> = outcomes
            .iter()
            .flat_map(|outcome| {
                outcome["selection"]
                    .as_str()
                    .expect("outcome selection")
                    .split('|')
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(
            covered.len(),
            vector::OperandSelection::ALL.len(),
            "the outcome classes cover every operand selection: {row}"
        );
    }
    assert_eq!(operations.len(), 2, "a subtraction and a multiplication run");
    let joins = cases("argument-mode-join");
    assert_eq!(joins.len(), 16, "each nibble resolves once");
    let mut nibbles = std::collections::BTreeMap::new();
    for row in &joins {
        assert_eq!(row["matches_model"].as_bool(), Some(true), "{row}");
        let selection = row["selection"].as_str().expect("selection");
        assert!(
            ["00", "01", "10", "11", "zero"].contains(&selection),
            "{selection} names a recovered operand selection"
        );
        nibbles.insert(row["arg_mode"].as_u64().expect("nibble"), selection.to_owned());
    }
    assert_eq!(nibbles.len(), 16, "every argument-mode nibble resolves");
    assert_eq!(
        nibbles.get(&0).map(String::as_str),
        Some("01"),
        "nibble zero keeps the selection every pinned fixture establishes"
    );
    for nibble in 0..16_u8 {
        let selection = vector::OperandSelection::from_argument_mode(nibble);
        assert_eq!(
            nibbles.get(&u64::from(nibble)).map(String::as_str),
            Some(selection.name()),
            "the nibble table names the selection for {nibble}"
        );
        assert_eq!(
            nibbles.get(&u64::from(nibble)),
            nibbles.get(&u64::from(nibble & 7)),
            "bit 3 of the nibble leaves the selection alone"
        );
    }
    for nibble in [4_u64, 5, 6, 7, 12, 13, 14, 15] {
        assert_eq!(
            nibbles.get(&nibble).map(String::as_str),
            Some("zero"),
            "bit 2 drives both operand ports to zero"
        );
    }
}
