use std::{hint::black_box, time::Instant};

use polyasm_compiler::{
    AnalysisHints, Capability, FunctionAnalyzer,
    graph::{
        BasicBlock, BinaryOperator, CompareOperator, Function, Immediate,
        Instruction, Operand, Signature, Terminator, UnaryOperator, ValueType,
    },
    performance::{
        CanonicalGraph, CanonicalTarget, FERIVER_SCENARIOS, FeriverErrorRate,
        FeriverWorkload, MismatchPolicy, VerificationThroughput,
        canonical_state_word,
    },
};

const ROUNDS: u64 = 8;
const WORK_UNITS: usize = 65_536;

fn main() {
    let mut minimum = u128::MAX;
    for (workload, error_rate) in FERIVER_SCENARIOS {
        let function = workload_function(workload);
        let expected = canonical_states(&function);
        let mut observed = expected.clone();
        inject_mismatches(&mut observed, error_rate);
        let expected_mismatches =
            expected_mismatches(expected.len(), error_rate);

        let report = FunctionAnalyzer
            .analyze(&function, AnalysisHints::default())
            .unwrap();
        assert!(report.proves(Capability::Wasm));
        let graph = CanonicalGraph::new(&function, &expected, &observed);
        let warmup = FunctionAnalyzer
            .verify_canonical(
                graph,
                CanonicalTarget::Wasm,
                MismatchPolicy::Complete,
            )
            .unwrap();
        assert_complete(warmup, expected.len(), expected_mismatches);

        let started = Instant::now();
        let mut visited = 0_u64;
        for _ in 0..ROUNDS {
            let verification = black_box(FunctionAnalyzer)
                .verify_canonical(
                    black_box(graph),
                    CanonicalTarget::Wasm,
                    MismatchPolicy::Complete,
                )
                .unwrap();
            assert_complete(verification, expected.len(), expected_mismatches);
            visited = visited
                .checked_add(verification.visited_instructions())
                .unwrap();
            black_box(verification);
        }
        let elapsed =
            started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        let measurement = VerificationThroughput::new(visited, elapsed);
        let throughput = measurement.instructions_per_second().unwrap();
        minimum = minimum.min(throughput);
        println!(
            "PolyASM compiler verification throughput: workload={} error={}%, visited={}, mismatches={}, throughput={}.{:03} MIPS",
            workload.name(),
            error_rate.percent(),
            visited,
            expected_mismatches * ROUNDS,
            throughput / 1_000_000,
            throughput % 1_000_000 / 1_000,
        );
        assert!(
            measurement.exceeds_feriver(),
            "{} at {}% error reached {} instructions/s, not above FERIVer's 5.31 MIPS peak",
            workload.name(),
            error_rate.percent(),
            throughput,
        );
    }
    println!(
        "PolyASM 12-scenario minimum compiler verification throughput: {}.{:03} MIPS",
        minimum / 1_000_000,
        minimum % 1_000_000 / 1_000,
    );
}

fn assert_complete(
    verification: polyasm_compiler::performance::CanonicalVerification,
    instructions: usize,
    mismatches: u64,
) {
    assert!(verification.is_complete());
    assert_eq!(verification.visited_instructions(), instructions as u64);
    assert_eq!(verification.mismatches(), mismatches);
    assert_eq!(verification.first_mismatch().is_some(), mismatches != 0);
}

fn canonical_states(function: &Function) -> Vec<u64> {
    function.blocks[0]
        .instructions
        .iter()
        .enumerate()
        .map(|(index, instruction)| {
            canonical_state_word(function, instruction, index as u64).unwrap()
        })
        .collect()
}

fn expected_mismatches(
    instructions: usize,
    error_rate: FeriverErrorRate,
) -> u64 {
    error_rate
        .mismatch_interval()
        .map_or(0, |interval| instructions as u64 / interval)
}

fn inject_mismatches(states: &mut [u64], error_rate: FeriverErrorRate) {
    let Some(interval) = error_rate.mismatch_interval() else {
        return;
    };
    for instruction in
        (interval as usize - 1..states.len()).step_by(interval as usize)
    {
        states[instruction] ^= 1_u64 << (instruction % 63);
    }
}

fn workload_function(workload: FeriverWorkload) -> Function {
    let mut function = Function::new(workload.name(), Signature::default());
    function.registers.extend([ValueType::U32; 8]);
    let instructions = match workload {
        FeriverWorkload::Ssort => ssort_instructions(),
        FeriverWorkload::Qsort => qsort_instructions(),
        FeriverWorkload::Md5 => md5_instructions(),
    };
    function
        .blocks
        .push(BasicBlock::new(instructions, Terminator::Return(vec![])));
    function
}

fn ssort_instructions() -> Vec<Instruction> {
    let mut instructions = Vec::with_capacity(WORK_UNITS * 5);
    for value in 0..WORK_UNITS {
        instructions.extend([
            Instruction::Const {
                dst: 0,
                value: Immediate::U32(value as u32),
            },
            Instruction::Const {
                dst: 1,
                value: Immediate::U32((WORK_UNITS - value) as u32),
            },
            Instruction::Compare {
                operator: CompareOperator::GreaterUnsigned,
                ty: ValueType::U32,
                dst: 2,
                lhs: Operand::Register(0),
                rhs: Operand::Register(1),
            },
            Instruction::Select {
                ty: ValueType::U32,
                dst: 3,
                condition: 2,
                when_true: 1,
                when_false: 0,
            },
            Instruction::Move { dst: 4, src: 3 },
        ]);
    }
    instructions
}

fn qsort_instructions() -> Vec<Instruction> {
    let mut instructions = Vec::with_capacity(WORK_UNITS * 5);
    for value in 0..WORK_UNITS {
        instructions.extend([
            Instruction::Const {
                dst: 0,
                value: Immediate::U32(value as u32),
            },
            Instruction::Const {
                dst: 1,
                value: Immediate::U32(WORK_UNITS as u32 / 2),
            },
            Instruction::Compare {
                operator: CompareOperator::LessUnsigned,
                ty: ValueType::U32,
                dst: 2,
                lhs: Operand::Register(0),
                rhs: Operand::Register(1),
            },
            Instruction::Binary {
                operator: BinaryOperator::Add,
                ty: ValueType::U32,
                dst: 3,
                lhs: Operand::Register(0),
                rhs: Operand::Immediate(Immediate::U32(1)),
            },
            Instruction::Select {
                ty: ValueType::U32,
                dst: 4,
                condition: 2,
                when_true: 0,
                when_false: 3,
            },
        ]);
    }
    instructions
}

fn md5_instructions() -> Vec<Instruction> {
    let mut instructions = Vec::with_capacity(WORK_UNITS * 8);
    for value in 0..WORK_UNITS {
        instructions.extend([
            Instruction::Const {
                dst: 0,
                value: Immediate::U32(value as u32),
            },
            Instruction::Const {
                dst: 1,
                value: Immediate::U32(0xd76a_a478),
            },
            Instruction::Binary {
                operator: BinaryOperator::Add,
                ty: ValueType::U32,
                dst: 2,
                lhs: Operand::Register(0),
                rhs: Operand::Register(1),
            },
            Instruction::Unary {
                operator: UnaryOperator::Not,
                ty: ValueType::U32,
                dst: 3,
                src: 2,
            },
            Instruction::Binary {
                operator: BinaryOperator::ShiftLeft,
                ty: ValueType::U32,
                dst: 4,
                lhs: Operand::Register(3),
                rhs: Operand::Immediate(Immediate::U32(7)),
            },
            Instruction::Binary {
                operator: BinaryOperator::ShiftRightUnsigned,
                ty: ValueType::U32,
                dst: 5,
                lhs: Operand::Register(3),
                rhs: Operand::Immediate(Immediate::U32(25)),
            },
            Instruction::Binary {
                operator: BinaryOperator::Or,
                ty: ValueType::U32,
                dst: 6,
                lhs: Operand::Register(4),
                rhs: Operand::Register(5),
            },
            Instruction::Binary {
                operator: BinaryOperator::Xor,
                ty: ValueType::U32,
                dst: 7,
                lhs: Operand::Register(6),
                rhs: Operand::Register(1),
            },
        ]);
    }
    instructions
}
