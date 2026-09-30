//! Select contiguous FP32 reductions through loop operands and accumulator flow.

use polyasm_format::{
    executable::{Opcode, OperandLayout, ScalarType},
    register::Register,
};
use polytime::RuntimeImage;
use polytime_machine_host::file::Region;

use crate::native_reduce::{ReduceArguments, ReduceOperation};

#[derive(Clone, Copy, Debug)]
pub struct ReductionCallable {
    pub record: u32,
    pub operation: ReduceOperation,
    pub arguments: ReduceArguments,
    pub square_bf16: bool,
}

#[derive(Clone, Copy)]
enum Reg {
    Pointer, Length, One, Two, Threshold, Bytes, A, End, Minus, Modulo, B,
    ScalarPointer, ScalarCount, ScalarNext, BatchPointer, RunPointer, RunNext, C,
    Fa, Fb, Final, Carry, Value, Prefix, Before, Accumulator, Result,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Label { Empty, Count, FromOrigin, Scalar, ScalarDone, Main, Tail, Batch, BatchDone, Return }

struct Pattern {
    opcode: Opcode,
    registers: &'static [Reg],
    immediate: Option<i64>,
    label: Option<Label>,
    target: Option<Label>,
}

impl Pattern {
    const fn value(mut self, value: i64) -> Self { self.immediate = Some(value); self }
    const fn at(mut self, label: Label) -> Self { self.label = Some(label); self }
    const fn to(mut self, label: Label) -> Self { self.target = Some(label); self }
}

const fn p(opcode: Opcode, registers: &'static [Reg]) -> Pattern {
    Pattern { opcode, registers, immediate: None, label: None, target: None }
}

fn pattern(operation: ReduceOperation) -> Vec<Pattern> {
    use Label::*;
    use Opcode::*;
    use Reg::*;
    let identity = i64::from(operation.identity_bits());
    let mut rows = vec![
        p(PushFrameSave, &[]),
        p(Xconst32, &[One]).value(1),
        p(Xconst32, &[Two]).value(2),
        p(Xconst32, &[Threshold]).value(28),
        p(Xshl64U6, &[Bytes, Length]).value(2),
        p(Xmov, &[A, Bytes]),
        p(Xadd64, &[End, Pointer, A]),
        p(BrIfXeq64I8, &[Length]).value(0).to(Empty),
        p(Jump, &[]).to(Count),
        p(FConst32, &[Fa]).value(identity).at(Empty),
        p(Fmov, &[Final, Fa]),
        p(Jump, &[]).to(Return),
        p(Xsub64U8, &[Minus, Bytes]).value(4).at(Count),
        p(Xshr64UU6, &[A, Minus]).value(2),
        p(Xadd64U8, &[A, A]).value(1),
        p(Xband64S8, &[Modulo, A]).value(7),
        p(Xband64S8, &[A, Minus]).value(28),
        p(BrIfXeq64I8, &[A]).value(28).to(FromOrigin),
        p(FConst32, &[Fb]).value(identity),
        p(Fmov, &[Carry, Fb]),
        p(Xmov, &[ScalarPointer, Pointer]),
        p(Xconst32, &[B]).value(0),
        p(Xmov, &[ScalarCount, B]),
        p(Jump, &[]).to(Scalar),
        p(Xconst32, &[B]).value(0).at(FromOrigin),
        p(Fmov, &[Prefix, Fb]),
        p(FConst32, &[Fb]).value(identity),
        p(Fmov, &[Before, Fb]),
        p(Xmov, &[BatchPointer, Pointer]),
        p(Jump, &[]).to(Main),
        p(Xadd64U32, &[ScalarNext, ScalarPointer]).value(4).at(Scalar),
        p(Fload32LeO64, &[Fa, ScalarPointer]).value(0),
    ];
    match operation {
        ReduceOperation::Sum => rows.push(p(Fadd32, &[Value, Carry, Fa])),
        ReduceOperation::Max => rows.extend([
            p(Flt32, &[B, Carry, Fa]),
            p(FSelect32, &[Value, B, Fa, Carry]),
        ]),
    }
    rows.extend([
        p(Xadd64U8, &[ScalarCount, ScalarCount]).value(1),
        p(Xeq64, &[A, ScalarCount, Modulo]),
        p(BrIf, &[A]).to(ScalarDone),
        p(Fmov, &[Carry, Value]),
        p(Xmov, &[ScalarPointer, ScalarNext]),
        p(Jump, &[]).to(Scalar),
        p(Xshl64U6, &[A, Modulo]).value(2).at(ScalarDone),
        p(Xmov, &[B, A]),
        p(Xadd64, &[BatchPointer, Pointer, B]),
        p(Fmov, &[Prefix, Value]),
        p(Fmov, &[Before, Value]),
        p(Jump, &[]).to(Main),
        p(Xult64, &[B, Minus, Threshold]).at(Main),
        p(BrIf, &[B]).to(Tail),
        p(Fmov, &[Accumulator, Before]),
        p(Xmov, &[RunPointer, BatchPointer]),
        p(Jump, &[]).to(Batch),
        p(Fmov, &[Final, Prefix]).at(Tail),
        p(Jump, &[]).to(Return),
    ]);
    for lane in 0..8 {
        if lane == 7 {
            rows.push(p(Xadd64U32, &[RunNext, RunPointer]).value(32));
        }
        match operation {
            ReduceOperation::Sum => {
                let mut load = p(Fload32LeO64, &[Fb, RunPointer]).value(lane * 4);
                if lane == 0 { load = load.at(Batch); }
                rows.extend([load, p(Fadd32, &[Accumulator, Accumulator, Fb])]);
            }
            ReduceOperation::Max if lane == 0 => rows.extend([
                p(Fload32LeO64, &[Fb, RunPointer]).value(0).at(Batch),
                p(Flt32, &[A, Accumulator, Fb]),
                p(FSelect32, &[Fb, A, Fb, Accumulator]),
            ]),
            ReduceOperation::Max => rows.extend([
                p(Fload32LeO64, &[Fa, RunPointer]).value(lane * 4),
                p(Flt32, &[C, Fb, Fa]),
                if lane == 7 { p(FSelect32, &[Accumulator, C, Fa, Fb]) }
                else { p(FSelect32, &[Fb, C, Fa, Fb]) },
            ]),
        }
    }
    rows.extend([
        p(Xeq64, &[B, RunNext, End]),
        p(BrIf, &[B]).to(BatchDone),
        p(Xmov, &[RunPointer, RunNext]),
        p(Jump, &[]).to(Batch),
        p(Fmov, &[Final, Accumulator]).at(BatchDone),
        p(Jump, &[]).to(Return),
        p(Fmov, &[Result, Final]).at(Return),
        p(PopFrameRestore, &[]),
        p(Ret, &[]),
    ]);
    rows
}

fn select(image: &RuntimeImage, record: u32, operation: ReduceOperation,
    rows: &[Pattern]) -> Option<ReductionCallable>
{
    let program = image.program();
    let function = program.function_by_record(record)?;
    if function.params.len() != 2 || function.returns.len() != 1
        || function.params.iter().any(|parameter| parameter.ty != ScalarType::I64)
        || function.returns[0].ty != ScalarType::F32
        || function.count as usize != rows.len() { return None; }
    let mut registers = [None; 27];
    let mut frame = None;
    for (index, row) in rows.iter().enumerate() {
        let step = program.at(function.first + index as u32)?;
        if step.opcode != row.opcode { return None; }
        let actual = step.regs.iter().flatten().collect::<Vec<_>>();
        if actual.len() != row.registers.len() { return None; }
        for (actual, &capture) in actual.iter().zip(row.registers) {
            let value = actual.number();
            let slot = &mut registers[capture as usize];
            if slot.is_some_and(|previous| previous != value) { return None; }
            *slot = Some(value);
        }
        if let Some(expected) = row.immediate {
            let value = match step.opcode.operand_layout() {
                OperandLayout::PackedU6 | OperandLayout::TwoRegistersU32
                | OperandLayout::RegisterImmediate8Target | OperandLayout::RegisterU32
                    => i64::from(step.aux),
                _ => step.immediate,
            };
            if value != expected { return None; }
        }
        let target = row.target.and_then(|label|
            rows.iter().position(|row| row.label == Some(label)))
            .map(|index| function.first + index as u32);
        if step.target_index != target { return None; }
        match step.opcode {
            Opcode::PushFrameSave => frame = Some((step.immediate, step.aux)),
            Opcode::PopFrameRestore if frame != Some((step.immediate, step.aux))
                => return None,
            _ => {},
        }
    }
    for range in [0..18, 18..27] {
        for index in range.clone() {
            if let Some(value) = registers[index] {
                if registers[index + 1..range.end].contains(&Some(value)) { return None; }
            }
        }
    }
    let argument = |capture: Reg| registers[capture as usize]
        .filter(|&slot| usize::from(slot) < function.params.len()).map(u32::from);
    let result = registers[Reg::Result as usize]?;
    if result != 0 { return None; }
    Some(ReductionCallable { record, operation, square_bf16: false, arguments: ReduceArguments {
        input: argument(Reg::Pointer)?, length: argument(Reg::Length)?,
        output_float: (Region::Floating.offset()
            + usize::from(result) * (Region::Floating.bytes() / Register::WIDTH)) as u32,
    } })
}

/// Bind source loop reductions to the target's array accumulator callable.
pub fn find_reduction_functions(image: &RuntimeImage) -> Vec<ReductionCallable> {
    let sum = pattern(ReduceOperation::Sum);
    let maximum = pattern(ReduceOperation::Max);
    image.program().records().filter_map(|record|
        select(image, record, ReduceOperation::Sum, &sum)
            .or_else(|| select(image, record, ReduceOperation::Max, &maximum)))
        .collect()
}
