//! Select ordered BF16 square sums through their typed loop and FP32 accumulator.

use polyasm_format::{executable::{Opcode, ScalarType}, ir::Program as _};
use polytime::RuntimeImage;
use polytime_machine_host::file::Region;

use super::ReductionCallable;
use crate::native_reduce::{ReduceArguments, ReduceOperation};

#[derive(Clone, Copy)]
enum Reg {
    Input, Length, Shift, Zero, Four, One, Remainder, Scratch, Even,
    Pointer1, Pointer2, Pointer3, Index, Counter, Next, Address,
    TailStart, TailIndex, TailCount, TailNext,
    Value, Accumulator, PairValue, TailValue, TailAccumulator, Result, Return,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Label { Empty, Count, Short, Setup, Main, MainDone, TailCheck, TailDone, Tail, TailReturn, Return }

struct Pattern {
    opcode: Opcode,
    registers: Vec<Reg>,
    immediate: Option<i64>,
    aux: Option<u32>,
    label: Option<Label>,
    target: Option<Label>,
}

impl Pattern {
    fn value(mut self, value: i64) -> Self { self.immediate = Some(value); self }
    fn aux(mut self, value: u32) -> Self { self.aux = Some(value); self }
    fn at(mut self, label: Label) -> Self { self.label = Some(label); self }
    fn to(mut self, label: Label) -> Self { self.target = Some(label); self }
}

fn p(opcode: Opcode, registers: &[Reg]) -> Pattern {
    Pattern { opcode, registers: registers.to_vec(), immediate: None, aux: None, label: None, target: None }
}

fn pattern() -> Vec<Pattern> {
    use Opcode::*;
    use Reg::*;
    let mut rows = vec![
        p(PushFrameSave, &[]),
        p(Xconst32, &[Shift]).value(16),
        p(Xconst32, &[Zero]).value(0),
        p(Xconst32, &[Four]).value(4),
        p(Xconst32, &[One]).value(1),
        p(BrIfXeq64I8, &[Length]).aux(0).to(Label::Empty),
        p(Jump, &[]).to(Label::Count),
        p(FConst32, &[Value]).aux(0).at(Label::Empty),
        p(Fmov, &[Result, Value]),
        p(Jump, &[]).to(Label::Return),
        p(Xband64S8, &[Remainder, Length]).value(3).at(Label::Count),
        p(Xult64, &[Scratch, Length, Four]),
        p(BrIf, &[Scratch]).to(Label::Short),
        p(Jump, &[]).to(Label::Setup),
        p(Xconst32, &[Scratch]).value(0).at(Label::Short),
        p(Fmov, &[PairValue, Value]),
        p(FConst32, &[Value]).aux(0),
        p(Fmov, &[TailValue, Value]),
        p(Xmov, &[TailStart, Zero]),
        p(Jump, &[]).to(Label::TailCheck),
        p(Xband64S8, &[Even, Length]).value(-4).at(Label::Setup),
        p(Xadd64U32, &[Pointer1, Input]).value(0).aux(2),
        p(Xadd64U32, &[Pointer2, Input]).value(0).aux(4),
        p(Xadd64U32, &[Pointer3, Input]).value(0).aux(6),
        p(FConst32, &[Value]).aux(0),
        p(Fmov, &[Accumulator, Value]),
        p(Xmov, &[Index, Zero]),
        p(Xmov, &[Counter, Zero]),
        p(Jump, &[]).to(Label::Main),
        p(XLoad16LeU32X64, &[Scratch, Input, Index]).value(0).aux(1).at(Label::Main),
        p(Zext16, &[Scratch, Scratch]),
        p(Xshl32U6, &[Scratch, Scratch]).aux(16),
        p(BitcastFloatFromInt32, &[Value, Scratch]),
        p(Fmul32, &[Value, Value, Value]),
        p(Fadd32, &[Accumulator, Accumulator, Value]),
    ];
    for (index, pointer) in [Pointer1, Pointer2, Pointer3].into_iter().enumerate() {
        if index == 2 { rows.push(p(Xadd64U8, &[Next, Index]).value(4)); }
        rows.extend([
            p(Xmov, &[Address, Index]),
            p(Xshl64U6, &[Address, Address]).aux(1),
            p(Xadd64, &[Scratch, pointer, Address]),
            p(XLoad16LeU32O64, &[Scratch, Scratch]).value(0),
            p(Zext16, &[Scratch, Scratch]),
            p(Xshl32U6, &[Scratch, Scratch]).aux(16),
            p(BitcastFloatFromInt32, &[Value, Scratch]),
            p(Fmul32, &[Value, Value, Value]),
            p(Fadd32, &[Accumulator, Accumulator, Value]),
        ]);
    }
    rows.extend([
        p(Xadd64U8, &[Counter, Counter]).value(4),
        p(Xeq64, &[Scratch, Counter, Even]),
        p(BrIf, &[Scratch]).to(Label::MainDone),
        p(Xmov, &[Index, Next]),
        p(Jump, &[]).to(Label::Main),
        p(Fmov, &[PairValue, Accumulator]).at(Label::MainDone),
        p(Fmov, &[TailValue, Accumulator]),
        p(Xmov, &[TailStart, Next]),
        p(Jump, &[]).to(Label::TailCheck),
        p(BrIfXeq64I8, &[Remainder]).aux(0).at(Label::TailCheck).to(Label::TailDone),
        p(Fmov, &[TailAccumulator, TailValue]),
        p(Xmov, &[TailIndex, TailStart]),
        p(Xmov, &[TailCount, Zero]),
        p(Jump, &[]).to(Label::Tail),
        p(Fmov, &[Result, PairValue]).at(Label::TailDone),
        p(Jump, &[]).to(Label::Return),
        p(Xadd64U8, &[TailNext, TailIndex]).value(1).at(Label::Tail),
        p(XLoad16LeU32X64, &[Scratch, Input, TailIndex]).value(0).aux(1),
        p(Zext16, &[Scratch, Scratch]),
        p(Xshl32U6, &[Scratch, Scratch]).aux(16),
        p(BitcastFloatFromInt32, &[Value, Scratch]),
        p(Fmul32, &[Value, Value, Value]),
        p(Fadd32, &[TailAccumulator, TailAccumulator, Value]),
        p(Xadd64U8, &[TailCount, TailCount]).value(1),
        p(Xeq64, &[Scratch, TailCount, Remainder]),
        p(BrIf, &[Scratch]).to(Label::TailReturn),
        p(Xmov, &[TailIndex, TailNext]),
        p(Jump, &[]).to(Label::Tail),
        p(Fmov, &[Result, TailAccumulator]).at(Label::TailReturn),
        p(Jump, &[]).to(Label::Return),
        p(Fmov, &[Reg::Return, Result]).at(Label::Return),
        p(PopFrameRestore, &[]),
        p(Ret, &[]),
    ]);
    rows
}

fn select(image: &RuntimeImage, record: u32, rows: &[Pattern]) -> Option<ReductionCallable> {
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
        if step.opcode != row.opcode
            || row.immediate.is_some_and(|value| value != step.immediate)
            || row.aux.is_some_and(|value| value != step.aux) { return None; }
        let actual = step.regs.iter().flatten().collect::<Vec<_>>();
        if actual.len() != row.registers.len() { return None; }
        for (actual, &capture) in actual.iter().zip(&row.registers) {
            let value = actual.number();
            let slot = &mut registers[capture as usize];
            if slot.is_some_and(|previous| previous != value) { return None; }
            *slot = Some(value);
        }
        let target = row.target.and_then(|label|
            rows.iter().position(|candidate| candidate.label == Some(label)))
            .map(|index| function.first + index as u32);
        if step.target_index != target { return None; }
        match step.opcode {
            Opcode::PushFrameSave => frame = Some((step.immediate, step.aux)),
            Opcode::PopFrameRestore if frame != Some((step.immediate, step.aux)) => return None,
            _ => {},
        }
    }
    for range in [0..20, 20..27] {
        for index in range.clone() {
            if registers[index].is_none() { return None; }
            for other in index + 1..range.end {
                if registers[index] == registers[other] { return None; }
            }
        }
    }
    let argument = |capture: Reg| registers[capture as usize]
        .filter(|&slot| usize::from(slot) < function.params.len()).map(u32::from);
    if registers[Reg::Return as usize] != Some(0) { return None; }
    Some(ReductionCallable {
        record, operation: ReduceOperation::Sum, square_bf16: true,
        arguments: ReduceArguments {
            input: argument(Reg::Input)?, length: argument(Reg::Length)?,
            output_float: Region::Floating.offset() as u32,
        },
    })
}

/// Capture the four ordered products and scalar tail with their shared accumulator.
pub fn find_square_sum_functions(image: &RuntimeImage) -> Vec<ReductionCallable> {
    let rows = pattern();
    image.program().records().filter_map(|record| select(image, record, &rows)).collect()
}
