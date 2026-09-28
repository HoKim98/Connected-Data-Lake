//! Select BF16 first-maximum reductions through seed, ordered comparison and index flow.

use polyasm_format::executable::{Opcode, ScalarType};
use polytime::RuntimeImage;

use crate::native_argmax::ArgmaxArguments;

#[derive(Clone, Copy, Debug)]
pub struct ArgmaxCallable {
    pub record: u32,
    pub arguments: ArgmaxArguments,
}

#[derive(Clone, Copy)]
enum Reg {
    Input, Length, Zero, One, Shift, Two, A, Result, Initial, Remaining,
    TailFlag, FinalCandidate, TailBest, TailBits, TailIndex, Limit, Best, Bits,
    Index, Count, B, C, D, E, Last, Return,
    Fa, Fb, Fc, Fd,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Label { Small, Seed, TailSetup, MainSetup, Loop, FromLoop, Tail, TailNone, TailOne, Return }

struct Pattern {
    opcode: Opcode,
    registers: &'static [Reg],
    immediate: Option<i64>,
    aux: Option<u32>,
    label: Option<Label>,
    target: Option<Label>,
}

impl Pattern {
    const fn value(mut self, value: i64) -> Self { self.immediate = Some(value); self }
    const fn aux(mut self, value: u32) -> Self { self.aux = Some(value); self }
    const fn at(mut self, label: Label) -> Self { self.label = Some(label); self }
    const fn to(mut self, label: Label) -> Self { self.target = Some(label); self }
}

const fn p(opcode: Opcode, registers: &'static [Reg]) -> Pattern {
    Pattern { opcode, registers, immediate: None, aux: None, label: None, target: None }
}

fn pattern() -> [Pattern; 72] {
    use Opcode::*;
    use Reg::*;
    [
        p(PushFrameSave, &[]),
        p(Xconst32, &[Zero]).value(0),
        p(Xconst32, &[One]).value(1),
        p(Xconst32, &[Shift]).value(16),
        p(Xconst32, &[Two]).value(2),
        p(Xult64, &[A, Length, Two]),
        p(BrIf, &[A]).to(Label::Small),
        p(Jump, &[]).to(Label::Seed),
        p(Xmov, &[Result, Zero]).at(Label::Small),
        p(Jump, &[]).to(Label::Return),
        p(XLoad16LeU32O64, &[A, Input]).value(0).at(Label::Seed),
        p(Zext16, &[A, A]),
        p(Xshl32U6, &[Initial, A]).aux(16),
        p(Xsub64U8, &[Remaining, Length]).value(1),
        p(Xband64S8, &[TailFlag, Remaining]).value(1),
        p(BrIfXeq64I8, &[Length]).aux(2).to(Label::TailSetup),
        p(Jump, &[]).to(Label::MainSetup),
        p(Xconst32, &[A]).value(0).at(Label::TailSetup),
        p(Xmov, &[FinalCandidate, A]),
        p(Xmov, &[TailBest, Zero]),
        p(Xmov, &[TailBits, Initial]),
        p(Xmov, &[TailIndex, One]),
        p(Jump, &[]).to(Label::Tail),
        p(Xband64S8, &[Limit, Remaining]).value(-2).at(Label::MainSetup),
        p(Xmov, &[Best, Zero]),
        p(Xmov, &[Bits, Initial]),
        p(Xmov, &[Index, One]),
        p(Xmov, &[Count, Zero]),
        p(Jump, &[]).to(Label::Loop),
        p(XLoad16LeU32X64, &[A, Input, Index]).value(0).aux(1).at(Label::Loop),
        p(Zext16, &[A, A]),
        p(Xshl32U6, &[A, A]).aux(16),
        p(BitcastFloatFromInt32, &[Fa, A]),
        p(BitcastFloatFromInt32, &[Fb, Bits]),
        p(Flt32, &[B, Fb, Fa]),
        p(XSelect32, &[A, B, A, Bits]),
        p(XSelect64, &[B, B, Index, Best]),
        p(Xadd64U8, &[C, Index]).value(1),
        p(XLoad16LeU32X64, &[D, Input, C]).value(0).aux(1),
        p(Zext16, &[D, D]),
        p(Xshl32U6, &[D, D]).aux(16),
        p(BitcastFloatFromInt32, &[Fc, D]),
        p(BitcastFloatFromInt32, &[Fd, A]),
        p(Flt32, &[E, Fd, Fc]),
        p(XSelect32, &[Bits, E, D, A]),
        p(XSelect64, &[Best, E, C, B]),
        p(Xadd64U8, &[Index, Index]).value(2),
        p(Xadd64U8, &[Count, Count]).value(2),
        p(Xeq64, &[B, Count, Limit]),
        p(BrIf, &[B]).to(Label::FromLoop),
        p(Jump, &[]).to(Label::Loop),
        p(Xmov, &[FinalCandidate, Best]).at(Label::FromLoop),
        p(Xmov, &[TailBest, Best]),
        p(Xmov, &[TailBits, Bits]),
        p(Xmov, &[TailIndex, Index]),
        p(Jump, &[]).to(Label::Tail),
        p(BrIfXeq64I8, &[TailFlag]).aux(0).at(Label::Tail).to(Label::TailNone),
        p(Jump, &[]).to(Label::TailOne),
        p(Xmov, &[Result, FinalCandidate]).at(Label::TailNone),
        p(Jump, &[]).to(Label::Return),
        p(XLoad16LeU32X64, &[B, Input, TailIndex]).value(0).aux(1).at(Label::TailOne),
        p(Zext16, &[B, B]),
        p(Xshl32U6, &[B, B]).aux(16),
        p(BitcastFloatFromInt32, &[Fb, B]),
        p(BitcastFloatFromInt32, &[Fa, TailBits]),
        p(Flt32, &[C, Fa, Fb]),
        p(XSelect64, &[Last, C, TailIndex, TailBest]),
        p(Xmov, &[Result, Last]),
        p(Jump, &[]).to(Label::Return),
        p(Xmov, &[Return, Result]).at(Label::Return),
        p(PopFrameRestore, &[]),
        p(Ret, &[]),
    ]
}

fn select(image: &RuntimeImage, record: u32, rows: &[Pattern]) -> Option<ArgmaxCallable> {
    let program = image.program();
    let function = program.function_by_record(record)?;
    if function.params.len() != 2 || function.returns.len() != 1
        || function.params.iter().any(|parameter| parameter.ty != ScalarType::I64)
        || function.returns[0].ty != ScalarType::I64
        || function.count as usize != rows.len() { return None; }
    let mut registers = [None; 30];
    let mut frame = None;
    for (index, row) in rows.iter().enumerate() {
        let step = program.at(function.first + index as u32)?;
        if step.opcode != row.opcode
            || row.immediate.is_some_and(|value| value != step.immediate)
            || row.aux.is_some_and(|value| value != step.aux) { return None; }
        let actual = step.regs.iter().flatten().collect::<Vec<_>>();
        if actual.len() != row.registers.len() { return None; }
        for (actual, &capture) in actual.iter().zip(row.registers) {
            let value = actual.number();
            let slot = &mut registers[capture as usize];
            if slot.is_some_and(|previous| previous != value) { return None; }
            *slot = Some(value);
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
    for range in [0..25, 26..30] {
        for index in range.clone() {
            if registers[index].is_none()
                || registers[index + 1..range.end].contains(&registers[index]) {
                return None;
            }
        }
    }
    let argument = |capture: Reg| registers[capture as usize]
        .filter(|&slot| usize::from(slot) < function.params.len()).map(u32::from);
    let output = registers[Reg::Return as usize]?;
    if output != 0 { return None; }
    Some(ArgmaxCallable { record, arguments: ArgmaxArguments {
        input: argument(Reg::Input)?, length: argument(Reg::Length)?,
        output: u32::from(output),
    } })
}

/// Collect first-maximum loops with ordered BF16 comparisons and first-value seeds.
pub fn find_argmax_functions(image: &RuntimeImage) -> Vec<ArgmaxCallable> {
    let rows = pattern();
    image.program().records().filter_map(|record| select(image, record, &rows)).collect()
}
