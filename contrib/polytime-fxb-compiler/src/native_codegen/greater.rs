//! Select ordered scalar and contiguous FP32 comparisons through operand flow.

use polyasm_format::{executable::{Opcode, ScalarType}, register::Register};
use polytime::RuntimeImage;
use polytime_machine_host::file::Region;

use crate::native_compare::{ArrayArguments, ScalarArguments};

#[derive(Clone, Copy, Debug)]
pub struct ScalarComparisonCallable {
    pub record: u32,
    pub arguments: ScalarArguments,
}

#[derive(Clone, Copy, Debug)]
pub struct ArrayComparisonCallable {
    pub record: u32,
    pub arguments: ArrayArguments,
}

fn float_offset(slot: u8) -> u32 {
    (Region::Floating.offset()
        + usize::from(slot) * (Region::Floating.bytes() / Register::WIDTH)) as u32
}

/// Collect typed ordered comparisons whose result occupies the integer return slot.
pub fn find_scalar_comparison_functions(image: &RuntimeImage) -> Vec<ScalarComparisonCallable> {
    let program = image.program();
    program.records().filter_map(|record| {
        let function = program.function_by_record(record)?;
        if function.params.len() != 2 || function.returns.len() != 1
            || function.params.iter().any(|parameter| parameter.ty != ScalarType::F32)
            || function.returns[0].ty != ScalarType::I8 { return None; }
        let mut floats = [None; Register::WIDTH];
        floats[0] = Some(0_u8);
        floats[1] = Some(1_u8);
        let mut booleans = [None; Register::WIDTH];
        let mut returned = None;
        let mut comparisons = 0;
        for index in 0..function.count {
            if returned.is_some() { return None; }
            let step = program.at(function.first + index)?;
            let registers = step.regs.iter().flatten().map(|register|
                usize::from(register.number())).collect::<Vec<_>>();
            match (step.opcode, registers.as_slice()) {
                (Opcode::Fmov, &[into, from]) => floats[into] = floats[from],
                (Opcode::Flt32, &[into, lhs, rhs]) => {
                    booleans[into] = Some((floats[rhs]?, floats[lhs]?));
                    comparisons += 1;
                },
                (Opcode::Xmov | Opcode::Zext8, &[into, from]) => {
                    booleans[into] = booleans[from];
                },
                (Opcode::PushFrame | Opcode::PushFrameSave
                    | Opcode::PopFrame | Opcode::PopFrameRestore, &[]) => {},
                (Opcode::Ret, &[]) => returned = Some(booleans[0]?),
                _ => return None,
            }
        }
        if comparisons != 1 { return None; }
        let (lhs, rhs) = returned?;
        Some(ScalarComparisonCallable { record, arguments: ScalarArguments {
            lhs_float: float_offset(lhs), rhs_float: float_offset(rhs), output: 0,
        } })
    }).collect()
}

#[derive(Clone, Copy)]
enum Reg {
    Input, Output, Length, Zero, One, Four, Three, Tail, A, TailIndex, Even,
    Index, Count, B, C, D, E, Next, Remainder, RemainderCount, TailNext,
    Threshold, Fa, Fb, Fc,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Label { Setup, FromZero, Main, Batch, BatchDone, Tail, TailBody, Return }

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

fn array_pattern() -> [Pattern; 75] {
    use Opcode::*;
    use Reg::*;
    [
        p(PushFrameSave, &[]),
        p(Xconst32, &[Zero]).value(0),
        p(Xconst32, &[One]).value(1),
        p(Xconst32, &[Four]).value(4),
        p(Xconst32, &[Three]).value(3),
        p(BrIfXeq64I8, &[Length]).aux(0).to(Label::Return),
        p(Jump, &[]).to(Label::Setup),
        p(Xband64S8, &[Tail, Length]).value(3).at(Label::Setup),
        p(Xult64, &[A, Length, Four]),
        p(BrIf, &[A]).to(Label::FromZero),
        p(Jump, &[]).to(Label::Main),
        p(Xmov, &[TailIndex, Zero]).at(Label::FromZero),
        p(Jump, &[]).to(Label::Tail),
        p(Xband64S8, &[Even, Length]).value(-4).at(Label::Main),
        p(Xmov, &[Index, Zero]),
        p(Xmov, &[Count, Zero]),
        p(Jump, &[]).to(Label::Batch),
        p(Xbor64S8, &[A, Index]).value(1).at(Label::Batch),
        p(XLoad32LeX64, &[B, Input, Index]).value(0).aux(2),
        p(BitcastFloatFromInt32, &[Fa, B]),
        p(Flt32, &[C, Threshold, Fa]),
        p(Xmov, &[D, Index]),
        p(Xadd64, &[B, Output, D]),
        p(Zext8, &[C, C]),
        p(XStore8O64, &[C, B]).value(0),
        p(Xbor64S8, &[B, Index]).value(2),
        p(XLoad32LeX64, &[C, Input, Index]).value(4).aux(2),
        p(BitcastFloatFromInt32, &[Fb, C]),
        p(Flt32, &[D, Threshold, Fb]),
        p(Xmov, &[E, A]),
        p(Xadd64, &[C, Output, E]),
        p(Zext8, &[D, D]),
        p(XStore8O64, &[D, C]).value(0),
        p(Xbor64S8, &[C, Index]).value(3),
        p(XLoad32LeX64, &[D, Input, Index]).value(8).aux(2),
        p(BitcastFloatFromInt32, &[Fc, D]),
        p(Flt32, &[E, Threshold, Fc]),
        p(Xmov, &[A, B]),
        p(Xadd64, &[D, Output, A]),
        p(Zext8, &[E, E]),
        p(XStore8O64, &[E, D]).value(0),
        p(Xadd64U8, &[Next, Index]).value(4),
        p(XLoad32LeX64, &[D, Input, Index]).value(12).aux(2),
        p(BitcastFloatFromInt32, &[Fc, D]),
        p(Flt32, &[E, Threshold, Fc]),
        p(Xmov, &[A, C]),
        p(Xadd64, &[D, Output, A]),
        p(Zext8, &[E, E]),
        p(XStore8O64, &[E, D]).value(0),
        p(Xadd64U8, &[Count, Count]).value(4),
        p(Xeq64, &[D, Count, Even]),
        p(BrIf, &[D]).to(Label::BatchDone),
        p(Xmov, &[Index, Next]),
        p(Jump, &[]).to(Label::Batch),
        p(Xmov, &[TailIndex, Next]).at(Label::BatchDone),
        p(Jump, &[]).to(Label::Tail),
        p(BrIfXeq64I8, &[Tail]).aux(0).at(Label::Tail).to(Label::Return),
        p(Xmov, &[Remainder, TailIndex]),
        p(Xmov, &[RemainderCount, Zero]),
        p(Jump, &[]).to(Label::TailBody),
        p(Xadd64U8, &[TailNext, Remainder]).value(1).at(Label::TailBody),
        p(XLoad32LeX64, &[D, Input, Remainder]).value(0).aux(2),
        p(BitcastFloatFromInt32, &[Fc, D]),
        p(Flt32, &[E, Threshold, Fc]),
        p(Xmov, &[A, Remainder]),
        p(Xadd64, &[D, Output, A]),
        p(Zext8, &[E, E]),
        p(XStore8O64, &[E, D]).value(0),
        p(Xadd64U8, &[RemainderCount, RemainderCount]).value(1),
        p(Xeq64, &[D, RemainderCount, Tail]),
        p(BrIf, &[D]).to(Label::Return),
        p(Xmov, &[Remainder, TailNext]),
        p(Jump, &[]).to(Label::TailBody),
        p(PopFrameRestore, &[]).at(Label::Return),
        p(Ret, &[]),
    ]
}

fn select_array(image: &RuntimeImage, record: u32, rows: &[Pattern])
    -> Option<ArrayComparisonCallable>
{
    let program = image.program();
    let function = program.function_by_record(record)?;
    if function.params.len() != 4 || !function.returns.is_empty()
        || function.count as usize != rows.len() { return None; }
    let mut registers = [None; 25];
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
    for range in [0..21, 21..25] {
        for index in range.clone() {
            if registers[index].is_none()
                || registers[index + 1..range.end].contains(&registers[index]) {
                return None;
            }
        }
    }
    let argument = |capture: Reg, ty| {
        let slot = registers[capture as usize]?;
        (function.params.get(usize::from(slot))?.ty == ty).then_some(slot)
    };
    Some(ArrayComparisonCallable { record, arguments: ArrayArguments {
        input: u32::from(argument(Reg::Input, ScalarType::I64)?),
        output: u32::from(argument(Reg::Output, ScalarType::I64)?),
        length: u32::from(argument(Reg::Length, ScalarType::I64)?),
        threshold_float: float_offset(argument(Reg::Threshold, ScalarType::F32)?),
    } })
}

/// Collect contiguous FP32 greater-than loops producing one byte per element.
pub fn find_array_comparison_functions(image: &RuntimeImage) -> Vec<ArrayComparisonCallable> {
    let rows = array_pattern();
    image.program().records().filter_map(|record| select_array(image, record, &rows)).collect()
}
