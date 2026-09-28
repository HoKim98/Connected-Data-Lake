//! Select grouped two-by-two BF16 transforms through pair and coefficient operands.

use polyasm_format::executable::{Opcode, ScalarType};
use polytime::RuntimeImage;

use crate::native_pairwise::PairwiseArguments;

#[derive(Clone, Copy, Debug)]
pub struct PairwiseCallable {
    pub record: u32,
    pub arguments: PairwiseArguments,
}

#[derive(Clone, Copy)]
enum Reg {
    Input, Coefficients, Output, Pairs, Groups, Shift, One, Zero, Bias,
    GroupWidth, RightIndex, LeftIndex, Group, Pair, NextPair, GroupOffset, NextGroup,
    LeftBits, RightBits, B, CoefficientPointer, A, C, Address,
    Left, Right, Fa, Fb, Fc, Fd,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Label { Group, Pair, GroupDone, Return }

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

fn pattern() -> [Pattern; 84] {
    use Opcode::*;
    use Reg::*;
    [
        p(PushFrameSave, &[]),
        p(Xconst32, &[Shift]).value(16),
        p(Xconst32, &[One]).value(1),
        p(Xconst32, &[Zero]).value(0),
        p(Xconst32, &[Bias]).value(0x7fff),
        p(Xshl64U6, &[GroupWidth, Pairs]).aux(1),
        p(Xeq64, &[RightIndex, Groups, Zero]),
        p(Xeq64, &[LeftIndex, Pairs, Zero]),
        p(XBor32, &[LeftIndex, RightIndex, LeftIndex]),
        p(BrIf, &[LeftIndex]).to(Label::Return),
        p(Xmov, &[Group, Zero]),
        p(Jump, &[]).to(Label::Group),
        p(XMul64, &[GroupOffset, GroupWidth, Group]).at(Label::Group),
        p(Xmov, &[Pair, Zero]),
        p(Jump, &[]).to(Label::Pair),
        p(Xadd64U8, &[NextPair, Pair]).value(1).at(Label::Pair),
        p(Xadd64, &[LeftIndex, Pair, GroupOffset]),
        p(Xadd64, &[RightIndex, LeftIndex, Pairs]),
        p(XLoad16LeU32X64, &[LeftBits, Input, LeftIndex]).value(0).aux(1),
        p(Zext16, &[LeftBits, LeftBits]),
        p(Xshl32U6, &[LeftBits, LeftBits]).aux(16),
        p(BitcastFloatFromInt32, &[Left, LeftBits]),
        p(XLoad16LeU32X64, &[RightBits, Input, RightIndex]).value(0).aux(1),
        p(Zext16, &[RightBits, RightBits]),
        p(Xshl32U6, &[RightBits, RightBits]).aux(16),
        p(BitcastFloatFromInt32, &[Right, RightBits]),
        p(Xshl64U6, &[B, Pair]).aux(3),
        p(Xmov, &[A, B]),
        p(Xadd64, &[CoefficientPointer, Coefficients, A]),
        p(XLoad16LeU32O64, &[A, CoefficientPointer]).value(0),
        p(Zext16, &[A, A]),
        p(Xshl32U6, &[A, A]).aux(16),
        p(BitcastFloatFromInt32, &[Fa, A]),
        p(XLoad16LeU32O64, &[B, CoefficientPointer]).value(2),
        p(Zext16, &[B, B]),
        p(Xshl32U6, &[B, B]).aux(16),
        p(BitcastFloatFromInt32, &[Fb, B]),
        p(XLoad16LeU32O64, &[C, CoefficientPointer]).value(4),
        p(Zext16, &[C, C]),
        p(Xshl32U6, &[C, C]).aux(16),
        p(BitcastFloatFromInt32, &[Fc, C]),
        p(XLoad16LeU32O64, &[CoefficientPointer, CoefficientPointer]).value(6),
        p(Zext16, &[CoefficientPointer, CoefficientPointer]),
        p(Xshl32U6, &[CoefficientPointer, CoefficientPointer]).aux(16),
        p(BitcastFloatFromInt32, &[Fd, CoefficientPointer]),
        p(Fmul32, &[Fa, Left, Fa]),
        p(Fmul32, &[Fb, Right, Fb]),
        p(Fadd32, &[Fa, Fa, Fb]),
        p(BitcastIntFromFloat32, &[A, Fa]),
        p(Xshr32UU6, &[B, A]).aux(16),
        p(Xband32S8, &[B, B]).value(1),
        p(Xadd32U32, &[A, A]).aux(0x7fff),
        p(Xadd32, &[B, A, B]),
        p(Xshr32UU6, &[B, B]).aux(16),
        p(Zext16, &[B, B]),
        p(Xmov, &[Address, LeftIndex]),
        p(Xshl64U6, &[Address, Address]).aux(1),
        p(Xadd64, &[A, Output, Address]),
        p(XStore16LeO64, &[B, A]).value(0),
        p(Fmul32, &[Left, Left, Fc]),
        p(Fmul32, &[Right, Right, Fd]),
        p(Fadd32, &[Left, Left, Right]),
        p(BitcastIntFromFloat32, &[LeftBits, Left]),
        p(Xshr32UU6, &[RightBits, LeftBits]).aux(16),
        p(Xband32S8, &[RightBits, RightBits]).value(1),
        p(Xadd32U32, &[LeftBits, LeftBits]).aux(0x7fff),
        p(Xadd32, &[RightBits, LeftBits, RightBits]),
        p(Xshr32UU6, &[RightBits, RightBits]).aux(16),
        p(Zext16, &[RightBits, RightBits]),
        p(Xmov, &[CoefficientPointer, RightIndex]),
        p(Xshl64U6, &[CoefficientPointer, CoefficientPointer]).aux(1),
        p(Xadd64, &[LeftBits, Output, CoefficientPointer]),
        p(XStore16LeO64, &[RightBits, LeftBits]).value(0),
        p(Xeq64, &[LeftBits, NextPair, Pairs]),
        p(BrIf, &[LeftBits]).to(Label::GroupDone),
        p(Xmov, &[Pair, NextPair]),
        p(Jump, &[]).to(Label::Pair),
        p(Xadd64U8, &[NextGroup, Group]).value(1).at(Label::GroupDone),
        p(Xeq64, &[LeftBits, NextGroup, Groups]),
        p(BrIf, &[LeftBits]).to(Label::Return),
        p(Xmov, &[Group, NextGroup]),
        p(Jump, &[]).to(Label::Group),
        p(PopFrameRestore, &[]).at(Label::Return),
        p(Ret, &[]),
    ]
}

fn select(image: &RuntimeImage, record: u32, rows: &[Pattern])
    -> Option<PairwiseCallable>
{
    let program = image.program();
    let function = program.function_by_record(record)?;
    if function.params.len() != 5 || !function.returns.is_empty()
        || function.params.iter().any(|parameter| parameter.ty != ScalarType::I64)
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
    for range in [0..24, 24..30] {
        for index in range.clone() {
            if registers[index].is_none()
                || registers[index + 1..range.end].contains(&registers[index]) {
                return None;
            }
        }
    }
    let argument = |capture: Reg| registers[capture as usize]
        .filter(|&slot| usize::from(slot) < function.params.len()).map(u32::from);
    Some(PairwiseCallable { record, arguments: PairwiseArguments {
        input: argument(Reg::Input)?, coefficients: argument(Reg::Coefficients)?,
        output: argument(Reg::Output)?, pairs: argument(Reg::Pairs)?,
        groups: argument(Reg::Groups)?,
    } })
}

/// Collect pair transforms with separate FP32 multiplication and addition.
pub fn find_pairwise_functions(image: &RuntimeImage) -> Vec<PairwiseCallable> {
    let rows = pattern();
    image.program().records().filter_map(|record| select(image, record, &rows)).collect()
}
