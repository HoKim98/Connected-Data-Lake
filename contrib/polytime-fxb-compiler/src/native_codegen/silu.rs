//! Select SiLU loops through their exponential, reciprocal, multiply and stores.

use polyasm_format::{
    executable::{Opcode, ScalarType},
    ir::{Program as _, Site},
};
use polytime::RuntimeImage;

use super::{BinaryCallable, find_unary_functions};
use crate::{
    native_binary::{BinaryArguments, BinaryFormat, BinaryOperation},
    native_vector::UnaryOperation,
};

#[derive(Clone, Copy)]
enum Reg {
    Input, Output, Length, Pointer, Destination, Count, Shift, One, Index, Next,
    A, B, Address, Negative, Gate, Exponential, Constant, Argument, Bits,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Label { Element, Return }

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

fn pattern(format: BinaryFormat) -> Vec<Pattern> {
    if format == BinaryFormat::F32 { return sigmoid_fp32_pattern(); }
    use Label::*;
    use Opcode::*;
    use Reg::*;
    let mut rows = vec![
        p(PushFrameSave, &[]),
        p(Xmov, &[Pointer, Input]),
        p(Xmov, &[Destination, Output]),
        p(Xmov, &[Count, Length]),
    ];
    if format == BinaryFormat::Bf16 {
        rows.extend([
            p(Xconst32, &[Shift]).value(16),
            p(Xconst32, &[One]).value(1),
        ]);
    } else if format == BinaryFormat::F32ToBf16 {
        rows.extend([
            p(Xconst32, &[One]).value(1),
            p(Xconst32, &[Shift]).value(16),
        ]);
    }
    rows.extend([
        p(BrIfXeq64I8, &[Count]).aux(0).to(Return),
        p(Xconst32, &[A]).value(0),
        p(Xmov, &[Index, A]),
        p(Jump, &[]).to(Element),
        p(Xadd64U8, &[Next, Index]).value(1).at(Element),
    ]);
    if format == BinaryFormat::Bf16 {
        rows.extend([
            p(XLoad16LeU32X64, &[A, Pointer, Index]).value(0).aux(1),
            p(Zext16, &[A, A]),
            p(Xshl32U6, &[A, A]).aux(16),
        ]);
    } else {
        rows.push(p(XLoad32LeX64, &[A, Pointer, Index]).value(0).aux(2));
    }
    rows.extend([
        p(BitcastFloatFromInt32, &[Gate, A]),
        p(Fabs32, &[Exponential, Gate]),
        p(Fneg32, &[Exponential, Exponential]),
        p(Fmov, &[Argument, Exponential]),
        p(Call1, &[Input]),
        p(Fmov, &[Exponential, Argument]),
        p(FConst32, &[Constant]).aux(0),
        p(Flteq32, &[Negative, Constant, Gate]),
        p(Xbxor32S32, &[Negative, Negative]).aux(1),
    ]);
    rows.push(if format == BinaryFormat::Bf16 {
        p(Fmul32, &[Constant, Exponential, Gate])
    } else {
        p(Fmul32, &[Constant, Gate, Exponential])
    });
    rows.extend([
        p(FSelect32, &[Gate, Negative, Constant, Gate]),
        p(FConst32, &[Constant]).aux(1.0_f32.to_bits()),
        p(Fadd32, &[Exponential, Exponential, Constant]),
        p(Fdiv32, &[Gate, Gate, Exponential]),
    ]);
    if format == BinaryFormat::Bf16 {
        rows.extend([
            p(BitcastIntFromFloat32, &[A, Gate]),
            p(Xshr32UU6, &[B, A]).aux(16),
            p(Xband32S8, &[B, B]).value(1),
            p(Xadd32U32, &[A, A]).aux(0x7fff),
            p(Xadd32, &[B, A, B]),
        ]);
    } else {
        rows.extend([
            p(BitcastIntFromFloat32, &[Bits, Gate]),
            p(Xshr32UU6, &[B, Bits]).aux(16),
            p(Xband32S8, &[B, B]).value(1),
            p(Xadd32U32, &[Bits, Bits]).aux(0x7fff),
            p(Xadd32, &[B, Bits, B]),
        ]);
    }
    rows.extend([
        p(Xshr32UU6, &[B, B]).aux(16),
        p(Zext16, &[B, B]),
        p(Xmov, &[Address, Index]),
        p(Xshl64U6, &[Address, Address]).aux(1),
    ]);
    if format == BinaryFormat::Bf16 {
        rows.extend([
            p(Xadd64, &[A, Destination, Address]),
            p(XStore16LeO64, &[B, A]).value(0),
            p(Xeq64, &[A, Next, Count]),
            p(BrIf, &[A]).to(Return),
        ]);
    } else {
        rows.extend([
            p(Xadd64, &[Bits, Destination, Address]),
            p(XStore16LeO64, &[B, Bits]).value(0),
            p(Xeq64, &[Bits, Next, Count]),
            p(BrIf, &[Bits]).to(Return),
        ]);
    }
    rows.extend([
        p(Xmov, &[Index, Next]),
        p(Jump, &[]).to(Element),
        p(PopFrameRestore, &[]).at(Return),
        p(Ret, &[]),
    ]);
    rows
}

fn sigmoid_fp32_pattern() -> Vec<Pattern> {
    use Label::*;
    use Opcode::*;
    use Reg::*;
    vec![
        p(PushFrameSave, &[]),
        p(Xmov, &[Pointer, Input]),
        p(Xmov, &[Destination, Output]),
        p(Xmov, &[Count, Length]),
        p(BrIfXeq64I8, &[Count]).aux(0).to(Return),
        p(Xconst32, &[A]).value(0),
        p(Xmov, &[Index, A]),
        p(Jump, &[]).to(Element),
        p(Xadd64U8, &[Next, Index]).value(1).at(Element),
        p(XLoad32LeX64, &[A, Pointer, Index]).value(0).aux(2),
        p(BitcastFloatFromInt32, &[Gate, A]),
        p(Fneg32, &[Exponential, Gate]),
        p(Fmov, &[Argument, Exponential]),
        p(Call1, &[Input]),
        p(Fmov, &[Exponential, Argument]),
        p(FConst32, &[Constant]).aux(1.0_f32.to_bits()),
        p(Fadd32, &[Exponential, Exponential, Constant]),
        p(FConst32, &[Constant]).aux(1.0_f32.to_bits()),
        p(Fdiv32, &[Exponential, Constant, Exponential]),
        p(Xmov, &[Address, Index]),
        p(Xshl64U6, &[Address, Address]).aux(2),
        p(Xadd64, &[Bits, Destination, Address]),
        p(Fmul32, &[Gate, Gate, Exponential]),
        p(Fstore32LeO64, &[Gate, Bits]).value(0),
        p(Xeq64, &[Bits, Next, Count]),
        p(BrIf, &[Bits]).to(Return),
        p(Xmov, &[Index, Next]),
        p(Jump, &[]).to(Element),
        p(PopFrameRestore, &[]).at(Return),
        p(Ret, &[]),
    ]
}

fn sigmoid_bf16_pattern() -> Vec<Pattern> {
    use Label::*;
    use Opcode::*;
    use Reg::*;
    vec![
        p(PushFrameSave, &[]),
        p(Xmov, &[Pointer, Input]),
        p(Xmov, &[Destination, Output]),
        p(Xmov, &[Count, Length]),
        p(Xconst32, &[One]).value(1),
        p(Xconst32, &[Shift]).value(16),
        p(BrIfXeq64I8, &[Count]).aux(0).to(Return),
        p(Xconst32, &[A]).value(0),
        p(Xmov, &[Index, A]),
        p(Jump, &[]).to(Element),
        p(Xadd64U8, &[Next, Index]).value(1).at(Element),
        p(XLoad32LeX64, &[A, Pointer, Index]).value(0).aux(2),
        p(BitcastFloatFromInt32, &[Gate, A]),
        p(Fneg32, &[Exponential, Gate]),
        p(Fmov, &[Argument, Exponential]),
        p(Call1, &[Input]),
        p(Fmov, &[Exponential, Argument]),
        p(FConst32, &[Constant]).aux(1.0_f32.to_bits()),
        p(Fadd32, &[Exponential, Exponential, Constant]),
        p(FConst32, &[Constant]).aux(1.0_f32.to_bits()),
        p(Fdiv32, &[Exponential, Constant, Exponential]),
        p(Fmul32, &[Gate, Gate, Exponential]),
        p(BitcastIntFromFloat32, &[Bits, Gate]),
        p(Xshr32UU6, &[B, Bits]).aux(16),
        p(Xband32S8, &[B, B]).value(1),
        p(Xadd32U32, &[Bits, Bits]).aux(0x7fff),
        p(Xadd32, &[B, Bits, B]),
        p(Xshr32UU6, &[B, B]).aux(16),
        p(Zext16, &[B, B]),
        p(Xmov, &[Address, Index]),
        p(Xshl64U6, &[Address, Address]).aux(1),
        p(Xadd64, &[Bits, Destination, Address]),
        p(XStore16LeO64, &[B, Bits]).value(0),
        p(Xeq64, &[Bits, Next, Count]),
        p(BrIf, &[Bits]).to(Return),
        p(Xmov, &[Index, Next]),
        p(Jump, &[]).to(Element),
        p(PopFrameRestore, &[]).at(Return),
        p(Ret, &[]),
    ]
}

fn select(image: &RuntimeImage, record: u32, exponentials: &[u32],
    rows: &[Pattern], format: BinaryFormat) -> Option<BinaryCallable>
{
    let program = image.program();
    let function = program.function_by_record(record)?;
    if function.params.len() != 3 || !function.returns.is_empty()
        || function.params.iter().any(|parameter| parameter.ty != ScalarType::I64)
        || function.count as usize != rows.len() { return None; }
    let mut registers = [None; 19];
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
        if step.opcode == Opcode::Call1 {
            let callee = program.callee(Site { record, index: index as u32 })?;
            if !exponentials.contains(&callee) { return None; }
        } else {
            let target = row.target.and_then(|label|
                rows.iter().position(|row| row.label == Some(label)))
                .map(|index| function.first + index as u32);
            if step.target_index != target { return None; }
        }
        match step.opcode {
            Opcode::PushFrameSave => frame = Some((step.immediate, step.aux)),
            Opcode::PopFrameRestore if frame != Some((step.immediate, step.aux))
                => return None,
            _ => {},
        }
    }
    for range in [0..14, 14..18] {
        for index in range.clone() {
            let unused = |index| rows.iter().all(|row|
                row.registers.iter().all(|capture| *capture as usize != index));
            if unused(index) { continue; }
            if registers[index].is_none() { return None; }
            for other in index + 1..range.end {
                if unused(other) { continue; }
                let sequential_reuse = format == BinaryFormat::F32ToBf16
                    && index == Reg::A as usize && other == Reg::B as usize;
                if registers[index] == registers[other] && !sequential_reuse {
                return None;
                }
            }
        }
    }
    if registers[Reg::Argument as usize] != Some(0) { return None; }
    let argument = |capture: Reg| registers[capture as usize]
        .filter(|&slot| usize::from(slot) < function.params.len()).map(u32::from);
    let input = argument(Reg::Input)?;
    Some(BinaryCallable {
        record, operation: BinaryOperation::SigmoidMul, format,
        arguments: BinaryArguments {
            lhs: input, rhs: input,
            output: argument(Reg::Output)?, length: argument(Reg::Length)?,
        },
    })
}

/// Select SiLU compositions with their ordinary typed exponential leaf and
/// the explicit FP32 or BF16 output representation.
pub fn find_silu_functions(image: &RuntimeImage) -> Vec<BinaryCallable> {
    let exponentials = find_unary_functions(image).into_iter()
        .filter(|function| function.operation == UnaryOperation::Exp)
        .map(|function| function.record).collect::<Vec<_>>();
    let bf16 = pattern(BinaryFormat::Bf16);
    let fp32 = pattern(BinaryFormat::F32ToBf16);
    let rounded_sigmoid = sigmoid_bf16_pattern();
    let continuous = pattern(BinaryFormat::F32);
    image.program().records().filter_map(|record|
        select(image, record, &exponentials, &bf16, BinaryFormat::Bf16)
            .or_else(|| select(image, record, &exponentials, &fp32,
                BinaryFormat::F32ToBf16))
            .or_else(|| select(image, record, &exponentials, &rounded_sigmoid,
                BinaryFormat::F32ToBf16))
            .or_else(|| select(image, record, &exponentials, &continuous,
                BinaryFormat::F32))).collect()
}
