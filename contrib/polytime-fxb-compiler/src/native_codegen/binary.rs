//! Select binary array loops through their FP32 arithmetic and BF16 output.

use polyasm_format::executable::{Opcode, ScalarType};
use polytime::RuntimeImage;

use super::BinaryCallable;
use crate::native_binary::{BinaryArguments, BinaryFormat, BinaryOperation};

#[derive(Clone, Copy)]
enum Reg {
    Lhs, Rhs, Output, Length, Shift, One, A, B, Index, Next, Address, Fa, Fb,
    Zero, Round, Odd, Even, Counter, Tail, Second, Compare,
    Load0, Bits0, Rounded0, Float0, Other0,
    Load1, Bits1, Rounded1, Float1, Other1,
    LoadTail, BitsTail, RoundedTail, FloatTail, OtherTail,
    Count,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Label { Element, Return, Start, TailSeed, PairSeed, Pair, PairDone, TailCheck, Tail }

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
    Pattern { opcode, registers: registers.to_vec(), immediate: None, aux: None,
        label: None, target: None }
}

fn pattern(operation: Opcode, format: BinaryFormat) -> Vec<Pattern> {
    use Label::*;
    use Opcode::*;
    use Reg::*;
    let load = if format == BinaryFormat::F32Bf16ToBf16 { B } else { A };
    let mut rows = vec![
        p(Xconst32, &[Shift]).value(16),
        p(Xconst32, &[One]).value(1),
        p(BrIfXeq64I8, &[Length]).aux(0).to(Return),
        p(Xconst32, &[load]).value(0),
        p(Xmov, &[Index, load]),
        p(Jump, &[]).to(Element),
        p(Xadd64U8, &[Next, Index]).value(1).at(Element),
    ];
    if format == BinaryFormat::Bf16 {
        rows.extend([
            p(XLoad16LeU32X64, &[A, Lhs, Index]).value(0).aux(1),
            p(Zext16, &[A, A]),
            p(Xshl32U6, &[A, A]).aux(16),
            p(BitcastFloatFromInt32, &[Fa, A]),
            p(XLoad16LeU32X64, &[B, Rhs, Index]).value(0).aux(1),
            p(Zext16, &[B, B]),
            p(Xshl32U6, &[B, B]).aux(16),
            p(BitcastFloatFromInt32, &[Fb, B]),
        ]);
    } else {
        rows.extend([
            p(XLoad32LeX64, &[load, Lhs, Index]).value(0).aux(2),
            p(BitcastFloatFromInt32, &[Fa, load]),
        ]);
        if format == BinaryFormat::F32Bf16ToBf16 {
            rows.extend([
                p(XLoad16LeU32X64, &[B, Rhs, Index]).value(0).aux(1),
                p(Zext16, &[B, B]),
                p(Xshl32U6, &[B, B]).aux(16),
                p(BitcastFloatFromInt32, &[Fb, B]),
            ]);
        } else {
            rows.extend([
                p(XLoad32LeX64, &[B, Rhs, Index]).value(0).aux(2),
                p(BitcastFloatFromInt32, &[Fb, B]),
            ]);
        }
    }
    rows.extend([
        p(operation, &[Fa, Fa, Fb]),
        p(BitcastIntFromFloat32, &[A, Fa]),
        p(Xshr32UU6, &[B, A]).aux(16),
        p(Xband32S8, &[B, B]).value(1),
        p(Xadd32U32, &[A, A]).aux(0x7fff),
        p(Xadd32, &[B, A, B]),
        p(Xshr32UU6, &[B, B]).aux(16),
        p(Zext16, &[B, B]),
        p(Xmov, &[Address, Index]),
        p(Xshl64U6, &[Address, Address]).aux(1),
        p(Xadd64, &[A, Output, Address]),
        p(XStore16LeO64, &[B, A]).value(0),
        p(Xeq64, &[A, Next, Length]),
        p(BrIf, &[A]).to(Return),
        p(Xmov, &[Index, Next]),
        p(Jump, &[]).to(Element),
        p(Ret, &[]).at(Return),
    ]);
    rows
}

fn paired_fp32_pattern(operation: Opcode) -> Vec<Pattern> {
    use Label::*;
    use Opcode::*;
    use Reg::*;
    let mut rows = vec![
        p(PushFrameSave, &[]).value(128).aux(40960),
        p(Xconst32, &[Shift]).value(16),
        p(Xconst32, &[One]).value(1),
        p(Xconst32, &[Zero]).value(0),
        p(Xconst32, &[Round]).value(32767),
        p(BrIfXeq64I8, &[Length]).aux(0).to(Return),
        p(Jump, &[]).to(Start),
        p(Xband64S8, &[Odd, Length]).value(1).at(Start),
        p(BrIfXeq64I8, &[Length]).aux(1).to(TailSeed),
        p(Jump, &[]).to(PairSeed),
        p(Xmov, &[Reg::Tail, Zero]).at(TailSeed),
        p(Jump, &[]).to(TailCheck),
        p(Xband64S8, &[Even, Length]).value(-2).at(PairSeed),
        p(Xmov, &[Index, Zero]),
        p(Xmov, &[Counter, Zero]),
        p(Jump, &[]).to(Pair),
        p(Xbor64S8, &[Second, Index]).value(1).at(Pair),
    ];
    let packet = |index, output_index, load, bits, rounded, fa, fb, offset| vec![
        p(XLoad32LeX64, &[load, Lhs, index]).value(offset).aux(2),
        p(BitcastFloatFromInt32, &[fa, load]),
        p(XLoad32LeX64, &[load, Rhs, index]).value(offset).aux(2),
        p(BitcastFloatFromInt32, &[fb, load]),
        p(operation, &[fa, fa, fb]),
        p(BitcastIntFromFloat32, &[bits, fa]),
        p(Xshr32UU6, &[rounded, bits]).aux(16),
        p(Xband32S8, &[rounded, rounded]).value(1),
        p(Xadd32U32, &[bits, bits]).aux(0x7fff),
        p(Xadd32, &[rounded, bits, rounded]),
        p(Xshr32UU6, &[rounded, rounded]).aux(16),
        p(Zext16, &[rounded, rounded]),
        p(Xmov, &[load, output_index]),
        p(Xshl64U6, &[load, load]).aux(1),
        p(Xadd64, &[bits, Output, load]),
        p(XStore16LeO64, &[rounded, bits]).value(0),
    ];
    rows.extend(packet(Index, Index, Load0, Bits0, Rounded0, Float0, Other0, 0));
    rows.push(p(Xadd64U8, &[Next, Index]).value(2));
    rows.extend(packet(Index, Second, Load1, Bits1, Rounded1, Float1, Other1, 4));
    rows.extend([
        p(Xadd64U8, &[Counter, Counter]).value(2),
        p(Xeq64, &[Compare, Counter, Even]),
        p(BrIf, &[Compare]).to(PairDone),
        p(Xmov, &[Index, Next]),
        p(Jump, &[]).to(Pair),
        p(Xmov, &[Reg::Tail, Next]).at(PairDone),
        p(Jump, &[]).to(TailCheck),
        p(BrIfXeq64I8, &[Odd]).aux(0).at(TailCheck).to(Return),
        p(Jump, &[]).to(Label::Tail),
    ]);
    let mut tail = packet(Reg::Tail, Reg::Tail, LoadTail, BitsTail,
        RoundedTail, FloatTail, OtherTail, 0);
    tail[0].label = Some(Label::Tail);
    rows.extend(tail);
    rows.extend([
        p(Jump, &[]).to(Return),
        p(PopFrameRestore, &[]).value(128).aux(40960).at(Return),
        p(Ret, &[]),
    ]);
    rows
}

fn select(image: &RuntimeImage, record: u32, operation: BinaryOperation,
    rows: &[Pattern], format: BinaryFormat) -> Option<BinaryCallable>
{
    let program = image.program();
    let function = program.function_by_record(record)?;
    if function.params.len() != 4 || !function.returns.is_empty()
        || function.params.iter().any(|parameter| parameter.ty != ScalarType::I64)
        || function.count as usize != rows.len() { return None; }
    let mut registers = [None; Reg::Count as usize];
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
            rows.iter().position(|row| row.label == Some(label)))
            .map(|index| function.first + index as u32);
        if step.target_index != target { return None; }
    }
    for index in 0..4 {
        if registers[index].is_none()
            || registers[index + 1..4].contains(&registers[index]) {
            return None;
        }
    }
    let argument = |capture: Reg| registers[capture as usize]
        .filter(|&slot| usize::from(slot) < function.params.len()).map(u32::from);
    Some(BinaryCallable { record, operation, format,
        arguments: BinaryArguments {
            lhs: argument(Reg::Lhs)?, rhs: argument(Reg::Rhs)?,
            output: argument(Reg::Output)?, length: argument(Reg::Length)?,
        } })
}

/// Select ordinary binary loops with FP32 or BF16 inputs and BF16 RNE output.
pub fn find_binary_functions(image: &RuntimeImage) -> Vec<BinaryCallable> {
    let mut patterns = [BinaryFormat::Bf16, BinaryFormat::F32ToBf16,
        BinaryFormat::F32Bf16ToBf16].into_iter()
        .flat_map(|format| [
            (BinaryOperation::Add, pattern(Opcode::Fadd32, format), format),
            (BinaryOperation::Mul, pattern(Opcode::Fmul32, format), format),
        ]).collect::<Vec<_>>();
    patterns.extend([
        (BinaryOperation::Add, paired_fp32_pattern(Opcode::Fadd32), BinaryFormat::F32ToBf16),
        (BinaryOperation::Mul, paired_fp32_pattern(Opcode::Fmul32), BinaryFormat::F32ToBf16),
    ]);
    image.program().records().filter_map(|record| patterns.iter().find_map(
        |(operation, rows, format)| select(image, record, *operation, rows, *format)))
        .collect()
}
