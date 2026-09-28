//! Select FP32 and BF16 scalar-array arithmetic from element and tail loops.

use polyasm_format::{executable::{Opcode, ScalarType}, register::Register};
use polytime::RuntimeImage;
use polytime_machine_host::file::Region;

use super::ScalarArrayCallable;
use crate::native_binary::{BinaryFormat, BinaryOperation, ScalarArguments};

#[derive(Clone, Copy)]
enum Reg {
    Input, Output, Length, Shift, One, Zero, Bias, Tail, Even, Index,
    Counter, Odd, Next, TailIndex, Value, Rounded, Address, FloatValue, Scalar,
    Four, Three, Remainder, RemainderCounter, TailNext, A, B, C, D, E, Fa, Fb, Fc,
}

impl Reg {
    const COUNT: usize = Self::Fc as usize + 1;
    fn floating(self) -> bool {
        matches!(self, Self::FloatValue | Self::Scalar | Self::Fa | Self::Fb | Self::Fc)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Label { Setup, FromZero, Main, Pair, PairsDone, TailGuard, TailBody, Return }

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

fn element(rows: &mut Vec<Pattern>, input: &'static [Reg], offset: i64,
    output_index: &'static [Reg], label: Option<Label>)
{
    use Opcode::*;
    use Reg::*;
    let mut load = p(XLoad16LeU32X64, input).value(offset).aux(1);
    load.label = label;
    rows.extend([
        load,
        p(Zext16, &[Value, Value]),
        p(Xshl32U6, &[Value, Value]).aux(16),
        p(BitcastFloatFromInt32, &[FloatValue, Value]),
        p(Fmul32, &[FloatValue, Scalar, FloatValue]),
        p(BitcastIntFromFloat32, &[Value, FloatValue]),
        p(Xshr32UU6, &[Rounded, Value]).aux(16),
        p(Xband32S8, &[Rounded, Rounded]).value(1),
        p(Xadd32U32, &[Value, Value]).aux(0x7fff),
        p(Xadd32, &[Rounded, Value, Rounded]),
        p(Xshr32UU6, &[Rounded, Rounded]).aux(16),
        p(Zext16, &[Rounded, Rounded]),
        p(Xmov, output_index),
        p(Xshl64U6, &[Address, Address]).aux(1),
        p(Xadd64, &[Value, Output, Address]),
        p(XStore16LeO64, &[Rounded, Value]).value(0),
    ]);
}

fn bf16_pattern() -> Vec<Pattern> {
    use Label::*;
    use Opcode::*;
    use Reg::*;
    let mut rows = vec![
        p(PushFrameSave, &[]),
        p(Xconst32, &[Shift]).value(16),
        p(Xconst32, &[One]).value(1),
        p(Xconst32, &[Zero]).value(0),
        p(Xconst32, &[Bias]).value(0x7fff),
        p(BrIfXeq64I8, &[Length]).aux(0).to(Return),
        p(Jump, &[]).to(Setup),
        p(Xband64S8, &[Tail, Length]).value(1).at(Setup),
        p(BrIfXeq64I8, &[Length]).aux(1).to(FromZero),
        p(Jump, &[]).to(Main),
        p(Xmov, &[TailIndex, Zero]).at(FromZero),
        p(Jump, &[]).to(TailGuard),
        p(Xband64S8, &[Even, Length]).value(-2).at(Main),
        p(Xmov, &[Index, Zero]),
        p(Xmov, &[Counter, Zero]),
        p(Jump, &[]).to(Pair),
        p(Xbor64S8, &[Odd, Index]).value(1).at(Pair),
    ];
    element(&mut rows, &[Value, Input, Index], 0, &[Address, Index], None);
    rows.push(p(Xadd64U8, &[Next, Index]).value(2));
    element(&mut rows, &[Value, Input, Index], 2, &[Address, Odd], None);
    rows.extend([
        p(Xadd64U8, &[Counter, Counter]).value(2),
        p(Xeq64, &[Value, Counter, Even]),
        p(BrIf, &[Value]).to(PairsDone),
        p(Xmov, &[Index, Next]),
        p(Jump, &[]).to(Pair),
        p(Xmov, &[TailIndex, Next]).at(PairsDone),
        p(Jump, &[]).to(TailGuard),
        p(BrIfXeq64I8, &[Tail]).aux(0).at(TailGuard).to(Return),
        p(Jump, &[]).to(TailBody),
    ]);
    element(&mut rows, &[Value, Input, TailIndex], 0,
        &[Address, TailIndex], Some(TailBody));
    rows.extend([
        p(Jump, &[]).to(Return),
        p(PopFrameRestore, &[]).at(Return),
        p(Ret, &[]),
    ]);
    rows
}

fn arithmetic(opcode: Opcode, scalar_first: bool, destination: Reg) -> Pattern {
    use Reg::*;
    let registers: &'static [Reg] = match (scalar_first, destination) {
        (true, Fa) => &[Fa, Scalar, Fa],
        (true, Fb) => &[Fb, Scalar, Fb],
        (true, _) => &[Fc, Scalar, Fc],
        (false, Fa) => &[Fa, Fa, Scalar],
        (false, Fb) => &[Fb, Fb, Scalar],
        (false, _) => &[Fc, Fc, Scalar],
    };
    p(opcode, registers)
}

fn fp32_pattern(operation: Opcode, scalar_first: bool) -> Vec<Pattern> {
    use Label::*;
    use Opcode::*;
    use Reg::*;
    vec![
        p(PushFrameSave, &[]),
        p(Xconst32, &[Zero]).value(0),
        p(Xconst32, &[One]).value(1),
        p(Xconst32, &[Four]).value(4),
        p(Xconst32, &[Three]).value(3),
        p(BrIfXeq64I8, &[Length]).aux(0).to(Return),
        p(Jump, &[]).to(Setup),
        p(Xband64S8, &[Tail, Length]).value(3).at(Setup),
        p(Xult64, &[E, Length, Four]),
        p(BrIf, &[E]).to(FromZero),
        p(Jump, &[]).to(Main),
        p(Xmov, &[TailIndex, Zero]).at(FromZero),
        p(Jump, &[]).to(TailGuard),
        p(Xband64S8, &[Even, Length]).value(-4).at(Main),
        p(Xmov, &[Index, Zero]),
        p(Xmov, &[Counter, Zero]),
        p(Jump, &[]).to(Pair),
        p(Xbor64S8, &[E, Index]).value(1).at(Pair),
        p(XLoad32LeX64, &[A, Input, Index]).value(0).aux(2),
        p(BitcastFloatFromInt32, &[Fa, A]),
        p(Xmov, &[C, Index]),
        p(Xshl64U6, &[C, C]).aux(2),
        p(Xadd64, &[A, Output, C]),
        arithmetic(operation, scalar_first, Fa),
        p(Fstore32LeO64, &[Fa, A]).value(0),
        p(Xbor64S8, &[A, Index]).value(2),
        p(XLoad32LeX64, &[B, Input, Index]).value(4).aux(2),
        p(BitcastFloatFromInt32, &[Fb, B]),
        p(Xmov, &[D, E]),
        p(Xshl64U6, &[D, D]).aux(2),
        p(Xadd64, &[B, Output, D]),
        arithmetic(operation, scalar_first, Fb),
        p(Fstore32LeO64, &[Fb, B]).value(0),
        p(Xbor64S8, &[B, Index]).value(3),
        p(XLoad32LeX64, &[C, Input, Index]).value(8).aux(2),
        p(BitcastFloatFromInt32, &[Fc, C]),
        p(Xmov, &[E, A]),
        p(Xshl64U6, &[E, E]).aux(2),
        p(Xadd64, &[C, Output, E]),
        arithmetic(operation, scalar_first, Fc),
        p(Fstore32LeO64, &[Fc, C]).value(0),
        p(Xadd64U8, &[Next, Index]).value(4),
        p(XLoad32LeX64, &[C, Input, Index]).value(12).aux(2),
        p(BitcastFloatFromInt32, &[Fc, C]),
        p(Xmov, &[E, B]),
        p(Xshl64U6, &[E, E]).aux(2),
        p(Xadd64, &[C, Output, E]),
        arithmetic(operation, scalar_first, Fc),
        p(Fstore32LeO64, &[Fc, C]).value(0),
        p(Xadd64U8, &[Counter, Counter]).value(4),
        p(Xeq64, &[C, Counter, Even]),
        p(BrIf, &[C]).to(PairsDone),
        p(Xmov, &[Index, Next]),
        p(Jump, &[]).to(Pair),
        p(Xmov, &[TailIndex, Next]).at(PairsDone),
        p(Jump, &[]).to(TailGuard),
        p(BrIfXeq64I8, &[Tail]).aux(0).at(TailGuard).to(Return),
        p(Xmov, &[Remainder, TailIndex]),
        p(Xmov, &[RemainderCounter, Zero]),
        p(Jump, &[]).to(TailBody),
        p(Xadd64U8, &[TailNext, Remainder]).value(1).at(TailBody),
        p(XLoad32LeX64, &[C, Input, Remainder]).value(0).aux(2),
        p(BitcastFloatFromInt32, &[Fc, C]),
        p(Xmov, &[E, Remainder]),
        p(Xshl64U6, &[E, E]).aux(2),
        p(Xadd64, &[C, Output, E]),
        arithmetic(operation, scalar_first, Fc),
        p(Fstore32LeO64, &[Fc, C]).value(0),
        p(Xadd64U8, &[RemainderCounter, RemainderCounter]).value(1),
        p(Xeq64, &[C, RemainderCounter, Tail]),
        p(BrIf, &[C]).to(Return),
        p(Xmov, &[Remainder, TailNext]),
        p(Jump, &[]).to(TailBody),
        p(PopFrameRestore, &[]).at(Return),
        p(Ret, &[]),
    ]
}

fn divide_bf16_pattern() -> Vec<Pattern> {
    use Label::*;
    use Opcode::*;
    use Reg::*;
    vec![
        p(Xconst32, &[One]).value(1),
        p(Xconst32, &[Shift]).value(16),
        p(BrIfXeq64I8, &[Length]).aux(0).to(Return),
        p(Xconst32, &[Value]).value(0),
        p(Xmov, &[Index, Value]),
        p(Jump, &[]).to(Pair),
        p(Xadd64U8, &[Next, Index]).value(1).at(Pair),
        p(XLoad32LeX64, &[Value, Input, Index]).value(0).aux(2),
        p(BitcastFloatFromInt32, &[FloatValue, Value]),
        p(Fdiv32, &[FloatValue, FloatValue, Scalar]),
        p(BitcastIntFromFloat32, &[Rounded, FloatValue]),
        p(Xshr32UU6, &[Value, Rounded]).aux(16),
        p(Xband32S8, &[Value, Value]).value(1),
        p(Xadd32U32, &[Rounded, Rounded]).aux(0x7fff),
        p(Xadd32, &[Value, Rounded, Value]),
        p(Xshr32UU6, &[Value, Value]).aux(16),
        p(Zext16, &[Value, Value]),
        p(Xmov, &[Address, Index]),
        p(Xshl64U6, &[Address, Address]).aux(1),
        p(Xadd64, &[Rounded, Output, Address]),
        p(XStore16LeO64, &[Value, Rounded]).value(0),
        p(Xeq64, &[Rounded, Next, Length]),
        p(BrIf, &[Rounded]).to(Return),
        p(Xmov, &[Index, Next]),
        p(Jump, &[]).to(Pair),
        p(Ret, &[]).at(Return),
    ]
}

fn select(image: &RuntimeImage, record: u32, rows: &[Pattern],
    operation: BinaryOperation, format: BinaryFormat) -> Option<ScalarArrayCallable> {
    let program = image.program();
    let function = program.function_by_record(record)?;
    if function.params.len() != 4 || !function.returns.is_empty()
        || function.count as usize != rows.len() { return None; }
    let mut registers = [None; Reg::COUNT];
    let mut floating = [false; Reg::COUNT];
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
            floating[capture as usize] = capture.floating();
        }
        let target = row.target.and_then(|label|
            rows.iter().position(|row| row.label == Some(label)))
            .map(|index| function.first + index as u32);
        if step.target_index != target { return None; }
        match step.opcode {
            Opcode::PushFrameSave => frame = Some((step.immediate, step.aux)),
            Opcode::PopFrameRestore if frame != Some((step.immediate, step.aux)) => return None,
            _ => {},
        }
    }
    for index in 0..Reg::COUNT {
        if registers[index].is_some() {
            for other in index + 1..Reg::COUNT {
                if floating[index] == floating[other] && registers[index] == registers[other] {
                return None;
                }
            }
        }
    }
    let argument = |capture: Reg, scalar: ScalarType| {
        let slot = registers[capture as usize]?;
        (function.params.get(usize::from(slot))?.ty == scalar).then_some(u32::from(slot))
    };
    let scalar = argument(Reg::Scalar, ScalarType::F32)?;
    let stride = Region::Floating.bytes() / Register::WIDTH;
    Some(ScalarArrayCallable { record, operation, format, arguments: ScalarArguments {
        input: argument(Reg::Input, ScalarType::I64)?,
        output: argument(Reg::Output, ScalarType::I64)?,
        length: argument(Reg::Length, ScalarType::I64)?,
        scalar_float: Region::Floating.offset() as u32 + scalar * stride as u32,
    } })
}

/// Select source-order scalar-array operations and their output conversion.
pub fn find_scalar_array_functions(image: &RuntimeImage) -> Vec<ScalarArrayCallable> {
    let bf16 = bf16_pattern();
    let scale = fp32_pattern(Opcode::Fmul32, true);
    let subtract = fp32_pattern(Opcode::Fsub32, false);
    let divide = divide_bf16_pattern();
    image.program().records().filter_map(|record|
        select(image, record, &bf16, BinaryOperation::Mul, BinaryFormat::Bf16)
            .or_else(|| select(image, record, &scale, BinaryOperation::Mul, BinaryFormat::F32))
            .or_else(|| select(image, record, &subtract, BinaryOperation::Sub, BinaryFormat::F32))
            .or_else(|| select(image, record, &divide, BinaryOperation::Div,
                BinaryFormat::F32ToBf16))).collect()
}
