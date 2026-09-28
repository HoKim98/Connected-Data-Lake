//! Select contiguous FP32 map loops from their register and frame operands.

use polyasm_format::{
    executable::{Opcode, OperandLayout, ScalarType, STACK_POINTER},
};
use polytime::RuntimeImage;

use super::ArrayCallable;
use crate::native_vector::{UnaryOperation, VectorArguments};

#[derive(Clone, Copy)]
enum Reg { Pointer, Length, Stack, A, B, C, D, Fa, Fb, Fc }

#[derive(Clone, Copy)]
enum Slot {
    Frame, Origin, ScalarPointer, ScalarCount, MainPointer, BatchPointer,
    MinusFour, ByteCount, ScalarNext, CountNext, BatchNext, End, Modulo,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Label { Count, FromOrigin, Scalar, ScalarDone, Main, Batch, Return }

#[derive(Clone, Copy)]
enum Immediate { Value(i64), Slot(Slot) }

struct Pattern {
    opcode: Opcode,
    registers: &'static [Reg],
    immediate: Option<Immediate>,
    label: Option<Label>,
    target: Option<Label>,
}

impl Pattern {
    const fn value(mut self, value: i64) -> Self {
        self.immediate = Some(Immediate::Value(value)); self
    }
    const fn slot(mut self, slot: Slot) -> Self {
        self.immediate = Some(Immediate::Slot(slot)); self
    }
    const fn at(mut self, label: Label) -> Self { self.label = Some(label); self }
    const fn to(mut self, label: Label) -> Self { self.target = Some(label); self }
}

const fn p(opcode: Opcode, registers: &'static [Reg]) -> Pattern {
    Pattern { opcode, registers, immediate: None, label: None, target: None }
}

fn pattern(operation: Opcode) -> Vec<Pattern> {
    use Label::*;
    use Opcode::*;
    use Reg::*;
    use Slot::*;
    let mut rows = vec![
        p(PushFrameSave, &[]).slot(Frame),
        p(XStore64LeO64, &[Pointer, Stack]).slot(Origin),
        p(Xshl64U6, &[A, Length]).value(2),
        p(XStore64LeO64, &[A, Stack]).slot(ByteCount),
        p(XLoad64LeO64, &[B, Stack]).slot(Origin),
        p(Xmov, &[D, A]),
        p(Xadd64, &[C, B, D]),
        p(XStore64LeO64, &[C, Stack]).slot(End),
        p(BrIfXeq64I8, &[Length]).value(0).to(Return),
        p(Jump, &[]).to(Count),
        p(XLoad64LeO64, &[C, Stack]).slot(ByteCount).at(Count),
        p(Xsub64U8, &[A, C]).value(4),
        p(XStore64LeO64, &[A, Stack]).slot(MinusFour),
        p(Xshr64UU6, &[C, A]).value(2),
        p(Xadd64U8, &[C, C]).value(1),
        p(Xband64S8, &[C, C]).value(7),
        p(XStore64LeO64, &[C, Stack]).slot(Modulo),
        p(XLoad64LeO64, &[A, Stack]).slot(MinusFour),
        p(Xband64S8, &[B, A]).value(28),
        p(BrIfXeq64I8, &[B]).value(28).to(FromOrigin),
        p(XLoad64LeO64, &[A, Stack]).slot(Origin),
        p(XStore64LeO64, &[A, Stack]).slot(ScalarPointer),
        p(Xconst32, &[A]).value(0),
        p(XStore64LeO64, &[A, Stack]).slot(ScalarCount),
        p(Jump, &[]).to(Scalar),
        p(XLoad64LeO64, &[A, Stack]).slot(Origin).at(FromOrigin),
        p(XStore64LeO64, &[A, Stack]).slot(MainPointer),
        p(Jump, &[]).to(Main),
        p(XLoad64LeO64, &[A, Stack]).slot(ScalarPointer).at(Scalar),
        p(Xadd64U32, &[B, A]).value(4),
        p(XStore64LeO64, &[B, Stack]).slot(ScalarNext),
        p(XLoad64LeO64, &[A, Stack]).slot(ScalarPointer),
        p(Fload32LeO64, &[Fa, A]).value(0),
        p(operation, &[Fa, Fa]),
        p(XLoad64LeO64, &[A, Stack]).slot(ScalarPointer),
        p(Fstore32LeO64, &[Fa, A]).value(0),
        p(XLoad64LeO64, &[C, Stack]).slot(ScalarCount),
        p(Xadd64U8, &[A, C]).value(1),
        p(XStore64LeO64, &[A, Stack]).slot(CountNext),
        p(XLoad64LeO64, &[B, Stack]).slot(Modulo),
        p(Xeq64, &[C, A, B]),
        p(BrIf, &[C]).to(ScalarDone),
        p(XLoad64LeO64, &[C, Stack]).slot(ScalarNext),
        p(XStore64LeO64, &[C, Stack]).slot(ScalarPointer),
        p(XLoad64LeO64, &[C, Stack]).slot(CountNext),
        p(XStore64LeO64, &[C, Stack]).slot(ScalarCount),
        p(Jump, &[]).to(Scalar),
        p(XLoad64LeO64, &[C, Stack]).slot(ScalarNext).at(ScalarDone),
        p(XStore64LeO64, &[C, Stack]).slot(MainPointer),
        p(Jump, &[]).to(Main),
        p(XLoad64LeO64, &[C, Stack]).slot(MinusFour).at(Main),
        p(Xconst32, &[B]).value(28),
        p(Xult64, &[A, C, B]),
        p(BrIf, &[A]).to(Return),
        p(XLoad64LeO64, &[A, Stack]).slot(MainPointer),
        p(XStore64LeO64, &[A, Stack]).slot(BatchPointer),
        p(Jump, &[]).to(Batch),
    ];
    // Seven fixed-offset lanes precede the induction update and final lane.
    for lane in 0..7 {
        let mut load = if lane % 2 == 0 {
            p(XLoad64LeO64, &[A, Stack])
        } else {
            p(XLoad64LeO64, &[B, Stack])
        }.slot(BatchPointer);
        if lane == 0 { load = load.at(Batch); }
        rows.push(load);
        let (load, unary, reload, store) = if lane % 2 == 0 {
            (p(Fload32LeO64, &[Fb, A]), p(operation, &[Fb, Fb]),
             p(XLoad64LeO64, &[A, Stack]), p(Fstore32LeO64, &[Fb, A]))
        } else {
            (p(Fload32LeO64, &[Fc, B]), p(operation, &[Fc, Fc]),
             p(XLoad64LeO64, &[B, Stack]), p(Fstore32LeO64, &[Fc, B]))
        };
        rows.extend([load.value(lane * 4), unary,
            reload.slot(BatchPointer), store.value(lane * 4)]);
    }
    rows.extend([
        p(XLoad64LeO64, &[B, Stack]).slot(BatchPointer),
        p(Xadd64U32, &[A, B]).value(32),
        p(XStore64LeO64, &[A, Stack]).slot(BatchNext),
        p(XLoad64LeO64, &[B, Stack]).slot(BatchPointer),
        p(Fload32LeO64, &[Fa, B]).value(28),
        p(operation, &[Fa, Fa]),
        p(XLoad64LeO64, &[B, Stack]).slot(BatchPointer),
        p(Fstore32LeO64, &[Fa, B]).value(28),
        p(XLoad64LeO64, &[C, Stack]).slot(End),
        p(Xeq64, &[B, A, C]),
        p(BrIf, &[B]).to(Return),
        p(XLoad64LeO64, &[B, Stack]).slot(BatchNext),
        p(XStore64LeO64, &[B, Stack]).slot(BatchPointer),
        p(Jump, &[]).to(Batch),
        p(PopFrameRestore, &[]).slot(Frame).at(Return),
        p(Ret, &[]),
    ]);
    rows
}

fn select(image: &RuntimeImage, record: u32, operation: UnaryOperation,
    rows: &[Pattern]) -> Option<ArrayCallable>
{
    let program = image.program();
    let function = program.function_by_record(record)?;
    if function.params.len() != 2 || !function.returns.is_empty()
        || function.params.iter().any(|parameter| parameter.ty != ScalarType::I64)
        || function.count as usize != rows.len() { return None; }
    let mut registers = [None; 10];
    registers[Reg::Stack as usize] = Some(STACK_POINTER.number());
    let mut slots = [None; 13];
    let mut saved = None;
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
                | OperandLayout::RegisterImmediate8Target => i64::from(step.aux),
                _ => step.immediate,
            };
            match expected {
                Immediate::Value(expected) if value != expected => return None,
                Immediate::Slot(capture) => {
                    let slot = &mut slots[capture as usize];
                    if slot.is_some_and(|previous| previous != value) { return None; }
                    *slot = Some(value);
                }
                _ => {},
            }
        }
        let target = row.target.and_then(|label|
            rows.iter().position(|row| row.label == Some(label)))
            .map(|index| function.first + index as u32);
        if step.target_index != target { return None; }
        match step.opcode {
            Opcode::PushFrameSave => saved = Some(step.aux),
            Opcode::PopFrameRestore if saved != Some(step.aux) => return None,
            _ => {},
        }
    }
    // Each named integer capture and each live frame word has its own cell.
    for range in [0..7, 7..10] {
        for index in range.clone() {
            if registers[index].is_none()
                || registers[index + 1..range.end].contains(&registers[index]) {
                return None;
            }
        }
    }
    let frame = slots[Slot::Frame as usize]?;
    for index in 1..slots.len() {
        let offset = slots[index]?;
        if offset < 0 || offset % 8 != 0 || offset + 8 > frame
            || slots[index + 1..].contains(&Some(offset)) { return None; }
    }
    let pointer = u32::from(registers[Reg::Pointer as usize]?);
    let length = u32::from(registers[Reg::Length as usize]?);
    if pointer >= 2 || length >= 2 { return None; }
    Some(ArrayCallable { record, operation,
        arguments: VectorArguments { input: pointer, output: pointer, length } })
}

/// Select the scalar remainder and eight-lane contiguous map loop together.
pub fn find_array_functions(image: &RuntimeImage) -> Vec<ArrayCallable> {
    let rows = pattern(Opcode::Fexp32);
    image.program().records().filter_map(|record|
        select(image, record, UnaryOperation::Exp, &rows)).collect()
}
