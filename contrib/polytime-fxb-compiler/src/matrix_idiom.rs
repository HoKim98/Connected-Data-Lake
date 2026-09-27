//! Select nested BF16 matrix-vector loops for tensor instruction emission.

use polyasm_format::{executable::{Opcode, ScalarType}, ir::{Program as _, Site}, operands::OpCode};
use polytime::RuntimeImage;

use crate::native_matrix::MatrixArguments;

#[derive(Clone, Copy, Debug)]
pub struct MatrixVectorMatch {
    pub record: u32,
    pub arguments: MatrixArguments,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Capture {
    Input, Weights, Bias, Output, Rows, Columns,
    RowCounter, RowIndex, ColumnIndex, Temporary, InputTemporary,
    Accumulator, Product, InputFloat, BiasFloat,
}

impl Capture {
    const COUNT: usize = 15;

    fn float(self) -> bool {
        matches!(self, Self::Accumulator | Self::Product | Self::InputFloat | Self::BiasFloat)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Label { RowLoop, RowStart, ColumnLoop, BiasLoad, OutputStore, DotLoop }

struct Pattern {
    opcode: Opcode,
    registers: &'static [Capture],
    immediate: Option<i64>,
    label: Option<Label>,
    target: Option<Label>,
}

impl Pattern {
    const fn immediate(mut self, value: i64) -> Self { self.immediate = Some(value); self }
    const fn label(mut self, value: Label) -> Self { self.label = Some(value); self }
    const fn target(mut self, value: Label) -> Self { self.target = Some(value); self }
}

const fn p(opcode: Opcode, registers: &'static [Capture]) -> Pattern {
    Pattern { opcode, registers, immediate: None, label: None, target: None }
}

/// Capture variables describe dataflow and retain their register identities
/// across the loop backedges, optional bias diamond, and BF16 rounding sequence.
const MATRIX_VECTOR: &[Pattern] = {
    use Capture::*;
    use Label::*;
    use Opcode::*;
    &[
        p(Xzero, &[RowCounter]),
        p(BrIfXult64, &[RowCounter, Rows]).label(RowLoop).target(RowStart),
        p(Ret, &[]),
        p(FConst32, &[Accumulator]).immediate(0).label(RowStart),
        p(Xzero, &[ColumnIndex]),
        p(Xmov, &[RowIndex, RowCounter]),
        p(BrIfXult64, &[ColumnIndex, Columns]).label(ColumnLoop).target(DotLoop),
        p(BrIfXneq64I8, &[Bias]).immediate(0).target(BiasLoad),
        p(FConst32, &[BiasFloat]).immediate(0),
        p(Jump, &[]).target(OutputStore),
        p(Xadd64, &[ColumnIndex, RowIndex, RowIndex]).label(BiasLoad),
        p(Xadd64, &[ColumnIndex, Bias, ColumnIndex]),
        p(XLoad16LeU32O64, &[ColumnIndex, ColumnIndex]).immediate(0),
        p(Zext16, &[ColumnIndex, ColumnIndex]),
        p(Xshl32U6, &[ColumnIndex, ColumnIndex]).immediate(16),
        p(BitcastFloatFromInt32, &[BiasFloat, ColumnIndex]),
        p(Fadd32, &[Product, Accumulator, BiasFloat]).label(OutputStore),
        p(BitcastIntFromFloat32, &[ColumnIndex, Product]),
        p(Xshr32UU6, &[Temporary, ColumnIndex]).immediate(16),
        p(Xband32S8, &[Temporary, Temporary]).immediate(1),
        p(Xadd32U32, &[Temporary, Temporary]).immediate(0x7fff),
        p(Xadd32, &[ColumnIndex, ColumnIndex, Temporary]),
        p(Xshr32UU6, &[ColumnIndex, ColumnIndex]).immediate(16),
        p(Xadd64, &[RowIndex, RowIndex, RowIndex]),
        p(Xadd64, &[RowIndex, Output, RowIndex]),
        p(XStore16LeO64, &[ColumnIndex, RowIndex]).immediate(0),
        p(Xadd64U8, &[RowCounter, RowCounter]).immediate(1),
        p(Jump, &[]).target(RowLoop),
        p(Xmadd64, &[Temporary, RowIndex, Columns, ColumnIndex]).label(DotLoop),
        p(Xshl64U6, &[Temporary, Temporary]).immediate(1),
        p(Xadd64, &[Temporary, Weights, Temporary]),
        p(XLoad16LeU32O64, &[Temporary, Temporary]).immediate(0),
        p(Xadd64, &[InputTemporary, ColumnIndex, ColumnIndex]),
        p(Xadd64, &[InputTemporary, Input, InputTemporary]),
        p(XLoad16LeU32O64, &[InputTemporary, InputTemporary]).immediate(0),
        p(Zext16, &[Temporary, Temporary]),
        p(Xshl32U6, &[Temporary, Temporary]).immediate(16),
        p(BitcastFloatFromInt32, &[Product, Temporary]),
        p(Zext16, &[Temporary, InputTemporary]),
        p(Xshl32U6, &[Temporary, Temporary]).immediate(16),
        p(BitcastFloatFromInt32, &[InputFloat, Temporary]),
        p(Fmul32, &[Product, Product, InputFloat]),
        p(Fadd32, &[Accumulator, Accumulator, Product]),
        p(Xadd64U8, &[ColumnIndex, ColumnIndex]).immediate(1),
        p(Jump, &[]).target(ColumnLoop),
    ]
};

fn immediate(op: OpCode<'_>) -> Option<i64> {
    match op {
        OpCode::FConst32(row) => Some(i64::from(row.value)),
        OpCode::BrIfXneq64I8(row) => Some(i64::from(row.rhs)),
        OpCode::XLoad16LeU32O64(row) => Some(i64::from(row.displacement)),
        OpCode::XStore16LeO64(row) => Some(i64::from(row.displacement)),
        OpCode::Xshl32U6(row) => Some(i64::from(row.by)),
        OpCode::Xshl64U6(row) => Some(i64::from(row.by)),
        OpCode::Xshr32UU6(row) => Some(i64::from(row.by)),
        OpCode::Xband32S8(row) => Some(i64::from(row.immediate)),
        OpCode::Xadd32U32(row) => Some(i64::from(row.immediate)),
        OpCode::Xadd64U8(row) => Some(i64::from(row.immediate)),
        _ => None,
    }
}

fn select(image: &RuntimeImage, record: u32) -> Option<MatrixVectorMatch> {
    let program = image.program();
    let function = program.function_by_record(record)?;
    if function.count as usize != MATRIX_VECTOR.len() || function.params.len() != 6
        || !function.returns.is_empty()
        || function.params.iter().any(|argument| argument.ty != ScalarType::I64)
    { return None; }
    let mut captured = [None; Capture::COUNT];
    for (index, pattern) in MATRIX_VECTOR.iter().enumerate() {
        let step = program.at(function.first + index as u32)?;
        let operands = polyasm_format::ir::Program::at(program, Site { record, index: index as u32 })?;
        if step.opcode != pattern.opcode || immediate(operands) != pattern.immediate { return None; }
        let registers = step.regs.iter().flatten().collect::<Vec<_>>();
        if registers.len() != pattern.registers.len() { return None; }
        for (actual, &capture) in registers.iter().zip(pattern.registers) {
            let register = actual.number();
            let slot = &mut captured[capture as usize];
            match *slot {
                Some(previous) if previous != register => return None,
                Some(_) => {},
                None => *slot = Some(register),
            }
        }
        let target = pattern.target.and_then(|label| MATRIX_VECTOR.iter()
            .position(|instruction| instruction.label == Some(label)))
            .map(|index| function.first + index as u32);
        if step.target_index != target { return None; }
    }
    let captures = [Capture::Input, Capture::Weights, Capture::Bias, Capture::Output,
        Capture::Rows, Capture::Columns, Capture::RowCounter, Capture::RowIndex,
        Capture::ColumnIndex, Capture::Temporary, Capture::InputTemporary,
        Capture::Accumulator, Capture::Product, Capture::InputFloat, Capture::BiasFloat];
    for (index, &capture) in captures.iter().enumerate() {
        for &other in &captures[index + 1..] {
            if capture.float() == other.float() && captured[capture as usize] == captured[other as usize] {
                return None;
            }
        }
    }
    let argument = |capture: Capture| captured[capture as usize]
        .filter(|&slot| usize::from(slot) < function.params.len()).map(u32::from);
    Some(MatrixVectorMatch { record, arguments: MatrixArguments {
        input: argument(Capture::Input)?, weights: argument(Capture::Weights)?,
        bias: argument(Capture::Bias)?, output: argument(Capture::Output)?,
        rows: argument(Capture::Rows)?, columns: argument(Capture::Columns)?,
    } })
}

/// Return callable tensor-instruction selections from the executable operands.
pub fn find_matrix_vectors(image: &RuntimeImage) -> Vec<MatrixVectorMatch> {
    image.program().records().filter_map(|record| select(image, record)).collect()
}
