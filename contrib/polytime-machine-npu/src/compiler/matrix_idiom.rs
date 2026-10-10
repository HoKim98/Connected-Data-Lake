//! Select nested BF16 matrix-vector loops for tensor instruction emission.

use polyasm_format::{
    access::{AddressFamily, Direction, Span},
    bank::{Bank, banks},
    register::Register,
    written::{Written, written},
};
use polyasm_format::{
    executable::{Opcode, OperandLayout, ScalarType},
    ir::Site,
    operands::OpCode,
};
use polytime_core::ir::Image;
use polytime_core::portable::decode::Instruction;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::compiler::native_matrix::{MatrixArguments, MatrixOutput};
use crate::consts::compiler::matrix_idiom::{
    EVEN_BIT, FLOAT_BITS, HIGH_HALF, MATRIX_VECTOR, ROUND_OFFSET, ROUNDED,
};

/// Follow integer parameter subdivisions used by portable tensor loops.
/// A dimension divided by a constant power of two supplies a smaller
/// contraction geometry alongside its public tensor dimension.
pub(crate) fn subdivided_widths(
    image: &Image,
    widths: &[u64],
    reachable: &[u32],
) -> Vec<u64> {
    let program = image.program();
    let mut shifts = BTreeSet::new();
    for record in program.records() {
        if !reachable.contains(&record) {
            continue;
        }
        let Some(function) = program.function_by_record(record) else {
            continue;
        };
        let mut origins = [None; Register::WIDTH];
        for (slot, parameter) in function.params.iter().enumerate() {
            if parameter.ty == ScalarType::I64 {
                origins[slot] = Some(0_u32);
            }
        }
        for index in 0..function.count {
            let Some(step) = program.at(function.first + index) else {
                continue;
            };
            let Written::One(_) = written(step.opcode) else {
                continue;
            };
            if banks(step.opcode).slots()[0] != Some(Bank::Integer) {
                continue;
            }
            let Some(destination) = step.regs[0] else {
                continue;
            };
            let source = step
                .regs
                .get(1)
                .copied()
                .flatten()
                .and_then(|source| origins[usize::from(source.number())]);
            let origin = match step.opcode {
                Opcode::Xmov => source,
                Opcode::Xshr64UU6 => source
                    .and_then(|shift| shift.checked_add(step.aux))
                    .filter(|&shift| shift < 64)
                    .inspect(|&shift| {
                        if shift > 0 {
                            shifts.insert(shift);
                        }
                    }),
                _ => None,
            };
            origins[usize::from(destination.number())] = origin;
        }
    }
    widths
        .iter()
        .copied()
        .chain(
            widths.iter().flat_map(|&width| {
                shifts.iter().map(move |&shift| width >> shift)
            }),
        )
        .filter(|&width| width > 0)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

#[derive(Copy, Clone, Debug)]
pub(crate) struct MatrixVectorMatch {
    pub(crate) record: u32,
    pub(crate) arguments: MatrixArguments,
    pub(crate) output: MatrixOutput,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub(crate) enum Capture {
    Input,
    Weights,
    Bias,
    Output,
    Rows,
    Columns,
    RowCounter,
    RowIndex,
    ColumnIndex,
    Temporary,
    InputTemporary,
    Accumulator,
    Product,
    InputFloat,
    BiasFloat,
}

impl Capture {
    const COUNT: usize = 15;

    fn float(self) -> bool {
        matches!(
            self,
            Self::Accumulator
                | Self::Product
                | Self::InputFloat
                | Self::BiasFloat
        )
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub(crate) enum Label {
    RowLoop,
    RowStart,
    ColumnLoop,
    BiasLoad,
    OutputStore,
    DotLoop,
}

pub(crate) struct Pattern {
    opcode: Opcode,
    registers: &'static [Capture],
    immediate: Option<i64>,
    label: Option<Label>,
    target: Option<Label>,
}

impl Pattern {
    pub(crate) const fn immediate(mut self, value: i64) -> Self {
        self.immediate = Some(value);
        self
    }

    pub(crate) const fn label(mut self, value: Label) -> Self {
        self.label = Some(value);
        self
    }

    pub(crate) const fn target(mut self, value: Label) -> Self {
        self.target = Some(value);
        self
    }
}

pub(crate) const fn p(
    opcode: Opcode,
    registers: &'static [Capture],
) -> Pattern {
    Pattern {
        opcode,
        registers,
        immediate: None,
        label: None,
        target: None,
    }
}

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

fn select(image: &Image, record: u32) -> Option<MatrixVectorMatch> {
    let program = image.program();
    let function = program.function_by_record(record)?;
    if function.count as usize != MATRIX_VECTOR.len()
        || function.params.len() != 6
        || !function.returns.is_empty()
        || function
            .params
            .iter()
            .any(|argument| argument.ty != ScalarType::I64)
    {
        return None;
    }
    let mut captured = [None; Capture::COUNT];
    for (index, pattern) in MATRIX_VECTOR.iter().enumerate() {
        let step = program.at(function.first + index as u32)?;
        let operands = polyasm_format::ir::Program::at(
            program,
            Site {
                record,
                index: index as u32,
            },
        )?;
        if step.opcode != pattern.opcode
            || immediate(operands) != pattern.immediate
        {
            return None;
        }
        let registers = step.regs.iter().flatten().collect::<Vec<_>>();
        if registers.len() != pattern.registers.len() {
            return None;
        }
        for (actual, &capture) in registers.iter().zip(pattern.registers) {
            let register = actual.number();
            let slot = &mut captured[capture as usize];
            match *slot {
                Some(previous) if previous != register => return None,
                Some(_) => {}
                None => *slot = Some(register),
            }
        }
        let target = pattern
            .target
            .and_then(|label| {
                MATRIX_VECTOR
                    .iter()
                    .position(|instruction| instruction.label == Some(label))
            })
            .map(|index| function.first + index as u32);
        if step.target_index != target {
            return None;
        }
    }
    let captures = [
        Capture::Input,
        Capture::Weights,
        Capture::Bias,
        Capture::Output,
        Capture::Rows,
        Capture::Columns,
        Capture::RowCounter,
        Capture::RowIndex,
        Capture::ColumnIndex,
        Capture::Temporary,
        Capture::InputTemporary,
        Capture::Accumulator,
        Capture::Product,
        Capture::InputFloat,
        Capture::BiasFloat,
    ];
    for (index, &capture) in captures.iter().enumerate() {
        for &other in &captures[index + 1..] {
            if capture.float() == other.float()
                && captured[capture as usize] == captured[other as usize]
            {
                return None;
            }
        }
    }
    let argument = |capture: Capture| {
        captured[capture as usize]
            .filter(|&slot| usize::from(slot) < function.params.len())
            .map(u32::from)
    };
    Some(MatrixVectorMatch {
        record,
        output: MatrixOutput::Bf16,
        arguments: MatrixArguments {
            input: argument(Capture::Input)?,
            weights: argument(Capture::Weights)?,
            bias: argument(Capture::Bias)?,
            output: argument(Capture::Output)?,
            rows: argument(Capture::Rows)?,
            columns: argument(Capture::Columns)?,
        },
    })
}

/// Return callable tensor-instruction selections from the executable operands.
pub(crate) fn find_matrix_vectors(image: &Image) -> Vec<MatrixVectorMatch> {
    image
        .program()
        .records()
        .filter_map(|record| {
            select(image, record).or_else(|| select_flow(image, record))
        })
        .collect()
}

/// Tensor operands and BF16 conversion stages carried through register moves,
/// private frame slots, loop backedges and unswitched control-flow joins.
#[derive(Copy, Clone, Default, PartialEq, Eq)]
struct FlowValue {
    present: bool,
    constant: Option<i64>,
    frame: Option<i64>,
    arguments: u8,
    stride: u8,
    loaded: u8,
    expanded: u8,
    floats: u8,
    products: u64,
    rounding: u8,
}

impl FlowValue {
    fn constant(value: i64) -> Self {
        Self {
            present: true,
            constant: Some(value),
            ..Self::default()
        }
    }

    fn join(self, other: Self) -> Self {
        if !self.present {
            return other;
        }
        if !other.present {
            return self;
        }
        Self {
            present: true,
            constant: self
                .constant
                .filter(|value| Some(*value) == other.constant),
            frame: self.frame.filter(|value| Some(*value) == other.frame),
            arguments: self.arguments | other.arguments,
            stride: self.stride | other.stride,
            loaded: self.loaded | other.loaded,
            expanded: self.expanded | other.expanded,
            floats: self.floats | other.floats,
            products: self.products | other.products,
            rounding: self.rounding | other.rounding,
        }
    }

    fn offset(mut self, displacement: i64) -> Self {
        self.constant =
            self.constant.map(|value| value.wrapping_add(displacement));
        self.frame = self.frame.map(|value| value.wrapping_add(displacement));
        self
    }

    fn add(self, other: Self) -> Self {
        let mut result = self.join(other);
        result.constant = self
            .constant
            .zip(other.constant)
            .map(|(a, b)| a.wrapping_add(b));
        result.frame = self
            .frame
            .zip(other.constant)
            .or_else(|| other.frame.zip(self.constant))
            .map(|(a, b)| a.wrapping_add(b));
        result
    }
}

#[derive(Clone, PartialEq, Eq)]
struct FlowState {
    integer: [FlowValue; Register::WIDTH],
    float: [FlowValue; Register::WIDTH],
    frame: BTreeMap<i64, FlowValue>,
    spills: BTreeMap<i64, FlowValue>,
}

impl FlowState {
    fn entry(arguments: usize) -> Self {
        let mut state = Self {
            integer: [FlowValue::default(); Register::WIDTH],
            float: [FlowValue::default(); Register::WIDTH],
            frame: BTreeMap::new(),
            spills: BTreeMap::new(),
        };
        for (index, value) in
            state.integer.iter_mut().take(arguments).enumerate()
        {
            *value = FlowValue {
                present: true,
                arguments: 1 << index,
                ..FlowValue::default()
            };
        }
        let stack =
            polytime_core::portable::abi::STACK_POINTER.number() as usize;
        state.integer[stack] = FlowValue {
            present: true,
            frame: Some(0),
            ..FlowValue::default()
        };
        state
    }

    fn operand(&self, step: &Instruction, index: usize) -> FlowValue {
        let Some(register) = step.regs[index] else {
            return FlowValue::default();
        };
        let register = register.number() as usize;
        match banks(step.opcode).slots()[index] {
            Some(Bank::Float) => self.float[register],
            _ => self.integer[register],
        }
    }

    fn write(&mut self, step: &Instruction, value: FlowValue) {
        let Some(register) = step.regs[0] else {
            return;
        };
        match banks(step.opcode).slots()[0] {
            Some(Bank::Float) => self.float[register.number() as usize] = value,
            _ => self.integer[register.number() as usize] = value,
        }
    }

    fn merge(&mut self, incoming: &Self) -> bool {
        let mut changed = false;
        for (held, incoming) in self
            .integer
            .iter_mut()
            .zip(incoming.integer)
            .chain(self.float.iter_mut().zip(incoming.float))
        {
            let merged = held.join(incoming);
            changed |= *held != merged;
            *held = merged;
        }
        for (target, source) in [
            (&mut self.frame, &incoming.frame),
            (&mut self.spills, &incoming.spills),
        ] {
            for (&slot, &value) in source {
                let held = target.entry(slot).or_default();
                let merged = held.join(value);
                changed |= *held != merged;
                *held = merged;
            }
        }
        changed
    }
}

#[derive(Default)]
struct TensorFlow {
    bounds: u8,
    reads: u8,
    writes: u8,
    strides: [u8; 6],
    outputs: [FlowValue; 6],
    float_outputs: u8,
}

fn single_argument(mask: u8) -> Option<u32> {
    (mask.count_ones() == 1).then(|| mask.trailing_zeros())
}

fn flow_step(
    state: &mut FlowState,
    step: &Instruction,
    tensors: &mut TensorFlow,
) -> Option<()> {
    use Opcode::*;
    let number = match step.opcode.operand_layout() {
        OperandLayout::PackedU6
        | OperandLayout::TwoRegistersU32
        | OperandLayout::AccumulateU32
        | OperandLayout::RegisterU32 => i64::from(step.aux),
        _ => step.immediate,
    };
    let a = state.operand(step, 1);
    let b = state.operand(step, 2);
    let c = state.operand(step, 3);
    if let Some(access) = step.opcode.access() {
        let address = match access.family {
            AddressFamily::Offset => a,
            AddressFamily::Indexed => {
                let mut index = b;
                index.constant =
                    b.constant.map(|value| value.wrapping_shl(step.aux));
                index.frame = None;
                a.add(index)
            }
            _ => return None,
        }
        .offset(step.immediate);
        if let Some(slot) = address.frame {
            match access.direction {
                Direction::Read => state.write(
                    step,
                    state.frame.get(&slot).copied().unwrap_or_default(),
                ),
                Direction::Write => {
                    state.frame.insert(slot, state.operand(step, 0));
                }
                Direction::ReadModifyWrite => return None,
            }
        } else {
            let float_output = access.width == Span::Four
                && access.direction == Direction::Write
                && banks(step.opcode).slots()[0] == Some(Bank::Float);
            if access.width != Span::Two && !float_output {
                return None;
            }
            let base = address.arguments & !address.stride;
            match access.direction {
                Direction::Read => {
                    tensors.reads |= base;
                    for (argument, stride) in
                        tensors.strides.iter_mut().enumerate()
                    {
                        if base & (1 << argument) != 0 {
                            *stride |= address.stride;
                        }
                    }
                    state.write(
                        step,
                        FlowValue {
                            present: true,
                            loaded: base,
                            ..FlowValue::default()
                        },
                    );
                }
                Direction::Write => {
                    tensors.writes |= base;
                    if float_output {
                        tensors.float_outputs |= base;
                    }
                    for (argument, output) in
                        tensors.outputs.iter_mut().enumerate()
                    {
                        if base & (1 << argument) != 0 {
                            *output = output.join(state.operand(step, 0));
                        }
                    }
                }
                Direction::ReadModifyWrite => return None,
            }
        }
        return Some(());
    }
    let mut value = match step.opcode {
        Nop | PushFrame | PopFrame | Ret => return Some(()),
        PushFrameSave | PopFrameRestore | StackAlloc32 | StackFree32 => {
            // Every frame access is relative to the single entry frame. The
            // matching reserve/release rows surround the selected body.
            return Some(());
        }
        XSpill64 => {
            state
                .spills
                .insert(i64::from(step.aux), state.operand(step, 0));
            return Some(());
        }
        XRestore64 => state
            .spills
            .get(&i64::from(step.aux))
            .copied()
            .unwrap_or_default(),
        Xzero => FlowValue::constant(0),
        Xone => FlowValue::constant(1),
        Xconst8 | Xconst16 | Xconst32 | Xconst64 | FConst32 | FConst64 => {
            FlowValue::constant(number)
        }
        Xmov
        | Fmov
        | Zext16
        | Zext32
        | BitcastFloatFromInt64
        | BitcastIntFromFloat64 => a,
        BitcastFloatFromInt32 => FlowValue {
            floats: a.expanded,
            ..a
        },
        BitcastIntFromFloat32 => FlowValue {
            rounding: FLOAT_BITS,
            ..a
        },
        Fmul32 => {
            let mut product = a.join(b);
            for left in 0..6 {
                for right in left + 1..6 {
                    if (a.floats & (1 << left) != 0
                        && b.floats & (1 << right) != 0)
                        || (b.floats & (1 << left) != 0
                            && a.floats & (1 << right) != 0)
                    {
                        product.products |= 1 << (left * 6 + right);
                    }
                }
            }
            product
        }
        Fadd32 => a.join(b),
        FSelect32 | XSelect32 | XSelect64 => b.join(c),
        Xadd32 | Xadd64 => a.add(b),
        Xadd32U8 | Xadd32U32 | Xadd64U8 | Xadd64U32 => {
            let mut sum = a.offset(number);
            if number == 0x7fff {
                sum.rounding |= ROUND_OFFSET;
            }
            sum
        }
        Xacc32U32 | Xacc64U32 => {
            let mut sum = state.operand(step, 0).offset(number);
            if number == 0x7fff {
                sum.rounding |= ROUND_OFFSET;
            }
            sum
        }
        XaddBrIfXneq32I32 | XaddBrIfXneq64I32 => {
            let value = state.operand(step, 0);
            tensors.bounds |= value.arguments;
            value.offset(i64::from(step.step))
        }
        Xsub32 | Xsub64 => {
            let mut value = a.join(b);
            value.constant =
                a.constant.zip(b.constant).map(|(a, b)| a.wrapping_sub(b));
            value.frame =
                a.frame.zip(b.constant).map(|(a, b)| a.wrapping_sub(b));
            value
        }
        Xsub32U8 | Xsub32U32 | Xsub64U8 | Xsub64U32 => a.offset(-number),
        XMul32 | XMul64 | Xmadd32 | Xmadd64 => {
            let mut product = a.join(b);
            product.stride |= a.arguments | b.arguments;
            product.frame = None;
            product.constant =
                a.constant.zip(b.constant).map(|(a, b)| a.wrapping_mul(b));
            if matches!(step.opcode, Xmadd32 | Xmadd64) {
                product.add(c)
            } else {
                product
            }
        }
        Xshl32U6 | Xshl64U6 => {
            let mut shifted = a;
            shifted.constant =
                a.constant.map(|value| value.wrapping_shl(number as u32));
            if number == 16 {
                shifted.expanded |= a.loaded;
            }
            shifted
        }
        Xshr32UU6 | Xshr64UU6 => {
            let mut shifted = a;
            shifted.constant =
                a.constant.map(|value| ((value as u64) >> number) as i64);
            if number == 16 {
                if a.rounding & FLOAT_BITS != 0 {
                    shifted.rounding |= HIGH_HALF;
                }
                if a.rounding & (FLOAT_BITS | EVEN_BIT | ROUND_OFFSET)
                    == FLOAT_BITS | EVEN_BIT | ROUND_OFFSET
                {
                    shifted.rounding |= ROUNDED;
                }
            }
            shifted
        }
        Xband32S8 | Xband32S32 | Xband64S8 | Xband64S32 => {
            let mut masked = a;
            masked.constant = a.constant.map(|value| value & number);
            if number == 1 && a.rounding & HIGH_HALF != 0 {
                masked.rounding |= EVEN_BIT;
            }
            masked
        }
        Xand32U32 | Xand64U32 => {
            let mut masked = state.operand(step, 0);
            masked.constant = masked.constant.map(|value| value & number);
            if number == 1 && masked.rounding & HIGH_HALF != 0 {
                masked.rounding |= EVEN_BIT;
            }
            masked
        }
        Xlowbits32U6 | Xlowbits64U6 => a,
        MemorySet => {
            let address = state.operand(step, 0);
            if state.operand(step, 1).constant != Some(0) {
                return None;
            }
            tensors.writes |= address.arguments;
            return Some(());
        }
        _ => match written(step.opcode) {
            Written::Nothing => {
                for index in 0..step.regs.len() {
                    tensors.bounds |= state.operand(step, index).arguments;
                }
                return Some(());
            }
            Written::One(_)
                if banks(step.opcode)
                    .slots()
                    .iter()
                    .flatten()
                    .all(|bank| *bank == Bank::Integer) =>
            {
                let mut value = a.join(b).join(c);
                value.constant = None;
                value.frame = None;
                value
            }
            _ => return None,
        },
    };
    if matches!(step.opcode, Xadd32)
        && (a.constant == Some(0x7fff) || b.constant == Some(0x7fff))
    {
        value.rounding |= ROUND_OFFSET;
    }
    state.write(step, value);
    Some(())
}

/// Lower register-allocated scalar loop forms through their tensor operands.
/// LLVM loop unrolling and unswitching retain the same operand relationships.
fn select_flow(image: &Image, record: u32) -> Option<MatrixVectorMatch> {
    let program = image.program();
    let function = program.function_by_record(record)?;
    if function.params.len() != 6
        || !function.returns.is_empty()
        || function
            .params
            .iter()
            .any(|argument| argument.ty != ScalarType::I64)
        || function.count == 0
    {
        return None;
    }
    let mut incoming = vec![None; function.count as usize];
    incoming[0] = Some(FlowState::entry(function.params.len()));
    let mut pending = VecDeque::from([0_usize]);
    let mut queued = vec![false; function.count as usize];
    queued[0] = true;
    let mut tensors = TensorFlow::default();
    while let Some(index) = pending.pop_front() {
        queued[index] = false;
        let step = program.at(function.first + index as u32)?;
        let mut state = incoming[index].clone()?;
        flow_step(&mut state, step, &mut tensors)?;
        let mut successors = [None, None];
        if step.opcode != Opcode::Ret {
            successors[0] = step.target_index;
            if step.opcode != Opcode::Jump {
                successors[1] = step.next_index;
            }
        }
        for successor in successors.into_iter().flatten() {
            let local = successor.checked_sub(function.first)? as usize;
            let slot = incoming.get_mut(local)?;
            let changed = match slot {
                Some(held) => held.merge(&state),
                None => {
                    *slot = Some(state.clone());
                    true
                }
            };
            if changed && !queued[local] {
                queued[local] = true;
                pending.push_back(local);
            }
        }
    }
    let output = single_argument(tensors.writes)?;
    let value = tensors.outputs[output as usize];
    let format = if tensors.float_outputs == (1 << output) {
        MatrixOutput::F32
    } else if value.rounding & ROUNDED != 0 {
        MatrixOutput::Bf16
    } else {
        return None;
    };
    for weights in 0..6_u32 {
        let Some(columns) = single_argument(tensors.strides[weights as usize])
        else {
            continue;
        };
        for input in 0..6_u32 {
            if input == weights {
                continue;
            }
            let pair = input.min(weights) * 6 + input.max(weights);
            if value.products & (1 << pair) == 0 {
                continue;
            }
            let bias =
                single_argument(tensors.reads & !(1 << input | 1 << weights))?;
            let occupied = (1 << input)
                | (1 << weights)
                | (1 << bias)
                | (1 << output)
                | (1 << columns);
            let rows = single_argument(tensors.bounds & !occupied)?;
            if (occupied | (1 << rows)).count_ones()
                != function.params.len() as u32
            {
                continue;
            }
            return Some(MatrixVectorMatch {
                record,
                output: format,
                arguments: MatrixArguments {
                    input,
                    weights,
                    bias,
                    output,
                    rows,
                    columns,
                },
            });
        }
    }
    None
}
