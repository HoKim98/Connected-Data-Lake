//! Select row-major BF16 matrix contractions from loop dataflow.
//!
//! A leaf qualifies by what its instructions compute, independent of register
//! assignment, instruction order, loop unrolling and unswitching. Loop
//! counters carry the instruction that seeded them with zero. Address
//! arithmetic separates counters added into an address from counters
//! multiplied into it, and loop comparisons bind each counter to the integer
//! parameter that bounds it. The output address multiplies the row counter
//! and adds the channel counter; the input address multiplies the row counter;
//! the weight address multiplies the channel counter.

use std::collections::{BTreeMap, VecDeque};

use polyasm_format::{
    access::{AddressFamily, Direction, Span},
    bank::{Bank, banks},
    executable::{Opcode, OperandLayout, ScalarType},
    register::Register,
    written::{Written, written},
};
use polytime::RuntimeImage;
use polytime_core::portable::decode::Instruction;

use crate::compiler::{
    native_codegen::MatmulCallable, native_matrix::MatrixOutput,
};

use super::MatmulArguments;
use crate::consts::compiler::native_matmul::select::{
    EVEN_BIT, FLOAT_BITS, HIGH_HALF, PARAMETERS, ROUND_OFFSET, ROUNDED,
};

#[derive(Copy, Clone, Default, PartialEq, Eq)]
struct Value {
    present: bool,
    constant: Option<i64>,
    frame: Option<i64>,
    arguments: u8,
    stride: u8,
    counters: u64,
    scaled: u64,
    loaded: u8,
    expanded: u8,
    floats: u8,
    products: u64,
    rounding: u8,
}

impl Value {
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
            counters: self.counters | other.counters,
            scaled: self.scaled | other.scaled,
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
        let mut sum = self.join(other);
        sum.constant = self
            .constant
            .zip(other.constant)
            .map(|(a, b)| a.wrapping_add(b));
        sum.frame = self
            .frame
            .zip(other.constant)
            .or_else(|| other.frame.zip(self.constant))
            .map(|(a, b)| a.wrapping_add(b));
        sum
    }

    fn multiply(self, other: Self) -> Self {
        let mut product = self.join(other);
        product.stride |= self.arguments | other.arguments;
        product.scaled =
            self.counters | self.scaled | other.counters | other.scaled;
        product.counters = 0;
        product.frame = None;
        product.constant = self
            .constant
            .zip(other.constant)
            .map(|(a, b)| a.wrapping_mul(b));
        product
    }
}

#[derive(Clone, PartialEq, Eq)]
struct State {
    integer: [Value; Register::WIDTH],
    float: [Value; Register::WIDTH],
    frame: BTreeMap<i64, Value>,
    spills: BTreeMap<i64, Value>,
}

impl State {
    fn entry(parameters: usize) -> Self {
        let mut state = Self {
            integer: [Value::default(); Register::WIDTH],
            float: [Value::default(); Register::WIDTH],
            frame: BTreeMap::new(),
            spills: BTreeMap::new(),
        };
        for (index, value) in
            state.integer.iter_mut().take(parameters).enumerate()
        {
            *value = Value {
                present: true,
                arguments: 1 << index,
                ..Value::default()
            };
        }
        let stack =
            polytime_core::portable::abi::STACK_POINTER.number() as usize;
        state.integer[stack] = Value {
            present: true,
            frame: Some(0),
            ..Value::default()
        };
        state
    }

    fn operand(&self, step: &Instruction, index: usize) -> Value {
        let Some(register) = step.regs.get(index).copied().flatten() else {
            return Value::default();
        };
        let register = register.number() as usize;
        match banks(step.opcode).slots().get(index).copied().flatten() {
            Some(Bank::Float) => self.float[register],
            _ => self.integer[register],
        }
    }

    fn write(&mut self, step: &Instruction, value: Value) {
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

/// Tensor facts gathered over every reachable instruction.
#[derive(Default)]
struct Facts {
    reads: u8,
    writes: u8,
    float_outputs: u8,
    output_value: Value,
    read_counters: [u64; PARAMETERS],
    read_scaled: [u64; PARAMETERS],
    read_stride: [u8; PARAMETERS],
    written_counters: u64,
    written_scaled: u64,
    written_stride: u8,
    products: u64,
    bounds: BTreeMap<u8, u8>,
    compared: u8,
    origins: BTreeMap<u32, u8>,
}

impl Facts {
    /// Name the loop counter seeded at one instruction.
    fn origin(&mut self, site: u32) -> Option<u64> {
        if let Some(&id) = self.origins.get(&site) {
            return Some(1_u64 << id);
        }
        let id = u8::try_from(self.origins.len())
            .ok()
            .filter(|&id| id < 64)?;
        self.origins.insert(site, id);
        Some(1_u64 << id)
    }

    fn compare(&mut self, left: Value, right: Value) {
        self.compared |= left.arguments | right.arguments;
        for (counter, bound) in [(left, right), (right, left)] {
            if bound.arguments == 0 {
                continue;
            }
            for id in 0..64_u8 {
                if (counter.counters | counter.scaled) & (1 << id) != 0 {
                    *self.bounds.entry(id).or_default() |= bound.arguments;
                }
            }
        }
    }

    fn bound(&self, counters: u64) -> u8 {
        (0..64_u8)
            .filter(|id| counters & (1 << id) != 0)
            .map(|id| self.bounds.get(&id).copied().unwrap_or(0))
            .fold(0, |mask, bound| mask | bound)
    }
}

fn single(mask: u8) -> Option<u32> {
    (mask.count_ones() == 1).then(|| mask.trailing_zeros())
}

fn comparison(opcode: Opcode) -> bool {
    use Opcode::*;
    matches!(
        opcode,
        Xeq64
            | Xneq64
            | Xult64
            | Xulteq64
            | Xslt64
            | Xslteq64
            | Xugt64
            | Xsgt64
            | Xeq32
            | Xneq32
            | Xult32
            | Xulteq32
            | Xslt32
            | Xslteq32
            | Xugt32
            | Xsgt32
    )
}

fn step(
    state: &mut State,
    site: u32,
    step: &Instruction,
    facts: &mut Facts,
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
            return Some(());
        }
        let base = address.arguments & !address.stride;
        let parameter = single(base)? as usize;
        match access.direction {
            Direction::Read => {
                if access.width != Span::Two {
                    return None;
                }
                facts.reads |= base;
                facts.read_counters[parameter] |= address.counters;
                facts.read_scaled[parameter] |= address.scaled;
                facts.read_stride[parameter] |= address.stride;
                state.write(
                    step,
                    Value {
                        present: true,
                        loaded: base,
                        ..Value::default()
                    },
                );
            }
            Direction::Write => {
                let float = access.width == Span::Four
                    && banks(step.opcode).slots()[0] == Some(Bank::Float);
                if access.width != Span::Two && !float {
                    return None;
                }
                facts.writes |= base;
                if float {
                    facts.float_outputs |= base;
                }
                facts.written_counters |= address.counters;
                facts.written_scaled |= address.scaled;
                facts.written_stride |= address.stride;
                facts.output_value =
                    facts.output_value.join(state.operand(step, 0));
            }
            Direction::ReadModifyWrite => return None,
        }
        return Some(());
    }
    let mut value = match step.opcode {
        Nop | PushFrame | PopFrame | Ret | PushFrameSave | PopFrameRestore
        | StackAlloc32 | StackFree32 => return Some(()),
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
        Xzero => Value::constant(0),
        Xone => Value::constant(1),
        Xconst8 | Xconst16 | Xconst32 | Xconst64 => Value::constant(number),
        FConst32 | FConst64 => Value::constant(number),
        Xmov
        | Fmov
        | Zext16
        | Zext32
        | BitcastFloatFromInt64
        | BitcastIntFromFloat64 => a,
        BitcastFloatFromInt32 => Value {
            floats: a.expanded,
            ..a
        },
        BitcastIntFromFloat32 => Value {
            rounding: FLOAT_BITS,
            ..a
        },
        Fmul32 => {
            let mut product = a.join(b);
            for left in 0..PARAMETERS {
                for right in left + 1..PARAMETERS {
                    if (a.floats & (1 << left) != 0
                        && b.floats & (1 << right) != 0)
                        || (b.floats & (1 << left) != 0
                            && a.floats & (1 << right) != 0)
                    {
                        product.products |= 1 << (left * PARAMETERS + right);
                    }
                }
            }
            facts.products |= product.products;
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
            let counter = state.operand(step, 0);
            facts.compare(counter, a);
            counter.offset(i64::from(step.step))
        }
        Xsub32 | Xsub64 => {
            let mut difference = a.join(b);
            difference.constant =
                a.constant.zip(b.constant).map(|(a, b)| a.wrapping_sub(b));
            difference.frame =
                a.frame.zip(b.constant).map(|(a, b)| a.wrapping_sub(b));
            difference
        }
        Xsub32U8 | Xsub32U32 | Xsub64U8 | Xsub64U32 => a.offset(-number),
        XMul32 | XMul64 => a.multiply(b),
        Xmadd32 | Xmadd64 => a.multiply(b).add(c),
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
            facts.writes |= address.arguments & !address.stride;
            return Some(());
        }
        opcode if comparison(opcode) => {
            facts.compare(a, b);
            Value {
                present: true,
                ..Value::default()
            }
        }
        _ => match written(step.opcode) {
            Written::Nothing => {
                let left = state.operand(step, 0);
                let right = state.operand(step, 1);
                facts.compare(left, right);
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
    // A zero materialized or moved into an integer register seeds one loop
    // counter; arithmetic on a counter retains the counter it came from.
    if value.constant == Some(0)
        && matches!(
            step.opcode,
            Xzero | Xconst8 | Xconst16 | Xconst32 | Xconst64 | Xmov
        )
    {
        value.counters = facts.origin(site)?;
        value.scaled = 0;
    }
    state.write(step, value);
    Some(())
}

fn select(image: &RuntimeImage, record: u32) -> Option<MatmulCallable> {
    let program = image.program();
    let function = program.function_by_record(record)?;
    let parameters = function.params.len();
    if !matches!(parameters, 6 | 8)
        || !function.returns.is_empty()
        || function
            .params
            .iter()
            .any(|parameter| parameter.ty != ScalarType::I64)
        || function.count == 0
    {
        return None;
    }
    let mut incoming = vec![None; function.count as usize];
    incoming[0] = Some(State::entry(parameters));
    let mut pending = VecDeque::from([0_usize]);
    let mut queued = vec![false; function.count as usize];
    queued[0] = true;
    let mut facts = Facts::default();
    while let Some(index) = pending.pop_front() {
        queued[index] = false;
        let instruction = program.at(function.first + index as u32)?;
        let mut state = incoming[index].clone()?;
        step(&mut state, index as u32, instruction, &mut facts)?;
        let mut successors = [None, None];
        if instruction.opcode != Opcode::Ret {
            successors[0] = instruction.target_index;
            if instruction.opcode != Opcode::Jump {
                successors[1] = instruction.next_index;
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
    let output = single(facts.writes)?;
    let format = if facts.float_outputs == 1 << output {
        MatrixOutput::F32
    } else if facts.float_outputs == 0
        && facts.output_value.rounding & ROUNDED != 0
    {
        MatrixOutput::Bf16
    } else {
        return None;
    };
    if facts.reads.count_ones() != 2 || facts.reads & (1 << output) != 0 {
        return None;
    }
    let first = facts.reads.trailing_zeros();
    let second = 7 - facts.reads.leading_zeros();
    let pair = first as usize * PARAMETERS + second as usize;
    if facts.products & (1 << pair) == 0 {
        return None;
    }
    let rows_counters = facts.written_scaled;
    let channel_counters = facts.written_counters;
    let role = |parameter: u32| {
        (
            facts.read_scaled[parameter as usize] & rows_counters != 0,
            facts.read_scaled[parameter as usize] & channel_counters != 0,
        )
    };
    let (input, weights) = match (role(first), role(second)) {
        ((true, false), (false, true)) => (first, second),
        ((false, true), (true, false)) => (second, first),
        _ => return None,
    };
    let columns_counters = facts.read_counters[input as usize]
        & facts.read_counters[weights as usize];
    if columns_counters == 0 {
        return None;
    }
    let rows = single(facts.bound(rows_counters))?;
    let outputs = single(facts.bound(channel_counters))?;
    if single(facts.written_stride) != Some(outputs) {
        return None;
    }
    let input_stride = single(facts.read_stride[input as usize])?;
    let weight_stride = single(facts.read_stride[weights as usize])?;
    let named = [
        input,
        weights,
        output,
        rows,
        outputs,
        input_stride,
        weight_stride,
    ]
    .into_iter()
    .fold(0_u8, |mask, parameter| mask | (1 << parameter));
    let all = ((1_u16 << parameters) - 1) as u8;
    let (columns, strides) = if parameters == 6 {
        if input_stride != weight_stride
            || named.count_ones() != 6
            || named != all
        {
            return None;
        }
        (input_stride, None)
    } else {
        if input_stride == weight_stride || named.count_ones() != 7 {
            return None;
        }
        let columns = single(all & !named)?;
        (columns, Some((input_stride, weight_stride)))
    };
    if (facts.bound(columns_counters) | facts.compared) & (1 << columns) == 0 {
        return None;
    }
    Some(MatmulCallable {
        record,
        output: format,
        arguments: MatmulArguments {
            input,
            weights,
            output,
            rows,
            outputs,
            columns,
            input_stride: strides.map(|(input, _)| input),
            weight_stride: strides.map(|(_, weights)| weights),
        },
    })
}

/// Every BF16 contraction leaf of the image: the listed loop shapes of
/// `native_codegen::find_matmul_functions` and every leaf whose dataflow
/// states the same contraction.
pub fn find_leaves(image: &RuntimeImage) -> Vec<MatmulCallable> {
    let mut leaves =
        crate::compiler::native_codegen::find_matmul_functions(image);
    for record in image.program().records() {
        if leaves.iter().any(|leaf| leaf.record == record) {
            continue;
        }
        if let Some(leaf) = select(image, record) {
            leaves.push(leaf);
        }
    }
    leaves
}
