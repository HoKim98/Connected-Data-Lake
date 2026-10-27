// SPDX-License-Identifier: GPL-2.0-or-later
use alloc::{collections::{BTreeMap, BTreeSet}, vec::Vec};
use polyasm_format::{
    executable::{
        AbiParam, AtomicOperation, INTEGER_ARGUMENT_REGISTERS, Opcode, ScalarType,
    },
    frame,
    ir::{External, ExternalAccess, ExternalLength, ExternalReturn, Program, Site},
    operands::OpCode,
    register::Register,
    saved,
};

use crate::{
    engine::{AND, Engine, Memory, OR, SCALAR, Word, XOR, narrow, wide},
    types::{Options, Outcome, Rule},
};

mod partial;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Address {
    frame: usize,
    offset: i64,
}

#[derive(Clone, Copy)]
struct Value {
    word: Word,
    open: u64,
    address: Option<Address>,
}

impl Value {
    fn unconstrained() -> Self {
        let mut value = Self::literal(0);
        value.word.kind = 4;
        value.open = u64::MAX;
        value
    }

    fn empty() -> Self {
        let mut value = Self::literal(0);
        value.word.kind = 0;
        value
    }

    fn literal(value: u64) -> Self {
        Self {
            word: Word::literal(value),
            open: 0,
            address: None,
        }
    }

    fn pointer(address: Address) -> Self {
        Self {
            word: Word::literal(0),
            open: 0,
            address: Some(address),
        }
    }

    fn scalar(self) -> Option<Word> {
        (self.address.is_none() && self.word.kind == SCALAR)
            .then_some(self.word)
    }

    fn defined_scalar(self) -> bool {
        self.address.is_none() && matches!(self.word.kind, SCALAR | 4)
    }
}

#[derive(Clone, Copy)]
struct Byte {
    bits: [u32; 8],
    open: u8,
    value: Option<Value>,
}

#[derive(Clone)]
struct Call {
    resume: Site,
    frame: usize,
    registers: [Value; Register::WIDTH],
    answers: usize,
}

#[derive(Clone)]
struct State {
    site: Site,
    path: u32,
    registers: [Value; Register::WIDTH],
    frame: usize,
    held: Vec<u32>,
    read_only: BTreeSet<usize>,
    regions: BTreeMap<usize, (bool, bool)>,
    objects: BTreeMap<Vec<u8>, usize>,
    memory: BTreeMap<(usize, i64), Byte>,
    slots: BTreeMap<(usize, u16), Value>,
    calls: Vec<Call>,
}

#[derive(Clone, Copy)]
enum Arithmetic {
    Add,
    Subtract,
    Multiply,
    And,
    Or,
    Xor,
    ShiftLeft,
    ShiftRight,
    ShiftSigned,
    RotateLeft,
    RotateRight,
    Equal,
    Different,
    Less,
    LessEqual,
    LessSigned,
    LessEqualSigned,
    Divide,
    DivideSigned,
    Remainder,
    RemainderSigned,
    Min,
    Max,
    MinSigned,
    MaxSigned,
}

#[derive(Clone, Copy)]
enum Unary {
    ZeroExtend,
    SignExtend,
    Negate,
    Not,
    Absolute,
    Swap,
    Leading,
    Trailing,
    Population,
    Mask,
}

fn unary<M: Memory + ?Sized>(
    engine: &mut Engine<'_, M>,
    value: Value,
    width: usize,
    operation: Unary,
) -> Option<Value> {
    if value.defined_scalar() && value.word.kind == 4 {
        return partial::unary(engine, value, width, operation);
    }
    let original = value.scalar()?;
    let mut word = original;
    match operation {
        Unary::ZeroExtend => word.bits[width..].fill(0),
        Unary::SignExtend => word.bits[width..].fill(original.bits[width - 1]),
        Unary::Negate => {
            word = Word::literal(0);
            engine.add(&mut word, &original, width, true);
            word.bits[width..].fill(0);
        }
        Unary::Not => {
            for bit in 0..width {
                word.bits[bit] = engine.invert(original.bits[bit]);
            }
            word.bits[width..].fill(0);
        }
        Unary::Absolute => {
            word = engine.negate_if(&original, original.bits[width - 1], width);
            word.bits[width..].fill(0);
        }
        Unary::Swap => {
            for bit in 0..width {
                word.bits[bit] =
                    original.bits[(width / 8 - bit / 8 - 1) * 8 + bit % 8];
            }
            word.bits[width..].fill(0);
        }
        Unary::Population => {
            word = Word::literal(0);
            for bit in 0..width {
                let mut one = Word::literal(0);
                one.bits[0] = original.bits[bit];
                engine.add(&mut word, &one, width, false);
            }
        }
        Unary::Leading | Unary::Trailing => {
            word = Word::literal(u64::try_from(width).ok()?);
            for distance in (0..width).rev() {
                let bit = if matches!(operation, Unary::Leading) {
                    width - distance - 1
                } else {
                    distance
                };
                word = engine.select(
                    original.bits[bit],
                    &Word::literal(u64::try_from(distance).ok()?),
                    &word,
                    width,
                );
            }
        }
        Unary::Mask => {
            let zero = engine.equal(&original, &Word::literal(0), width);
            let present = engine.invert(zero);
            word = Word::literal(0);
            word.bits[..width].fill(present);
        }
    }
    (engine.result.status == 0).then_some(Value {
        word,
        open: 0,
        address: None,
    })
}

enum Flow {
    Next,
    Branch { condition: u32, target: u32 },
    Table { value: Word, arms: Vec<Option<u32>> },
    Call { target: u32, arguments: Vec<Value> },
    Return,
}

pub(crate) struct Analyzed {
    pub(crate) outcome: Outcome,
    pub(crate) site: Site,
}

fn index(register: Register) -> usize {
    usize::from(register.number())
}

fn stack_register() -> Option<usize> {
    frame::frames_cell(Opcode::PushFrame).map(index)
}

fn scalar_slots<Ir: Program + ?Sized>(
    ir: &Ir,
    record: u32,
) -> Option<(usize, usize)> {
    let parameters = ir.parameters(record)?;
    let returns = ir.returns(record)?;
    let word = AbiParam::normal(ScalarType::I64);
    (parameters.len() <= INTEGER_ARGUMENT_REGISTERS
        && returns.len() <= Register::WIDTH
        && parameters
            .iter()
            .chain(returns)
            .all(|parameter| *parameter == word))
    .then_some((parameters.len(), returns.len()))
}

fn arithmetic<M: Memory + ?Sized>(
    engine: &mut Engine<'_, M>,
    path: u32,
    left: Value,
    right: Value,
    width: usize,
    operation: Arithmetic,
) -> Option<Value> {
    if let (Some(left), Some(right)) = (left.address, right.address) {
        if width == 64 && left.frame == right.frame {
            let equal = left.offset == right.offset;
            return match operation {
                Arithmetic::Equal => Some(Value::literal(u64::from(equal))),
                Arithmetic::Different => Some(Value::literal(u64::from(!equal))),
                _ => None,
            };
        }
        return None;
    }
    if let Some(mut address) = left.address {
        let by = right.scalar()?.constant(width)?;
        if matches!(operation, Arithmetic::Add | Arithmetic::Subtract) {
            let by = if width == 32 {
                i64::from((by as u32).cast_signed())
            } else {
                by.cast_signed()
            };
            address.offset = if matches!(operation, Arithmetic::Subtract) {
                address.offset.checked_sub(by)?
            } else {
                address.offset.checked_add(by)?
            };
            return Some(Value::pointer(address));
        }
    }
    if left.defined_scalar() && right.defined_scalar()
        && (left.word.kind == 4 || right.word.kind == 4)
    {
        return partial::arithmetic(engine, path, left, right, width, operation);
    }
    let mut a = left.scalar()?;
    let b = right.scalar()?;
    match operation {
        Arithmetic::Add | Arithmetic::Subtract => engine.add(
            &mut a,
            &b,
            width,
            matches!(operation, Arithmetic::Subtract),
        ),
        Arithmetic::Multiply => {
            let original = a;
            a = Word::literal(0);
            for shift in 0..width {
                let mut row = Word::literal(0);
                for bit in shift..width {
                    row.bits[bit] = engine.apply(
                        AND,
                        original.bits[bit - shift],
                        b.bits[shift],
                    );
                }
                engine.add(&mut a, &row, width, false);
                if engine.result.status != 0 {
                    return None;
                }
            }
        }
        Arithmetic::And | Arithmetic::Or | Arithmetic::Xor => {
            let operation = match operation {
                Arithmetic::And => AND,
                Arithmetic::Or => OR,
                _ => XOR,
            };
            for bit in 0..width {
                a.bits[bit] = engine.apply(operation, a.bits[bit], b.bits[bit]);
            }
        }
        Arithmetic::ShiftLeft
        | Arithmetic::ShiftRight
        | Arithmetic::ShiftSigned
        | Arithmetic::RotateLeft
        | Arithmetic::RotateRight => {
            for shift in 0..if width == 64 { 6 } else { 5 } {
                let distance = 1 << shift;
                let mut moved = Word::literal(0);
                for bit in 0..width {
                    moved.bits[bit] = match operation {
                        Arithmetic::ShiftLeft => {
                            if bit >= distance {
                                a.bits[bit - distance]
                            } else {
                                0
                            }
                        }
                        Arithmetic::ShiftRight => {
                            if bit + distance < width {
                                a.bits[bit + distance]
                            } else {
                                0
                            }
                        }
                        Arithmetic::ShiftSigned => {
                            a.bits[(bit + distance).min(width - 1)]
                        }
                        Arithmetic::RotateLeft => {
                            a.bits[(bit + width - distance) % width]
                        }
                        _ => a.bits[(bit + distance) % width],
                    };
                }
                a = engine.select(b.bits[shift], &moved, &a, width);
            }
        }
        Arithmetic::Equal | Arithmetic::Different => {
            let mut condition = engine.equal(&a, &b, width);
            if matches!(operation, Arithmetic::Different) {
                condition = engine.invert(condition);
            }
            a = Word::literal(0);
            a.bits[0] = condition;
        }
        Arithmetic::Less
        | Arithmetic::LessEqual
        | Arithmetic::LessSigned
        | Arithmetic::LessEqualSigned => {
            let signed = matches!(
                operation,
                Arithmetic::LessSigned | Arithmetic::LessEqualSigned
            );
            let condition = if matches!(
                operation,
                Arithmetic::LessEqual | Arithmetic::LessEqualSigned
            ) {
                let greater = engine.less(&b, &a, width, signed);
                engine.invert(greater)
            } else {
                engine.less(&a, &b, width, signed)
            };
            a = Word::literal(0);
            a.bits[0] = condition;
        }
        Arithmetic::Divide
        | Arithmetic::DivideSigned
        | Arithmetic::Remainder
        | Arithmetic::RemainderSigned => {
            let signed = matches!(
                operation,
                Arithmetic::DivideSigned | Arithmetic::RemainderSigned
            );
            let remainder = matches!(
                operation,
                Arithmetic::Remainder | Arithmetic::RemainderSigned
            );
            let zero = engine.equal(&b, &Word::literal(0), width);
            if engine.apply(AND, path, zero) != 0 {
                return None;
            }
            if signed && !remainder {
                let minimum =
                    engine.equal(&a, &Word::literal(1 << (width - 1)), width);
                let minus_one =
                    engine.equal(&b, &Word::literal(u64::MAX), width);
                let overflow = engine.apply(AND, minimum, minus_one);
                if engine.apply(AND, path, overflow) != 0 {
                    return None;
                }
            }
            a = engine.divide(&a, &b, width, signed, remainder);
        }
        Arithmetic::Min
        | Arithmetic::Max
        | Arithmetic::MinSigned
        | Arithmetic::MaxSigned => {
            let signed = matches!(
                operation,
                Arithmetic::MinSigned | Arithmetic::MaxSigned
            );
            let condition = engine.less(&a, &b, width, signed);
            a = if matches!(operation, Arithmetic::Min | Arithmetic::MinSigned)
            {
                engine.select(condition, &a, &b, width)
            } else {
                engine.select(condition, &b, &a, width)
            };
        }
    }
    a.bits[width..].fill(0);
    (engine.result.status == 0).then_some(Value {
        word: a,
        open: 0,
        address: None,
    })
}

fn address(
    state: &State,
    base: Value,
    displacement: i64,
    bytes: usize,
) -> Option<Address> {
    let mut address = base.address?;
    address.offset = address.offset.checked_add(displacement)?;
    let held = *state.held.get(address.frame)?;
    let end = address.offset.checked_add(i64::try_from(bytes).ok()?)?;
    (address.offset >= -i64::from(held) && end <= 0).then_some(address)
}

fn load<Ir: Program + ?Sized>(
    _ir: &Ir,
    state: &State,
    base: Value,
    displacement: i64,
    bytes: usize,
    signed: bool,
    big: bool,
    _address_bits: usize,
) -> Option<Value> {
    let mut result = Value::literal(0);
    if base.address.is_some() {
        let at = address(state, base, displacement, bytes)?;
        if let Some(&(readable, _)) = state.regions.get(&at.frame) {
            return readable.then(Value::unconstrained);
        }
        if bytes == 8 && at.offset.rem_euclid(8) == 0 {
            if let Some(value) = state.memory.get(&(at.frame, at.offset))?.value
            {
                if value.address.is_some() {
                    return (!big).then_some(value);
                }
            }
        }
        for byte in 0..bytes {
            let offset = at.offset.checked_add(i64::try_from(byte).ok()?)?;
            let cell = state.memory.get(&(at.frame, offset))?;
            if let Some(value) = cell.value {
                if !value.defined_scalar() { return None; }
            }
            let into = if big { bytes - byte - 1 } else { byte } * 8;
            result.word.bits[into..into + 8].copy_from_slice(&cell.bits);
            result.open |= u64::from(cell.open) << into;
        }
    } else {
        // The Program view carries data bytes without their lifetime or
        // mutability ranges. Stack ownership supplies the readable region.
        return None;
    }
    if signed {
        let bit = result.word.bits[bytes * 8 - 1];
        let answer = if bytes < 4 { 32 } else { 64 };
        result.word.bits[bytes * 8..answer].fill(bit);
        if result.open & (1 << (bytes * 8 - 1)) != 0 {
            for bit in bytes * 8..answer { result.open |= 1 << bit; }
        }
    }
    if result.open != 0 { result.word.kind = 4; }
    Some(result)
}

fn store(
    state: &mut State,
    base: Value,
    displacement: i64,
    bytes: usize,
    big: bool,
    value: Value,
) -> Option<()> {
    let at = address(state, base, displacement, bytes)?;
    if let Some(&(_, writable)) = state.regions.get(&at.frame) {
        return (writable && value.address.is_none() && value.word.kind != 0)
            .then_some(());
    }
    if state.read_only.contains(&at.frame) {
        return None;
    }
    if big && value.address.is_some() {
        return None;
    }
    if value.address.is_some()
        && (bytes != 8 || at.offset.rem_euclid(8) != 0)
    {
        return None;
    }
    for byte in 0..bytes {
        let offset = at.offset + i64::try_from(byte).ok()?;
        let aligned = offset - offset.rem_euclid(8);
        if state
            .memory
            .get(&(at.frame, aligned))
            .and_then(|cell| cell.value)
            .is_some_and(|value| value.address.is_some())
        {
            for erased in aligned..aligned + 8 {
                state.memory.remove(&(at.frame, erased));
            }
        }
    }
    for byte in 0..bytes {
        let source = if big { bytes - byte - 1 } else { byte } * 8;
        let mut bits = [0; 8];
        bits.copy_from_slice(&value.word.bits[source..source + 8]);
        state.memory.insert(
            (at.frame, at.offset + i64::try_from(byte).ok()?),
            Byte {
                bits,
                open: ((value.open >> source) & 255) as u8,
                value: if value.address.is_some() || value.word.kind != SCALAR {
                    Some(value)
                } else {
                    None
                },
            },
        );
    }
    Some(())
}

fn frame_move<Ir: Program + ?Sized>(
    ir: &Ir,
    state: &mut State,
    bytes: u32,
    mask: Option<u32>,
    reserve: bool,
) -> Option<()> {
    let sp = stack_register()?;
    let held = *state.held.get(state.frame)?;
    let expected = Address {
        frame: state.frame,
        offset: -i64::from(held),
    };
    if state.registers[sp].address != Some(expected) {
        return None;
    }
    let movement = frame::Move { bytes, held };
    let next = if reserve {
        frame::reserved(movement)?
    } else {
        frame::released(movement)?
    };
    let saved = match mask {
        Some(mask) => Some(saved::banked(mask)?),
        None => None,
    };
    if reserve {
        state.held[state.frame] = next;
        if let Some(registers) = saved {
            for (ordinal, register) in registers.iter().enumerate() {
                let value = state.registers[index(register)];
                store(
                    state,
                    state.registers[sp],
                    saved::slot(narrow(ordinal))?,
                    8,
                    false,
                    value,
                )?;
            }
        }
    } else if let Some(registers) = saved {
        let base = Value::pointer(Address {
            frame: state.frame,
            offset: -i64::from(next),
        });
        for (ordinal, register) in registers.iter().enumerate() {
            state.registers[index(register)] = load(
                ir,
                state,
                base,
                saved::slot(narrow(ordinal))?,
                8,
                false,
                false,
                64,
            )?;
        }
    }
    state.held[state.frame] = next;
    state.registers[sp] = Value::pointer(Address {
        frame: state.frame,
        offset: -i64::from(next),
    });
    if !reserve {
        state.memory.retain(|&(frame, offset), _| {
            frame != state.frame || offset >= -i64::from(next)
        });
    }
    Some(())
}

fn atomic<Ir: Program + ?Sized, M: Memory + ?Sized>(
    engine: &mut Engine<'_, M>,
    ir: &Ir,
    state: &mut State,
    base: Register,
    displacement: i32,
    into: Register,
    operand: Register,
    operation: AtomicOperation,
    bytes: usize,
    big: bool,
) -> Option<Flow> {
    let base = state.registers[index(base)];
    let at = address(state, base, i64::from(displacement), bytes)?;
    if state.regions.contains_key(&at.frame) {
        return None;
    }
    if state.read_only.contains(&at.frame) {
        return None;
    }
    // An invocation owns these frames. A call lends its parent's frame
    // synchronously, so each indivisible operation sees this exact state.
    let previous = load(
        ir, state, base, i64::from(displacement), bytes, false, big, 64,
    )?;
    let value = state.registers[index(operand)];
    let width = bytes * 8;
    let next = match operation {
        AtomicOperation::CompareAndSwap => {
            let expected = state.registers[index(into)].scalar()?;
            let held = previous.scalar()?;
            let proposed = value.scalar()?;
            let equal = engine.equal(&held, &expected, width);
            Value {
                word: engine.select(equal, &proposed, &held, width),
                open: 0,
                address: None,
            }
        }
        AtomicOperation::Exchange => {
            previous.scalar()?;
            unary(engine, value, width, Unary::ZeroExtend)?
        }
        other => {
            let operation = match other {
                AtomicOperation::Add => Arithmetic::Add,
                AtomicOperation::Sub => Arithmetic::Subtract,
                AtomicOperation::And | AtomicOperation::Nand => Arithmetic::And,
                AtomicOperation::Or => Arithmetic::Or,
                AtomicOperation::Xor => Arithmetic::Xor,
                AtomicOperation::SignedMin => Arithmetic::MinSigned,
                AtomicOperation::SignedMax => Arithmetic::MaxSigned,
                AtomicOperation::UnsignedMin => Arithmetic::Min,
                AtomicOperation::UnsignedMax => Arithmetic::Max,
                _ => return None,
            };
            let value = arithmetic(
                engine, state.path, previous, value, width, operation,
            )?;
            if other == AtomicOperation::Nand {
                unary(engine, value, width, Unary::Not)?
            } else {
                value
            }
        }
    };
    store(state, base, i64::from(displacement), bytes, big, next)?;
    state.registers[index(into)] = previous;
    Some(Flow::Next)
}

fn object(
    state: &mut State,
    externals: &BTreeMap<Vec<u8>, External>,
    symbol: &[u8],
    offset: u32,
) -> Option<Value> {
    let declaration = externals.get(symbol)?;
    let (alignment, length) = match declaration {
        External::ReadOnly { alignment, bytes } => (*alignment, u32::try_from(bytes.len()).ok()?),
        External::Region { alignment, length, .. } => (*alignment, *length),
        _ => return None,
    };
    if !alignment.is_power_of_two() || offset > length { return None; }
    let frame = if let Some(&frame) = state.objects.get(symbol) {
        frame
    } else {
        let frame = state.held.len();
        state.held.try_reserve(1).ok()?;
        state.held.push(length);
        state.objects.insert(symbol.to_vec(), frame);
        match declaration {
            External::ReadOnly { bytes, .. } => {
                state.read_only.insert(frame);
                for (index, byte) in bytes.iter().enumerate() {
                    let word = Word::literal(u64::from(*byte));
                    let mut bits = [0; 8];
                    bits.copy_from_slice(&word.bits[..8]);
                    state.memory.insert((frame, index as i64 - i64::from(length)),
                        Byte { bits, open: 0, value: None });
                }
            }
            External::Region { readable, writable, .. } => {
                state.regions.insert(frame, (*readable, *writable));
            }
            _ => return None,
        }
        frame
    };
    Some(Value::pointer(Address { frame, offset: i64::from(offset) - i64::from(length) }))
}

fn borrowed<Ir: Program + ?Sized, M: Memory + ?Sized>(
    engine: &mut Engine<'_, M>,
    ir: &Ir,
    state: &mut State,
    inputs: &[Value],
    accesses: &[ExternalAccess],
) -> Option<()> {
    let mut writes = Vec::new();
    writes.try_reserve(accesses.len()).ok()?;
    for access in accesses {
        let base = *inputs.get(usize::try_from(access.argument).ok()?)?;
        let length = match access.length {
            ExternalLength::Bytes(bytes) => usize::try_from(bytes).ok()?,
            ExternalLength::Argument(index) => usize::try_from(inputs
                .get(usize::try_from(index).ok()?)?.scalar()?.constant(64)?).ok()?,
        };
        if length == 0 { continue; }
        let at = address(state, base, 0, length)?;
        if access.write {
            if state.read_only.contains(&at.frame)
                || state.regions.get(&at.frame).is_some_and(|&(_, write)| !write)
            { return None; }
            writes.push((base, length));
        } else {
            for offset in (0..length).step_by(8) {
                if !engine.spend() { return None; }
                let value = load(ir, state, base, i64::try_from(offset).ok()?,
                    (length - offset).min(8), false, false, 64)?;
                if !value.defined_scalar() { return None; }
            }
        }
    }
    for (base, length) in writes {
        for offset in (0..length).step_by(8) {
            if !engine.spend() { return None; }
            store(state, base, i64::try_from(offset).ok()?, (length - offset).min(8),
                false, Value::unconstrained())?;
        }
    }
    Some(())
}

fn external_call<Ir: Program + ?Sized, M: Memory + ?Sized>(
    engine: &mut Engine<'_, M>,
    ir: &Ir,
    state: &mut State,
    externals: &BTreeMap<Vec<u8>, External>,
    target: u32,
    explicit: &[Value],
) -> Option<()> {
    let symbol = ir.external(target)?;
    let (parameters, returns, answer, accesses) = match externals.get(symbol)? {
        External::Pure { parameters, returns, answer } => (parameters, returns, answer, &[][..]),
        External::Borrowed { parameters, returns, accesses, answer } => (parameters, returns, answer, accesses.as_slice()),
        _ => return None,
    };
    let (arguments, answers) = scalar_slots(ir, target)?;
    if ir.parameters(target)? != parameters || ir.returns(target)? != returns
        || answers != 1 || explicit.len() > arguments
    { return None; }
    let mut inputs = state.registers;
    for (index, value) in explicit.iter().copied().enumerate() { inputs[index] = value; }
    if inputs[..arguments].iter().any(|value| value.word.kind == 0) { return None; }
    borrowed(engine, ir, state, &inputs[..arguments], accesses)?;
    let value = match answer {
        ExternalReturn::Unconstrained => Value::unconstrained(),
        ExternalReturn::Constant(value) => Value::literal(*value),
        ExternalReturn::Argument(index) => *inputs.get(usize::try_from(*index).ok()?)
            .filter(|_| usize::try_from(*index).ok().is_some_and(|index| index < arguments))?,
        ExternalReturn::Address { symbol, offset } => object(state, externals, symbol, *offset)?,
    };
    let preserved = saved::banked(saved::every())?;
    let sp = stack_register()?;
    for register in 1..Register::WIDTH {
        if register != sp && !preserved.contains(Register::named(register as u8)?) {
            state.registers[register] = Value::empty();
        }
    }
    state.registers[0] = value;
    Some(())
}

fn execute<Ir: Program + ?Sized, M: Memory + ?Sized>(
    engine: &mut Engine<'_, M>,
    ir: &Ir,
    state: &mut State,
    op: OpCode<'_>,
    externals: &BTreeMap<Vec<u8>, External>,
) -> Option<Flow> {
    macro_rules! unary {
        ($o:ident, $width:expr, $operation:ident) => {{
            state.registers[index($o.into.register)] = unary(
                engine,
                state.registers[index($o.from.register)],
                $width,
                Unary::$operation,
            )?;
            Some(Flow::Next)
        }};
    }
    macro_rules! binary {
        ($o:ident, $width:expr, $operation:ident) => {{
            let lhs = state.registers[index($o.lhs.register)];
            let rhs = state.registers[index($o.rhs.register)];
            state.registers[index($o.into.register)] = arithmetic(
                engine,
                state.path,
                lhs,
                rhs,
                $width,
                Arithmetic::$operation,
            )?;
            Some(Flow::Next)
        }};
    }
    macro_rules! immediate {
        ($o:ident, $width:expr, $operation:ident, $value:expr) => {{
            let lhs = state.registers[index($o.from.register)];
            state.registers[index($o.into.register)] = arithmetic(
                engine,
                state.path,
                lhs,
                Value::literal($value),
                $width,
                Arithmetic::$operation,
            )?;
            Some(Flow::Next)
        }};
    }
    macro_rules! branch {
        ($o:ident, $width:expr, $operation:ident, $rhs:expr, $reverse:expr) => {{
            let left = state.registers[index($o.lhs.register)];
            let right = $rhs;
            let (left, right) = if $reverse {
                (right, left)
            } else {
                (left, right)
            };
            let result = arithmetic(
                engine,
                state.path,
                left,
                right,
                $width,
                Arithmetic::$operation,
            )?;
            Some(Flow::Branch {
                condition: result.scalar()?.bits[0],
                target: $o.target,
            })
        }};
    }
    macro_rules! read {
        ($o:ident, $bytes:expr, $signed:expr, $big:expr) => {{
            state.registers[index($o.value.register)] = load(
                ir,
                state,
                state.registers[index($o.base.register)],
                i64::from($o.displacement),
                $bytes,
                $signed,
                $big,
                usize::from(op.opcode().access()?.address_bytes) * 8,
            )?;
            Some(Flow::Next)
        }};
    }
    macro_rules! write {
        ($o:ident, $bytes:expr, $big:expr) => {{
            store(
                state,
                state.registers[index($o.base.register)],
                i64::from($o.displacement),
                $bytes,
                $big,
                state.registers[index($o.value.register)],
            )?;
            Some(Flow::Next)
        }};
    }
    macro_rules! call {
        ($o:ident $(, $argument:ident)*) => {{
            if ir.callee(state.site)? != $o.record { return None; }
            Some(Flow::Call { target: $o.record, arguments: alloc::vec![$(state.registers[index($o.$argument.register)]),*] })
        }};
    }
    macro_rules! atomic {
        ($o:ident, $bytes:expr, $big:expr) => {{
            atomic(
                engine, ir, state, $o.base.register, $o.displacement,
                $o.into.register, $o.operand.register,
                AtomicOperation::from_opcode(op.opcode())?, $bytes, $big,
            )
        }};
    }
    match op {
        OpCode::Nop(_) => Some(Flow::Next),
        OpCode::DataAddress(op) => {
            state.registers[index(op.into.register)] =
                object(state, externals, ir.reference(state.site)?, op.target_offset)?;
            Some(Flow::Next)
        }
        OpCode::AtomicFence(_) => Some(Flow::Next),
        OpCode::AtomicLoadI8(o) => {
            state.registers[index(o.into.register)] = load(
                ir, state, state.registers[index(o.base.register)],
                i64::from(o.displacement), 1, false, false, 64,
            )?;
            Some(Flow::Next)
        }
        OpCode::AtomicLoadI16Little(o) => {
            state.registers[index(o.into.register)] = load(
                ir, state, state.registers[index(o.base.register)],
                i64::from(o.displacement), 2, false, false, 64,
            )?;
            Some(Flow::Next)
        }
        OpCode::AtomicLoadI16Big(o) => {
            state.registers[index(o.into.register)] = load(
                ir, state, state.registers[index(o.base.register)],
                i64::from(o.displacement), 2, false, true, 64,
            )?;
            Some(Flow::Next)
        }
        OpCode::AtomicLoadI32Little(o) => {
            state.registers[index(o.into.register)] = load(
                ir, state, state.registers[index(o.base.register)],
                i64::from(o.displacement), 4, false, false, 64,
            )?;
            Some(Flow::Next)
        }
        OpCode::AtomicLoadI32Big(o) => {
            state.registers[index(o.into.register)] = load(
                ir, state, state.registers[index(o.base.register)],
                i64::from(o.displacement), 4, false, true, 64,
            )?;
            Some(Flow::Next)
        }
        OpCode::AtomicLoadI64Little(o) => {
            state.registers[index(o.into.register)] = load(
                ir, state, state.registers[index(o.base.register)],
                i64::from(o.displacement), 8, false, false, 64,
            )?;
            Some(Flow::Next)
        }
        OpCode::AtomicLoadI64Big(o) => {
            state.registers[index(o.into.register)] = load(
                ir, state, state.registers[index(o.base.register)],
                i64::from(o.displacement), 8, false, true, 64,
            )?;
            Some(Flow::Next)
        }
        OpCode::AtomicStoreI8(o) => {
            store(
                state, state.registers[index(o.base.register)],
                i64::from(o.displacement), 1, false,
                state.registers[index(o.operand.register)],
            )?;
            Some(Flow::Next)
        }
        OpCode::AtomicStoreI16Little(o) => {
            store(
                state, state.registers[index(o.base.register)],
                i64::from(o.displacement), 2, false,
                state.registers[index(o.operand.register)],
            )?;
            Some(Flow::Next)
        }
        OpCode::AtomicStoreI16Big(o) => {
            store(
                state, state.registers[index(o.base.register)],
                i64::from(o.displacement), 2, true,
                state.registers[index(o.operand.register)],
            )?;
            Some(Flow::Next)
        }
        OpCode::AtomicStoreI32Little(o) => {
            store(
                state, state.registers[index(o.base.register)],
                i64::from(o.displacement), 4, false,
                state.registers[index(o.operand.register)],
            )?;
            Some(Flow::Next)
        }
        OpCode::AtomicStoreI32Big(o) => {
            store(
                state, state.registers[index(o.base.register)],
                i64::from(o.displacement), 4, true,
                state.registers[index(o.operand.register)],
            )?;
            Some(Flow::Next)
        }
        OpCode::AtomicStoreI64Little(o) => {
            store(
                state, state.registers[index(o.base.register)],
                i64::from(o.displacement), 8, false,
                state.registers[index(o.operand.register)],
            )?;
            Some(Flow::Next)
        }
        OpCode::AtomicStoreI64Big(o) => {
            store(
                state, state.registers[index(o.base.register)],
                i64::from(o.displacement), 8, true,
                state.registers[index(o.operand.register)],
            )?;
            Some(Flow::Next)
        }
        OpCode::AtomicCompareAndSwapI8(o) => atomic!(o, 1, false),
        OpCode::AtomicCompareAndSwapI16Little(o) => atomic!(o, 2, false),
        OpCode::AtomicCompareAndSwapI16Big(o) => atomic!(o, 2, true),
        OpCode::AtomicCompareAndSwapI32Little(o) => atomic!(o, 4, false),
        OpCode::AtomicCompareAndSwapI32Big(o) => atomic!(o, 4, true),
        OpCode::AtomicCompareAndSwapI64Little(o) => atomic!(o, 8, false),
        OpCode::AtomicCompareAndSwapI64Big(o) => atomic!(o, 8, true),
        OpCode::AtomicAddI8(o) => atomic!(o, 1, false),
        OpCode::AtomicAddI16Little(o) => atomic!(o, 2, false),
        OpCode::AtomicAddI16Big(o) => atomic!(o, 2, true),
        OpCode::AtomicAddI32Little(o) => atomic!(o, 4, false),
        OpCode::AtomicAddI32Big(o) => atomic!(o, 4, true),
        OpCode::AtomicAddI64Little(o) => atomic!(o, 8, false),
        OpCode::AtomicAddI64Big(o) => atomic!(o, 8, true),
        OpCode::AtomicSubI8(o) => atomic!(o, 1, false),
        OpCode::AtomicSubI16Little(o) => atomic!(o, 2, false),
        OpCode::AtomicSubI16Big(o) => atomic!(o, 2, true),
        OpCode::AtomicSubI32Little(o) => atomic!(o, 4, false),
        OpCode::AtomicSubI32Big(o) => atomic!(o, 4, true),
        OpCode::AtomicSubI64Little(o) => atomic!(o, 8, false),
        OpCode::AtomicSubI64Big(o) => atomic!(o, 8, true),
        OpCode::AtomicAndI8(o) => atomic!(o, 1, false),
        OpCode::AtomicAndI16Little(o) => atomic!(o, 2, false),
        OpCode::AtomicAndI16Big(o) => atomic!(o, 2, true),
        OpCode::AtomicAndI32Little(o) => atomic!(o, 4, false),
        OpCode::AtomicAndI32Big(o) => atomic!(o, 4, true),
        OpCode::AtomicAndI64Little(o) => atomic!(o, 8, false),
        OpCode::AtomicAndI64Big(o) => atomic!(o, 8, true),
        OpCode::AtomicNandI8(o) => atomic!(o, 1, false),
        OpCode::AtomicNandI16Little(o) => atomic!(o, 2, false),
        OpCode::AtomicNandI16Big(o) => atomic!(o, 2, true),
        OpCode::AtomicNandI32Little(o) => atomic!(o, 4, false),
        OpCode::AtomicNandI32Big(o) => atomic!(o, 4, true),
        OpCode::AtomicNandI64Little(o) => atomic!(o, 8, false),
        OpCode::AtomicNandI64Big(o) => atomic!(o, 8, true),
        OpCode::AtomicOrI8(o) => atomic!(o, 1, false),
        OpCode::AtomicOrI16Little(o) => atomic!(o, 2, false),
        OpCode::AtomicOrI16Big(o) => atomic!(o, 2, true),
        OpCode::AtomicOrI32Little(o) => atomic!(o, 4, false),
        OpCode::AtomicOrI32Big(o) => atomic!(o, 4, true),
        OpCode::AtomicOrI64Little(o) => atomic!(o, 8, false),
        OpCode::AtomicOrI64Big(o) => atomic!(o, 8, true),
        OpCode::AtomicXorI8(o) => atomic!(o, 1, false),
        OpCode::AtomicXorI16Little(o) => atomic!(o, 2, false),
        OpCode::AtomicXorI16Big(o) => atomic!(o, 2, true),
        OpCode::AtomicXorI32Little(o) => atomic!(o, 4, false),
        OpCode::AtomicXorI32Big(o) => atomic!(o, 4, true),
        OpCode::AtomicXorI64Little(o) => atomic!(o, 8, false),
        OpCode::AtomicXorI64Big(o) => atomic!(o, 8, true),
        OpCode::AtomicExchangeI8(o) => atomic!(o, 1, false),
        OpCode::AtomicExchangeI16Little(o) => atomic!(o, 2, false),
        OpCode::AtomicExchangeI16Big(o) => atomic!(o, 2, true),
        OpCode::AtomicExchangeI32Little(o) => atomic!(o, 4, false),
        OpCode::AtomicExchangeI32Big(o) => atomic!(o, 4, true),
        OpCode::AtomicExchangeI64Little(o) => atomic!(o, 8, false),
        OpCode::AtomicExchangeI64Big(o) => atomic!(o, 8, true),
        OpCode::AtomicSignedMinI8(o) => atomic!(o, 1, false),
        OpCode::AtomicSignedMinI16Little(o) => atomic!(o, 2, false),
        OpCode::AtomicSignedMinI16Big(o) => atomic!(o, 2, true),
        OpCode::AtomicSignedMinI32Little(o) => atomic!(o, 4, false),
        OpCode::AtomicSignedMinI32Big(o) => atomic!(o, 4, true),
        OpCode::AtomicSignedMinI64Little(o) => atomic!(o, 8, false),
        OpCode::AtomicSignedMinI64Big(o) => atomic!(o, 8, true),
        OpCode::AtomicSignedMaxI8(o) => atomic!(o, 1, false),
        OpCode::AtomicSignedMaxI16Little(o) => atomic!(o, 2, false),
        OpCode::AtomicSignedMaxI16Big(o) => atomic!(o, 2, true),
        OpCode::AtomicSignedMaxI32Little(o) => atomic!(o, 4, false),
        OpCode::AtomicSignedMaxI32Big(o) => atomic!(o, 4, true),
        OpCode::AtomicSignedMaxI64Little(o) => atomic!(o, 8, false),
        OpCode::AtomicSignedMaxI64Big(o) => atomic!(o, 8, true),
        OpCode::AtomicUnsignedMinI8(o) => atomic!(o, 1, false),
        OpCode::AtomicUnsignedMinI16Little(o) => atomic!(o, 2, false),
        OpCode::AtomicUnsignedMinI16Big(o) => atomic!(o, 2, true),
        OpCode::AtomicUnsignedMinI32Little(o) => atomic!(o, 4, false),
        OpCode::AtomicUnsignedMinI32Big(o) => atomic!(o, 4, true),
        OpCode::AtomicUnsignedMinI64Little(o) => atomic!(o, 8, false),
        OpCode::AtomicUnsignedMinI64Big(o) => atomic!(o, 8, true),
        OpCode::AtomicUnsignedMaxI8(o) => atomic!(o, 1, false),
        OpCode::AtomicUnsignedMaxI16Little(o) => atomic!(o, 2, false),
        OpCode::AtomicUnsignedMaxI16Big(o) => atomic!(o, 2, true),
        OpCode::AtomicUnsignedMaxI32Little(o) => atomic!(o, 4, false),
        OpCode::AtomicUnsignedMaxI32Big(o) => atomic!(o, 4, true),
        OpCode::AtomicUnsignedMaxI64Little(o) => atomic!(o, 8, false),
        OpCode::AtomicUnsignedMaxI64Big(o) => atomic!(o, 8, true),
        OpCode::Ret(_) => Some(Flow::Return),
        OpCode::XSpill64(o) => {
            let value = state.registers[index(o.value.register)];
            if value.word.kind == 0 {
                return None;
            }
            state.slots.insert((state.frame, o.slot.index), value);
            Some(Flow::Next)
        }
        OpCode::XRestore64(o) => {
            state.registers[index(o.answer.register)] =
                *state.slots.get(&(state.frame, o.slot.index))?;
            Some(Flow::Next)
        }
        OpCode::Call(o) => call!(o),
        OpCode::Call1(o) => call!(o, argument0),
        OpCode::Call2(o) => call!(o, argument0, argument1),
        OpCode::Call3(o) => call!(o, argument0, argument1, argument2),
        OpCode::Call4(o) => {
            call!(o, argument0, argument1, argument2, argument3)
        }
        OpCode::Jump(o) => Some(Flow::Branch {
            condition: 1,
            target: o.target,
        }),
        OpCode::BrIf(o) => {
            let value = state.registers[index(o.condition.register)];
            let condition = arithmetic(
                engine, state.path, value, Value::literal(0), 64,
                Arithmetic::Different,
            )?.scalar()?.bits[0];
            Some(Flow::Branch {
                condition,
                target: o.target,
            })
        }
        OpCode::BrIfNot(o) => {
            let value = state.registers[index(o.condition.register)];
            let condition = arithmetic(
                engine, state.path, value, Value::literal(0), 64,
                Arithmetic::Equal,
            )?.scalar()?.bits[0];
            Some(Flow::Branch {
                condition,
                target: o.target,
            })
        }
        OpCode::BrTable32(o) => Some(Flow::Table {
            value: state.registers[index(o.index.register)].scalar()?,
            arms: o.arms.to_vec(),
        }),
        OpCode::Xmov(o) => {
            let value = state.registers[index(o.from.register)];
            if value.word.kind == 0 {
                return None;
            }
            state.registers[index(o.into.register)] = value;
            Some(Flow::Next)
        }
        OpCode::Xzero(o) => {
            state.registers[index(o.into.register)] = Value::literal(0);
            Some(Flow::Next)
        }
        OpCode::Xone(o) => {
            state.registers[index(o.into.register)] = Value::literal(1);
            Some(Flow::Next)
        }
        OpCode::Xconst8(o) => {
            state.registers[index(o.into.register)] =
                Value::literal(i64::from(o.immediate).cast_unsigned());
            Some(Flow::Next)
        }
        OpCode::Xconst16(o) => {
            state.registers[index(o.into.register)] =
                Value::literal(i64::from(o.immediate).cast_unsigned());
            Some(Flow::Next)
        }
        OpCode::Xconst32(o) => {
            state.registers[index(o.into.register)] =
                Value::literal(i64::from(o.immediate).cast_unsigned());
            Some(Flow::Next)
        }
        OpCode::Xconst64(o) => {
            state.registers[index(o.into.register)] =
                Value::literal(o.immediate.cast_unsigned());
            Some(Flow::Next)
        }
        OpCode::PushFrame(_) => {
            frame_move(ir, state, 0, None, true)?;
            Some(Flow::Next)
        }
        OpCode::PopFrame(_) => {
            frame_move(ir, state, 0, None, false)?;
            Some(Flow::Next)
        }
        OpCode::PushFrameSave(o) => {
            frame_move(
                ir,
                state,
                o.extent.map_or(0, |value| value.get()),
                Some(o.preserved),
                true,
            )?;
            Some(Flow::Next)
        }
        OpCode::PopFrameRestore(o) => {
            frame_move(
                ir,
                state,
                o.extent.map_or(0, |value| value.get()),
                Some(o.preserved),
                false,
            )?;
            Some(Flow::Next)
        }
        OpCode::StackAlloc32(o) => {
            frame_move(ir, state, o.word, None, true)?;
            Some(Flow::Next)
        }
        OpCode::StackFree32(o) => {
            frame_move(ir, state, o.word, None, false)?;
            Some(Flow::Next)
        }
        OpCode::XmovFp(o) => {
            state.registers[index(o.into.register)] =
                state.registers[stack_register()?];
            Some(Flow::Next)
        }
        OpCode::Xadd32(o) => binary!(o, 32, Add),
        OpCode::Xadd64(o) => binary!(o, 64, Add),
        OpCode::Xsub32(o) => binary!(o, 32, Subtract),
        OpCode::Xsub64(o) => binary!(o, 64, Subtract),
        OpCode::XMul32(o) => binary!(o, 32, Multiply),
        OpCode::XMul64(o) => binary!(o, 64, Multiply),
        OpCode::XBand32(o) => binary!(o, 32, And),
        OpCode::XBand64(o) => binary!(o, 64, And),
        OpCode::XBor32(o) => binary!(o, 32, Or),
        OpCode::XBor64(o) => binary!(o, 64, Or),
        OpCode::XBxor32(o) => binary!(o, 32, Xor),
        OpCode::XBxor64(o) => binary!(o, 64, Xor),
        OpCode::Xshl32(o) => binary!(o, 32, ShiftLeft),
        OpCode::Xshl64(o) => binary!(o, 64, ShiftLeft),
        OpCode::Xshr32U(o) => binary!(o, 32, ShiftRight),
        OpCode::Xshr64U(o) => binary!(o, 64, ShiftRight),
        OpCode::Xshr32S(o) => binary!(o, 32, ShiftSigned),
        OpCode::Xshr64S(o) => binary!(o, 64, ShiftSigned),
        OpCode::Xrotl32(o) => binary!(o, 32, RotateLeft),
        OpCode::Xrotl64(o) => binary!(o, 64, RotateLeft),
        OpCode::Xrotr32(o) => binary!(o, 32, RotateRight),
        OpCode::Xrotr64(o) => binary!(o, 64, RotateRight),
        OpCode::Xeq32(o) => binary!(o, 32, Equal),
        OpCode::Xeq64(o) => binary!(o, 64, Equal),
        OpCode::Xneq32(o) => binary!(o, 32, Different),
        OpCode::Xneq64(o) => binary!(o, 64, Different),
        OpCode::Xslt32(o) => binary!(o, 32, LessSigned),
        OpCode::Xslt64(o) => binary!(o, 64, LessSigned),
        OpCode::Xslteq32(o) => binary!(o, 32, LessEqualSigned),
        OpCode::Xslteq64(o) => binary!(o, 64, LessEqualSigned),
        OpCode::Xult32(o) => binary!(o, 32, Less),
        OpCode::Xult64(o) => binary!(o, 64, Less),
        OpCode::Xulteq32(o) => binary!(o, 32, LessEqual),
        OpCode::Xulteq64(o) => binary!(o, 64, LessEqual),
        OpCode::XDiv32S(o) => binary!(o, 32, DivideSigned),
        OpCode::XDiv64S(o) => binary!(o, 64, DivideSigned),
        OpCode::XDiv32U(o) => binary!(o, 32, Divide),
        OpCode::XDiv64U(o) => binary!(o, 64, Divide),
        OpCode::XRem32S(o) => binary!(o, 32, RemainderSigned),
        OpCode::XRem64S(o) => binary!(o, 64, RemainderSigned),
        OpCode::XRem32U(o) => binary!(o, 32, Remainder),
        OpCode::XRem64U(o) => binary!(o, 64, Remainder),
        OpCode::Xmin32U(o) => binary!(o, 32, Min),
        OpCode::Xmin64U(o) => binary!(o, 64, Min),
        OpCode::Xmax32U(o) => binary!(o, 32, Max),
        OpCode::Xmax64U(o) => binary!(o, 64, Max),
        OpCode::Xmin32S(o) => binary!(o, 32, MinSigned),
        OpCode::Xmin64S(o) => binary!(o, 64, MinSigned),
        OpCode::Xmax32S(o) => binary!(o, 32, MaxSigned),
        OpCode::Xmax64S(o) => binary!(o, 64, MaxSigned),
        OpCode::Xadd32U8(o) => immediate!(o, 32, Add, u64::from(o.immediate)),
        OpCode::Xadd32U32(o) => immediate!(o, 32, Add, u64::from(o.immediate)),
        OpCode::Xsub32U8(o) => {
            immediate!(o, 32, Subtract, u64::from(o.immediate))
        }
        OpCode::Xsub32U32(o) => {
            immediate!(o, 32, Subtract, u64::from(o.immediate))
        }
        OpCode::Xmul32S8(o) => {
            immediate!(o, 32, Multiply, i64::from(o.immediate).cast_unsigned())
        }
        OpCode::Xmul32S32(o) => immediate!(
            o,
            32,
            Multiply,
            i64::from(o.immediate.cast_signed()).cast_unsigned()
        ),
        OpCode::Xband32S8(o) => {
            immediate!(o, 32, And, i64::from(o.immediate).cast_unsigned())
        }
        OpCode::Xband32S32(o) => immediate!(
            o,
            32,
            And,
            i64::from(o.immediate.cast_signed()).cast_unsigned()
        ),
        OpCode::Xbor32S8(o) => {
            immediate!(o, 32, Or, i64::from(o.immediate).cast_unsigned())
        }
        OpCode::Xbor32S32(o) => immediate!(
            o,
            32,
            Or,
            i64::from(o.immediate.cast_signed()).cast_unsigned()
        ),
        OpCode::Xbxor32S8(o) => {
            immediate!(o, 32, Xor, i64::from(o.immediate).cast_unsigned())
        }
        OpCode::Xbxor32S32(o) => immediate!(
            o,
            32,
            Xor,
            i64::from(o.immediate.cast_signed()).cast_unsigned()
        ),
        OpCode::Xshl32U6(o) => immediate!(o, 32, ShiftLeft, u64::from(o.by)),
        OpCode::Xshr32UU6(o) => immediate!(o, 32, ShiftRight, u64::from(o.by)),
        OpCode::Xshr32SU6(o) => immediate!(o, 32, ShiftSigned, u64::from(o.by)),
        OpCode::Xneg32(o) => unary!(o, 32, Negate),
        OpCode::XBnot32(o) => unary!(o, 32, Not),
        OpCode::XAbs32(o) => unary!(o, 32, Absolute),
        OpCode::Bswap32(o) => unary!(o, 32, Swap),
        OpCode::Xclz32(o) => unary!(o, 32, Leading),
        OpCode::Xctz32(o) => unary!(o, 32, Trailing),
        OpCode::Xpopcnt32(o) => unary!(o, 32, Population),
        OpCode::Xbmask32(o) => unary!(o, 32, Mask),
        OpCode::BrIfXeq32(o) => {
            branch!(o, 32, Equal, state.registers[index(o.rhs.register)], false)
        }
        OpCode::BrIfXneq32(o) => branch!(
            o,
            32,
            Different,
            state.registers[index(o.rhs.register)],
            false
        ),
        OpCode::BrIfXslt32(o) => branch!(
            o,
            32,
            LessSigned,
            state.registers[index(o.rhs.register)],
            false
        ),
        OpCode::BrIfXslteq32(o) => branch!(
            o,
            32,
            LessEqualSigned,
            state.registers[index(o.rhs.register)],
            false
        ),
        OpCode::BrIfXult32(o) => {
            branch!(o, 32, Less, state.registers[index(o.rhs.register)], false)
        }
        OpCode::BrIfXulteq32(o) => branch!(
            o,
            32,
            LessEqual,
            state.registers[index(o.rhs.register)],
            false
        ),
        OpCode::BrIfXeq32I8(o) => branch!(
            o,
            32,
            Equal,
            Value::literal(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXeq32I32(o) => branch!(
            o,
            32,
            Equal,
            Value::literal(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXneq32I8(o) => branch!(
            o,
            32,
            Different,
            Value::literal(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXneq32I32(o) => branch!(
            o,
            32,
            Different,
            Value::literal(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXslt32I8(o) => branch!(
            o,
            32,
            LessSigned,
            Value::literal(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXslt32I32(o) => branch!(
            o,
            32,
            LessSigned,
            Value::literal(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXslteq32I8(o) => branch!(
            o,
            32,
            LessEqualSigned,
            Value::literal(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXslteq32I32(o) => branch!(
            o,
            32,
            LessEqualSigned,
            Value::literal(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXsgt32I8(o) => branch!(
            o,
            32,
            LessSigned,
            Value::literal(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            true
        ),
        OpCode::BrIfXsgt32I32(o) => branch!(
            o,
            32,
            LessSigned,
            Value::literal(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            true
        ),
        OpCode::BrIfXsgteq32I8(o) => branch!(
            o,
            32,
            LessEqualSigned,
            Value::literal(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            true
        ),
        OpCode::BrIfXsgteq32I32(o) => branch!(
            o,
            32,
            LessEqualSigned,
            Value::literal(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            true
        ),
        OpCode::BrIfXult32U8(o) => {
            branch!(o, 32, Less, Value::literal(u64::from(o.rhs)), false)
        }
        OpCode::BrIfXult32U32(o) => {
            branch!(o, 32, Less, Value::literal(u64::from(o.rhs)), false)
        }
        OpCode::BrIfXulteq32U8(o) => {
            branch!(o, 32, LessEqual, Value::literal(u64::from(o.rhs)), false)
        }
        OpCode::BrIfXulteq32U32(o) => {
            branch!(o, 32, LessEqual, Value::literal(u64::from(o.rhs)), false)
        }
        OpCode::BrIfXugt32U8(o) => {
            branch!(o, 32, Less, Value::literal(u64::from(o.rhs)), true)
        }
        OpCode::BrIfXugt32U32(o) => {
            branch!(o, 32, Less, Value::literal(u64::from(o.rhs)), true)
        }
        OpCode::BrIfXugteq32U8(o) => {
            branch!(o, 32, LessEqual, Value::literal(u64::from(o.rhs)), true)
        }
        OpCode::BrIfXugteq32U32(o) => {
            branch!(o, 32, LessEqual, Value::literal(u64::from(o.rhs)), true)
        }
        OpCode::Xmadd32(o) => {
            let product = arithmetic(
                engine,
                state.path,
                state.registers[index(o.lhs.register)],
                state.registers[index(o.rhs.register)],
                32,
                Arithmetic::Multiply,
            )?;
            state.registers[index(o.into.register)] = arithmetic(
                engine,
                state.path,
                product,
                state.registers[index(o.addend.register)],
                32,
                Arithmetic::Add,
            )?;
            Some(Flow::Next)
        }
        OpCode::XSelect32(o) => {
            let condition =
                state.registers[index(o.condition.register)].scalar()?;
            let zero = engine.equal(&condition, &Word::literal(0), 32);
            let yes = state.registers[index(o.if_true.register)].scalar()?;
            let no = state.registers[index(o.if_false.register)].scalar()?;
            let mut word = engine.select(zero, &no, &yes, 32);
            word.bits[32..].fill(0);
            state.registers[index(o.into.register)] = Value {
                word,
                open: 0,
                address: None,
            };
            Some(Flow::Next)
        }
        OpCode::Xand32U32(o) => {
            state.registers[index(o.lhs.register)] = arithmetic(
                engine,
                state.path,
                state.registers[index(o.lhs.register)],
                Value::literal(u64::from(o.rhs)),
                32,
                Arithmetic::And,
            )?;
            Some(Flow::Next)
        }
        OpCode::Xadd64U8(o) => immediate!(o, 64, Add, u64::from(o.immediate)),
        OpCode::Xadd64U32(o) => immediate!(o, 64, Add, u64::from(o.immediate)),
        OpCode::Xsub64U8(o) => {
            immediate!(o, 64, Subtract, u64::from(o.immediate))
        }
        OpCode::Xsub64U32(o) => {
            immediate!(o, 64, Subtract, u64::from(o.immediate))
        }
        OpCode::Xmul64S8(o) => {
            immediate!(o, 64, Multiply, i64::from(o.immediate).cast_unsigned())
        }
        OpCode::Xmul64S32(o) => immediate!(
            o,
            64,
            Multiply,
            i64::from(o.immediate.cast_signed()).cast_unsigned()
        ),
        OpCode::Xband64S8(o) => {
            immediate!(o, 64, And, i64::from(o.immediate).cast_unsigned())
        }
        OpCode::Xband64S32(o) => immediate!(
            o,
            64,
            And,
            i64::from(o.immediate.cast_signed()).cast_unsigned()
        ),
        OpCode::Xbor64S8(o) => {
            immediate!(o, 64, Or, i64::from(o.immediate).cast_unsigned())
        }
        OpCode::Xbor64S32(o) => immediate!(
            o,
            64,
            Or,
            i64::from(o.immediate.cast_signed()).cast_unsigned()
        ),
        OpCode::Xbxor64S8(o) => {
            immediate!(o, 64, Xor, i64::from(o.immediate).cast_unsigned())
        }
        OpCode::Xbxor64S32(o) => immediate!(
            o,
            64,
            Xor,
            i64::from(o.immediate.cast_signed()).cast_unsigned()
        ),
        OpCode::Xshl64U6(o) => immediate!(o, 64, ShiftLeft, u64::from(o.by)),
        OpCode::Xshr64UU6(o) => immediate!(o, 64, ShiftRight, u64::from(o.by)),
        OpCode::Xshr64SU6(o) => immediate!(o, 64, ShiftSigned, u64::from(o.by)),
        OpCode::Xneg64(o) => unary!(o, 64, Negate),
        OpCode::XBnot64(o) => unary!(o, 64, Not),
        OpCode::XAbs64(o) => unary!(o, 64, Absolute),
        OpCode::Bswap64(o) => unary!(o, 64, Swap),
        OpCode::Xclz64(o) => unary!(o, 64, Leading),
        OpCode::Xctz64(o) => unary!(o, 64, Trailing),
        OpCode::Xpopcnt64(o) => unary!(o, 64, Population),
        OpCode::Xbmask64(o) => unary!(o, 64, Mask),
        OpCode::BrIfXeq64(o) => {
            branch!(o, 64, Equal, state.registers[index(o.rhs.register)], false)
        }
        OpCode::BrIfXneq64(o) => branch!(
            o,
            64,
            Different,
            state.registers[index(o.rhs.register)],
            false
        ),
        OpCode::BrIfXslt64(o) => branch!(
            o,
            64,
            LessSigned,
            state.registers[index(o.rhs.register)],
            false
        ),
        OpCode::BrIfXslteq64(o) => branch!(
            o,
            64,
            LessEqualSigned,
            state.registers[index(o.rhs.register)],
            false
        ),
        OpCode::BrIfXult64(o) => {
            branch!(o, 64, Less, state.registers[index(o.rhs.register)], false)
        }
        OpCode::BrIfXulteq64(o) => branch!(
            o,
            64,
            LessEqual,
            state.registers[index(o.rhs.register)],
            false
        ),
        OpCode::BrIfXeq64I8(o) => branch!(
            o,
            64,
            Equal,
            Value::literal(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXeq64I32(o) => branch!(
            o,
            64,
            Equal,
            Value::literal(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXneq64I8(o) => branch!(
            o,
            64,
            Different,
            Value::literal(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXneq64I32(o) => branch!(
            o,
            64,
            Different,
            Value::literal(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXslt64I8(o) => branch!(
            o,
            64,
            LessSigned,
            Value::literal(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXslt64I32(o) => branch!(
            o,
            64,
            LessSigned,
            Value::literal(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXslteq64I8(o) => branch!(
            o,
            64,
            LessEqualSigned,
            Value::literal(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXslteq64I32(o) => branch!(
            o,
            64,
            LessEqualSigned,
            Value::literal(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXsgt64I8(o) => branch!(
            o,
            64,
            LessSigned,
            Value::literal(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            true
        ),
        OpCode::BrIfXsgt64I32(o) => branch!(
            o,
            64,
            LessSigned,
            Value::literal(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            true
        ),
        OpCode::BrIfXsgteq64I8(o) => branch!(
            o,
            64,
            LessEqualSigned,
            Value::literal(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            true
        ),
        OpCode::BrIfXsgteq64I32(o) => branch!(
            o,
            64,
            LessEqualSigned,
            Value::literal(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            true
        ),
        OpCode::BrIfXult64U8(o) => {
            branch!(o, 64, Less, Value::literal(u64::from(o.rhs)), false)
        }
        OpCode::BrIfXult64U32(o) => {
            branch!(o, 64, Less, Value::literal(u64::from(o.rhs)), false)
        }
        OpCode::BrIfXulteq64U8(o) => {
            branch!(o, 64, LessEqual, Value::literal(u64::from(o.rhs)), false)
        }
        OpCode::BrIfXulteq64U32(o) => {
            branch!(o, 64, LessEqual, Value::literal(u64::from(o.rhs)), false)
        }
        OpCode::BrIfXugt64U8(o) => {
            branch!(o, 64, Less, Value::literal(u64::from(o.rhs)), true)
        }
        OpCode::BrIfXugt64U32(o) => {
            branch!(o, 64, Less, Value::literal(u64::from(o.rhs)), true)
        }
        OpCode::BrIfXugteq64U8(o) => {
            branch!(o, 64, LessEqual, Value::literal(u64::from(o.rhs)), true)
        }
        OpCode::BrIfXugteq64U32(o) => {
            branch!(o, 64, LessEqual, Value::literal(u64::from(o.rhs)), true)
        }
        OpCode::Xmadd64(o) => {
            let product = arithmetic(
                engine,
                state.path,
                state.registers[index(o.lhs.register)],
                state.registers[index(o.rhs.register)],
                64,
                Arithmetic::Multiply,
            )?;
            state.registers[index(o.into.register)] = arithmetic(
                engine,
                state.path,
                product,
                state.registers[index(o.addend.register)],
                64,
                Arithmetic::Add,
            )?;
            Some(Flow::Next)
        }
        OpCode::XSelect64(o) => {
            let condition =
                state.registers[index(o.condition.register)].scalar()?;
            let zero = engine.equal(&condition, &Word::literal(0), 64);
            let yes = state.registers[index(o.if_true.register)].scalar()?;
            let no = state.registers[index(o.if_false.register)].scalar()?;
            let mut word = engine.select(zero, &no, &yes, 64);
            word.bits[64..].fill(0);
            state.registers[index(o.into.register)] = Value {
                word,
                open: 0,
                address: None,
            };
            Some(Flow::Next)
        }
        OpCode::Xand64U32(o) => {
            state.registers[index(o.lhs.register)] = arithmetic(
                engine,
                state.path,
                state.registers[index(o.lhs.register)],
                Value::literal(u64::from(o.rhs)),
                64,
                Arithmetic::And,
            )?;
            Some(Flow::Next)
        }
        OpCode::Zext8(o) => unary!(o, 8, ZeroExtend),
        OpCode::Sext8(o) => unary!(o, 8, SignExtend),
        OpCode::Zext16(o) => unary!(o, 16, ZeroExtend),
        OpCode::Sext16(o) => unary!(o, 16, SignExtend),
        OpCode::Zext32(o) => unary!(o, 32, ZeroExtend),
        OpCode::Sext32(o) => unary!(o, 32, SignExtend),
        OpCode::XLoad8U32O32(o) => read!(o, 1, false, false),
        OpCode::XLoad8S32O32(o) => read!(o, 1, true, false),
        OpCode::XLoad16LeU32O32(o) => read!(o, 2, false, false),
        OpCode::XLoad16LeS32O32(o) => read!(o, 2, true, false),
        OpCode::XLoad32LeO32(o) => read!(o, 4, false, false),
        OpCode::XLoad64LeO32(o) => read!(o, 8, false, false),
        OpCode::XStore8O32(o) => write!(o, 1, false),
        OpCode::XStore16LeO32(o) => write!(o, 2, false),
        OpCode::XStore32LeO32(o) => write!(o, 4, false),
        OpCode::XStore64LeO32(o) => write!(o, 8, false),
        OpCode::XLoad16BeU32O32(o) => read!(o, 2, false, true),
        OpCode::XLoad16BeS32O32(o) => read!(o, 2, true, true),
        OpCode::XLoad32BeO32(o) => read!(o, 4, false, true),
        OpCode::XLoad64BeO32(o) => read!(o, 8, false, true),
        OpCode::XStore16BeO32(o) => write!(o, 2, true),
        OpCode::XStore32BeO32(o) => write!(o, 4, true),
        OpCode::XStore64BeO32(o) => write!(o, 8, true),
        OpCode::XLoad8U32O64(o) => read!(o, 1, false, false),
        OpCode::XLoad8S32O64(o) => read!(o, 1, true, false),
        OpCode::XLoad16LeU32O64(o) => read!(o, 2, false, false),
        OpCode::XLoad16LeS32O64(o) => read!(o, 2, true, false),
        OpCode::XLoad32LeO64(o) => read!(o, 4, false, false),
        OpCode::XLoad64LeO64(o) => read!(o, 8, false, false),
        OpCode::XStore8O64(o) => write!(o, 1, false),
        OpCode::XStore16LeO64(o) => write!(o, 2, false),
        OpCode::XStore32LeO64(o) => write!(o, 4, false),
        OpCode::XStore64LeO64(o) => write!(o, 8, false),
        OpCode::XLoad32LeS64O32(o) => read!(o, 4, true, false),
        OpCode::XLoad32LeS64O64(o) => read!(o, 4, true, false),
        OpCode::XLoad32BeS64O32(o) => read!(o, 4, true, true),

        _ => None,
    }
}

fn landing<Ir: Program + ?Sized>(ir: &Ir, site: Site) -> bool {
    site.record < ir.records()
        && site.index < ir.length(site.record)
        && ir.at(site).is_some()
}

fn push<M: Memory + ?Sized>(
    engine: &mut Engine<'_, M>,
    pending: &mut Vec<State>,
    state: &State,
    path: u32,
    target: u32,
) -> bool {
    if path == 0 {
        return true;
    }
    if pending.len().saturating_add(1) >= wide(engine.options.paths)
        || pending.try_reserve(1).is_err()
    {
        engine.fail(3);
        return false;
    }
    let mut fork = state.clone();
    fork.path = path;
    fork.site.index = target;
    pending.push(fork);
    engine.result.paths = engine.result.paths.saturating_add(1);
    true
}

fn walk<Ir: Program + ?Sized, M: Memory + ?Sized>(
    engine: &mut Engine<'_, M>,
    ir: &Ir,
    root: u32,
    rules: &[Rule],
    site: &mut Site,
    memory_input: bool,
    externals: &BTreeMap<Vec<u8>, External>,
) {
    let Some(sp) = stack_register() else {
        engine.fail(2);
        return;
    };
    let Some(record) = ir.record(root) else {
        engine.fail(4);
        return;
    };
    if root >= ir.records()
        || record.ordinal != root
        || record.steps != ir.length(root)
        || record.answers.is_some_and(|count| count != 1)
    {
        engine.fail(4);
        return;
    }
    let Some((arguments, answers)) = scalar_slots(ir, root) else {
        engine.fail(2);
        return;
    };
    if arguments > engine.arguments.len()
        || answers != 1
        || (memory_input && arguments != 1)
    {
        engine.fail(2);
        return;
    }
    let mut state = State {
        site: Site {
            record: root,
            index: 0,
        },
        path: 1,
        registers: [Value::empty(); Register::WIDTH],
        frame: 0,
        held: alloc::vec![0],
        read_only: BTreeSet::new(),
        regions: BTreeMap::new(),
        objects: BTreeMap::new(),
        memory: BTreeMap::new(),
        slots: BTreeMap::new(),
        calls: Vec::new(),
    };
    if memory_input {
        let bytes = (engine.arguments.len() * 8) as u32;
        state.held = alloc::vec![bytes, 0];
        state.read_only.insert(0);
        state.frame = 1;
        state.registers[0] = Value::pointer(Address {
            frame: 0,
            offset: -i64::from(bytes),
        });
        for (word, argument) in engine.arguments.iter().enumerate() {
            for byte in 0..8 {
                let mut bits = [0; 8];
                bits.copy_from_slice(&argument.bits[byte * 8..byte * 8 + 8]);
                state.memory.insert(
                    (0, (word * 8 + byte) as i64 - i64::from(bytes)),
                    Byte { bits, open: 0, value: None },
                );
            }
        }
    } else {
        for argument in 0..arguments {
            state.registers[argument].word = engine.arguments[argument];
        }
    }
    state.registers[sp] = Value::pointer(Address {
        frame: state.frame,
        offset: 0,
    });
    engine.result.paths = 1;
    let mut pending = alloc::vec![state];
    while let Some(mut state) = pending.pop() {
        while state.path != 0 && engine.result.status == 0 {
            *site = state.site;
            engine.result.instruction =
                ir.counter(state.site).unwrap_or(state.site.index);
            engine.result.steps = engine.result.steps.saturating_add(1);
            if engine.result.steps > engine.options.steps || !engine.spend() {
                engine.fail(3);
                break;
            }
            let Some(op) =
                ir.at(state.site).filter(|_| landing(ir, state.site))
            else {
                engine.fail(2);
                break;
            };
            let Some(flow) = execute(engine, ir, &mut state, op, externals) else {
                engine.fail(2);
                break;
            };
            if engine.result.status != 0 {
                break;
            }
            match flow {
                Flow::Next => {
                    state.site.index = state.site.index.saturating_add(1)
                }
                Flow::Branch { condition, target } => {
                    if !landing(
                        ir,
                        Site {
                            record: state.site.record,
                            index: target,
                        },
                    ) {
                        engine.fail(2);
                        break;
                    }
                    let taken = engine.apply(AND, state.path, condition);
                    let other = engine.invert(condition);
                    let rest = engine.apply(AND, state.path, other);
                    if taken != 0 && rest != 0 {
                        if !push(engine, &mut pending, &state, taken, target) {
                            break;
                        }
                    } else if taken != 0 {
                        state.site.index = target;
                        state.path = taken;
                        continue;
                    }
                    state.path = rest;
                    state.site.index = state.site.index.saturating_add(1);
                }
                Flow::Table { value, arms } => {
                    if arms.is_empty() {
                        engine.fail(2);
                        break;
                    }
                    let last = arms.len() - 1;
                    let mut remainder = state.path;
                    let mut selected = None;
                    for (ordinal, arm) in arms.iter().enumerate() {
                        let Some(target) = *arm else {
                            engine.fail(2);
                            break;
                        };
                        if !landing(
                            ir,
                            Site {
                                record: state.site.record,
                                index: target,
                            },
                        ) {
                            engine.fail(2);
                            break;
                        }
                        let path = if ordinal == last {
                            remainder
                        } else {
                            let equal = engine.equal(
                                &value,
                                &Word::literal(
                                    u64::try_from(ordinal).unwrap_or(u64::MAX),
                                ),
                                32,
                            );
                            let path = engine.apply(AND, remainder, equal);
                            let other = engine.invert(equal);
                            remainder = engine.apply(AND, remainder, other);
                            path
                        };
                        if path != 0 {
                            if selected.is_none() {
                                selected = Some((path, target));
                            } else if !push(
                                engine,
                                &mut pending,
                                &state,
                                path,
                                target,
                            ) {
                                break;
                            }
                        }
                    }
                    if let Some((path, target)) = selected {
                        state.path = path;
                        state.site.index = target;
                    } else {
                        state.path = 0;
                    }
                }
                Flow::Call { target, arguments } => {
                    if ir.external(target).is_some() {
                        if ir.record(target).is_none_or(|record| record.ordinal != target || record.steps != 0)
                            || ir.length(target) != 0
                            || external_call(engine, ir, &mut state, externals, target, &arguments).is_none()
                        {
                            engine.fail(2);
                            break;
                        }
                        state.site.index = state.site.index.saturating_add(1);
                        continue;
                    }
                    let Some(record) = ir.record(target) else {
                        engine.fail(2);
                        break;
                    };
                    let Some((_, answers)) = scalar_slots(ir, target) else {
                        engine.fail(2);
                        break;
                    };
                    if target >= ir.records()
                        || record.ordinal != target
                        || record.steps != ir.length(target)
                        || record.steps == 0
                        || record
                            .answers
                            .is_some_and(|count| wide(count) != answers)
                    {
                        engine.fail(2);
                        break;
                    }
                    if state.calls.try_reserve(1).is_err()
                        || state.held.try_reserve(1).is_err()
                    {
                        engine.fail(3);
                        break;
                    }
                    let resume = Site {
                        record: state.site.record,
                        index: state.site.index.saturating_add(1),
                    };
                    state.calls.push(Call {
                        resume,
                        frame: state.frame,
                        registers: state.registers,
                        answers,
                    });
                    state.frame = state.held.len();
                    state.held.push(0);
                    for (argument, value) in arguments.into_iter().enumerate() {
                        state.registers[argument] = value;
                    }
                    state.registers[sp] = Value::pointer(Address {
                        frame: state.frame,
                        offset: 0,
                    });
                    state.site = Site {
                        record: target,
                        index: 0,
                    };
                }
                Flow::Return => {
                    if state.held[state.frame] != 0
                        || state.registers[sp].address
                            != Some(Address {
                                frame: state.frame,
                                offset: 0,
                            })
                    {
                        engine.fail(2);
                        break;
                    }
                    if let Some(call) = state.calls.pop() {
                        let answers = call.answers;
                        let expired = state.frame;
                        if state.registers[..answers].iter().any(|value| {
                            value
                                .address
                                .is_some_and(|address| address.frame == expired)
                        }) || state.memory.iter().any(
                            |(&(frame, _), byte)| {
                                frame != expired
                                    && byte.value.is_some_and(|value| {
                                        value.address.is_some_and(|address| {
                                            address.frame == expired
                                        })
                                    })
                            },
                        ) {
                            engine.fail(2);
                            break;
                        }
                        let preserved = saved::banked(saved::every())
                            .expect("format saved register set");
                        for register in preserved.iter() {
                            state.registers[index(register)] =
                                call.registers[index(register)];
                        }
                        for register in 0..Register::WIDTH {
                            if register >= answers
                                && register != sp
                                && !preserved.contains(
                                    Register::named(
                                        u8::try_from(register)
                                            .unwrap_or(u8::MAX),
                                    )
                                    .expect("format register ordinal"),
                                )
                            {
                                state.registers[register] = Value::empty();
                            }
                        }
                        state.registers[sp] = call.registers[sp];
                        state.held[expired] = 0;
                        state.memory.retain(|&(frame, _), _| frame != expired);
                        state.slots.retain(|&(frame, _), _| frame != expired);
                        state.frame = call.frame;
                        state.site = call.resume;
                    } else {
                        let output = state.registers[0];
                        if let Some(output) = output.scalar() {
                            engine.finish_word(&output, state.path, rules);
                        } else if output.defined_scalar() && rules.iter().all(|rule| {
                            rule.expected == 0 && rule.projections[..wide(rule.projection_count)]
                                .iter().all(|projection| projection.mask == 0)
                        }) {
                            engine.covered = engine.apply(OR, engine.covered, state.path);
                        } else {
                            engine.fail(2);
                        }
                        break;
                    }
                }
            }
        }
        if engine.result.status != 0 {
            break;
        }
    }
    if engine.result.status == 0 && engine.covered != 1 {
        engine.fail(2);
    }
}

pub(crate) fn analyze<Ir: Program + ?Sized, M: Memory + ?Sized>(
    ir: &Ir,
    record: u32,
    rules: &[Rule],
    options: Options,
    memory: &M,
    memory_input: bool,
    externals: &BTreeMap<Vec<u8>, External>,
) -> Analyzed {
    let mut result = Analyzed {
        outcome: Outcome::default(),
        site: Site { record, index: 0 },
    };
    if !crate::engine::parameters(rules, options) {
        result.outcome.status = 4;
        return result;
    }
    {
        let Some(mut engine) =
            Engine::new(memory, &mut result.outcome, options, 1, false)
        else {
            result.outcome.status = 3;
            return result;
        };
        engine.inputs();
        if engine.result.status == 0 {
            walk(
                &mut engine,
                ir,
                record,
                rules,
                &mut result.site,
                memory_input,
                externals,
            );
        }
        engine.result.nodes = engine.used;
    }
    result
}
