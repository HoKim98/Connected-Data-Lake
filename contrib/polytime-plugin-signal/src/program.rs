// SPDX-License-Identifier: GPL-2.0-or-later
use alloc::{collections::{BTreeMap, BTreeSet}, vec::Vec};
use polyasm_format::{
    executable::{
        AbiParam, AtomicOperation, INTEGER_ARGUMENT_REGISTERS, Opcode, ScalarType,
    },
    frame,
    ir::{External, ExternalAccess, ExternalField, ExternalLength, ExternalReturn, Program, Site},
    operands::OpCode,
    register::Register,
    saved,
};

use crate::{
    engine::{AND, Engine, Memory, OR, SCALAR, Word, XOR, narrow, wide},
    types::{Options, Outcome, Rule},
};

mod partial;
mod range;

#[derive(Copy, Clone, PartialEq, Eq)]
struct Address {
    frame: usize,
    offset: i64,
    end: bool,
    nullable: bool,
}

#[derive(Copy, Clone)]
struct Value {
    word: Word,
    open: u64,
    address: Option<Address>,
    function: Option<u32>,
    identity: u64,
    range: Option<range::Domain>,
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
            function: None,
            identity: 0,
            range: None,
        }
    }

    fn pointer(address: Address) -> Self {
        Self {
            word: Word::literal(0),
            open: 0,
            address: Some(address),
            function: None,
            identity: 0,
            range: None,
        }
    }

    fn scalar(self) -> Option<Word> {
        (self.address.is_none() && self.function.is_none() && self.word.kind == SCALAR)
            .then_some(self.word)
    }

    fn defined_scalar(self) -> bool {
        self.address.is_none() && self.function.is_none() && matches!(self.word.kind, SCALAR | 4)
    }
}

#[derive(Copy, Clone)]
struct Byte {
    bits: [u32; 8],
    open: u8,
    value: Option<Value>,
    position: u8,
}

#[derive(Clone)]
struct Call {
    resume: Site,
    frame: usize,
    registers: [Value; Register::WIDTH],
    answers: usize,
    result_range: Option<(u64, u64)>,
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
    extents: BTreeMap<usize, (u32, u32)>,
    fields: BTreeMap<usize, Vec<ExternalField>>,
    base_only: BTreeSet<usize>,
    objects: BTreeMap<Vec<u8>, usize>,
    origins: BTreeMap<usize, usize>,
    owned: BTreeSet<usize>,
    exclusive: Option<Address>,
    memory: BTreeMap<(usize, i64), Byte>,
    known: BTreeMap<u32, u32>,
    examined: BTreeSet<u32>,
    examined_path: u32,
    constants: Vec<u8>,
    slots: BTreeMap<(usize, u16), Value>,
    calls: Vec<Call>,
    next_identity: u64,
}

#[derive(Copy, Clone)]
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

#[derive(Copy, Clone)]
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
        let mut result = partial::unary(engine, value, width, operation)?;
        if matches!(operation, Unary::ZeroExtend)
            && range::domain(value, 64)?.maximum() <= u64::MAX >> (64 - width)
        {
            result.identity = value.identity;
            result.range = value.range;
        }
        return Some(result);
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
        function: None,
        identity: 0,
        range: None,
    })
}

enum Flow {
    Next,
    Branch { condition: Option<u32>, target: u32, extent: Option<Extent>, present: Option<(usize, bool)>, scalar: Option<range::Refinement> },
    Split { identity: u64, values: range::Domain },
    Concrete { register: usize, word: Word, width: usize },
    Table { value: Word, arms: Vec<Option<u32>> },
    Call { target: u32, arguments: Vec<Value>, result_range: Option<(u64, u64)> },
    Return,
}

#[derive(Copy, Clone)]
struct Extent {
    frame: usize,
    taken: (i64, i64),
    rest: (i64, i64),
}

fn extent_branch(state: &State, left: Value, right: Value, width: usize,
    operation: Arithmetic, target: u32) -> Option<Flow>
{
    let (left, right) = (left.address?, right.address?);
    if width != 64 || left.frame != right.frame || left.end == right.end { return None; }
    let &(minimum, maximum) = state.extents.get(&left.frame)?;
    let held = i64::from(*state.held.get(left.frame)?);
    let (end, at) = if left.end { (left, right) } else { (right, left) };
    let at = at.offset.checked_add(held)?;
    if !(0..=held).contains(&at) { return None; }
    let at = at.checked_sub(end.offset)?;
    let all = (i64::MIN, i64::MAX);
    let (taken, rest) = match (operation, left.end) {
        (Arithmetic::Less, false) => ((at.checked_add(1)?, i64::MAX), (i64::MIN, at)),
        (Arithmetic::LessEqual, false) => ((at, i64::MAX), (i64::MIN, at.checked_sub(1)?)),
        (Arithmetic::Less, true) => ((i64::MIN, at.checked_sub(1)?), (at, i64::MAX)),
        (Arithmetic::LessEqual, true) => ((i64::MIN, at), (at.checked_add(1)?, i64::MAX)),
        (Arithmetic::Equal, _) => ((at, at), all),
        (Arithmetic::Different, _) => (all, (at, at)),
        _ => return None,
    };
    let possible = |range: (i64, i64)| range.0.max(i64::from(minimum)) <= range.1.min(i64::from(maximum));
    let exact = minimum == maximum && i64::from(minimum) == at;
    let condition = match operation {
        Arithmetic::Equal if exact => Some(1),
        Arithmetic::Different if exact => Some(0),
        _ if !possible(taken) => Some(0),
        _ if !possible(rest) => Some(1),
        _ => None,
    };
    Some(Flow::Branch { condition, target, extent: Some(Extent { frame: left.frame, taken, rest }), present: None, scalar: None })
}

fn presence_branch(left: Value, right: Value, width: usize,
    operation: Arithmetic, target: u32) -> Option<Flow>
{
    if width != 64 || !matches!(operation, Arithmetic::Equal | Arithmetic::Different) { return None; }
    let (pointer, scalar) = if left.address.is_some() { (left, right) } else { (right, left) };
    let address = pointer.address?;
    if scalar.scalar()?.constant(64)? != 0 || address.end { return None; }
    let present = matches!(operation, Arithmetic::Different);
    Some(Flow::Branch { condition: (!address.nullable).then_some(u32::from(present)),
        target, extent: None, present: address.nullable.then_some((address.frame, present)), scalar: None })
}

fn refine_presence(state: &mut State, presence: Option<(usize, bool)>, taken: bool) {
    if let Some((frame, present_on_taken)) = presence {
        let present = taken == present_on_taken;
        if !present { state.owned.remove(&frame); }
        let refine = |value: &mut Value| {
            if value.address.is_some_and(|address| address.frame == frame && address.nullable) {
                if present { value.address.as_mut().unwrap().nullable = false; }
                else { *value = Value::literal(0); }
            }
        };
        for value in &mut state.registers { refine(value); }
        for value in state.slots.values_mut() { refine(value); }
        for byte in state.memory.values_mut() {
            if let Some(value) = byte.value.as_mut() { refine(value); }
        }
        for call in &mut state.calls {
            for value in &mut call.registers { refine(value); }
        }
    }
}

fn refine_extent(state: &mut State, extent: Option<Extent>, taken: bool) {
    if let Some(extent) = extent {
        let range = if taken { extent.taken } else { extent.rest };
        if let Some((minimum, maximum)) = state.extents.get_mut(&extent.frame) {
            let low = i64::from(*minimum).max(range.0);
            let high = i64::from(*maximum).min(range.1);
            if low > high { state.path = 0; } else {
                *minimum = low as u32;
                *maximum = high as u32;
            }
        }
    }
}

pub(crate) struct Analyzed {
    pub(crate) outcome: Outcome,
    pub(crate) site: Site,
    pub(crate) arguments: Vec<u64>,
}

#[derive(Clone, Copy)]
pub(crate) struct Frame {
    pub(crate) inputs: usize,
    pub(crate) outputs: usize,
    pub(crate) owned: bool,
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
    if right.address.is_some() && left.address.is_none()
        && matches!(operation, Arithmetic::Add)
    {
        return arithmetic(engine, path, right, left, width, operation);
    }
    if let (Some(left), Some(right)) = (left.address, right.address) {
        if width == 64 && left.frame == right.frame && left.end == right.end {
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
        if address.end || address.nullable { return None; }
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
        if let Some(answer) = range::comparison(left, right, width, operation) {
            return Some(Value::literal(u64::from(answer)));
        }
        let result = partial::arithmetic(engine, path, left, right, width, operation)?;
        return Some(range::arithmetic(result, left, right, width, operation));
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
        function: None,
        identity: 0,
        range: None,
    })
}

fn address(
    state: &State,
    base: Value,
    displacement: i64,
    bytes: usize,
) -> Option<Address> {
    let mut address = base.address?;
    if address.end || address.nullable { return None; }
    let held = *state.held.get(address.frame)?;
    if state.base_only.contains(&address.frame) && address.offset != -i64::from(held) {
        return None;
    }
    address.offset = address.offset.checked_add(displacement)?;
    let end = address.offset.checked_add(i64::try_from(bytes).ok()?)?;
    if let Some(&(minimum, _)) = state.extents.get(&address.frame) {
        return (address.offset >= -i64::from(held)
            && end.checked_add(i64::from(held))? <= i64::from(minimum)).then_some(address);
    }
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
        if state.fields.contains_key(&at.frame) {
            let field = field(state, at, bytes, false)?;
            let within = at.offset + i64::from(state.held[at.frame]) - i64::from(field.offset);
            match field.value.as_ref()? {
                ExternalReturn::Unconstrained => {
                    result.open = u64::MAX >> (64 - bytes * 8);
                }
                ExternalReturn::Constant(value) => {
                    if field.length > 8 { return None; }
                    let value = value.to_le_bytes();
                    for byte in 0..bytes {
                        let into = if big { bytes - byte - 1 } else { byte } * 8;
                        let scalar = Word::literal(u64::from(*value.get(usize::try_from(within).ok()? + byte)?));
                        result.word.bits[into..into + 8].copy_from_slice(&scalar.bits[..8]);
                    }
                }
                ExternalReturn::Address { symbol, offset } => {
                    if within != 0 || bytes != field.length as usize || signed || big { return None; }
                    let frame = *state.objects.get(symbol)?;
                    return Some(Value::pointer(Address { frame, end: false, nullable: false,
                        offset: i64::from(*offset) - i64::from(*state.held.get(frame)?) }));
                }
                ExternalReturn::End { symbol } => {
                    if within != 0 || bytes != field.length as usize || signed || big { return None; }
                    let frame = *state.objects.get(symbol)?;
                    state.extents.get(&frame)?;
                    return Some(Value::pointer(Address { frame, offset: 0, end: true, nullable: false }));
                }
                ExternalReturn::Argument(_) | ExternalReturn::Instance { .. }
                | ExternalReturn::Owned { .. } => return None,
            }
        } else if let Some(&(readable, _)) = state.regions.get(&at.frame) {
            if !readable { return None; }
            result.open = u64::MAX >> (64 - bytes * 8);
        } else {
        if bytes == 8 && at.offset.rem_euclid(8) == 0 {
            if let Some(value) = state.memory.get(&(at.frame, at.offset))?.value
            {
                if !big && !signed && (0..8).all(|byte| {
                    state.memory.get(&(at.frame, at.offset + byte)).is_some_and(|cell|
                        cell.position == byte as u8 && cell.value.is_some_and(|held|
                            held.identity == value.identity && held.address == value.address
                                && held.function == value.function))
                }) {
                    return Some(value);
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
    if state.fields.contains_key(&at.frame) {
        field(state, at, bytes, true)?;
        return value.defined_scalar().then_some(());
    }
    if let Some(&(_, writable)) = state.regions.get(&at.frame) {
        return (writable && value.defined_scalar())
            .then_some(());
    }
    if state.read_only.contains(&at.frame) {
        return None;
    }
    if big && (value.address.is_some() || value.function.is_some()) {
        return None;
    }
    if (value.address.is_some() || value.function.is_some())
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
            .is_some_and(|value| value.address.is_some() || value.function.is_some())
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
                position: (source / 8) as u8,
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

fn copy_memory<Ir: Program + ?Sized, M: Memory + ?Sized>(
    engine: &mut Engine<'_, M>, ir: &Ir, state: &mut State,
    destination: Value, source: Value, bytes: usize, snapshot: bool,
) -> Option<()> {
    if bytes == 0 { return Some(()); }
    let to = address(state, destination, 0, bytes)?;
    let from = address(state, source, 0, bytes)?;
    let overlap = to.frame == from.frame
        && to.offset < from.offset.checked_add(i64::try_from(bytes).ok()?)?
        && from.offset < to.offset.checked_add(i64::try_from(bytes).ok()?)?;
    let width = if overlap && !snapshot { 1 } else { 8 };
    let mut held = Vec::new();
    if snapshot { held.try_reserve(bytes.div_ceil(width)).ok()?; }
    for offset in (0..bytes).step_by(width) {
        if !engine.spend() { return None; }
        let length = (bytes - offset).min(width);
        let offset = i64::try_from(offset).ok()?;
        let value = load(ir, state, source, offset, length, false, false, 64)?;
        if snapshot { held.push((offset, length, value)); }
        else { store(state, destination, offset, length, false, value)?; }
    }
    for (offset, length, value) in held {
        if !engine.spend() { return None; }
        store(state, destination, offset, length, false, value)?;
    }
    Some(())
}

fn field(state: &State, at: Address, bytes: usize, write: bool) -> Option<&ExternalField> {
    if !bytes.is_power_of_two() || bytes > 8 { return None; }
    let offset = u32::try_from(at.offset.checked_add(i64::from(*state.held.get(at.frame)?))?).ok()?;
    let bytes = u32::try_from(bytes).ok()?;
    if offset % bytes != 0 { return None; }
    let end = offset.checked_add(bytes)?;
    state.fields.get(&at.frame)?.iter().find(|field| {
        let widths = if write { field.write } else { field.read };
        widths & (1 << bytes.trailing_zeros()) != 0 && offset >= field.offset
            && field.offset.checked_add(field.length).is_some_and(|limit| end <= limit)
    })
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
        end: false,
        nullable: false,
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
            end: false,
            nullable: false,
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
        end: false,
        nullable: false,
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
    if state.regions.contains_key(&at.frame) || state.fields.contains_key(&at.frame) {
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
                function: None,
                identity: 0,
                range: None,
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
        External::Range { alignment, maximum, .. } => (*alignment, *maximum),
        External::Fields { alignment, length, .. } => (*alignment, *length),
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
                        Byte { bits, open: 0, value: None, position: 0 });
                }
            }
            External::Region { readable, writable, .. } => {
                state.regions.insert(frame, (*readable, *writable));
            }
            External::Range { readable, writable, maximum, .. } => {
                state.regions.insert(frame, (*readable, *writable));
                state.extents.insert(frame, (0, *maximum));
            }
            External::Fields { fields, base_only, .. } => {
                let mut previous = 0;
                for (index, field) in fields.iter().enumerate() {
                    let end = field.offset.checked_add(field.length)?;
                    if field.length == 0 || field.offset < previous || end > length
                        || field.read & !15 != 0 || field.write & !15 != 0
                    { return None; }
                    let unconstrained = matches!(field.value, Some(ExternalReturn::Unconstrained));
                    if field.write != 0 && !unconstrained { return None; }
                    if fields[..index].iter().any(|prior| {
                        prior.offset + prior.length > field.offset
                            && !(unconstrained && matches!(prior.value, Some(ExternalReturn::Unconstrained)))
                    }) { return None; }
                    if let Some(ExternalReturn::Address { symbol, offset }) = &field.value {
                        if !matches!(field.length, 4 | 8) || field.write != 0 { return None; }
                        object(state, externals, symbol, *offset)?;
                    }
                    if let Some(ExternalReturn::End { symbol }) = &field.value {
                        if !matches!(field.length, 4 | 8) || field.write != 0 { return None; }
                        let target = object(state, externals, symbol, 0)?.address?;
                        state.extents.get(&target.frame)?;
                    }
                    previous = field.offset;
                }
                state.fields.insert(frame, fields.clone());
                if *base_only { state.base_only.insert(frame); }
            }
            _ => return None,
        }
        frame
    };
    Some(Value::pointer(Address { frame, offset: i64::from(offset) - i64::from(length), end: false, nullable: false }))
}

fn instance(state: &mut State, externals: &BTreeMap<Vec<u8>, External>,
    symbol: &[u8], nullable: bool) -> Option<Value>
{
    if !matches!(externals.get(symbol)?, External::Region { .. } | External::Fields { .. }) { return None; }
    let prototype = object(state, externals, symbol, 0)?.address?;
    let length = *state.held.get(prototype.frame)?;
    let frame = state.held.len();
    state.held.try_reserve(1).ok()?;
    state.held.push(length);
    state.origins.insert(frame, prototype.frame);
    if let Some(permissions) = state.regions.get(&prototype.frame).copied() {
        state.regions.insert(frame, permissions);
    }
    if let Some(fields) = state.fields.get(&prototype.frame).cloned() {
        state.fields.insert(frame, fields);
    }
    if state.base_only.contains(&prototype.frame) { state.base_only.insert(frame); }
    Some(Value::pointer(Address { frame, offset: -i64::from(length), end: false, nullable }))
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
        let (minimum, maximum) = match access.length {
            ExternalLength::Bytes(bytes) => (u64::from(bytes), u64::from(bytes)),
            ExternalLength::Argument(index) => {
                let range = range::domain(*inputs.get(usize::try_from(index).ok()?)?, 64)?;
                (range.minimum(), range.maximum())
            }
            ExternalLength::BoundedArgument { argument, minimum, maximum } => {
                let range = range::domain(*inputs.get(usize::try_from(argument).ok()?)?, 64)?;
                if range.minimum() < u64::from(minimum) || range.maximum() > u64::from(maximum) { return None; }
                (range.minimum(), range.maximum())
            }
        };
        let minimum = usize::try_from(minimum).ok()?;
        let length = usize::try_from(maximum).ok()?;
        if length == 0 { continue; }
        let at = address(state, base, 0, length)?;
        if access.write {
            if state.read_only.contains(&at.frame)
                || state.regions.get(&at.frame).is_some_and(|&(_, write)| !write)
            { return None; }
            if state.fields.contains_key(&at.frame) {
                for offset in (0..length).step_by(8) {
                    let bytes = (length - offset).min(8);
                    let at = address(state, base, i64::try_from(offset).ok()?, bytes)?;
                    field(state, at, bytes, true)?;
                }
            }
            writes.push((base, minimum, length));
        } else {
            for offset in (0..length).step_by(8) {
                if !engine.spend() { return None; }
                let value = load(ir, state, base, i64::try_from(offset).ok()?,
                    (length - offset).min(8), false, false, 64)?;
                if !value.defined_scalar() { return None; }
            }
        }
    }
    for (base, minimum, length) in writes {
        if minimum != length {
            for offset in 0..length {
                if !engine.spend() { return None; }
                let at = address(state, base, i64::try_from(offset).ok()?, 1)?;
                if offset < minimum || state.memory.contains_key(&(at.frame, at.offset)) {
                    store(state, base, i64::try_from(offset).ok()?, 1, false, Value::unconstrained())?;
                }
            }
            continue;
        }
        for offset in (0..length).step_by(8) {
            if !engine.spend() { return None; }
            store(state, base, i64::try_from(offset).ok()?, (length - offset).min(8),
                false, Value::unconstrained())?;
        }
    }
    Some(())
}

fn owned(state: &mut State, externals: &BTreeMap<Vec<u8>, External>,
    symbol: &[u8], nullable: bool) -> Option<Value>
{
    let value = instance(state, externals, symbol, nullable)?;
    state.owned.insert(value.address?.frame);
    Some(value)
}

fn consume(state: &mut State, value: Value, objects: &[Vec<u8>]) -> Option<()> {
    let address = value.address?;
    if address.end || address.nullable
        || address.offset != -i64::from(*state.held.get(address.frame)?)
    { return None; }
    let origin = *state.origins.get(&address.frame)?;
    if !objects.iter().any(|symbol| state.objects.get(symbol) == Some(&origin))
        || !state.owned.remove(&address.frame)
    { return None; }
    let retire = |value: &mut Value| {
        if value.address.is_some_and(|held| held.frame == address.frame) {
            *value = Value::empty();
        }
    };
    for value in &mut state.registers { retire(value); }
    for value in state.slots.values_mut() { retire(value); }
    for byte in state.memory.values_mut() {
        if let Some(value) = byte.value.as_mut() { retire(value); }
    }
    for call in &mut state.calls {
        for value in &mut call.registers { retire(value); }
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
) -> Option<Flow> {
    let symbol = ir.external(target)?;
    let (arguments, answers) = scalar_slots(ir, target)?;
    if answers > 1 || explicit.len() > arguments { return None; }
    let mut inputs = state.registers;
    for (index, value) in explicit.iter().copied().enumerate() { inputs[index] = value; }
    if inputs[..arguments].iter().any(|value| value.word.kind == 0) { return None; }
    let mut declaration = externals.get(symbol)?;
    let mut exclusive_call = false;
    loop {
        if !engine.spend() { return None; }
        match declaration {
            External::ByObject { argument, cases } => {
                let address = inputs.get(usize::try_from(*argument).ok()?)
                    .filter(|_| (*argument as usize) < arguments)?.address?;
                if address.end || address.nullable || address.offset != -i64::from(*state.held.get(address.frame)?) {
                    return None;
                }
                let origin = state.origins.get(&address.frame).copied().unwrap_or(address.frame);
                declaration = &cases.iter().find(|(symbol, _)| state.objects.get(symbol) == Some(&origin))?.1;
            }
            External::Scalars { arguments: indices, callable } => {
                for index in indices {
                    if usize::try_from(*index).ok()? >= arguments
                        || !inputs[*index as usize].defined_scalar()
                    { return None; }
                }
                declaration = callable;
            }
            External::Local { arguments: indices, nullable, callable } => {
                for index in indices {
                    let value = *inputs.get(usize::try_from(*index).ok()?)
                        .filter(|_| (*index as usize) < arguments)?;
                    let present = value.address.is_some_and(|address| {
                        !address.end && !address.nullable
                            && (address.frame == state.frame || state.calls.iter().any(|call| call.frame == address.frame))
                            && address.offset >= -i64::from(state.held[address.frame]) && address.offset <= 0
                    });
                    if !present && !(*nullable && value.scalar().and_then(|word| word.constant(64)) == Some(0)) {
                        return None;
                    }
                }
                declaration = callable;
            }
            External::Function { argument, parameters, returns, callable } => {
                let function = inputs.get(usize::try_from(*argument).ok()?)
                    .filter(|_| (*argument as usize) < arguments)?.function?;
                if ir.external(function).is_some() || ir.length(function) == 0
                    || ir.parameters(function)? != parameters || ir.returns(function)? != returns
                { return None; }
                declaration = callable;
            }
            External::Exclusive { argument, locations, acquire, callable } => {
                if exclusive_call || usize::try_from(*argument).ok()? >= arguments { return None; }
                let address = inputs[*argument as usize].address?;
                if address.end || address.nullable { return None; }
                let origin = state.origins.get(&address.frame).copied().unwrap_or(address.frame);
                let offset = address.offset.checked_add(i64::from(*state.held.get(address.frame)?))?;
                if !locations.iter().any(|(symbol, at)| state.objects.get(symbol) == Some(&origin)
                    && offset == i64::from(*at)) { return None; }
                if *acquire {
                    if state.exclusive.is_some() { return None; }
                    state.exclusive = Some(address);
                } else {
                    if state.exclusive != Some(address) { return None; }
                    state.exclusive = None;
                }
                exclusive_call = true;
                declaration = callable;
            }
            External::Consume { argument, objects, callable } => {
                if usize::try_from(*argument).ok()? >= arguments { return None; }
                let frame = inputs[*argument as usize].address?.frame;
                consume(state, inputs[*argument as usize], objects)?;
                for value in &mut inputs {
                    if value.address.is_some_and(|address| address.frame == frame) { *value = Value::empty(); }
                }
                declaration = callable;
            }
            _ => break,
        }
    }
    if state.exclusive.is_some() && !exclusive_call { return None; }
    if let External::Invoke { parameters, returns, function, arguments: supplied,
        minimum, maximum } = declaration
    {
        if ir.parameters(target)? != parameters || ir.returns(target)? != returns
            || answers != 1 || minimum > maximum
        { return None; }
        let function = inputs.get(usize::try_from(*function).ok()?)
            .filter(|_| (*function as usize) < arguments)?.function?;
        let (count, answers) = scalar_slots(ir, function)?;
        if count != supplied.len() || answers != 1 || ir.external(function).is_some() {
            return None;
        }
        let mut values = Vec::new();
        values.try_reserve(supplied.len()).ok()?;
        for value in supplied {
            values.push(match value {
                ExternalReturn::Constant(value) => Value::literal(*value),
                ExternalReturn::Argument(index) => *inputs.get(usize::try_from(*index).ok()?)
                    .filter(|_| (*index as usize) < arguments)?,
                _ => return None,
            });
        }
        return Some(Flow::Call { target: function, arguments: values,
            result_range: Some((*minimum, *maximum)) });
    }
    let (parameters, returns, answer, accesses) = match declaration {
        External::Pure { parameters, returns, answer } => (parameters, returns, answer, &[][..]),
        External::Borrowed { parameters, returns, accesses, answer } => (parameters, returns, answer, accesses.as_slice()),
        _ => return None,
    };
    if ir.parameters(target)? != parameters || ir.returns(target)? != returns
    { return None; }
    borrowed(engine, ir, state, &inputs[..arguments], accesses)?;
    let value = if answers == 0 { Value::empty() } else { match answer {
        ExternalReturn::Unconstrained => Value::unconstrained(),
        ExternalReturn::Constant(value) => Value::literal(*value),
        ExternalReturn::Argument(index) => *inputs.get(usize::try_from(*index).ok()?)
            .filter(|_| usize::try_from(*index).ok().is_some_and(|index| index < arguments))?,
        ExternalReturn::Address { symbol, offset } => object(state, externals, symbol, *offset)?,
        ExternalReturn::Instance { symbol, nullable } => instance(state, externals, symbol, *nullable)?,
        ExternalReturn::Owned { symbol, nullable } => owned(state, externals, symbol, *nullable)?,
        ExternalReturn::End { symbol } => {
            let mut value = object(state, externals, symbol, 0)?;
            let address = value.address.as_mut()?;
            state.extents.get(&address.frame)?;
            address.end = true;
            address.offset = 0;
            value
        }
    }};
    let preserved = saved::banked(saved::every())?;
    let sp = stack_register()?;
    for register in 1..Register::WIDTH {
        if register != sp && !preserved.contains(Register::named(register as u8)?) {
            state.registers[register] = Value::empty();
        }
    }
    state.registers[0] = value;
    Some(Flow::Next)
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
            if let Some(flow) = range::split(lhs, rhs, Arithmetic::$operation) {
                return Some(flow);
            }
            if matches!(Arithmetic::$operation, Arithmetic::Add | Arithmetic::Subtract) {
                let scalar = if lhs.address.is_some() {
                    Some((index($o.rhs.register), rhs))
                } else if rhs.address.is_some() && matches!(Arithmetic::$operation, Arithmetic::Add) {
                    Some((index($o.lhs.register), lhs))
                } else { None };
                if let Some((register, value)) = scalar {
                    if let Some(word) = value.scalar() {
                        if word.constant($width).is_none() {
                            return Some(Flow::Concrete { register, word, width: $width });
                        }
                    }
                }
            }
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
            if let Some(flow) = presence_branch(left, right, $width, Arithmetic::$operation, $o.target) {
                return Some(flow);
            }
            if let Some(flow) = extent_branch(state, left, right, $width, Arithmetic::$operation, $o.target) {
                return Some(flow);
            }
            let result = arithmetic(
                engine,
                state.path,
                left,
                right,
                $width,
                Arithmetic::$operation,
            )?;
            Some(Flow::Branch {
                condition: result.scalar().map(|word| word.bits[0]),
                target: $o.target,
                extent: None,
                present: None,
                scalar: range::relation(left, right, $width, Arithmetic::$operation),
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
    macro_rules! indexed_offset {
        ($o:ident, $width:expr) => {{
            let register = index($o.index.register);
            let word = state.registers[register].scalar()?;
            let Some(value) = word.constant($width) else {
                return Some(Flow::Concrete { register, word, width: $width });
            };
            let scale = 1_u64.checked_shl(u32::from($o.scale))?;
            i64::try_from(value.checked_mul(scale)?).ok()?.checked_add(i64::from($o.displacement))?
        }};
    }
    macro_rules! read_indexed {
        ($o:ident, $width:expr, $bytes:expr, $signed:expr) => {{
            let offset = indexed_offset!($o, $width);
            state.registers[index($o.value.register)] = load(ir, state,
                state.registers[index($o.base.register)], offset, $bytes, $signed, false, $width)?;
            Some(Flow::Next)
        }};
    }
    macro_rules! write_indexed {
        ($o:ident, $width:expr, $bytes:expr) => {{
            let offset = indexed_offset!($o, $width);
            store(state, state.registers[index($o.base.register)], offset, $bytes,
                false, state.registers[index($o.value.register)])?;
            Some(Flow::Next)
        }};
    }
    macro_rules! call {
        ($o:ident $(, $argument:ident)*) => {{
            if ir.callee(state.site)? != $o.record { return None; }
            Some(Flow::Call { target: $o.record, arguments: alloc::vec![$(state.registers[index($o.$argument.register)]),*], result_range: None })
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
    macro_rules! copied {
        ($o:ident, $bytes:expr, $snapshot:expr) => {{
            copy_memory(engine, ir, state, state.registers[index($o.destination.register)],
                state.registers[index($o.source.register)], $bytes, $snapshot)?;
            Some(Flow::Next)
        }};
    }
    macro_rules! counted_copy {
        ($o:ident, $snapshot:expr) => {{
            let count = index($o.count.register);
            let word = state.registers[count].scalar()?;
            let Some(bytes) = word.constant(64) else {
                return Some(Flow::Concrete { register: count, word, width: 64 });
            };
            copied!($o, usize::try_from(bytes).ok()?, $snapshot)
        }};
    }
    match op {
        OpCode::Nop(_) => Some(Flow::Next),
        OpCode::MemoryCopy(o) => counted_copy!(o, false),
        OpCode::MemoryMove(o) => counted_copy!(o, true),
        OpCode::MemoryCopy8(o) => copied!(o, 8, true),
        OpCode::MemoryCopy64(o) => copied!(o, 64, true),
        OpCode::MemorySet(o) => {
            let count = index(o.count.register);
            let word = state.registers[count].scalar()?;
            let Some(bytes) = word.constant(64) else {
                return Some(Flow::Concrete { register: count, word, width: 64 });
            };
            let bytes = usize::try_from(bytes).ok()?;
            if bytes == 0 { return Some(Flow::Next); }
            let destination = state.registers[index(o.destination.register)];
            address(state, destination, 0, bytes)?;
            let value = state.registers[index(o.fill.register)];
            if !value.defined_scalar() { return None; }
            for offset in 0..bytes {
                if !engine.spend() { return None; }
                store(state, destination, i64::try_from(offset).ok()?, 1, false, value)?;
            }
            Some(Flow::Next)
        }
        OpCode::FunctionAddress(op) => {
            let record = ir.record(op.target_index)?;
            if op.target_offset != 0 || record.ordinal != op.target_index
                || record.steps == 0 || record.steps != ir.length(op.target_index)
            { return None; }
            let mut value = Value::literal(0);
            value.function = Some(op.target_index);
            state.registers[index(op.into.register)] = value;
            Some(Flow::Next)
        }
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
            condition: Some(1),
            target: o.target,
            extent: None,
            present: None,
            scalar: None,
        }),
        OpCode::BrIf(o) => {
            let value = state.registers[index(o.condition.register)];
            if let Some(flow) = presence_branch(value, Value::literal(0), 64, Arithmetic::Different, o.target) {
                return Some(flow);
            }
            let condition = arithmetic(
                engine, state.path, value, Value::literal(0), 64,
                Arithmetic::Different,
            )?.scalar().map(|word| word.bits[0]);
            Some(Flow::Branch {
                condition,
                target: o.target,
                extent: None,
                present: None,
                scalar: range::relation(value, Value::literal(0), 64, Arithmetic::Different),
            })
        }
        OpCode::BrIfNot(o) => {
            let value = state.registers[index(o.condition.register)];
            if let Some(flow) = presence_branch(value, Value::literal(0), 64, Arithmetic::Equal, o.target) {
                return Some(flow);
            }
            let condition = arithmetic(
                engine, state.path, value, Value::literal(0), 64,
                Arithmetic::Equal,
            )?.scalar().map(|word| word.bits[0]);
            Some(Flow::Branch {
                condition,
                target: o.target,
                extent: None,
                present: None,
                scalar: range::relation(value, Value::literal(0), 64, Arithmetic::Equal),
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
        OpCode::BrIfXsgt32(o) => branch!(o, 32, LessSigned, state.registers[index(o.rhs.register)], true),
        OpCode::BrIfXsgteq32(o) => branch!(o, 32, LessEqualSigned, state.registers[index(o.rhs.register)], true),
        OpCode::BrIfXugt32(o) => branch!(o, 32, Less, state.registers[index(o.rhs.register)], true),
        OpCode::BrIfXugteq32(o) => branch!(o, 32, LessEqual, state.registers[index(o.rhs.register)], true),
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
                function: None,
                identity: 0,
                range: None,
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
        OpCode::BrIfXsgt64(o) => branch!(o, 64, LessSigned, state.registers[index(o.rhs.register)], true),
        OpCode::BrIfXsgteq64(o) => branch!(o, 64, LessEqualSigned, state.registers[index(o.rhs.register)], true),
        OpCode::BrIfXugt64(o) => branch!(o, 64, Less, state.registers[index(o.rhs.register)], true),
        OpCode::BrIfXugteq64(o) => branch!(o, 64, LessEqual, state.registers[index(o.rhs.register)], true),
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
                function: None,
                identity: 0,
                range: None,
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
        OpCode::XLoad8U32X32(o) => read_indexed!(o, 32, 1, false),
        OpCode::XLoad8S32X32(o) => read_indexed!(o, 32, 1, true),
        OpCode::XLoad16LeU32X32(o) => read_indexed!(o, 32, 2, false),
        OpCode::XLoad16LeS32X32(o) => read_indexed!(o, 32, 2, true),
        OpCode::XLoad32LeX32(o) => read_indexed!(o, 32, 4, false),
        OpCode::XLoad64LeX32(o) => read_indexed!(o, 32, 8, false),
        OpCode::XLoad32LeS64X32(o) => read_indexed!(o, 32, 4, true),
        OpCode::XStore8X32(o) => write_indexed!(o, 32, 1),
        OpCode::XStore16LeX32(o) => write_indexed!(o, 32, 2),
        OpCode::XStore32LeX32(o) => write_indexed!(o, 32, 4),
        OpCode::XStore64LeX32(o) => write_indexed!(o, 32, 8),
        OpCode::XLoad8U32X64(o) => read_indexed!(o, 64, 1, false),
        OpCode::XLoad8S32X64(o) => read_indexed!(o, 64, 1, true),
        OpCode::XLoad16LeU32X64(o) => read_indexed!(o, 64, 2, false),
        OpCode::XLoad16LeS32X64(o) => read_indexed!(o, 64, 2, true),
        OpCode::XLoad32LeX64(o) => read_indexed!(o, 64, 4, false),
        OpCode::XLoad64LeX64(o) => read_indexed!(o, 64, 8, false),
        OpCode::XLoad32LeS64X64(o) => read_indexed!(o, 64, 4, true),
        OpCode::XStore8X64(o) => write_indexed!(o, 64, 1),
        OpCode::XStore16LeX64(o) => write_indexed!(o, 64, 2),
        OpCode::XStore32LeX64(o) => write_indexed!(o, 64, 4),
        OpCode::XStore64LeX64(o) => write_indexed!(o, 64, 8),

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

fn state_roots(state: &mut State, visit: &mut impl FnMut(&mut u32)) {
    visit(&mut state.path);
    let mut value = |value: &mut Value| {
        for bit in &mut value.word.bits { visit(bit); }
    };
    for register in &mut state.registers { value(register); }
    for slot in state.slots.values_mut() { value(slot); }
    for call in &mut state.calls {
        for register in &mut call.registers { value(register); }
    }
    for byte in state.memory.values_mut() {
        if let Some(held) = byte.value.as_mut() { value(held); }
    }
    for byte in state.memory.values_mut() {
        for bit in &mut byte.bits { visit(bit); }
    }
    let known = core::mem::take(&mut state.known);
    for (mut bit, literal) in known {
        visit(&mut bit);
        state.known.insert(bit, literal);
    }
    visit(&mut state.examined_path);
    let examined = core::mem::take(&mut state.examined);
    for mut bit in examined { visit(&mut bit); state.examined.insert(bit); }
}

fn result_roots(results: &mut [(u32, Vec<Word>)], visit: &mut impl FnMut(&mut u32)) {
    for (path, words) in results {
        visit(path);
        for word in words {
            for bit in &mut word.bits { visit(bit); }
        }
    }
}

fn walk<Ir: Program + ?Sized, M: Memory + ?Sized>(
    engine: &mut Engine<'_, M>,
    ir: &Ir,
    root: u32,
    rules: &[Rule],
    site: &mut Site,
    frame: Option<Frame>,
    externals: &BTreeMap<Vec<u8>, External>,
    bindings: &[ExternalReturn],
    depth: Option<&dyn polytime_core::plugin::Guard>,
    supplied: Option<&[Word]>,
    initial_path: u32,
    mut returned: Option<&mut Vec<(u32, Vec<Word>)>>,
    retained: &mut [(u32, Vec<Word>)],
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
    {
        engine.fail(4);
        return;
    }
    let Some((arguments, answers)) = scalar_slots(ir, root) else {
        engine.fail(2);
        return;
    };
    let indirect = frame.is_some_and(|frame| frame.outputs != 0 && answers == 0);
    if frame.is_none() && (arguments > engine.arguments.len() || answers != 1)
        || record.answers.is_some_and(|count| count as usize != answers)
        || frame.is_some_and(|frame| arguments != if indirect { 2 } else { 1 }
            || answers != if indirect { 0 } else { frame.outputs.max(1) })
        || (!bindings.is_empty() && (frame.is_some() || bindings.len() != arguments))
    {
        engine.fail(2);
        return;
    }
    let mut state = State {
        site: Site {
            record: root,
            index: 0,
        },
        path: initial_path,
        registers: [Value::empty(); Register::WIDTH],
        frame: 0,
        held: alloc::vec![0],
        read_only: BTreeSet::new(),
        regions: BTreeMap::new(),
        extents: BTreeMap::new(),
        fields: BTreeMap::new(),
        base_only: BTreeSet::new(),
        objects: BTreeMap::new(),
        origins: BTreeMap::new(),
        owned: BTreeSet::new(),
        exclusive: None,
        memory: BTreeMap::new(),
        known: BTreeMap::new(),
        examined: BTreeSet::new(),
        examined_path: 0,
        constants: Vec::new(),
        slots: BTreeMap::new(),
        calls: Vec::new(),
        next_identity: 0,
    };
    if let Some(frame) = frame {
        let words = supplied.unwrap_or(&engine.arguments);
        if words.len() != frame.inputs { engine.fail(4); return; }
        let bytes = (words.len() * 8) as u32;
        state.held = alloc::vec![bytes, 0];
        if !frame.owned { state.read_only.insert(0); }
        state.frame = 1;
        let input = usize::from(indirect);
        state.registers[input] = Value::pointer(Address {
            frame: 0,
            offset: -i64::from(bytes),
            end: false,
            nullable: false,
        });
        for (word, argument) in words.iter().enumerate() {
            for byte in 0..8 {
                let mut bits = [0; 8];
                bits.copy_from_slice(&argument.bits[byte * 8..byte * 8 + 8]);
                state.memory.insert(
                    (0, (word * 8 + byte) as i64 - i64::from(bytes)),
                    Byte { bits, open: 0, value: None, position: 0 },
                );
            }
        }
        if indirect {
            let bytes = (frame.outputs * 8) as u32;
            state.held[1] = bytes;
            state.held.push(0);
            state.frame = 2;
            state.registers[0] = Value::pointer(Address {
                frame: 1, offset: -i64::from(bytes), end: false, nullable: false,
            });
        }
    } else {
        let symbolic: [Word; 5] = core::array::from_fn(|index| engine.arguments[index]);
        for argument in 0..arguments {
            state.registers[argument].word = engine.arguments[argument];
        }
        for (argument, binding) in bindings.iter().enumerate() {
            let value = match binding {
                ExternalReturn::Unconstrained => Some(Value { word: symbolic[argument], ..Value::literal(0) }),
                ExternalReturn::Constant(value) => Some(Value::literal(*value)),
                ExternalReturn::Argument(input) => symbolic.get(*input as usize)
                    .map(|word| Value { word: *word, ..Value::literal(0) }),
                ExternalReturn::Address { symbol, offset } => object(&mut state, externals, symbol, *offset),
                ExternalReturn::Instance { symbol, nullable } => instance(&mut state, externals, symbol, *nullable),
                ExternalReturn::Owned { symbol, nullable } => owned(&mut state, externals, symbol, *nullable),
                ExternalReturn::End { symbol } => object(&mut state, externals, symbol, 0).and_then(|mut value| {
                    let address = value.address.as_mut()?;
                    state.extents.get(&address.frame)?;
                    address.end = true;
                    address.offset = 0;
                    Some(value)
                }),
            };
            let Some(value) = value else { engine.fail(2); return; };
            state.registers[argument] = value;
        }
        if !bindings.is_empty() {
            let referenced = |argument: usize| rules.iter().any(|rule| {
                rule.conditions[..wide(rule.condition_count)].iter().any(|condition|
                    condition.mask != 0 && wide(condition.argument) == argument)
                    || rule.projections[..wide(rule.projection_count)].iter().any(|projection|
                        wide(projection.value) == argument
                            && projection.mask.checked_shl(projection.shift).unwrap_or(0) != 0)
            });
            for argument in 0..engine.arguments.len() {
                let value = state.registers[argument].scalar();
                if referenced(argument) && (argument >= arguments || value.is_none()) {
                    engine.fail(2);
                    return;
                }
                engine.arguments[argument] = value.unwrap_or_else(|| Word::literal(0));
            }
        }
    }
    state.registers[sp] = Value::pointer(Address {
        frame: state.frame,
        offset: 0,
        end: false,
        nullable: false,
    });
    engine.result.paths = 1;
    let mut pending = alloc::vec![state];
    let mut open_path = false;
    while let Some(mut state) = pending.pop() {
        while state.path != 0 && engine.result.status == 0 {
            if frame.is_some() && engine.used >= engine.collect_at {
                let mut roots = Vec::new();
                let mut gather = |bit: &mut u32| roots.push(*bit);
                state_roots(&mut state, &mut gather);
                for fork in &mut pending { state_roots(fork, &mut gather); }
                if let Some(results) = returned.as_mut() { result_roots(results, &mut gather); }
                result_roots(retained, &mut gather);
                if !engine.collect(&mut roots) { break; }
                let mut mapped = roots.into_iter();
                let mut replace = |bit: &mut u32| *bit = mapped.next().unwrap();
                state_roots(&mut state, &mut replace);
                for fork in &mut pending { state_roots(fork, &mut replace); }
                if let Some(results) = returned.as_mut() { result_roots(results, &mut replace); }
                result_roots(retained, &mut replace);
            }
            if state.path != state.examined_path {
                state.examined.clear();
                state.examined_path = state.path;
                if frame.is_some() {
                    let Some(constants) = engine.constants(state.path) else { engine.fail(3); break; };
                    state.constants = constants.to_vec();
                }
            }
            for value in &mut state.registers {
                if value.defined_scalar() {
                    for bit in &mut value.word.bits {
                        if *bit < 2 { continue; }
                        if let Some(&literal) = state.known.get(bit) { *bit = literal; }
                        else if frame.is_some() && state.path != 1 && state.examined.insert(*bit) {
                            let value = engine.constant_cofactor(*bit, state.path, &state.constants);
                            if engine.result.status != 0 { break; }
                            if value < 2 { state.known.insert(*bit, value); }
                            *bit = value;
                            state.examined.insert(value);
                        }
                    }
                }
            }
            if engine.result.status != 0 { break; }
            if range::identify(&mut state).is_none() {
                engine.fail(3);
                break;
            }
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
                Flow::Concrete { register, word, width } => {
                    let mut remaining = state.path;
                    let mut first = None;
                    while remaining != 0 && engine.result.status == 0 {
                        let mut path = remaining;
                        let mut value = 0_u64;
                        for bit in 0..width {
                            let zero = engine.invert(word.bits[bit]);
                            let low = engine.apply(AND, path, zero);
                            if low != 0 { path = low; }
                            else {
                                path = engine.apply(AND, path, word.bits[bit]);
                                value |= 1 << bit;
                            }
                        }
                        if path == 0 || engine.result.status != 0 { engine.fail(3); break; }
                        let rest = engine.invert(path);
                        remaining = engine.apply(AND, remaining, rest);
                        if first.is_none() { first = Some((path, value)); }
                        else {
                            if !push(engine, &mut pending, &state, path, state.site.index) { break; }
                            let fork = pending.last_mut().unwrap();
                            for bit in 0..width {
                                if word.bits[bit] > 1 { fork.known.insert(word.bits[bit], ((value >> bit) & 1) as u32); }
                            }
                            for bit in 0..width {
                                fork.registers[register].word.bits[bit] = ((value >> bit) & 1) as u32;
                            }
                        }
                    }
                    if let Some((path, value)) = first {
                        state.path = path;
                        for bit in 0..width {
                            if word.bits[bit] > 1 { state.known.insert(word.bits[bit], ((value >> bit) & 1) as u32); }
                        }
                        for bit in 0..width {
                            state.registers[register].word.bits[bit] = ((value >> bit) & 1) as u32;
                        }
                    } else { state.path = 0; }
                }
                Flow::Split { identity, values } => {
                    open_path = true;
                    let Some(values) = values.values(engine.options.paths.saturating_sub(engine.result.paths)) else {
                        engine.fail(3);
                        break;
                    };
                    if values.is_empty() { state.path = 0; continue; }
                    for &value in &values[1..] {
                        if !push(engine, &mut pending, &state, state.path, state.site.index) { break; }
                        range::select(pending.last_mut().unwrap(), identity, value);
                    }
                    range::select(&mut state, identity, values[0]);
                }
                Flow::Branch { condition, target, extent, present, scalar } => {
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
                    let (taken, rest) = if let Some(condition) = condition {
                        if frame.is_some() && !engine.possible(state.path, condition, true) { (0, state.path) }
                        else if frame.is_some() && !engine.possible(state.path, condition, false) { (state.path, 0) }
                        else {
                            let taken = engine.apply(AND, state.path, condition);
                            let other = engine.invert(condition);
                            (taken, engine.apply(AND, state.path, other))
                        }
                    } else {
                        open_path = true;
                        (state.path, state.path)
                    };
                    if taken != 0 && rest != 0 {
                        if !push(engine, &mut pending, &state, taken, target) {
                            break;
                        }
                        if let Some(fork) = pending.last_mut() {
                            refine_extent(fork, extent, true);
                            refine_presence(fork, present, true);
                            range::refine(fork, scalar, true);
                        }
                    } else if taken != 0 {
                        state.site.index = target;
                        state.path = taken;
                        refine_extent(&mut state, extent, true);
                        refine_presence(&mut state, present, true);
                        range::refine(&mut state, scalar, true);
                        continue;
                    }
                    state.path = rest;
                    refine_extent(&mut state, extent, false);
                    refine_presence(&mut state, present, false);
                    range::refine(&mut state, scalar, false);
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
                Flow::Call { mut target, mut arguments, mut result_range } => {
                    if ir.external(target).is_some() {
                        if ir.record(target).is_none_or(|record| record.ordinal != target || record.steps != 0)
                            || ir.length(target) != 0
                        {
                            engine.fail(2);
                            break;
                        }
                        match external_call(engine, ir, &mut state, externals, target, &arguments) {
                            Some(Flow::Next) => {
                                state.site.index = state.site.index.saturating_add(1);
                                continue;
                            }
                            Some(Flow::Call { target: called, arguments: supplied, result_range: range }) => {
                                target = called;
                                arguments = supplied;
                                result_range = range;
                            }
                            _ => { engine.fail(2); break; }
                        }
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
                    if depth.is_some_and(|guard| !guard.admits_depth(
                        u32::try_from(state.calls.len()).unwrap_or(u32::MAX).saturating_add(2)))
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
                        result_range,
                    });
                    state.frame = state.held.len();
                    state.held.push(0);
                    for (argument, value) in arguments.into_iter().enumerate() {
                        state.registers[argument] = value;
                    }
                    state.registers[sp] = Value::pointer(Address {
                        frame: state.frame,
                        offset: 0,
                        end: false,
                        nullable: false,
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
                                end: false,
                                nullable: false,
                            })
                    {
                        engine.fail(2);
                        break;
                    }
                    if let Some(call) = state.calls.pop() {
                        if let Some((minimum, maximum)) = call.result_range {
                            let value = state.registers[0];
                            let within = if let Some(word) = value.scalar() {
                                let below = engine.less(&word, &Word::literal(minimum), 64, false);
                                let above = engine.less(&Word::literal(maximum), &word, 64, false);
                                let outside = engine.apply(OR, below, above);
                                engine.apply(AND, state.path, outside) == 0
                            } else {
                                value.defined_scalar() && range::domain(value, 64)
                                    .is_some_and(|range| range.minimum() >= minimum && range.maximum() <= maximum)
                            };
                            if !within { engine.fail(2); break; }
                        }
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
                        if state.exclusive.is_some() || !state.owned.is_empty() {
                            engine.fail(2);
                            break;
                        }
                        if let Some(frame) = frame.filter(|frame| frame.outputs != 0) {
                            let base = Value::pointer(Address {
                                frame: 1, offset: -(frame.outputs as i64 * 8), end: false, nullable: false,
                            });
                            let outputs = (0..frame.outputs).map(|word| {
                                if indirect {
                                    load(ir, &state, base, word as i64 * 8, 8, false, false, 64)?.scalar()
                                } else {
                                    state.registers.get(word)?.scalar()
                                }
                            }).collect::<Option<Vec<_>>>();
                            match outputs {
                                Some(outputs) => match returned.as_mut() {
                                    Some(returned) => returned.push((state.path, outputs)),
                                    None => engine.finish_values(&outputs, state.path, rules),
                                },
                                None => { engine.fail(2); }
                            }
                            break;
                        }
                        let output = state.registers[0];
                        if let Some(output) = output.scalar() {
                            match returned.as_mut() {
                                Some(returned) => returned.push((state.path, alloc::vec![output])),
                                None => engine.finish_word(&output, state.path, rules),
                            }
                        } else if returned.is_none() && output.defined_scalar() && rules.iter().all(|rule| {
                            rule.projections[..wide(rule.projection_count)].iter().all(|projection| {
                                projection.value as usize != engine.arguments.len() || (output.open >> projection.shift) & projection.mask == 0
                            }) && rule.conditions[..wide(rule.condition_count)].iter().all(|condition| {
                                condition.argument as usize != engine.arguments.len() || output.open & condition.mask == 0
                            })
                        }) {
                            let mut known = output.word;
                            known.kind = SCALAR;
                            engine.finish_word(&known, state.path, rules);
                            if engine.result.status == 1 {
                                engine.result.status = 2;
                                engine.result.arguments = [0; 5];
                                engine.result.output = 0;
                            }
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
    if open_path && engine.result.status == 1 {
        engine.result.status = 2;
        engine.result.arguments = [0; 5];
        engine.result.output = 0;
    }
    if returned.is_some() && open_path && engine.result.status == 0 {
        engine.fail(2);
    }
}

pub(crate) fn analyze<Ir: Program + ?Sized, M: Memory + ?Sized>(
    ir: &Ir,
    record: u32,
    rules: &[Rule],
    options: Options,
    memory: &M,
    frame: Option<Frame>,
    order: &[u16],
    externals: &BTreeMap<Vec<u8>, External>,
    bindings: &[ExternalReturn],
    depth: Option<&dyn polytime_core::plugin::Guard>,
) -> Analyzed {
    let mut result = Analyzed {
        outcome: Outcome::default(),
        site: Site { record, index: 0 },
        arguments: Vec::new(),
    };
    let (inputs, outputs) = frame.map_or((5, 1), |frame| (frame.inputs, frame.outputs.max(1)));
    if !crate::engine::frame_parameters(rules, options, inputs, outputs) {
        result.outcome.status = 4;
        return result;
    }
    {
        let Some(mut engine) =
            Engine::with_arguments(memory, &mut result.outcome, options, 1, false, inputs)
        else {
            result.outcome.status = 3;
            return result;
        };
        if engine.order_inputs(order).is_none() { engine.fail(4); }
        engine.inputs();
        if engine.result.status == 0 {
            walk(
                &mut engine,
                ir,
                record,
                rules,
                &mut result.site,
                frame,
                externals,
                bindings,
                depth,
                None,
                1,
                None,
                &mut [],
            );
        }
        if engine.result.status == 0 && engine.covered != 1 { engine.fail(2); }
        engine.result.nodes = engine.peak;
        if engine.result.status == 1 {
            result.arguments = engine.assignment.as_ref().map_or_else(Vec::new, |words| words.to_vec());
        }
    }
    result
}

pub(crate) fn relate<Ir: Program + ?Sized, Relation: Program + ?Sized, M: Memory + ?Sized>(
    ir: &Ir,
    record: u32,
    relation: &Relation,
    options: Options,
    memory: &M,
    frame: Option<Frame>,
    order: &[u16],
    depth: Option<&dyn polytime_core::plugin::Guard>,
) -> Analyzed {
    let mut result = Analyzed { outcome: Outcome::default(), site: Site { record, index: 0 }, arguments: Vec::new() };
    let (inputs, outputs) = frame.map_or((5, 1), |frame| (frame.inputs, frame.outputs.max(1)));
    let mut goal = Rule::default();
    goal.projection_count = 1;
    goal.projections[0].value = inputs as u32;
    goal.projections[0].mask = u64::MAX;
    goal.expected = 1;
    if !crate::engine::frame_parameters(&[goal], options, inputs, 1) || outputs > 1024 {
        result.outcome.status = 4;
        return result;
    }
    let Some(entry) = relation.entry() else { result.outcome.status = 4; return result; };
    {
        let Some(mut engine) = Engine::with_arguments(memory, &mut result.outcome, options, 1, false, inputs)
        else { result.outcome.status = 3; return result; };
        if engine.order_inputs(order).is_none() { engine.fail(4); }
        engine.inputs();
        let mut returned = Vec::new();
        let externals = BTreeMap::new();
        walk(&mut engine, ir, record, &[], &mut result.site, frame,
            &externals, &[], depth, None, 1, Some(&mut returned), &mut []);
        if engine.result.status == 0 {
            while let Some((path, output)) = returned.pop() {
                if output.len() != outputs { engine.fail(4); break; }
                let mut arguments = engine.arguments.to_vec();
                arguments.extend(output);
                walk(&mut engine, relation, entry, &[goal], &mut result.site,
                    Some(Frame { inputs: arguments.len(), outputs: 0, owned: true }),
                    &externals, &[], depth, Some(&arguments), path, None, &mut returned);
                if engine.result.status != 0 { break; }
            }
        }
        if engine.result.status == 0 && engine.covered != 1 { engine.fail(2); }
        engine.result.nodes = engine.peak;
        if engine.result.status == 1 {
            result.arguments = engine.assignment.as_ref().map_or_else(Vec::new, |words| words.to_vec());
        }
    }
    result
}
