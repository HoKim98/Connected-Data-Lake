//! The interpreted Backend, whose form steps PolyASM IR in place on the
//! environment of a machine and emits zero instructions.
//!
//! One compilation is one run from the entry of the program. At the first
//! entry into each record the backend asks the placement for a machine with
//! the attributes the guard establishes, puts every question of the record to
//! the guard, and expands each bulk move of linear memory into the
//! instructions of its default body. Each entry then asks the guard for its
//! call depth, and each step for the steps the run took. A record steps on
//! the environment of the machine its placement picks, a record the placement
//! leaves to the stepping form steps on the environment of its caller, and an
//! entry so left steps on the unit environment of zero memory, globals and
//! imports. A trap of the guest stops the run with `Interrupted`.

#![feature(core_float_math)]
#![feature(decl_macro)]
#![feature(float_minimum_maximum)]
#![no_std]

extern crate alloc;

use ::alloc::{borrow::ToOwned, rc::Rc, vec, vec::Vec};
use ::core::iter::once;

use ::polytime_core::{
    Result,
    backend::{Backend, Compile},
    consts::PAGE,
    ir::{
        Access, Atomic, Binary, Compare, Convert, Families, Instruction, Label,
        Program, Register, Type, Unary, Value,
    },
    machine::{Capabilities, Emitter, Environment, Machine},
    placement::Placement,
    plugin::{Asked, Guard},
};
use ::wasm_direct_core::error::bail;

/// The Backend of the interpreted form.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct InterpretBackend;

/// Steps the run from the entry of the program on the environments of its
/// machines.
impl Backend for InterpretBackend {
    /// The values the entry record returns, or `None` for a program of zero
    /// entries.
    type Artifact = Option<Vec<Value>>;

    fn name(&self) -> &str {
        "interpret"
    }

    fn compile(&self, compile: Compile<'_, '_>) -> Result<Self::Artifact> {
        let Compile {
            program,
            guard,
            placement,
            machines,
        } = compile;
        let Some(entry) = program.entry else {
            return Ok(None);
        };
        let offers = machines.iter().map(|each| each.capabilities()).collect();
        let stepped = vec![None; program.records.len()];
        let mut run = Run {
            program,
            guard,
            placement,
            machines,
            offers,
            stepped,
            steps: 0,
            unit: (),
        };
        run.enter(entry, 0, None, &[]).map(Some)
    }
}

/// One run of a compilation.
struct Run<'a, 'm> {
    program: &'a Program,
    guard: &'a dyn Guard,
    placement: &'a dyn Placement,
    machines: &'a mut [&'m mut dyn Machine],
    /// The capabilities of the machines by index.
    offers: Vec<Capabilities>,
    /// The base body of each record the run entered, by ordinal.
    stepped: Vec<Option<Rc<Stepped>>>,
    /// The steps the run took.
    steps: u64,
    /// The environment of an entry the placement leaves to the stepping form.
    unit: (),
}

impl Run<'_, '_> {
    /// Stops the run at `asked` where the guard declines it.
    fn ask(&self, record: u32, asked: Asked<'_>) -> Result<()> {
        if !self.guard.admit(asked) {
            bail!(PermissionDenied, "record {record} stops at {asked:?}")
        }
        Ok(())
    }

    /// Steps `record` from `arguments`, `depth` calls deep, on the environment
    /// of the machine `place` names, and answers the values it returns.
    fn enter(
        &mut self,
        record: u32,
        depth: u32,
        place: Option<usize>,
        arguments: &[Value],
    ) -> Result<Vec<Value>> {
        self.ask(record, Asked::Depth(depth))?;
        let stepped = self.stepped(record)?;
        let place = stepped.place.or(place);
        // The labels span every number the record names, and so does the file.
        let mut frame = Frame(vec![0; stepped.labels.len()]);
        let parameters = &self.program.records[self::slot(record)].parameters;
        frame.answer(parameters, arguments);
        let mut next = 0;
        while let Some(instruction) = stepped.body.get(next) {
            self.ask(record, Asked::Steps(self.steps))?;
            self.steps += 1;
            next += 1;
            match *instruction {
                Instruction::Jump(to) => next = stepped.land(to)?,
                Instruction::Branch { condition, to } => {
                    if frame.get(condition) != 0 {
                        next = stepped.land(to)?;
                    }
                }
                Instruction::Switch {
                    index,
                    ref targets,
                    default,
                } => {
                    let index = usize::try_from(frame.get(index)).ok();
                    let to = index.and_then(|k| targets.get(k).copied());
                    next = stepped.land(to.unwrap_or(default))?;
                }
                Instruction::Call {
                    record: callee,
                    ref arguments,
                    ref results,
                } => {
                    let given = frame.values(arguments);
                    let held = self.enter(callee, depth + 1, place, &given)?;
                    frame.answer(results, &held);
                }
                Instruction::CallIndirect {
                    callee,
                    ref arguments,
                    ref results,
                } => {
                    let callee = frame.get(callee);
                    let callee = u32::try_from(callee).unwrap_or(u32::MAX);
                    let given = frame.values(arguments);
                    let held = self.enter(callee, depth + 1, place, &given)?;
                    frame.answer(results, &held);
                }
                Instruction::Host {
                    import,
                    ref arguments,
                    ref results,
                } => {
                    let given = frame.values(arguments);
                    let mut held = frame.values(results);
                    self.environment(place).host(import, &given, &mut held)?;
                    frame.answer(results, &held);
                }
                Instruction::Return(ref values) => {
                    return Ok(frame.values(values));
                }
                Instruction::Trap => {
                    bail!(Interrupted, "record {record} traps")
                }
                Instruction::Const { to, value } => {
                    frame.set(to, self::bits(value));
                }
                Instruction::Move { to, from } => {
                    frame.set(to, frame.get(from))
                }
                Instruction::Select {
                    to,
                    condition,
                    then,
                    otherwise,
                } => {
                    let held = frame.get(condition) != 0;
                    let from = if held { then } else { otherwise };
                    frame.set(to, frame.get(from));
                }
                Instruction::Unary { op, to, from } => {
                    frame.set(to, self::unary(op, from.ty, frame.get(from))?);
                }
                Instruction::Binary { op, to, a, b } => {
                    let (a, b, ty) = (frame.get(a), frame.get(b), a.ty);
                    frame.set(to, self::binary(op, ty, a, b)?);
                }
                Instruction::Compare { op, to, a, b } => {
                    let (a, b, ty) = (frame.get(a), frame.get(b), a.ty);
                    frame.set(to, u64::from(self::compare(op, ty, a, b)));
                }
                Instruction::Convert { op, to, from } => {
                    let held = frame.get(from);
                    frame.set(to, self::convert(op, to.ty, from.ty, held)?);
                }
                Instruction::Load { to, access, signed } => {
                    let at = frame.get(access.address);
                    let word = self::word(self.reach(place, at, access)?);
                    let bits = 8 * u32::from(access.bytes.count());
                    let extended = self::extend(word, bits).cast_unsigned();
                    frame.set(to, if signed { extended } else { word });
                }
                Instruction::Store { from, access } => {
                    let at = frame.get(access.address);
                    self::put(self.reach(place, at, access)?, frame.get(from));
                }
                Instruction::Atomic {
                    op,
                    to,
                    access,
                    value,
                } => {
                    let at = frame.get(access.address);
                    let bytes = self.reach(place, at, access)?;
                    let (old, value) = (self::word(bytes), frame.get(value));
                    let new = match op {
                        Atomic::Add => old.wrapping_add(value),
                        Atomic::Sub => old.wrapping_sub(value),
                        Atomic::And => old & value,
                        Atomic::Or => old | value,
                        Atomic::Xor => old ^ value,
                        Atomic::Swap => value,
                    };
                    self::put(bytes, new);
                    frame.set(to, old);
                }
                Instruction::Exchange {
                    to,
                    access,
                    expected,
                    replacement,
                } => {
                    let at = frame.get(access.address);
                    let bytes = self.reach(place, at, access)?;
                    let old = self::word(bytes);
                    let expected = frame.get(expected).to_le_bytes();
                    if old == self::word(&expected[..bytes.len()]) {
                        self::put(bytes, frame.get(replacement));
                    }
                    frame.set(to, old);
                }
                Instruction::GlobalGet { to, global } => {
                    let globals = self.environment(place).globals();
                    let Some(&value) = globals.get(self::slot(global)) else {
                        bail!(InvalidData, "global {global} lies past the end")
                    };
                    frame.set(to, self::bits(value));
                }
                Instruction::GlobalSet { global, from } => {
                    let globals = self.environment(place).globals();
                    let Some(held) = globals.get_mut(self::slot(global)) else {
                        bail!(InvalidData, "global {global} lies past the end")
                    };
                    *held = self::value(from.ty, frame.get(from));
                }
                Instruction::MemorySize { to } => {
                    let bytes = self.environment(place).memory().len();
                    let pages = u64::try_from(bytes).unwrap_or(u64::MAX) / PAGE;
                    frame.set(to, pages);
                }
                Instruction::MemoryGrow { to, pages } => {
                    let grown = self.environment(place).grow(frame.get(pages));
                    frame.set(to, grown.unwrap_or(u64::MAX));
                }
                // Labels and fences take zero work, and the lowering leaves
                // zero bulk moves of linear memory.
                _ => {}
            }
        }
        Ok(Vec::new())
    }

    /// Answers the environment of the machine `place` names, or the unit
    /// environment.
    fn environment(&mut self, place: Option<usize>) -> &mut dyn Environment {
        match place {
            Some(index) => &mut *self.machines[index],
            None => &mut self.unit,
        }
    }

    /// Answers the bytes `access` reaches from `base` in the environment of
    /// `place`, or the trap of an access outside linear memory or off the
    /// alignment of an atomic access.
    fn reach(
        &mut self,
        place: Option<usize>,
        base: u64,
        access: Access,
    ) -> Result<&mut [u8]> {
        let count = usize::from(access.bytes.count());
        let start = base.checked_add(access.offset);
        let start = start.and_then(|at| usize::try_from(at).ok());
        let aligned = |at: &usize| !access.atomic || at.is_multiple_of(count);
        let memory = self.environment(place).memory();
        let end = |at: usize| Some(at..at.checked_add(count)?);
        let span = start.filter(aligned).and_then(end);
        let Some(bytes) = span.and_then(|span| memory.get_mut(span)) else {
            bail!(Interrupted, "the access at {base} lies outside memory")
        };
        Ok(bytes)
    }

    /// Places, admits and lowers `record` at its first entry, and answers its
    /// base body.
    fn stepped(&mut self, record: u32) -> Result<Rc<Stepped>> {
        let program = self.program;
        let (guard, placement) = (self.guard, self.placement);
        let at = self::slot(record);
        let Some(source) = program.records.get(at) else {
            bail!(InvalidInput, "record {record} lies outside the program")
        };
        if let Some(stepped) = &self.stepped[at] {
            return Ok(Rc::clone(stepped));
        }
        let (established, offers) = (guard.establish(record), &self.offers);
        let place = placement.machine_for(program, record, established, offers);
        if let Some(index) = place.filter(|&k| k >= self.machines.len()) {
            bail!(InvalidInput, "machine {index} lies outside the set")
        }
        let questions = source.body.iter().flat_map(self::questions);
        if let Some(asked) = once(Asked::Record(record))
            .chain(questions)
            .find(|&asked| !guard.admit(asked))
        {
            bail!(PermissionDenied, "record {record} stops at {asked:?}")
        }
        // The first pass raises the fresh names above every name of the
        // record, and the second expands each bulk move over them.
        let mut lowering = Lowering::default();
        source.parameters.raise(&mut lowering.above);
        for _ in 0..2 {
            lowering.body.clear();
            source.body.iter().try_for_each(|row| lowering.emit(row))?;
        }
        guard.settle(record)?;
        let mut labels = vec![None; self::slot(lowering.above)];
        for (step, each) in lowering.body.iter().enumerate() {
            if let Instruction::Label(Label(number)) = *each {
                labels[self::slot(number)] = Some(step + 1);
            }
        }
        let stepped = Rc::new(Stepped {
            body: lowering.body,
            labels,
            place,
        });
        self.stepped[at] = Some(Rc::clone(&stepped));
        Ok(stepped)
    }
}

/// The base body of one record and the machine its placement picks.
struct Stepped {
    /// The instructions, each bulk move of linear memory expanded.
    body: Vec<Instruction>,
    /// The step past the label of each number the record names.
    labels: Vec<Option<usize>>,
    /// The index of the machine the record steps on, or `None` for the
    /// machine of its caller.
    place: Option<usize>,
}

impl Stepped {
    /// Answers the step past the label `to`.
    fn land(&self, to: Label) -> Result<usize> {
        let Some(next) = self.labels.get(self::slot(to.0)).copied().flatten()
        else {
            bail!(InvalidData, "label {} lies outside the record", to.0)
        };
        Ok(next)
    }
}

/// The registers of one entry, each holding the bits of its value with zero
/// bits above its type.
struct Frame(Vec<u64>);

impl Frame {
    /// Writes `values` into `registers` in order.
    fn answer(&mut self, registers: &[Register], values: &[Value]) {
        for (&register, &value) in registers.iter().zip(values) {
            self.set(register, self::bits(value));
        }
    }

    /// Answers the bits `register` holds.
    fn get(&self, register: Register) -> u64 {
        self.0[self::slot(register.index)]
    }

    /// Writes the bits of the type of `register` into it.
    fn set(&mut self, register: Register, bits: u64) {
        self.0[self::slot(register.index)] = bits & self::ones(register.ty);
    }

    /// Answers the values `registers` hold.
    fn values(&self, registers: &[Register]) -> Vec<Value> {
        let value = |&each: &Register| self::value(each.ty, self.get(each));
        registers.iter().map(value).collect()
    }
}

/// The base body of one record: each instruction as it stands and each bulk
/// move of linear memory as the default body of its method.
#[derive(Default)]
struct Lowering {
    /// The base instructions in order.
    body: Vec<Instruction>,
    /// The number above every register and label the record names, which
    /// numbers the fresh ones.
    above: u32,
}

rows! {
    emit_label Label(label: Label);
    emit_jump Jump(to: Label);
    emit_branch Branch { condition, to: Label };
    emit_switch Switch { index, targets: &[Label], default: Label };
    emit_call Call {
        record: u32, arguments: &[Register], results: &[Register]
    };
    emit_call_indirect CallIndirect {
        callee, arguments: &[Register], results: &[Register]
    };
    emit_host Host {
        import: u32, arguments: &[Register], results: &[Register]
    };
    emit_return Return(values: &[Register]);
    emit_trap Trap;
    emit_const Const { to, value: Value };
    emit_move Move { to, from };
    emit_select Select { to, condition, then, otherwise };
    emit_unary Unary { op: Unary, to, from };
    emit_binary Binary { op: Binary, to, a, b };
    emit_compare Compare { op: Compare, to, a, b };
    emit_convert Convert { op: Convert, to, from };
    emit_load Load { to, access: Access, signed: bool };
    emit_store Store { from, access: Access };
    emit_atomic Atomic { op: Atomic, to, access: Access, value };
    emit_exchange Exchange { to, access: Access, expected, replacement };
    emit_fence Fence;
    emit_global_get GlobalGet { to, global: u32 };
    emit_global_set GlobalSet { global: u32, from };
    emit_memory_size MemorySize { to };
    emit_memory_grow MemoryGrow { to, pages };
}

/// A piece of PolyASM IR, which names registers and labels.
trait Names {
    /// Raises `above` past every number this piece names.
    fn raise(&self, _above: &mut u32) {}
}

impl Names for Register {
    fn raise(&self, above: &mut u32) {
        *above = (*above).max(self.index + 1);
    }
}

impl Names for Label {
    fn raise(&self, above: &mut u32) {
        *above = (*above).max(self.0 + 1);
    }
}

impl Names for Access {
    fn raise(&self, above: &mut u32) {
        self.address.raise(above);
    }
}

impl<T: Names> Names for [T] {
    fn raise(&self, above: &mut u32) {
        self.iter().for_each(|item| item.raise(above));
    }
}

impl Names for Atomic {}
impl Names for Binary {}
impl Names for Compare {}
impl Names for Convert {}
impl Names for Unary {}
impl Names for Value {}
impl Names for bool {}
impl Names for u32 {}

/// Answers `op` over the bits `a` and `b` of `ty`, or the trap of an integer
/// division by zero or past the range of `ty`.
fn binary(op: Binary, ty: Type, a: u64, b: u64) -> Result<u64> {
    let bits = self::width(ty);
    let (x, y) = (self::extend(a, bits), self::extend(b, bits));
    let k = self::low(b) % bits;
    let overflows =
        op == Binary::DivS && x == i64::MIN >> (64 - bits) && y == -1;
    Ok(match op {
        _ if ty.float() => float!(ty, |a, b| match op {
            Binary::Add => a + b,
            Binary::Sub => a - b,
            Binary::Mul => a * b,
            Binary::Div => a / b,
            Binary::Min => a.minimum(b),
            Binary::Max => a.maximum(b),
            Binary::Copysign => a.copysign(b),
            _ => bail!(InvalidData, "{op:?} lies outside {ty:?}"),
        }),
        Binary::DivS | Binary::DivU | Binary::RemS | Binary::RemU
            if b == 0 || overflows =>
        {
            bail!(Interrupted, "{op:?} traps over {a} and {b}")
        }
        Binary::Add => a.wrapping_add(b),
        Binary::Sub => a.wrapping_sub(b),
        Binary::Mul => a.wrapping_mul(b),
        Binary::DivS => (x / y).cast_unsigned(),
        Binary::DivU => a / b,
        Binary::RemS => x.wrapping_rem(y).cast_unsigned(),
        Binary::RemU => a % b,
        Binary::And => a & b,
        Binary::Or => a | b,
        Binary::Xor => a ^ b,
        Binary::Shl => a << k,
        Binary::ShrS => (x >> k).cast_unsigned(),
        Binary::ShrU => a >> k,
        Binary::Rotl => (a << k) | (a >> ((bits - k) % bits)),
        Binary::Rotr => (a >> k) | (a << ((bits - k) % bits)),
        _ => bail!(InvalidData, "{op:?} lies outside {ty:?}"),
    })
}

/// Answers the bits of `value`.
fn bits(value: Value) -> u64 {
    match value {
        Value::I32(n) | Value::F32(n) => u64::from(n),
        Value::I64(n) | Value::F64(n) => n,
    }
}

/// Answers `op` over the bits `a` and `b` of `ty`.
fn compare(op: Compare, ty: Type, a: u64, b: u64) -> bool {
    let bits = self::width(ty);
    let (x, y) = (self::extend(a, bits), self::extend(b, bits));
    let (f, g) = (self::wide(ty, a), self::wide(ty, b));
    match op {
        Compare::Eq | Compare::Ne if ty.float() => {
            (f == g) == (op == Compare::Eq)
        }
        Compare::Eq => a == b,
        Compare::Ne => a != b,
        Compare::LtS => x < y,
        Compare::LtU => a < b,
        Compare::GtS => x > y,
        Compare::GtU => a > b,
        Compare::LeS => x <= y,
        Compare::LeU => a <= b,
        Compare::GeS => x >= y,
        Compare::GeU => a >= b,
        Compare::Lt => f < g,
        Compare::Gt => f > g,
        Compare::Le => f <= g,
        Compare::Ge => f >= g,
    }
}

/// Answers the bits `op` converts the bits of `from` into for `to`, or the
/// trap of a truncation that meets a value outside `to`.
#[expect(
    clippy::as_conversions,
    reason = "`as` rounds and saturates as the WebAssembly conversions do"
)]
fn convert(op: Convert, to: Type, from: Type, bits: u64) -> Result<u64> {
    let x = self::wide(from, bits);
    let n = self::extend(bits, self::width(from));
    let narrow = self::width(to) == 32;
    Ok(match op {
        Convert::Wrap | Convert::ExtendU | Convert::Reinterpret => bits,
        Convert::ExtendS => n.cast_unsigned(),
        Convert::FloatS if narrow => u64::from((n as f32).to_bits()),
        Convert::FloatS => (n as f64).to_bits(),
        Convert::FloatU if narrow => u64::from((bits as f32).to_bits()),
        Convert::FloatU => (bits as f64).to_bits(),
        Convert::Demote => u64::from((x as f32).to_bits()),
        Convert::Promote => x.to_bits(),
        _ => {
            let signed = matches!(op, Convert::TruncS | Convert::TruncSatS);
            let shift = 64 - self::width(to) + u32::from(signed);
            let high = i128::from(u64::MAX >> shift);
            let low = if signed { -high - 1 } else { 0 };
            let whole = x as i128;
            let clamped = whole.clamp(low, high);
            if matches!(op, Convert::TruncS | Convert::TruncU)
                && (clamped != whole || x.is_nan())
            {
                bail!(Interrupted, "{op:?} meets {x} outside {to:?}")
            }
            clamped as u64
        }
    })
}

/// Answers the low `bits` bits of `number` widened with their sign.
fn extend(number: u64, bits: u32) -> i64 {
    (number << (64 - bits)).cast_signed() >> (64 - bits)
}

/// Answers the low 32 bits of `number`.
fn low(number: u64) -> u32 {
    u32::try_from(number & u64::from(u32::MAX)).unwrap_or(0)
}

/// Answers the bits one value of `ty` spans, each set.
fn ones(ty: Type) -> u64 {
    u64::MAX >> (64 - self::width(ty))
}

/// Writes the low bytes of `bits` over `bytes`, little-endian.
fn put(bytes: &mut [u8], bits: u64) {
    let count = bytes.len();
    bytes.copy_from_slice(&bits.to_le_bytes()[..count]);
}

/// Answers every question one instruction puts to the guard.
fn questions(instruction: &Instruction) -> impl Iterator<Item = Asked<'_>> {
    let (read, write) = match *instruction {
        Instruction::Load { ref access, .. }
        | Instruction::Notify { ref access, .. }
        | Instruction::Wait { ref access, .. } => (Some(access), None),
        Instruction::Store { ref access, .. } => (None, Some(access)),
        Instruction::Atomic { ref access, .. }
        | Instruction::Exchange { ref access, .. } => {
            (Some(access), Some(access))
        }
        _ => (None, None),
    };
    let division = instruction.families().contains(Families::DIVIDE);
    once(Asked::Instruction(instruction))
        .chain(read.map(Asked::Read))
        .chain(write.map(Asked::Write))
        .chain(division.then_some(Asked::Division))
}

/// Answers `number` as an index.
fn slot(number: u32) -> usize {
    usize::try_from(number).unwrap_or(usize::MAX)
}

/// Answers `op` over the bits `x` of `ty`.
fn unary(op: Unary, ty: Type, x: u64) -> Result<u64> {
    let bits = self::width(ty);
    Ok(match op {
        _ if ty.float() => float!(ty, use math, |x| match op {
            Unary::Abs => x.abs(),
            Unary::Neg => -x,
            Unary::Sqrt => math::sqrt(x),
            Unary::Ceil => math::ceil(x),
            Unary::Floor => math::floor(x),
            Unary::Trunc => math::trunc(x),
            Unary::Nearest => math::round_ties_even(x),
            _ => bail!(InvalidData, "{op:?} lies outside {ty:?}"),
        }),
        Unary::Clz => u64::from(x.leading_zeros() - (64 - bits)),
        Unary::Ctz => u64::from(x.trailing_zeros().min(bits)),
        Unary::Popcnt => u64::from(x.count_ones()),
        Unary::Eqz => u64::from(x == 0),
        Unary::Extend8S => self::extend(x, 8).cast_unsigned(),
        Unary::Extend16S => self::extend(x, 16).cast_unsigned(),
        Unary::Extend32S => self::extend(x, 32).cast_unsigned(),
        _ => bail!(InvalidData, "{op:?} lies outside {ty:?}"),
    })
}

/// Answers the value of `ty` the bits hold.
fn value(ty: Type, bits: u64) -> Value {
    match ty {
        Type::I32 => Value::I32(self::low(bits)),
        Type::I64 => Value::I64(bits),
        Type::F32 => Value::F32(self::low(bits)),
        Type::F64 => Value::F64(bits),
    }
}

/// Answers the float of `ty` the bits hold, widened to 64 bits.
fn wide(ty: Type, bits: u64) -> f64 {
    match ty {
        Type::F32 => f64::from(f32::from_bits(self::low(bits))),
        _ => f64::from_bits(bits),
    }
}

/// Answers the bits one value of `ty` spans.
fn width(ty: Type) -> u32 {
    8 * u32::from(ty.bytes().count())
}

/// Answers the little-endian word `bytes` hold.
fn word(bytes: &[u8]) -> u64 {
    let mut word = [0; 8];
    word[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(word)
}

/// Answers the bits of `$body` over the floats of `$ty` the bits of each `$x`
/// hold, at the precision of `$ty`, the float functions of that precision
/// standing as `$math`.
macro float($ty:expr, $(use $math:ident,)? |$($x:ident),*| $body:expr) {
    match $ty {
        Type::F32 => {
            $(use ::core::f32::math as $math;)?
            $(let $x = f32::from_bits(self::low($x));)*
            u64::from(($body).to_bits())
        }
        _ => {
            $(use ::core::f64::math as $math;)?
            $(let $x = f64::from_bits($x);)*
            ($body).to_bits()
        }
    }
}

/// Names the type of one operand: the type it states, or `Register`.
macro operand {
    () => { Register },
    ($ty:ty) => { $ty },
}

/// Writes the Emitter of the lowering from one row per base instruction: the
/// method, the variant and its operands, each operand holding the type it
/// states and a bare operand holding a `Register`.
macro rows($(
    $method:ident $variant:ident $(($item:ident: $item_ty:ty))?
    $({ $($field:ident $(: $field_ty:ty)?),* })?;
)*) {
    /// Keeps every instruction and raises the fresh names above its
    /// operands; each bulk move of linear memory keeps the default body,
    /// which expands it into the other instructions.
    impl Emitter for Lowering {
        fn register(&mut self, ty: Type) -> Register {
            let index = self.above;
            self.above += 1;
            Register { index, ty }
        }

        fn label(&mut self) -> Label {
            let label = Label(self.above);
            self.above += 1;
            label
        }

        $(fn $method(
            &mut self,
            $($item: $item_ty)? $($($field: operand!($($field_ty)?)),*)?
        ) -> Result<()> {
            $($item.raise(&mut self.above);)?
            $($($field.raise(&mut self.above);)*)?
            $(let $item = $item.to_owned();)?
            $($(let $field = $field.to_owned();)*)?
            self.body
                .push(Instruction::$variant $(($item))? $({ $($field),* })?);
            Ok(())
        })*
    }
}
