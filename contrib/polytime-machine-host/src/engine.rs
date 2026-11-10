//! The engines of the host machine, which serve the instructions the native
//! code hands to the machine: the block moves of linear memory, the globals,
//! the growth of linear memory, the imports and the extension functions the
//! machine accelerates. A region of linear memory past the end traps before
//! the engine reaches it.

use ::alloc::vec::Vec;
use ::polytime_core::{
    Result,
    ir::{Binary, Instruction, Register, Type, Unary, Value},
    machine::Native,
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{ShortPrimitive, U64Primitive},
};

use crate::{
    Host, State,
    consts::{PARAMETERS, STOP},
    extension::Engine,
};

/// The frame of one entry, one slot per register.
#[derive(Copy, Clone)]
struct Frame(*mut u64);

impl Frame {
    /// Answers the bits `register` holds, zero above its type.
    fn get(self, register: Register) -> u64 {
        // SAFETY: the frame spans every register its record names.
        let bits = unsafe { self.0.add(register.index.to_usize()).read() };
        bits & self::ones(register.ty)
    }

    /// Writes `bits` into `register`, zero above its type.
    fn set(self, register: Register, bits: u64) {
        let bits = bits & self::ones(register.ty);
        // SAFETY: the frame spans every register its record names.
        unsafe { self.0.add(register.index.to_usize()).write(bits) };
    }
}

/// Serves the instruction `ticket` of `record` over the frame at `frame`,
/// and answers zero, or `STOP` with the stop in the state.
pub(crate) extern "C" fn service(
    state: *mut State,
    frame: *mut u64,
    record: u32,
    ticket: u32,
) -> u32 {
    // SAFETY: the native code passes the state of the machine it runs on,
    // which the run borrows whole.
    let state = unsafe { &mut *state };
    let served = self::serve(state, Frame(frame), record, ticket);
    state.refresh();
    match served {
        Ok(()) => 0,
        Err(stop) => {
            state.stop = Some(stop);
            STOP
        }
    }
}

/// Runs the engine of the extension function of `record` over the frame at
/// `frame`, and answers zero, or `STOP` with the stop in the state.
pub(crate) extern "C" fn extend(
    state: *mut Native,
    frame: *mut u64,
    record: u32,
) -> u32 {
    // SAFETY: the native code passes the state of the machine it runs on,
    // which opens with its native words and which the run borrows whole.
    let state = unsafe { &mut *state.cast::<State>() };
    let frame = Frame(frame);
    let engine = state.engines.get(record.to_usize());
    let Some(Some(Engine {
        function,
        parameters,
        results,
    })) = engine
    else {
        let stop = error!(InvalidData, "record {record} holds zero engines");
        state.stop = Some(stop);
        return STOP;
    };
    let mut words = [(Type::I32, 0); PARAMETERS];
    for (word, &each) in words.iter_mut().zip(parameters) {
        *word = (each.ty, frame.get(each));
    }
    let count = parameters.len().min(PARAMETERS);
    match function.run(&mut state.linear, &words[..count]) {
        Ok(answer) => {
            for (&to, bits) in results.iter().zip(answer.into_iter().flatten())
            {
                frame.set(to, bits);
            }
            0
        }
        Err(stop) => {
            state.stop = Some(stop);
            STOP
        }
    }
}

/// Runs the import `import` for native code over the words at `words`, its
/// arguments from the first word on and its results in their place, and
/// answers zero, or `STOP` with the stop in the state.
pub(crate) extern "C" fn imported(
    state: *mut Native,
    import: u32,
    words: *mut u64,
) -> u32 {
    // SAFETY: the native code passes the state of the machine it runs on,
    // which opens with its native words and which the run borrows whole.
    let state = unsafe { &mut *state.cast::<State>() };
    let served = self::import(state, import, Frame(words));
    state.refresh();
    match served {
        Ok(()) => 0,
        Err(stop) => {
            state.stop = Some(stop);
            STOP
        }
    }
}

/// Grows linear memory by `pages` for native code, and answers the pages
/// before, or every bit set past the capacity the machine reserves.
pub(crate) extern "C" fn grown(state: *mut Native, pages: u64) -> u64 {
    // SAFETY: the native code passes the state of the machine it runs on,
    // which opens with its native words and which the run borrows whole.
    let state = unsafe { &mut *state.cast::<State>() };
    let before = state.linear.grow(pages);
    state.refresh();
    before.unwrap_or(u64::MAX)
}

/// Copies `length` bytes of linear memory from `from` to `to`, the regions
/// apart or overlapping, and answers zero, or `STOP` with the trap of a region
/// past the end in the state.
pub(crate) extern "C" fn copy(
    state: *mut State,
    to: u64,
    from: u64,
    length: u64,
) -> u32 {
    // SAFETY: the native code passes the state of the machine it runs on,
    // which the run borrows whole.
    let state = unsafe { &mut *state };
    let linear = &mut state.linear;
    let source = self::span(linear, from, length, 1);
    match source.and_then(|from| Ok((from, self::span(linear, to, length, 1)?)))
    {
        Ok((from, to)) => {
            linear.copy_within(from..from + length.to_usize(), to);
            0
        }
        Err(stop) => {
            state.stop = Some(stop);
            STOP
        }
    }
}

/// Fills `length` bytes of linear memory from `to` on with the low byte of
/// `value`, and answers zero, or `STOP` with the trap of a region past the
/// end in the state.
pub(crate) extern "C" fn fill(
    state: *mut State,
    to: u64,
    value: u64,
    length: u64,
) -> u32 {
    // SAFETY: the native code passes the state of the machine it runs on,
    // which the run borrows whole.
    let state = unsafe { &mut *state };
    match self::span(&state.linear, to, length, 1) {
        Ok(to) => {
            let byte = value.to_le_bytes()[0];
            state.linear[to..to + length.to_usize()].fill(byte);
            0
        }
        Err(stop) => {
            state.stop = Some(stop);
            STOP
        }
    }
}

/// Serves one instruction over `frame`.
fn serve(
    state: &mut State,
    frame: Frame,
    record: u32,
    ticket: u32,
) -> Result<()> {
    let State {
        linear,
        globals,
        services,
        host,
        ..
    } = state;
    let served = services.get(record.to_usize());
    let Some(instruction) = served.and_then(|each| each.get(ticket.to_usize()))
    else {
        bail!(InvalidData, "ticket {ticket} lies outside record {record}")
    };
    match *instruction {
        Instruction::Host {
            import,
            ref arguments,
            ref results,
        } => {
            let given: Vec<_> = arguments
                .iter()
                .map(|&each| self::value(each.ty, frame.get(each)))
                .collect();
            let mut held: Vec<_> =
                results.iter().map(|each| self::value(each.ty, 0)).collect();
            self::host(host, linear, import, &given, &mut held)?;
            for (&to, &value) in results.iter().zip(&held) {
                frame.set(to, self::bits(value));
            }
        }
        Instruction::GlobalGet { to, global } => {
            let Some(&value) = globals.get(global.to_usize()) else {
                bail!(InvalidData, "global {global} lies past the end")
            };
            frame.set(to, self::bits(value));
        }
        Instruction::GlobalSet { global, from } => {
            let Some(held) = globals.get_mut(global.to_usize()) else {
                bail!(InvalidData, "global {global} lies past the end")
            };
            *held = self::value(from.ty, frame.get(from));
        }
        Instruction::MemoryGrow { to, pages } => {
            let before = linear.grow(frame.get(pages));
            frame.set(to, before.unwrap_or(u64::MAX));
        }
        Instruction::MemoryCopy { to, from, length } => {
            let length = frame.get(length);
            let from = self::span(linear, frame.get(from), length, 1)?;
            let to = self::span(linear, frame.get(to), length, 1)?;
            linear.copy_within(from..from + length.to_usize(), to);
        }
        Instruction::MemoryFill { to, value, length } => {
            let length = frame.get(length);
            let to = self::span(linear, frame.get(to), length, 1)?;
            let byte = frame.get(value).to_le_bytes()[0];
            linear[to..to + length.to_usize()].fill(byte);
        }
        _ => bail!(InvalidData, "{instruction:?} reaches the engines"),
    }
    Ok(())
}

/// Runs the import `import` over `frame`, its arguments from the first word
/// on and its results in their place.
fn import(state: &mut State, import: u32, frame: Frame) -> Result<()> {
    let State {
        linear,
        host,
        imports,
        ..
    } = state;
    let Some(each) = imports.get(import.to_usize()) else {
        bail!(InvalidData, "import {import} lies past the end")
    };
    let word =
        |(index, &ty)| self::value(ty, frame.get(Register { index, ty }));
    let given: Vec<_> = (0..).zip(&each.parameters).map(word).collect();
    let mut held: Vec<_> =
        each.results.iter().map(|&ty| self::value(ty, 0)).collect();
    self::host(host, linear, import, &given, &mut held)?;
    for (index, &value) in (0..).zip(&held) {
        frame.set(
            Register {
                index,
                ty: value.ty(),
            },
            self::bits(value),
        );
    }
    Ok(())
}

/// Runs the import `import` on `arguments` through the answer of the consumer
/// over `linear` and writes its answers into `results`.
pub(crate) fn host(
    host: &mut Option<Host>,
    linear: &mut [u8],
    import: u32,
    arguments: &[Value],
    results: &mut [Value],
) -> Result<()> {
    let Some(Host(answer)) = host else {
        bail!(Unsupported, "import {import} lies outside this environment")
    };
    answer(linear, import, arguments, results)
}

/// Answers the offset of the region of `count` elements of `n` bytes at
/// `at`, or the trap of a region past the end of linear memory.
pub(crate) fn span(
    linear: &[u8],
    at: u64,
    count: u64,
    n: usize,
) -> Result<usize> {
    if count == 0 {
        return Ok(0);
    }
    let end = count
        .checked_mul(n.to_u64())
        .and_then(|bytes| at.checked_add(bytes));
    if end.is_none_or(|end| end > linear.len().to_u64()) {
        bail!(Interrupted, "the region at {at} passes the end of memory")
    }
    Ok(at.to_usize())
}

/// Answers `true` where `op` applies to values of `ty`.
pub(crate) const fn spells_unary(op: Unary, ty: Type) -> bool {
    let float = matches!(
        op,
        Unary::Abs
            | Unary::Neg
            | Unary::Sqrt
            | Unary::Ceil
            | Unary::Floor
            | Unary::Trunc
            | Unary::Nearest
    );
    float == ty.float()
}

/// Answers `true` where `op` applies to values of `ty`.
pub(crate) const fn spells_binary(op: Binary, ty: Type) -> bool {
    match op {
        Binary::Add | Binary::Sub | Binary::Mul => true,
        Binary::Div | Binary::Min | Binary::Max | Binary::Copysign => {
            ty.float()
        }
        _ => !ty.float(),
    }
}

/// Answers the bits of `value`.
pub(crate) fn bits(value: Value) -> u64 {
    match value {
        Value::I32(n) | Value::F32(n) => u64::from(n),
        Value::I64(n) | Value::F64(n) => n,
    }
}

/// Answers the value of `ty` the bits hold.
pub(crate) fn value(ty: Type, bits: u64) -> Value {
    match ty {
        Type::I32 => Value::I32(self::low(bits)),
        Type::I64 => Value::I64(bits),
        Type::F32 => Value::F32(self::low(bits)),
        Type::F64 => Value::F64(bits),
    }
}

/// Answers the low 32 bits of `number`.
pub(crate) fn low(number: u64) -> u32 {
    let [a, b, c, d, ..] = number.to_le_bytes();
    u32::from_le_bytes([a, b, c, d])
}

/// Answers the bits one value of `ty` spans, each set.
fn ones(ty: Type) -> u64 {
    u64::MAX >> (64 - 8 * u32::from(ty.bytes().count()))
}
