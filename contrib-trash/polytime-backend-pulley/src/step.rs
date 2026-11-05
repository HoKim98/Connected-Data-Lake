//! One record's Pulley bytecode, stepped over a machine's environment.
//!
//! The Pulley form is the target taking the form of Pulley bytecode, and an
//! interpreter stepping it. The bytecode is the container's Pulley section,
//! which a frontend writes when it carries PolyASM IR through Cranelift's
//! Pulley ISA, and the interpreter is Pulley's own. Every function of the
//! bytecode takes the host address of guest address zero and the host
//! address of the register file, so a step lends both: the guest memory is
//! the machine's linear memory, and the register file is laid from the
//! machine's registers before the call and read back into them after it.
//! A host call the bytecode makes reaches the machine's environment, which
//! is the whole of what a backend is told about a target.

use ::alloc::{vec, vec::Vec};
use ::core::ptr::NonNull;

use ::polyasm_format::{
    executable::{Opcode, STACK_POINTER},
    pulley::Image,
    syscall::arity,
};
use ::polytime_core::{
    Result,
    environment::{Calling, Environment},
};
use ::pulley_interpreter::{
    XReg,
    interp::{DoneReason, TrapKind, Vm},
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{ShortPrimitive, U64Primitive},
};

use crate::consts::{
    ELEMENTARY_PREFIX, HOST_ANSWERS, HOST_CALL_PREFIX, INTERPRETER_STACK_BYTES,
    MEMORY_COPY, MEMORY_MOVE, MEMORY_SET,
};

/// One host operation the bytecode names, read once from its name.
#[derive(Copy, Clone, Debug)]
enum Host {
    /// A registered host call, by its numeric identity.
    Call(u8),
    /// A single-operand elementary row.
    Unary(Opcode),
    /// A two-operand elementary row.
    Binary(Opcode),
    /// The C library's byte copy.
    Copy,
    /// The C library's overlapping byte copy.
    Move,
    /// The C library's byte fill.
    Set,
}

/// Reads one host operation's name into the operation it is.
fn host(name: &str) -> Result<Host> {
    if let Some(named) = name.strip_prefix(HOST_CALL_PREFIX) {
        return match named.parse::<u8>() {
            Ok(id) => Ok(Host::Call(id)),
            Err(_) => bail!(InvalidData, "the host call {name} names no id"),
        };
    }
    if let Some(row) = name.strip_prefix(ELEMENTARY_PREFIX) {
        let Some(opcode) = Opcode::EVERY
            .iter()
            .copied()
            .find(|opcode| ::alloc::format!("{opcode:?}") == row)
        else {
            bail!(InvalidData, "the elementary row {row} names no opcode")
        };
        if ::polytime_core::elementary::unary(opcode, 0).is_some() {
            return Ok(Host::Unary(opcode));
        }
        if ::polytime_core::elementary::binary(opcode, 0, 0).is_some() {
            return Ok(Host::Binary(opcode));
        }
        bail!(InvalidData, "the row {row} answers zero elementary values")
    }
    match name {
        MEMORY_COPY => Ok(Host::Copy),
        MEMORY_MOVE => Ok(Host::Move),
        MEMORY_SET => Ok(Host::Set),
        _ => bail!(
            Unsupported,
            "the Pulley form reaches host calls, elementary rows and the byte \
             copies, and the bytecode names {name}"
        ),
    }
}

/// One record entered, over one environment.
pub(crate) struct Stepping<'a, E: ?Sized> {
    /// The bytecode the record lives in.
    pub(crate) image: &'a Image,
    /// The record entered.
    pub(crate) record: u32,
    /// Where the guest stack pointer stands when the record is entered,
    /// absent where it stands at the end of guest memory.
    pub(crate) stack_top: Option<u64>,
    /// The environment the record runs over.
    pub(crate) environment: &'a mut E,
}

/// Steps one record of the bytecode to its end over the environment.
///
/// # Errors
///
/// Answers `Err` where the bytecode holds zero functions for the record,
/// where the interpreter traps, where a host call names an operation the
/// Pulley form leaves unreached or the environment stops it, or where the
/// record answers a status apart from its returning one.
pub(crate) fn step<E>(stepping: Stepping<'_, E>) -> Result<()>
where
    E: Environment + ?Sized,
{
    let Stepping {
        image,
        record,
        stack_top,
        environment,
    } = stepping;
    let Some(function) = image.record(record) else {
        bail!(
            InvalidInput,
            "the bytecode holds zero functions for {record}"
        )
    };
    let hosts = image
        .hosts
        .iter()
        .map(|name| host(name))
        .collect::<Result<Vec<_>>>()?;

    // The bytecode, with every function address its words name written in.
    let mut code = image.code.clone();
    let base = code.as_ptr().expose_provenance();
    for relocation in &image.relocations {
        let Some(target) = image.functions.get(relocation.function.to_usize())
        else {
            bail!(InvalidData, "a relocation names a function past the table")
        };
        let Ok(addend) = isize::try_from(relocation.addend) else {
            bail!(InvalidData, "a relocation's addend outgrows an address")
        };
        let address = base
            .wrapping_add(target.offset.to_usize())
            .wrapping_add_signed(addend);
        let at = relocation.offset.to_usize();
        let Some(word) = code.get_mut(at..at + 8) else {
            bail!(InvalidData, "a relocation lies past the bytecode")
        };
        word.copy_from_slice(&address.to_u64().to_le_bytes());
    }

    // The register file, laid from the environment's registers.
    let layout = image.file;
    let mut file = vec![0_u128; layout.bytes.to_usize().div_ceil(16)];
    let bytes = file_bytes(&mut file);
    let memory_len = environment.linear().len().to_u64();
    {
        let registers = environment.registers();
        for (index, register) in registers.iter().enumerate() {
            if let Some(slot) = bytes.get_mut(index * 8..index * 8 + 8) {
                slot.copy_from_slice(&register.to_le_bytes());
            }
        }
    }
    let stack = stack_top.unwrap_or(memory_len);
    let pointer = usize::from(STACK_POINTER.number()) * 8;
    if let Some(slot) = bytes.get_mut(pointer..pointer + 8) {
        slot.copy_from_slice(&stack.to_le_bytes());
    }
    if let Some(floats) = environment.floats() {
        let start = layout.floats.to_usize();
        for (index, float) in floats.iter().enumerate() {
            let at = start + index * 8;
            if let Some(slot) = bytes.get_mut(at..at + 8) {
                slot.copy_from_slice(&float.to_le_bytes());
            }
        }
    }

    let Ok(mut vm) = Vm::with_stack(INTERPRETER_STACK_BYTES) else {
        bail!(OutOfMemory, "the interpreter's stack stays unreserved")
    };
    let memory = environment.linear().as_mut_ptr();
    let start = function.offset.to_usize();
    let Some(entry) = NonNull::new(code.as_mut_ptr().wrapping_add(start))
    else {
        bail!(InvalidData, "the bytecode stands at address zero")
    };
    let file_pointer = bytes.as_mut_ptr();
    // SAFETY: the bytecode is the frontend's whole Pulley section with every
    // relocated word written, the entry is the first byte of the record's
    // function, and both arguments are host addresses that outlive the call:
    // guest memory is the environment's, and the register file is held here.
    let status = unsafe {
        let lr = vm.call_start(&[
            ::pulley_interpreter::interp::Val::from(
                ::pulley_interpreter::interp::XRegVal::new_u64(
                    memory.expose_provenance().to_u64(),
                ),
            ),
            ::pulley_interpreter::interp::Val::from(
                ::pulley_interpreter::interp::XRegVal::new_u64(
                    file_pointer.expose_provenance().to_u64(),
                ),
            ),
        ]);
        let mut pc = entry;
        loop {
            match vm.call_run(pc) {
                DoneReason::ReturnToHost(()) => break,
                DoneReason::Trap { pc, kind } => bail!(
                    Interrupted,
                    "the bytecode traps at {:#x}: {}",
                    pc.as_ptr().addr().wrapping_sub(code.as_ptr().addr()),
                    trapped(kind)
                ),
                DoneReason::CallIndirectHost { id, resume } => {
                    let Some(host) = hosts.get(usize::from(id)) else {
                        bail!(InvalidData, "a host call names index {id}")
                    };
                    let answer = called(Called {
                        host: *host,
                        state: vm.state_mut(),
                        environment,
                    })?;
                    vm.state_mut()[XReg::x0].set_u64(answer);
                    pc = resume;
                }
            }
        }
        vm.call_end(lr, [::pulley_interpreter::interp::RegType::XReg])
            .next()
            .map_or(u64::MAX, |value| match value {
                ::pulley_interpreter::interp::Val::XReg(word) => word.get_u64(),
                _ => u64::MAX,
            })
    };

    // The register file, read back into the environment's registers.
    let bytes = file_bytes(&mut file);
    {
        let registers = environment.registers();
        for (index, register) in registers.iter_mut().enumerate() {
            if let Some(slot) = bytes.get(index * 8..index * 8 + 8) {
                let mut word = [0; 8];
                word.copy_from_slice(slot);
                *register = u64::from_le_bytes(word);
            }
        }
    }
    if let Some(floats) = environment.floats() {
        let start = layout.floats.to_usize();
        for (index, float) in floats.iter_mut().enumerate() {
            let at = start + index * 8;
            if let Some(slot) = bytes.get(at..at + 8) {
                let mut word = [0; 8];
                word.copy_from_slice(slot);
                *float = u64::from_le_bytes(word);
            }
        }
    }
    if status != u64::from(layout.returned) {
        bail!(Interrupted, "record {record} answers status {status}")
    }
    Ok(())
}

/// Names the trap the interpreter raised.
const fn trapped(kind: Option<TrapKind>) -> &'static str {
    match kind {
        Some(TrapKind::DivideByZero) => "a division by zero",
        Some(TrapKind::IntegerOverflow) => "an integer overflow",
        Some(TrapKind::BadConversionToInteger) => "a conversion to an integer",
        Some(TrapKind::MemoryOutOfBounds) => "an access past memory",
        Some(TrapKind::DisabledOpcode) => "an opcode this build turns off",
        Some(TrapKind::StackOverflow) => "a stack overflow",
        None => "a guest stop",
    }
}

/// Answers the host address one interpreter word holds.
fn address(word: u64) -> Result<usize> {
    usize::try_from(word).map_err(|_| {
        error!(InvalidData, "a word {word:#x} outgrows an address")
    })
}

/// Answers the bytes of the register file.
fn file_bytes(file: &mut [u128]) -> &mut [u8] {
    // SAFETY: `u128` holds sixteen initialized bytes with no padding, so the
    // file read as bytes is every byte it holds, aligned for every register.
    unsafe {
        ::core::slice::from_raw_parts_mut(
            file.as_mut_ptr().cast::<u8>(),
            file.len() * 16,
        )
    }
}

/// One host call the bytecode made, and what it reaches.
struct Called<'a, E: ?Sized> {
    /// The operation the call names.
    host: Host,
    /// The interpreter's registers, the arguments in `x0` and up.
    state: &'a mut ::pulley_interpreter::interp::MachineState,
    /// The environment a registered host call reaches.
    environment: &'a mut E,
}

/// Performs one host call and answers the word it leaves in `x0`.
fn called<E>(called: Called<'_, E>) -> Result<u64>
where
    E: Environment + ?Sized,
{
    let Called {
        host,
        state,
        environment,
    } = called;
    let word = |register: XReg| state[register].get_u64();
    let (first, second, third) =
        (word(XReg::x0), word(XReg::x1), word(XReg::x2));
    match host {
        Host::Call(id) => {
            let Some(count) = arity(id) else {
                bail!(InvalidData, "host call {id} lies outside the table")
            };
            let array = ::core::ptr::with_exposed_provenance_mut::<u64>(
                address(first)?,
            );
            let mut arguments = [0_u64; HOST_ANSWERS];
            let Some(arguments) = arguments.get_mut(..count) else {
                bail!(InvalidData, "host call {id} reads past the array")
            };
            for (index, argument) in arguments.iter_mut().enumerate() {
                // SAFETY: the bytecode wrote `count` argument words at the
                // array it hands over, on the interpreter's own stack.
                *argument = unsafe { array.add(index).read() };
            }
            let mut answers = [0_u64; HOST_ANSWERS];
            let written = environment.call(Calling {
                ordinal: u32::from(id),
                arguments,
                answers: &mut answers,
            })?;
            if written > 0 {
                // SAFETY: the array holds at least one word, the answer's.
                unsafe { array.write(answers[0]) };
            }
            Ok(0)
        }
        Host::Unary(opcode) => {
            ::polytime_core::elementary::unary(opcode, first).ok_or_else(|| {
                error!(InvalidData, "{opcode:?} answers nothing")
            })
        }
        Host::Binary(opcode) => {
            ::polytime_core::elementary::binary(opcode, first, second)
                .ok_or_else(|| {
                    error!(InvalidData, "{opcode:?} answers nothing")
                })
        }
        Host::Copy | Host::Move | Host::Set => {
            let Ok(count) = usize::try_from(third) else {
                bail!(InvalidData, "a byte run outgrows an address")
            };
            let destination =
                ::core::ptr::with_exposed_provenance_mut::<u8>(address(first)?);
            let source =
                ::core::ptr::with_exposed_provenance::<u8>(address(second)?);
            // SAFETY: the bytecode hands over host addresses inside guest
            // memory, which it bounds itself, and `count` bytes at each.
            unsafe {
                match host {
                    Host::Copy => ::core::ptr::copy_nonoverlapping(
                        source,
                        destination,
                        count,
                    ),
                    Host::Move => ::core::ptr::copy(source, destination, count),
                    _ => ::core::ptr::write_bytes(
                        destination,
                        second.to_le_bytes()[0],
                        count,
                    ),
                }
            }
            Ok(first)
        }
    }
}
