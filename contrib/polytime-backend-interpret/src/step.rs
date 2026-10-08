//! One record, stepped rather than compiled.
//!
//! This is the whole of the interpreter, and the whole of the claim it makes.
//! It takes an [`Environment`] and not a
//! [`::polytime_core::machine::Machine`]: the memory a guest addresses, the
//! registers it holds, and the host it reaches are all it needs, and the
//! `emit_*` family is not in scope here at all. An interpreter that needed a
//! machine would have to be handed one; this one cannot be, and the signature
//! is where that is stated.
//!
//! # Which file a step's operand comes from
//!
//! PolyASM names three register files and
//! [`::polyasm_format::executable::Opcode::banks`] declares, slot by slot,
//! which one each operand names. That declaration is the only thing consulted
//! here: [`read_slot`] and [`write_slot`] ask it for every operand, so
//! `Fadd64` reaches [`Environment::floats`] and `Feq64` writes the integer
//! file, and neither is settled by how the opcode is spelled.
//!
//! The access path reaches the same two, which is what a float load needs. It
//! read and wrote the integer file directly once, and every `Fload` then put
//! a whole word into the integer register numbered the same as the floating
//! one the guest named. A decode round trip cannot tell that apart, and
//! neither can a run whose fixture never loads a float.
//!
//! The vector file is reached through [`crate::vector`] and never through
//! [`read_slot`], because a vector register is wider than the word that
//! answers. A slot the registry names [`::polyasm_format::bank::Bank::Vector`]
//! is still stopped by name here, and that stop is now the one a step
//! outside the settled thirty-six meets rather than the one every vector step
//! met.

extern crate alloc;

use alloc::{collections::BTreeMap, vec::Vec};

use core::cmp::Ordering;

use ::polyasm_format::{
    access::{AddressFamily, Direction, Span, Value},
    bank::Bank,
    executable::{
        AtomicOperation, ByteOrder, Opcode, OperandLayout, STACK_POINTER,
        STACK_SLOT_BYTES,
    },
    frame::Frame as FrameMove,
    immediate::Immediate,
    register::{Register, RegisterSet},
    saved,
    spill::Slot,
    transfer::branches,
    width::{Width, condition as condition_width, precision, width},
};
use ::polytime_backend_jit::analysis::{
    Bodies,
    steps::{Body, Rebasing, Step, Window, program_target},
};
use ::polytime_core::{
    Result,
    environment::{Calling, Environment, Ranged},
    plugin::{Guard, Stop, Stopped},
    portable::site::Site,
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{
        Primitive, ShortPrimitive, SignedPrimitive, U64Primitive,
        UnsignedPrimitive,
    },
};

use crate::{
    address::{Indexed, Offset},
    consts::{
        ADDRESS_SLOT, ARGUMENT_WINDOW, ATOMIC_SOURCE_SLOT, VALUE_SLOT,
        WIDEST_HOST_CALL,
    },
    options::InterpretOptions,
    packet, vector,
};

/// Where one run is when it entered a body.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Frame {
    /// The body it will come back to.
    body: usize,
    /// The step of that body it will come back to.
    index: u32,
    /// The stack pointer it will come back with.
    stack: u64,
    /// Complete values private to the suspended invocation.
    slots: BTreeMap<Slot, Stored>,
}

/// A slot preserves the value and its proof without a guest address.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Stored {
    bits: u64,
    provenance: packet::provenance::Snapshot,
}

/// What one run answered.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Ran {
    /// How many steps are taken.
    pub steps: u64,
    /// How deep the calls went.
    pub depth: u32,
}

/// Steps one program from `record` until it returns out of it.
///
/// The environment is a generic parameter and not a trait object, so the
/// whole of a step's work monomorphises into the caller's environment.
/// Naming the bound `?Sized` costs nothing and lets a caller that does hold
/// its environment behind a pointer pass exactly that.
#[::wasm_direct_core::tracing::instrument(
    name = "interpret_run",
    level = Level::INFO,
    fields(record = ?record),
    err(Display),
)]
pub fn run<E, G>(
    bodies: &Bodies,
    record: u32,
    environment: &mut E,
    options: &InterpretOptions,
    plugin: &G,
) -> Result<Ran>
where
    E: Environment + ?Sized,
    G: Guard + ?Sized,
{
    let windows = environment.capabilities().windows;
    let pointer = stack_pointer()?;
    write(
        environment,
        pointer,
        windows.stack_base.saturating_add(windows.stack_bytes),
    )?;
    let mut frames: Vec<Frame> = Vec::new();
    let mut packets = packet::provenance::State::default();
    let mut slots = BTreeMap::new();
    let mut answer = Ran::default();
    let mut records = BTreeMap::new();
    let mut counters = BTreeMap::new();
    for (index, body) in bodies.bodies().iter().enumerate() {
        records.entry(body.record).or_insert(index);
        counters.entry(body.pc).or_insert(body.record);
    }
    if !plugin.admits_record(record) {
        plugin.stopped(Stopped {
            stop: Stop::Record,
            site: Site {
                function: record,
                pc: 0,
            },
        })?;
        bail!(Interrupted, "a run entered a stopped record")
    }
    let mut here = entered(&records, record)?;
    let mut index = 0_u32;
    environment.entered(record);
    loop {
        let Some(body) = bodies.bodies().get(here) else {
            bail!(InvalidData, "a run entered a body that is not here")
        };
        if !plugin.admits_steps(answer.steps) {
            plugin.stopped(Stopped {
                stop: Stop::Steps,
                site: Site {
                    function: body.record,
                    pc: index,
                },
            })?;
            bail!(
                Interrupted,
                "a run took {} steps without returning",
                answer.steps
            )
        }
        if index >= body.count {
            bail!(InvalidData, "a run walked off the end of a record")
        }
        let Some(step) = body
            .first
            .checked_add(index)
            .and_then(|at| at.try_to_usize())
            .and_then(|at| bodies.steps().get(at))
        else {
            bail!(InvalidData, "a run walked past the steps of a record")
        };
        answer.steps += 1;
        environment.retired(body.record, index);
        if !step.live {
            index += 1;
            continue;
        }
        match taken(Taking {
            bodies,
            counters: &counters,
            body,
            step,
            environment,
            options,
            packets: &mut packets,
            slots: &mut slots,
        })? {
            Next::PacketRejected => {
                write(environment, Some(Register::R0), 0)?;
                return Ok(answer);
            }
            Next::Onward => index += 1,
            Next::At(target) => index = landing(bodies, body, target)?,
            Next::Enter(record) => {
                if !plugin.admits_record(record) {
                    plugin.stopped(Stopped {
                        stop: Stop::Record,
                        site: Site {
                            function: record,
                            pc: step.pc,
                        },
                    })?;
                    bail!(Interrupted, "a run called a stopped record")
                }
                if environment.offload(record, step.pc)? {
                    index += 1;
                    continue;
                }
                frames.push(Frame {
                    body: here,
                    index: index + 1,
                    stack: read(environment, pointer)?,
                    slots: core::mem::take(&mut slots),
                });
                let reached = u32::from_usize_or_max(frames.len());
                if !plugin.admits_depth(reached) {
                    plugin.stopped(Stopped {
                        stop: Stop::Depth,
                        site: Site {
                            function: body.record,
                            pc: index,
                        },
                    })?;
                    bail!(
                        Interrupted,
                        "a run called deeper than {reached} frames"
                    )
                }
                if reached > answer.depth {
                    answer.depth = reached;
                }
                here = entered(&records, record)?;
                index = 0;
                environment.entered(record);
            }
            Next::Leave => {
                environment.returned();
                let Some(frame) = frames.pop() else {
                    return Ok(answer);
                };
                here = frame.body;
                index = frame.index;
                slots = frame.slots;
                write(environment, pointer, frame.stack)?;
            }
        }
    }
}

/// Where one step leaves the run.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Next {
    /// A packet range failure ends the invocation across every open frame.
    PacketRejected,
    /// The step after this one.
    Onward,
    /// The program-wide step index, checked against the current body.
    At(u32),
    /// The first step of this record.
    Enter(u32),
    /// Wherever this body is entered from.
    Leave,
}

/// Answers the body one record ordinal names.
fn entered(records: &BTreeMap<u32, usize>, record: u32) -> Result<usize> {
    let Some(&at) = records.get(&record) else {
        bail!(
            InvalidData,
            "a run entered record {record}, which is not here"
        )
    };
    Ok(at)
}

/// Answers the target one transferring step names, or stops.
///
/// A step whose opcode transfers but whose target never resolved is a broken
/// program. It is stopped here, and never read as a step that falls
/// through at index zero.
fn transfer(step: &Step) -> Result<u32> {
    let Some(target) = step.target else {
        bail!(InvalidData, "a transfer names no step at all")
    };
    Ok(target)
}

/// Answers the step index one transfer target names in this body.
fn landing(bodies: &Bodies, body: &Body, target: u32) -> Result<u32> {
    let Some(resolved) = bodies.live_within(Some(target)) else {
        bail!(InvalidData, "a transfer names a step nothing survived")
    };
    if resolved < body.first || resolved >= body.first + body.count {
        bail!(InvalidData, "a transfer reaches outside its own record")
    }
    Ok(resolved - body.first)
}

/// One step, its owning record, and the state against which it executes.
struct Taking<'a, E: ?Sized> {
    bodies: &'a Bodies,
    counters: &'a BTreeMap<u32, u32>,
    body: &'a Body,
    step: &'a Step,
    environment: &'a mut E,
    options: &'a InterpretOptions,
    packets: &'a mut packet::provenance::State,
    slots: &'a mut BTreeMap<Slot, Stored>,
}

/// Performs one step and answers where the run goes next.
fn taken<E>(taking: Taking<'_, E>) -> Result<Next>
where
    E: Environment + ?Sized,
{
    let Taking {
        bodies,
        counters,
        body,
        step,
        environment,
        options,
        packets,
        slots,
    } = taking;
    held(step, environment.registers().len())?;
    let captured =
        packets.prepare(packet::provenance::Preparing { step, environment })?;
    if let Some(shape) = vector::named(step.opcode) {
        vector::performed::<E>(vector::Performing {
            shape,
            bodies,
            step,
            environment,
            packets,
            captured,
        })?;
        return Ok(Next::Onward);
    }
    if let Some(access) = step.opcode.access().filter(|access| {
        access.atomic.is_none()
            && matches!(
                access.family,
                AddressFamily::Offset
                    | AddressFamily::Zero
                    | AddressFamily::Indexed
            )
            && matches!(access.value, Value::Integer { .. } | Value::Float)
            && !matches!(access.order, Some(ByteOrder::Big))
    }) {
        let span = access.width;
        let base = read_slot::<E>(environment, step, ADDRESS_SLOT)?;
        let resolved = if matches!(access.family, AddressFamily::Indexed) {
            Indexed {
                access,
                base,
                index: read_slot::<E>(environment, step, 2)?,
                scale: step.aux,
                displacement: step.immediate,
            }
            .resolve()?
        } else {
            Offset {
                access,
                base,
                displacement: step.immediate,
            }
            .resolve()?
        };
        let at = resolved.address;
        let pointer = step.regs[ADDRESS_SLOT].and_then(|register| {
            captured[usize::from(register.number())].pointer
        });
        if matches!(access.direction, Direction::Read) {
            let value = match packets.read(packet::provenance::Reading {
                pointer,
                base: resolved.base,
                address: at,
                span,
                environment,
            })? {
                Some(cells) => {
                    let mut bytes = [0; 8];
                    bytes[..cells.len()].copy_from_slice(cells);
                    u64::from_le_bytes(bytes)
                }
                None => load::<E>(environment, at, span)?,
            };
            let value =
                if matches!(access.value, Value::Integer { signed: true }) {
                    sign_extended(value, span)
                } else {
                    value
                };
            write_slot::<E>(environment, step, VALUE_SLOT, value)?;
        } else {
            if pointer.is_some() {
                bail!(
                    PermissionDenied,
                    "a packet context lends no writable storage"
                )
            }
            let value = read_slot::<E>(environment, step, VALUE_SLOT)?;
            store::<E>(environment, at, span, value)?;
        }
        return Ok(Next::Onward);
    }
    if atomic(step.opcode.operand_layout()) {
        performed_atomic::<E>(AtomicPerforming {
            step,
            environment,
            packets,
            pointer: step.regs[ADDRESS_SLOT].and_then(|register| {
                captured[usize::from(register.number())].pointer
            }),
        })?;
        return Ok(Next::Onward);
    }
    if let Some(answer) = branched::<E>(step, environment)? {
        return Ok(answer);
    }
    Ok(match step.opcode {
        Opcode::Nop => Next::Onward,
        Opcode::Ret => Next::Leave,
        Opcode::XSpill64 => {
            let register = step.regs[0].ok_or_else(|| {
                error!(InvalidData, "XSpill64 has no value register")
            })?;
            let slot = Slot {
                index: u16::try_from(step.aux).map_err(|_| {
                    error!(InvalidData, "XSpill64 slot identity exceeds u16")
                })?,
            };
            slots.insert(
                slot,
                Stored {
                    bits: read(environment, Some(register))?,
                    provenance: captured[usize::from(register.number())],
                },
            );
            Next::Onward
        }
        Opcode::XRestore64 => {
            let register = step.regs[0].ok_or_else(|| {
                error!(InvalidData, "XRestore64 has no answer register")
            })?;
            let slot = Slot {
                index: u16::try_from(step.aux).map_err(|_| {
                    error!(InvalidData, "XRestore64 slot identity exceeds u16")
                })?,
            };
            let stored = slots.get(&slot).copied().ok_or_else(|| {
                error!(
                    InvalidData,
                    "XRestore64 reads undefined private slot {}", slot.index
                )
            })?;
            write(environment, Some(register), stored.bits)?;
            packets.registers[usize::from(register.number())] =
                stored.provenance;
            Next::Onward
        }
        Opcode::Jump => Next::At(transfer(step)?),
        Opcode::BrTable32 => Next::At(armed(Arming {
            bodies,
            body,
            step,
            environment,
        })?),
        // An operator row is answered here, over the descriptor its register
        // names, with the bodies its record carries compiled for the host;
        // the status word lands in register zero where the call it is
        // answers.
        ::polyasm_format::operator_rows!() => {
            let descriptor = read(environment, step.regs[0])?;
            let status = operator::<E>(environment, descriptor);
            write(environment, Some(Register::R0), status)?;
            Next::Onward
        }
        Opcode::Call
        | Opcode::Call1
        | Opcode::Call2
        | Opcode::Call3
        | Opcode::Call4 => {
            placed_arguments::<E>(step, environment)?;
            Next::Enter(record_of(bodies, step)?)
        }
        Opcode::CallIndirect => {
            Next::Enter(counted(counters, read(environment, step.regs[0])?)?)
        }
        Opcode::CallIndirectHost => {
            host::<E>(environment, step.aux, options)?;
            Next::Onward
        }
        Opcode::EpipeRunHost => bail!(
            Unsupported,
            "`EpipeRunHost` at {} requires the ePipe host contract, which an \
             interpreter environment does not carry",
            step.pc
        ),
        Opcode::RuntimeWorkRead => {
            let answer = environment.runtime_work(step.opcode, 0)?;
            write(environment, step.regs[0], answer)?;
            Next::Onward
        }
        Opcode::RuntimeWorkAbort | Opcode::RuntimeWorkWake => {
            let target = read(environment, step.regs[0])?;
            environment.runtime_work(step.opcode, target)?;
            Next::Onward
        }
        Opcode::RuntimeWorkWakeCurrent => {
            environment.runtime_work(step.opcode, 0)?;
            Next::Onward
        }
        Opcode::Trap => bail!(
            PermissionDenied,
            "a run reached a stop the guest placed at {}",
            step.pc
        ),
        Opcode::PacketDataLoad8Abs => {
            let address = ::polytime_core::packet::ContextAddress {
                value: read(environment, step.regs[1])?,
            };
            let offset =
                i64::from(i32::try_from(step.immediate).map_err(|_| {
                    error!(
                        InvalidData,
                        "a packet displacement exceeds signed 32 bits"
                    )
                })?);
            let Some(packet) =
                environment.packet(::polytime_core::packet::Lookup { address })
            else {
                bail!(
                    InvalidInput,
                    "PacketDataLoad8Abs names an unavailable packet context"
                )
            };
            if packet.address != address {
                bail!(
                    InvalidInput,
                    "PacketDataLoad8Abs received a different packet context"
                )
            }
            packet::validate(packet)?;
            let Some(start) =
                packet.data_start.bytes.checked_add_signed(offset)
            else {
                return Ok(Next::PacketRejected);
            };
            let mut bytes = [0_u8; 1];
            for (index, byte) in bytes.iter_mut().enumerate() {
                let Some(position) = u64::try_from(index)
                    .ok()
                    .and_then(|index| start.checked_add(index))
                else {
                    return Ok(Next::PacketRejected);
                };
                let loaded = usize::try_from(position)
                    .ok()
                    .and_then(|position| packet.storage.bytes.get(position))
                    .or_else(|| {
                        packet.fragments.iter().find_map(|fragment| {
                            position
                                .checked_sub(fragment.offset.bytes)
                                .and_then(|offset| usize::try_from(offset).ok())
                                .and_then(|offset| {
                                    fragment.storage.bytes.get(offset)
                                })
                        })
                    });
                let Some(loaded) = loaded else {
                    return Ok(Next::PacketRejected);
                };
                *byte = *loaded;
            }
            write(environment, step.regs[0], u64::from(bytes[0]))?;
            Next::Onward
        }
        Opcode::PacketDataLoad8Ind => {
            let address = ::polytime_core::packet::ContextAddress {
                value: read(environment, step.regs[1])?,
            };
            let offset = signed(read(environment, step.regs[2])?);
            let Some(packet) =
                environment.packet(::polytime_core::packet::Lookup { address })
            else {
                bail!(
                    InvalidInput,
                    "PacketDataLoad8Ind names an unavailable packet context"
                )
            };
            if packet.address != address {
                bail!(
                    InvalidInput,
                    "PacketDataLoad8Ind received a different packet context"
                )
            }
            packet::validate(packet)?;
            let Some(start) =
                packet.data_start.bytes.checked_add_signed(offset)
            else {
                return Ok(Next::PacketRejected);
            };
            let mut bytes = [0_u8; 1];
            for (index, byte) in bytes.iter_mut().enumerate() {
                let Some(position) = u64::try_from(index)
                    .ok()
                    .and_then(|index| start.checked_add(index))
                else {
                    return Ok(Next::PacketRejected);
                };
                let loaded = usize::try_from(position)
                    .ok()
                    .and_then(|position| packet.storage.bytes.get(position))
                    .or_else(|| {
                        packet.fragments.iter().find_map(|fragment| {
                            position
                                .checked_sub(fragment.offset.bytes)
                                .and_then(|offset| usize::try_from(offset).ok())
                                .and_then(|offset| {
                                    fragment.storage.bytes.get(offset)
                                })
                        })
                    });
                let Some(loaded) = loaded else {
                    return Ok(Next::PacketRejected);
                };
                *byte = *loaded;
            }
            write(environment, step.regs[0], u64::from(bytes[0]))?;
            Next::Onward
        }
        Opcode::PacketDataLoad16BeAbs => {
            let address = ::polytime_core::packet::ContextAddress {
                value: read(environment, step.regs[1])?,
            };
            let offset =
                i64::from(i32::try_from(step.immediate).map_err(|_| {
                    error!(
                        InvalidData,
                        "a packet displacement exceeds signed 32 bits"
                    )
                })?);
            let Some(packet) =
                environment.packet(::polytime_core::packet::Lookup { address })
            else {
                bail!(
                    InvalidInput,
                    "PacketDataLoad16BeAbs names an unavailable packet context"
                )
            };
            if packet.address != address {
                bail!(
                    InvalidInput,
                    "PacketDataLoad16BeAbs received a different packet context"
                )
            }
            packet::validate(packet)?;
            let Some(start) =
                packet.data_start.bytes.checked_add_signed(offset)
            else {
                return Ok(Next::PacketRejected);
            };
            let mut bytes = [0_u8; 2];
            for (index, byte) in bytes.iter_mut().enumerate() {
                let Some(position) = u64::try_from(index)
                    .ok()
                    .and_then(|index| start.checked_add(index))
                else {
                    return Ok(Next::PacketRejected);
                };
                let loaded = usize::try_from(position)
                    .ok()
                    .and_then(|position| packet.storage.bytes.get(position))
                    .or_else(|| {
                        packet.fragments.iter().find_map(|fragment| {
                            position
                                .checked_sub(fragment.offset.bytes)
                                .and_then(|offset| usize::try_from(offset).ok())
                                .and_then(|offset| {
                                    fragment.storage.bytes.get(offset)
                                })
                        })
                    });
                let Some(loaded) = loaded else {
                    return Ok(Next::PacketRejected);
                };
                *byte = *loaded;
            }
            write(
                environment,
                step.regs[0],
                u64::from(u16::from_be_bytes(bytes)),
            )?;
            Next::Onward
        }
        Opcode::PacketDataLoad16BeInd => {
            let address = ::polytime_core::packet::ContextAddress {
                value: read(environment, step.regs[1])?,
            };
            let offset = signed(read(environment, step.regs[2])?);
            let Some(packet) =
                environment.packet(::polytime_core::packet::Lookup { address })
            else {
                bail!(
                    InvalidInput,
                    "PacketDataLoad16BeInd names an unavailable packet context"
                )
            };
            if packet.address != address {
                bail!(
                    InvalidInput,
                    "PacketDataLoad16BeInd received a different packet context"
                )
            }
            packet::validate(packet)?;
            let Some(start) =
                packet.data_start.bytes.checked_add_signed(offset)
            else {
                return Ok(Next::PacketRejected);
            };
            let mut bytes = [0_u8; 2];
            for (index, byte) in bytes.iter_mut().enumerate() {
                let Some(position) = u64::try_from(index)
                    .ok()
                    .and_then(|index| start.checked_add(index))
                else {
                    return Ok(Next::PacketRejected);
                };
                let loaded = usize::try_from(position)
                    .ok()
                    .and_then(|position| packet.storage.bytes.get(position))
                    .or_else(|| {
                        packet.fragments.iter().find_map(|fragment| {
                            position
                                .checked_sub(fragment.offset.bytes)
                                .and_then(|offset| usize::try_from(offset).ok())
                                .and_then(|offset| {
                                    fragment.storage.bytes.get(offset)
                                })
                        })
                    });
                let Some(loaded) = loaded else {
                    return Ok(Next::PacketRejected);
                };
                *byte = *loaded;
            }
            write(
                environment,
                step.regs[0],
                u64::from(u16::from_be_bytes(bytes)),
            )?;
            Next::Onward
        }
        Opcode::PacketDataLoad32BeAbs => {
            let address = ::polytime_core::packet::ContextAddress {
                value: read(environment, step.regs[1])?,
            };
            let offset =
                i64::from(i32::try_from(step.immediate).map_err(|_| {
                    error!(
                        InvalidData,
                        "a packet displacement exceeds signed 32 bits"
                    )
                })?);
            let Some(packet) =
                environment.packet(::polytime_core::packet::Lookup { address })
            else {
                bail!(
                    InvalidInput,
                    "PacketDataLoad32BeAbs names an unavailable packet context"
                )
            };
            if packet.address != address {
                bail!(
                    InvalidInput,
                    "PacketDataLoad32BeAbs received a different packet context"
                )
            }
            packet::validate(packet)?;
            let Some(start) =
                packet.data_start.bytes.checked_add_signed(offset)
            else {
                return Ok(Next::PacketRejected);
            };
            let mut bytes = [0_u8; 4];
            for (index, byte) in bytes.iter_mut().enumerate() {
                let Some(position) = u64::try_from(index)
                    .ok()
                    .and_then(|index| start.checked_add(index))
                else {
                    return Ok(Next::PacketRejected);
                };
                let loaded = usize::try_from(position)
                    .ok()
                    .and_then(|position| packet.storage.bytes.get(position))
                    .or_else(|| {
                        packet.fragments.iter().find_map(|fragment| {
                            position
                                .checked_sub(fragment.offset.bytes)
                                .and_then(|offset| usize::try_from(offset).ok())
                                .and_then(|offset| {
                                    fragment.storage.bytes.get(offset)
                                })
                        })
                    });
                let Some(loaded) = loaded else {
                    return Ok(Next::PacketRejected);
                };
                *byte = *loaded;
            }
            write(
                environment,
                step.regs[0],
                u64::from(u32::from_be_bytes(bytes)),
            )?;
            Next::Onward
        }
        Opcode::PacketDataLoad32BeInd => {
            let address = ::polytime_core::packet::ContextAddress {
                value: read(environment, step.regs[1])?,
            };
            let offset = signed(read(environment, step.regs[2])?);
            let Some(packet) =
                environment.packet(::polytime_core::packet::Lookup { address })
            else {
                bail!(
                    InvalidInput,
                    "PacketDataLoad32BeInd names an unavailable packet context"
                )
            };
            if packet.address != address {
                bail!(
                    InvalidInput,
                    "PacketDataLoad32BeInd received a different packet context"
                )
            }
            packet::validate(packet)?;
            let Some(start) =
                packet.data_start.bytes.checked_add_signed(offset)
            else {
                return Ok(Next::PacketRejected);
            };
            let mut bytes = [0_u8; 4];
            for (index, byte) in bytes.iter_mut().enumerate() {
                let Some(position) = u64::try_from(index)
                    .ok()
                    .and_then(|index| start.checked_add(index))
                else {
                    return Ok(Next::PacketRejected);
                };
                let loaded = usize::try_from(position)
                    .ok()
                    .and_then(|position| packet.storage.bytes.get(position))
                    .or_else(|| {
                        packet.fragments.iter().find_map(|fragment| {
                            position
                                .checked_sub(fragment.offset.bytes)
                                .and_then(|offset| usize::try_from(offset).ok())
                                .and_then(|offset| {
                                    fragment.storage.bytes.get(offset)
                                })
                        })
                    });
                let Some(loaded) = loaded else {
                    return Ok(Next::PacketRejected);
                };
                *byte = *loaded;
            }
            write(
                environment,
                step.regs[0],
                u64::from(u32::from_be_bytes(bytes)),
            )?;
            Next::Onward
        }
        Opcode::PacketMacLoad8Abs => {
            let address = ::polytime_core::packet::ContextAddress {
                value: read(environment, step.regs[1])?,
            };
            let offset =
                i64::from(i32::try_from(step.immediate).map_err(|_| {
                    error!(
                        InvalidData,
                        "a packet displacement exceeds signed 32 bits"
                    )
                })?);
            let Some(packet) =
                environment.packet(::polytime_core::packet::Lookup { address })
            else {
                bail!(
                    InvalidInput,
                    "PacketMacLoad8Abs names an unavailable packet context"
                )
            };
            if packet.address != address {
                bail!(
                    InvalidInput,
                    "PacketMacLoad8Abs received a different packet context"
                )
            }
            packet::validate(packet)?;
            let Some(origin) = packet.mac_start else {
                return Ok(Next::PacketRejected);
            };
            let Some(start) = origin.bytes.checked_add_signed(offset) else {
                return Ok(Next::PacketRejected);
            };
            let mut bytes = [0_u8; 1];
            for (index, byte) in bytes.iter_mut().enumerate() {
                let Some(position) = u64::try_from(index)
                    .ok()
                    .and_then(|index| start.checked_add(index))
                else {
                    return Ok(Next::PacketRejected);
                };
                let loaded = usize::try_from(position)
                    .ok()
                    .and_then(|position| packet.storage.bytes.get(position))
                    .or_else(|| {
                        packet.fragments.iter().find_map(|fragment| {
                            position
                                .checked_sub(fragment.offset.bytes)
                                .and_then(|offset| usize::try_from(offset).ok())
                                .and_then(|offset| {
                                    fragment.storage.bytes.get(offset)
                                })
                        })
                    });
                let Some(loaded) = loaded else {
                    return Ok(Next::PacketRejected);
                };
                *byte = *loaded;
            }
            write(environment, step.regs[0], u64::from(bytes[0]))?;
            Next::Onward
        }
        Opcode::PacketMacLoad8Ind => {
            let address = ::polytime_core::packet::ContextAddress {
                value: read(environment, step.regs[1])?,
            };
            let offset = signed(read(environment, step.regs[2])?);
            let Some(packet) =
                environment.packet(::polytime_core::packet::Lookup { address })
            else {
                bail!(
                    InvalidInput,
                    "PacketMacLoad8Ind names an unavailable packet context"
                )
            };
            if packet.address != address {
                bail!(
                    InvalidInput,
                    "PacketMacLoad8Ind received a different packet context"
                )
            }
            packet::validate(packet)?;
            let Some(origin) = packet.mac_start else {
                return Ok(Next::PacketRejected);
            };
            let Some(start) = origin.bytes.checked_add_signed(offset) else {
                return Ok(Next::PacketRejected);
            };
            let mut bytes = [0_u8; 1];
            for (index, byte) in bytes.iter_mut().enumerate() {
                let Some(position) = u64::try_from(index)
                    .ok()
                    .and_then(|index| start.checked_add(index))
                else {
                    return Ok(Next::PacketRejected);
                };
                let loaded = usize::try_from(position)
                    .ok()
                    .and_then(|position| packet.storage.bytes.get(position))
                    .or_else(|| {
                        packet.fragments.iter().find_map(|fragment| {
                            position
                                .checked_sub(fragment.offset.bytes)
                                .and_then(|offset| usize::try_from(offset).ok())
                                .and_then(|offset| {
                                    fragment.storage.bytes.get(offset)
                                })
                        })
                    });
                let Some(loaded) = loaded else {
                    return Ok(Next::PacketRejected);
                };
                *byte = *loaded;
            }
            write(environment, step.regs[0], u64::from(bytes[0]))?;
            Next::Onward
        }
        Opcode::PacketMacLoad16BeAbs => {
            let address = ::polytime_core::packet::ContextAddress {
                value: read(environment, step.regs[1])?,
            };
            let offset =
                i64::from(i32::try_from(step.immediate).map_err(|_| {
                    error!(
                        InvalidData,
                        "a packet displacement exceeds signed 32 bits"
                    )
                })?);
            let Some(packet) =
                environment.packet(::polytime_core::packet::Lookup { address })
            else {
                bail!(
                    InvalidInput,
                    "PacketMacLoad16BeAbs names an unavailable packet context"
                )
            };
            if packet.address != address {
                bail!(
                    InvalidInput,
                    "PacketMacLoad16BeAbs received a different packet context"
                )
            }
            packet::validate(packet)?;
            let Some(origin) = packet.mac_start else {
                return Ok(Next::PacketRejected);
            };
            let Some(start) = origin.bytes.checked_add_signed(offset) else {
                return Ok(Next::PacketRejected);
            };
            let mut bytes = [0_u8; 2];
            for (index, byte) in bytes.iter_mut().enumerate() {
                let Some(position) = u64::try_from(index)
                    .ok()
                    .and_then(|index| start.checked_add(index))
                else {
                    return Ok(Next::PacketRejected);
                };
                let loaded = usize::try_from(position)
                    .ok()
                    .and_then(|position| packet.storage.bytes.get(position))
                    .or_else(|| {
                        packet.fragments.iter().find_map(|fragment| {
                            position
                                .checked_sub(fragment.offset.bytes)
                                .and_then(|offset| usize::try_from(offset).ok())
                                .and_then(|offset| {
                                    fragment.storage.bytes.get(offset)
                                })
                        })
                    });
                let Some(loaded) = loaded else {
                    return Ok(Next::PacketRejected);
                };
                *byte = *loaded;
            }
            write(
                environment,
                step.regs[0],
                u64::from(u16::from_be_bytes(bytes)),
            )?;
            Next::Onward
        }
        Opcode::PacketMacLoad16BeInd => {
            let address = ::polytime_core::packet::ContextAddress {
                value: read(environment, step.regs[1])?,
            };
            let offset = signed(read(environment, step.regs[2])?);
            let Some(packet) =
                environment.packet(::polytime_core::packet::Lookup { address })
            else {
                bail!(
                    InvalidInput,
                    "PacketMacLoad16BeInd names an unavailable packet context"
                )
            };
            if packet.address != address {
                bail!(
                    InvalidInput,
                    "PacketMacLoad16BeInd received a different packet context"
                )
            }
            packet::validate(packet)?;
            let Some(origin) = packet.mac_start else {
                return Ok(Next::PacketRejected);
            };
            let Some(start) = origin.bytes.checked_add_signed(offset) else {
                return Ok(Next::PacketRejected);
            };
            let mut bytes = [0_u8; 2];
            for (index, byte) in bytes.iter_mut().enumerate() {
                let Some(position) = u64::try_from(index)
                    .ok()
                    .and_then(|index| start.checked_add(index))
                else {
                    return Ok(Next::PacketRejected);
                };
                let loaded = usize::try_from(position)
                    .ok()
                    .and_then(|position| packet.storage.bytes.get(position))
                    .or_else(|| {
                        packet.fragments.iter().find_map(|fragment| {
                            position
                                .checked_sub(fragment.offset.bytes)
                                .and_then(|offset| usize::try_from(offset).ok())
                                .and_then(|offset| {
                                    fragment.storage.bytes.get(offset)
                                })
                        })
                    });
                let Some(loaded) = loaded else {
                    return Ok(Next::PacketRejected);
                };
                *byte = *loaded;
            }
            write(
                environment,
                step.regs[0],
                u64::from(u16::from_be_bytes(bytes)),
            )?;
            Next::Onward
        }
        Opcode::PacketMacLoad32BeAbs => {
            let address = ::polytime_core::packet::ContextAddress {
                value: read(environment, step.regs[1])?,
            };
            let offset =
                i64::from(i32::try_from(step.immediate).map_err(|_| {
                    error!(
                        InvalidData,
                        "a packet displacement exceeds signed 32 bits"
                    )
                })?);
            let Some(packet) =
                environment.packet(::polytime_core::packet::Lookup { address })
            else {
                bail!(
                    InvalidInput,
                    "PacketMacLoad32BeAbs names an unavailable packet context"
                )
            };
            if packet.address != address {
                bail!(
                    InvalidInput,
                    "PacketMacLoad32BeAbs received a different packet context"
                )
            }
            packet::validate(packet)?;
            let Some(origin) = packet.mac_start else {
                return Ok(Next::PacketRejected);
            };
            let Some(start) = origin.bytes.checked_add_signed(offset) else {
                return Ok(Next::PacketRejected);
            };
            let mut bytes = [0_u8; 4];
            for (index, byte) in bytes.iter_mut().enumerate() {
                let Some(position) = u64::try_from(index)
                    .ok()
                    .and_then(|index| start.checked_add(index))
                else {
                    return Ok(Next::PacketRejected);
                };
                let loaded = usize::try_from(position)
                    .ok()
                    .and_then(|position| packet.storage.bytes.get(position))
                    .or_else(|| {
                        packet.fragments.iter().find_map(|fragment| {
                            position
                                .checked_sub(fragment.offset.bytes)
                                .and_then(|offset| usize::try_from(offset).ok())
                                .and_then(|offset| {
                                    fragment.storage.bytes.get(offset)
                                })
                        })
                    });
                let Some(loaded) = loaded else {
                    return Ok(Next::PacketRejected);
                };
                *byte = *loaded;
            }
            write(
                environment,
                step.regs[0],
                u64::from(u32::from_be_bytes(bytes)),
            )?;
            Next::Onward
        }
        Opcode::PacketMacLoad32BeInd => {
            let address = ::polytime_core::packet::ContextAddress {
                value: read(environment, step.regs[1])?,
            };
            let offset = signed(read(environment, step.regs[2])?);
            let Some(packet) =
                environment.packet(::polytime_core::packet::Lookup { address })
            else {
                bail!(
                    InvalidInput,
                    "PacketMacLoad32BeInd names an unavailable packet context"
                )
            };
            if packet.address != address {
                bail!(
                    InvalidInput,
                    "PacketMacLoad32BeInd received a different packet context"
                )
            }
            packet::validate(packet)?;
            let Some(origin) = packet.mac_start else {
                return Ok(Next::PacketRejected);
            };
            let Some(start) = origin.bytes.checked_add_signed(offset) else {
                return Ok(Next::PacketRejected);
            };
            let mut bytes = [0_u8; 4];
            for (index, byte) in bytes.iter_mut().enumerate() {
                let Some(position) = u64::try_from(index)
                    .ok()
                    .and_then(|index| start.checked_add(index))
                else {
                    return Ok(Next::PacketRejected);
                };
                let loaded = usize::try_from(position)
                    .ok()
                    .and_then(|position| packet.storage.bytes.get(position))
                    .or_else(|| {
                        packet.fragments.iter().find_map(|fragment| {
                            position
                                .checked_sub(fragment.offset.bytes)
                                .and_then(|offset| usize::try_from(offset).ok())
                                .and_then(|offset| {
                                    fragment.storage.bytes.get(offset)
                                })
                        })
                    });
                let Some(loaded) = loaded else {
                    return Ok(Next::PacketRejected);
                };
                *byte = *loaded;
            }
            write(
                environment,
                step.regs[0],
                u64::from(u32::from_be_bytes(bytes)),
            )?;
            Next::Onward
        }
        Opcode::PacketNetworkLoad8Abs => {
            let address = ::polytime_core::packet::ContextAddress {
                value: read(environment, step.regs[1])?,
            };
            let offset =
                i64::from(i32::try_from(step.immediate).map_err(|_| {
                    error!(
                        InvalidData,
                        "a packet displacement exceeds signed 32 bits"
                    )
                })?);
            let Some(packet) =
                environment.packet(::polytime_core::packet::Lookup { address })
            else {
                bail!(
                    InvalidInput,
                    "PacketNetworkLoad8Abs names an unavailable packet context"
                )
            };
            if packet.address != address {
                bail!(
                    InvalidInput,
                    "PacketNetworkLoad8Abs received a different packet context"
                )
            }
            packet::validate(packet)?;
            let Some(start) =
                packet.network_start.bytes.checked_add_signed(offset)
            else {
                return Ok(Next::PacketRejected);
            };
            let mut bytes = [0_u8; 1];
            for (index, byte) in bytes.iter_mut().enumerate() {
                let Some(position) = u64::try_from(index)
                    .ok()
                    .and_then(|index| start.checked_add(index))
                else {
                    return Ok(Next::PacketRejected);
                };
                let loaded = usize::try_from(position)
                    .ok()
                    .and_then(|position| packet.storage.bytes.get(position))
                    .or_else(|| {
                        packet.fragments.iter().find_map(|fragment| {
                            position
                                .checked_sub(fragment.offset.bytes)
                                .and_then(|offset| usize::try_from(offset).ok())
                                .and_then(|offset| {
                                    fragment.storage.bytes.get(offset)
                                })
                        })
                    });
                let Some(loaded) = loaded else {
                    return Ok(Next::PacketRejected);
                };
                *byte = *loaded;
            }
            write(environment, step.regs[0], u64::from(bytes[0]))?;
            Next::Onward
        }
        Opcode::PacketNetworkLoad8Ind => {
            let address = ::polytime_core::packet::ContextAddress {
                value: read(environment, step.regs[1])?,
            };
            let offset = signed(read(environment, step.regs[2])?);
            let Some(packet) =
                environment.packet(::polytime_core::packet::Lookup { address })
            else {
                bail!(
                    InvalidInput,
                    "PacketNetworkLoad8Ind names an unavailable packet context"
                )
            };
            if packet.address != address {
                bail!(
                    InvalidInput,
                    "PacketNetworkLoad8Ind received a different packet context"
                )
            }
            packet::validate(packet)?;
            let Some(start) =
                packet.network_start.bytes.checked_add_signed(offset)
            else {
                return Ok(Next::PacketRejected);
            };
            let mut bytes = [0_u8; 1];
            for (index, byte) in bytes.iter_mut().enumerate() {
                let Some(position) = u64::try_from(index)
                    .ok()
                    .and_then(|index| start.checked_add(index))
                else {
                    return Ok(Next::PacketRejected);
                };
                let loaded = usize::try_from(position)
                    .ok()
                    .and_then(|position| packet.storage.bytes.get(position))
                    .or_else(|| {
                        packet.fragments.iter().find_map(|fragment| {
                            position
                                .checked_sub(fragment.offset.bytes)
                                .and_then(|offset| usize::try_from(offset).ok())
                                .and_then(|offset| {
                                    fragment.storage.bytes.get(offset)
                                })
                        })
                    });
                let Some(loaded) = loaded else {
                    return Ok(Next::PacketRejected);
                };
                *byte = *loaded;
            }
            write(environment, step.regs[0], u64::from(bytes[0]))?;
            Next::Onward
        }
        Opcode::PacketNetworkLoad16BeAbs => {
            let address = ::polytime_core::packet::ContextAddress {
                value: read(environment, step.regs[1])?,
            };
            let offset =
                i64::from(i32::try_from(step.immediate).map_err(|_| {
                    error!(
                        InvalidData,
                        "a packet displacement exceeds signed 32 bits"
                    )
                })?);
            let Some(packet) =
                environment.packet(::polytime_core::packet::Lookup { address })
            else {
                bail!(
                    InvalidInput,
                    "PacketNetworkLoad16BeAbs names an unavailable packet context"
                )
            };
            if packet.address != address {
                bail!(
                    InvalidInput,
                    "PacketNetworkLoad16BeAbs received a different packet context"
                )
            }
            packet::validate(packet)?;
            let Some(start) =
                packet.network_start.bytes.checked_add_signed(offset)
            else {
                return Ok(Next::PacketRejected);
            };
            let mut bytes = [0_u8; 2];
            for (index, byte) in bytes.iter_mut().enumerate() {
                let Some(position) = u64::try_from(index)
                    .ok()
                    .and_then(|index| start.checked_add(index))
                else {
                    return Ok(Next::PacketRejected);
                };
                let loaded = usize::try_from(position)
                    .ok()
                    .and_then(|position| packet.storage.bytes.get(position))
                    .or_else(|| {
                        packet.fragments.iter().find_map(|fragment| {
                            position
                                .checked_sub(fragment.offset.bytes)
                                .and_then(|offset| usize::try_from(offset).ok())
                                .and_then(|offset| {
                                    fragment.storage.bytes.get(offset)
                                })
                        })
                    });
                let Some(loaded) = loaded else {
                    return Ok(Next::PacketRejected);
                };
                *byte = *loaded;
            }
            write(
                environment,
                step.regs[0],
                u64::from(u16::from_be_bytes(bytes)),
            )?;
            Next::Onward
        }
        Opcode::PacketNetworkLoad16BeInd => {
            let address = ::polytime_core::packet::ContextAddress {
                value: read(environment, step.regs[1])?,
            };
            let offset = signed(read(environment, step.regs[2])?);
            let Some(packet) =
                environment.packet(::polytime_core::packet::Lookup { address })
            else {
                bail!(
                    InvalidInput,
                    "PacketNetworkLoad16BeInd names an unavailable packet context"
                )
            };
            if packet.address != address {
                bail!(
                    InvalidInput,
                    "PacketNetworkLoad16BeInd received a different packet context"
                )
            }
            packet::validate(packet)?;
            let Some(start) =
                packet.network_start.bytes.checked_add_signed(offset)
            else {
                return Ok(Next::PacketRejected);
            };
            let mut bytes = [0_u8; 2];
            for (index, byte) in bytes.iter_mut().enumerate() {
                let Some(position) = u64::try_from(index)
                    .ok()
                    .and_then(|index| start.checked_add(index))
                else {
                    return Ok(Next::PacketRejected);
                };
                let loaded = usize::try_from(position)
                    .ok()
                    .and_then(|position| packet.storage.bytes.get(position))
                    .or_else(|| {
                        packet.fragments.iter().find_map(|fragment| {
                            position
                                .checked_sub(fragment.offset.bytes)
                                .and_then(|offset| usize::try_from(offset).ok())
                                .and_then(|offset| {
                                    fragment.storage.bytes.get(offset)
                                })
                        })
                    });
                let Some(loaded) = loaded else {
                    return Ok(Next::PacketRejected);
                };
                *byte = *loaded;
            }
            write(
                environment,
                step.regs[0],
                u64::from(u16::from_be_bytes(bytes)),
            )?;
            Next::Onward
        }
        Opcode::PacketNetworkLoad32BeAbs => {
            let address = ::polytime_core::packet::ContextAddress {
                value: read(environment, step.regs[1])?,
            };
            let offset =
                i64::from(i32::try_from(step.immediate).map_err(|_| {
                    error!(
                        InvalidData,
                        "a packet displacement exceeds signed 32 bits"
                    )
                })?);
            let Some(packet) =
                environment.packet(::polytime_core::packet::Lookup { address })
            else {
                bail!(
                    InvalidInput,
                    "PacketNetworkLoad32BeAbs names an unavailable packet context"
                )
            };
            if packet.address != address {
                bail!(
                    InvalidInput,
                    "PacketNetworkLoad32BeAbs received a different packet context"
                )
            }
            packet::validate(packet)?;
            let Some(start) =
                packet.network_start.bytes.checked_add_signed(offset)
            else {
                return Ok(Next::PacketRejected);
            };
            let mut bytes = [0_u8; 4];
            for (index, byte) in bytes.iter_mut().enumerate() {
                let Some(position) = u64::try_from(index)
                    .ok()
                    .and_then(|index| start.checked_add(index))
                else {
                    return Ok(Next::PacketRejected);
                };
                let loaded = usize::try_from(position)
                    .ok()
                    .and_then(|position| packet.storage.bytes.get(position))
                    .or_else(|| {
                        packet.fragments.iter().find_map(|fragment| {
                            position
                                .checked_sub(fragment.offset.bytes)
                                .and_then(|offset| usize::try_from(offset).ok())
                                .and_then(|offset| {
                                    fragment.storage.bytes.get(offset)
                                })
                        })
                    });
                let Some(loaded) = loaded else {
                    return Ok(Next::PacketRejected);
                };
                *byte = *loaded;
            }
            write(
                environment,
                step.regs[0],
                u64::from(u32::from_be_bytes(bytes)),
            )?;
            Next::Onward
        }
        Opcode::PacketNetworkLoad32BeInd => {
            let address = ::polytime_core::packet::ContextAddress {
                value: read(environment, step.regs[1])?,
            };
            let offset = signed(read(environment, step.regs[2])?);
            let Some(packet) =
                environment.packet(::polytime_core::packet::Lookup { address })
            else {
                bail!(
                    InvalidInput,
                    "PacketNetworkLoad32BeInd names an unavailable packet context"
                )
            };
            if packet.address != address {
                bail!(
                    InvalidInput,
                    "PacketNetworkLoad32BeInd received a different packet context"
                )
            }
            packet::validate(packet)?;
            let Some(start) =
                packet.network_start.bytes.checked_add_signed(offset)
            else {
                return Ok(Next::PacketRejected);
            };
            let mut bytes = [0_u8; 4];
            for (index, byte) in bytes.iter_mut().enumerate() {
                let Some(position) = u64::try_from(index)
                    .ok()
                    .and_then(|index| start.checked_add(index))
                else {
                    return Ok(Next::PacketRejected);
                };
                let loaded = usize::try_from(position)
                    .ok()
                    .and_then(|position| packet.storage.bytes.get(position))
                    .or_else(|| {
                        packet.fragments.iter().find_map(|fragment| {
                            position
                                .checked_sub(fragment.offset.bytes)
                                .and_then(|offset| usize::try_from(offset).ok())
                                .and_then(|offset| {
                                    fragment.storage.bytes.get(offset)
                                })
                        })
                    });
                let Some(loaded) = loaded else {
                    return Ok(Next::PacketRejected);
                };
                *byte = *loaded;
            }
            write(
                environment,
                step.regs[0],
                u64::from(u32::from_be_bytes(bytes)),
            )?;
            Next::Onward
        }
        Opcode::PacketDataStart => {
            let address = ::polytime_core::packet::ContextAddress {
                value: read(environment, step.regs[1])?,
            };
            let Some(packet) =
                environment.packet(::polytime_core::packet::Lookup { address })
            else {
                bail!(
                    InvalidInput,
                    "PacketDataStart names an unavailable packet context"
                )
            };
            if packet.address != address {
                bail!(
                    InvalidInput,
                    "PacketDataStart received a different packet context"
                )
            }
            packet::validate(packet)?;
            let window = packet::provenance::Window::from_context(packet)?;
            let offset = packet.data_start.bytes;
            let Some(boundary) =
                packet.storage.address.value.checked_add(offset)
            else {
                bail!(
                    InvalidInput,
                    "the packet boundary overflows its storage address"
                )
            };
            write(environment, step.regs[0], boundary)?;
            packets.boundary(packet::provenance::Boundary {
                register: step.regs[0].ok_or_else(|| {
                    error!(
                        InvalidData,
                        "packet boundary has no answer register"
                    )
                })?,
                window,
                address: boundary,
            });
            Next::Onward
        }
        Opcode::PacketDataEnd => {
            let address = ::polytime_core::packet::ContextAddress {
                value: read(environment, step.regs[1])?,
            };
            let Some(packet) =
                environment.packet(::polytime_core::packet::Lookup { address })
            else {
                bail!(
                    InvalidInput,
                    "PacketDataEnd names an unavailable packet context"
                )
            };
            if packet.address != address {
                bail!(
                    InvalidInput,
                    "PacketDataEnd received a different packet context"
                )
            }
            packet::validate(packet)?;
            let window = packet::provenance::Window::from_context(packet)?;
            let offset =
                u64::try_from(packet.storage.bytes.len()).map_err(|_| {
                    error!(
                        InvalidInput,
                        "the packet allocation length exceeds its address space"
                    )
                })?;
            let Some(boundary) =
                packet.storage.address.value.checked_add(offset)
            else {
                bail!(
                    InvalidInput,
                    "the packet boundary overflows its storage address"
                )
            };
            write(environment, step.regs[0], boundary)?;
            packets.boundary(packet::provenance::Boundary {
                register: step.regs[0].ok_or_else(|| {
                    error!(
                        InvalidData,
                        "packet boundary has no answer register"
                    )
                })?,
                window,
                address: boundary,
            });
            Next::Onward
        }
        Opcode::PacketDataRange => {
            let start_address = read(environment, step.regs[1])?;
            let end_address = read(environment, step.regs[2])?;
            let answer = packets.check(packet::provenance::Checking {
                answer: step.regs[0].ok_or_else(|| {
                    error!(
                        InvalidData,
                        "PacketDataRange has no answer register"
                    )
                })?,
                start: step.regs[1].and_then(|register| {
                    captured[usize::from(register.number())].pointer
                }),
                end: step.regs[2].and_then(|register| {
                    captured[usize::from(register.number())].pointer
                }),
                start_address,
                end_address,
                length: step.aux,
                environment,
            })?;
            write(environment, step.regs[0], answer)?;
            Next::Onward
        }
        Opcode::AtomicFence => {
            performed_fence();
            Next::Onward
        }
        Opcode::XmovLr => bail!(
            Unsupported,
            "`XmovLr` at {} reads the return address into a register, and \
             this lane keeps a return in a frame of its own that names the \
             record and the step to come back to and no counter a guest \
             register could carry",
            step.pc
        ),
        Opcode::PushFrame
        | Opcode::PopFrame
        | Opcode::StackAlloc32
        | Opcode::StackFree32
        | Opcode::PushFrameSave
        | Opcode::PopFrameRestore => {
            moved_frame::<E>(step, environment)?;
            Next::Onward
        }
        Opcode::XmovFp => {
            let stack = read(environment, stack_pointer()?)?;
            write(environment, step.regs[0], stack)?;
            Next::Onward
        }
        Opcode::DataAddress | Opcode::Xpcadd => {
            if !step.address_resolved {
                bail!(InvalidData, "an address has no linked placement")
            }
            write(environment, step.regs[0], u64::from(step.address))?;
            Next::Onward
        }
        Opcode::FunctionAddress => {
            if !step.address_resolved {
                bail!(InvalidData, "a function address has no linked placement")
            }
            write(environment, step.regs[0], u64::from(step.address))?;
            Next::Onward
        }
        Opcode::MemoryCopy => {
            performed_memory_copy::<E>(step, environment)?;
            Next::Onward
        }
        Opcode::MemoryCopy8 => {
            let [destination, source, ..] = step.regs;
            let destination = read(environment, destination)?;
            let source = read(environment, source)?;
            let mut copied = [0_u8; 8];
            let Some(source_bytes) = environment.read_at(Ranged {
                at: source,
                len: copied.len(),
            }) else {
                bail!(
                    InvalidInput,
                    "an eight-byte copy reads {source}, which is outside the \
                     memory this environment lent"
                )
            };
            for (copied_byte, source_byte) in
                copied.iter_mut().zip(source_bytes)
            {
                *copied_byte = *source_byte;
            }
            if let Some(destination_bytes) = environment.write_at(Ranged {
                at: destination,
                len: copied.len(),
            }) {
                for (destination_byte, copied_byte) in
                    destination_bytes.iter_mut().zip(copied)
                {
                    *destination_byte = copied_byte;
                }
                Next::Onward
            } else if environment
                .read_at(Ranged {
                    at: destination,
                    len: copied.len(),
                })
                .is_some()
            {
                bail!(
                    PermissionDenied,
                    "an eight-byte copy writes {destination}, which this \
                     environment lends for reading and not for writing"
                )
            } else {
                bail!(
                    InvalidInput,
                    "an eight-byte copy writes {destination}, which is outside \
                     the memory this environment lent"
                )
            }
        }
        Opcode::MemoryCopy64 => {
            let [destination, source, ..] = step.regs;
            let destination = read(environment, destination)?;
            let source = read(environment, source)?;
            let mut copied = [0_u8; 64];
            let Some(source_bytes) = environment.read_at(Ranged {
                at: source,
                len: copied.len(),
            }) else {
                bail!(
                    InvalidInput,
                    "a sixty-four-byte copy reads {source}, which is outside \
                     the memory this environment lent"
                )
            };
            for (copied_byte, source_byte) in
                copied.iter_mut().zip(source_bytes)
            {
                *copied_byte = *source_byte;
            }
            if let Some(destination_bytes) = environment.write_at(Ranged {
                at: destination,
                len: copied.len(),
            }) {
                for (destination_byte, copied_byte) in
                    destination_bytes.iter_mut().zip(copied)
                {
                    *destination_byte = copied_byte;
                }
                Next::Onward
            } else if environment
                .read_at(Ranged {
                    at: destination,
                    len: copied.len(),
                })
                .is_some()
            {
                bail!(
                    PermissionDenied,
                    "a sixty-four-byte copy writes {destination}, which this \
                     environment lends for reading and not for writing"
                )
            } else {
                bail!(
                    InvalidInput,
                    "a sixty-four-byte copy writes {destination}, which is \
                     outside the memory this environment lent"
                )
            }
        }
        Opcode::MemoryMove => {
            performed_memory_move::<E>(step, environment)?;
            Next::Onward
        }
        Opcode::MemorySet => {
            performed_memory_set::<E>(step, environment)?;
            Next::Onward
        }
        Opcode::MemoryCompare => {
            performed_memory_compare::<E>(step, environment)?;
            Next::Onward
        }
        opcode => {
            performed::<E>(opcode, step, environment)?;
            Next::Onward
        }
    })
}

/// Answers one operator row over the memory this environment lends.
///
/// Each run the descriptor names is lent by the extent it falls in, linear
/// memory or the private stack, readable or writable as its role states.
fn operator<E>(environment: &mut E, descriptor: u64) -> u64
where
    E: Environment + ?Sized,
{
    let mut lent =
        |address: u64, bytes: u64, writes: bool| -> Option<*mut u8> {
            let len = usize::try_from(bytes).ok()?;
            if writes {
                environment
                    .write_at(Ranged { at: address, len })
                    .map(<[u8]>::as_mut_ptr)
            } else {
                environment
                    .read_at(Ranged { at: address, len })
                    .map(|held| held.as_ptr().cast_mut())
            }
        };
    ::polytime_core::operator::answer(descriptor, &mut lent)
}

/// Moves the registers one call names into the registers the ABI passes in.
///
/// `Call1` through `Call4` are a call *and* the moves before it: the format
/// spells `call2 arg1, arg2` for "the first argument is in `arg1`, the second
/// in `arg2`, now enter", and a reader that entered without moving them hands
/// the callee whatever the argument registers last held. Plain `Call` names
/// none and moves nothing, which is what a caller holding them in place
/// writes.
///
/// Every source is read before any destination is written, and that is not a
/// tidiness: the destinations are the first registers of the file, so a
/// source may *be* a destination of an earlier argument. `call2 x24, x0`
/// means the second argument is the value `x0` holds now, and writing
/// `x0 = x24` first would pass that value twice.
///
/// How many registers one of these names is the registry's answer, read off
/// the operand schema, so a fifth spelling is carried by this without a word.
fn placed_arguments<E>(step: &Step, environment: &mut E) -> Result<()>
where
    E: Environment + ?Sized,
{
    let named = match step.opcode.operand_layout() {
        OperandLayout::OneRegisterRecord => 1_u8,
        OperandLayout::TwoRegistersRecord => 2_u8,
        OperandLayout::ThreeRegistersRecord => 3_u8,
        OperandLayout::FourRegistersRecord => 4_u8,
        OperandLayout::EpipeRunHost => return Ok(()),
        OperandLayout::RuntimeWorkRead => return Ok(()),
        OperandLayout::RuntimeWorkAbort => return Ok(()),
        OperandLayout::RuntimeWorkWake => return Ok(()),
        OperandLayout::RuntimeWorkWakeCurrent => return Ok(()),
        OperandLayout::IntegerSpill
        | OperandLayout::IntegerRestore
        | OperandLayout::PacketAbsolute
        | OperandLayout::PacketIndirect
        | OperandLayout::PacketBoundary
        | OperandLayout::PacketRange
        | OperandLayout::None
        | OperandLayout::Site
        | OperandLayout::Target
        | OperandLayout::Record
        | OperandLayout::Register
        | OperandLayout::RegisterIndirect
        | OperandLayout::RegisterTarget
        | OperandLayout::RegisterDisplacement
        | OperandLayout::RegisterRelocation
        | OperandLayout::TwoRegistersTarget
        | OperandLayout::RegisterImmediate8Target
        | OperandLayout::RegisterImmediate32Target
        | OperandLayout::JumpTable
        | OperandLayout::TwoRegisters
        | OperandLayout::RegisterI8
        | OperandLayout::RegisterI16
        | OperandLayout::RegisterI32
        | OperandLayout::RegisterI64
        | OperandLayout::RegisterF64
        | OperandLayout::PackedRegisters
        | OperandLayout::PackedU6
        | OperandLayout::TwoRegistersU8
        | OperandLayout::TwoRegistersI8
        | OperandLayout::TwoRegistersU32
        | OperandLayout::AccumulateRegisters
        | OperandLayout::SelectRegisters
        | OperandLayout::WideMultiply
        | OperandLayout::CountedCopy
        | OperandLayout::CountedFill
        | OperandLayout::CountedCompare
        | OperandLayout::AddressOffsetLoad
        | OperandLayout::AddressOffsetStore
        | OperandLayout::AddressGuardedLoad
        | OperandLayout::AddressGuardedStore
        | OperandLayout::AddressIndexedLoad
        | OperandLayout::AddressIndexedStore
        | OperandLayout::U32
        | OperandLayout::TwoU16
        | OperandLayout::SyscallId
        | OperandLayout::RegisterU32
        | OperandLayout::RegisterU128
        | OperandLayout::ThreeRegisters
        | OperandLayout::ThreeRegistersU8
        | OperandLayout::ThreeRegistersU128
        | OperandLayout::SixRegisters
        | OperandLayout::AtomicLoad
        | OperandLayout::AtomicStore
        | OperandLayout::Atomic
        | OperandLayout::SteppedTarget
        | OperandLayout::AccumulateU32 => return Ok(()),
    };
    let mut held = [u64::ZERO; ARGUMENT_WINDOW];
    let Some(sources) = step.regs.get(..usize::from(named)) else {
        bail!(InvalidData, "a call names more registers than a step holds")
    };
    for (slot, source) in held.iter_mut().zip(sources) {
        *slot = read(environment, *source)?;
    }
    for (destination, value) in held.iter().enumerate().take(sources.len()) {
        let Some(number) = u8::try_from_usize(destination) else {
            bail!(InvalidData, "a call names more arguments than a register")
        };
        let Some(register) = Register::named(number) else {
            bail!(
                InvalidData,
                "a call places an argument in a register this format does \
                 not spell"
            )
        };
        write(environment, Some(register), *value)?;
    }
    Ok(())
}

/// Answers the record one call enters.
fn record_of(bodies: &Bodies, step: &Step) -> Result<u32> {
    let Some(target) = bodies.live_within(step.target) else {
        bail!(InvalidData, "a call names nothing that survived")
    };
    let after = bodies.bodies().partition_point(|body| body.first <= target);
    let Some(body) = after
        .checked_sub(1)
        .and_then(|index| bodies.bodies().get(index))
        .filter(|body| Bodies::range(body).contains(&target.to_usize()))
    else {
        bail!(InvalidData, "a call reaches outside every body")
    };
    Ok(body.record)
}

/// Answers the record one computed call's register names.
///
/// What the register holds is a program counter of the guest's own image and
/// never a record ordinal. That is what the linker writes into an `Xpcadd`
/// and into every vtable slot of the read-only data, and it is what
/// [`::polytime_machine_host`] hands its indirect dispatcher: the shim there
/// exists precisely to turn the counter into the body, and a lane reading the
/// number as an ordinal enters a record chosen by where the callee happened
/// to be placed.
///
/// This lane read it as an ordinal, and the numbers it entered were counters:
/// one image asked for record 6671497 of 5711 and another for 2086767, both
/// of them addresses. So the stop was real, it was the same stop on
/// both images, and neither of them was the frontend's.
///
/// A counter no body begins at is stopped and never passed over. The compiled
/// lane answers such a call with the trapped status for the same reason: a
/// computed call whose counter names no body is a call to nowhere, and the
/// one thing it must not do is enter whatever body stands nearest.
fn counted(counters: &BTreeMap<u32, u32>, address: u64) -> Result<u32> {
    let counter = low(address);
    let Some(&record) = counters.get(&counter) else {
        bail!(
            InvalidData,
            "a computed call names the counter {counter}, which begins no \
             record of this image"
        )
    };
    Ok(record)
}

/// Answers whether one row's operand schema is the atomic family's.
///
/// A `matches!` said this, and a `matches!` is a match with a `_` arm nobody
/// wrote: a schema the format grows answers "not atomic" without anyone
/// having decided that it should. The atomic path is the one place in this
/// lane that reads a row's access off the registry rather than off
/// [`::polytime_backend_jit::analysis::passes::access`], so a schema that
/// reached it and was waved past would be performed as plain arithmetic. Every
/// schema names itself here.
const fn atomic(layout: OperandLayout) -> bool {
    match layout {
        OperandLayout::AtomicLoad
        | OperandLayout::AtomicStore
        | OperandLayout::Atomic => true,
        OperandLayout::EpipeRunHost => false,
        OperandLayout::RuntimeWorkRead => false,
        OperandLayout::RuntimeWorkAbort => false,
        OperandLayout::RuntimeWorkWake => false,
        OperandLayout::RuntimeWorkWakeCurrent => false,
        OperandLayout::IntegerSpill
        | OperandLayout::IntegerRestore
        | OperandLayout::PacketAbsolute
        | OperandLayout::PacketIndirect
        | OperandLayout::PacketBoundary
        | OperandLayout::PacketRange
        | OperandLayout::None
        | OperandLayout::Site
        | OperandLayout::Target
        | OperandLayout::Record
        | OperandLayout::OneRegisterRecord
        | OperandLayout::TwoRegistersRecord
        | OperandLayout::ThreeRegistersRecord
        | OperandLayout::FourRegistersRecord
        | OperandLayout::Register
        | OperandLayout::RegisterIndirect
        | OperandLayout::RegisterTarget
        | OperandLayout::RegisterDisplacement
        | OperandLayout::RegisterRelocation
        | OperandLayout::TwoRegistersTarget
        | OperandLayout::RegisterImmediate8Target
        | OperandLayout::RegisterImmediate32Target
        | OperandLayout::JumpTable
        | OperandLayout::TwoRegisters
        | OperandLayout::RegisterI8
        | OperandLayout::RegisterI16
        | OperandLayout::RegisterI32
        | OperandLayout::RegisterI64
        | OperandLayout::RegisterF64
        | OperandLayout::PackedRegisters
        | OperandLayout::PackedU6
        | OperandLayout::TwoRegistersU8
        | OperandLayout::TwoRegistersI8
        | OperandLayout::TwoRegistersU32
        | OperandLayout::AccumulateRegisters
        | OperandLayout::SelectRegisters
        | OperandLayout::WideMultiply
        | OperandLayout::CountedCopy
        | OperandLayout::CountedFill
        | OperandLayout::CountedCompare
        | OperandLayout::AddressOffsetLoad
        | OperandLayout::AddressOffsetStore
        | OperandLayout::AddressGuardedLoad
        | OperandLayout::AddressGuardedStore
        | OperandLayout::AddressIndexedLoad
        | OperandLayout::AddressIndexedStore
        | OperandLayout::U32
        | OperandLayout::TwoU16
        | OperandLayout::SyscallId
        | OperandLayout::RegisterU32
        | OperandLayout::RegisterU128
        | OperandLayout::ThreeRegisters
        | OperandLayout::ThreeRegistersU8
        | OperandLayout::ThreeRegistersU128
        | OperandLayout::SixRegisters
        | OperandLayout::SteppedTarget
        | OperandLayout::AccumulateU32 => false,
    }
}

/// Answers where a branch goes, or `None` where this step is not one.
///
/// Where the operand compared against lives is the row's operand schema, and
/// every schema the format names is named below rather than gathered under a
/// `_`. A wildcard here answered "this row compares against nothing" for
/// every schema nobody had listed, so a branch shape the format grew would
/// have been stopped as a malformed row instead of read. Named, a schema
/// added to the format stops this build and names this line.
fn branched<E>(step: &Step, environment: &mut E) -> Result<Option<Next>>
where
    E: Environment + ?Sized,
{
    if !branches(step.opcode) {
        return Ok(None);
    }
    let left = read(environment, step.regs[0])?;
    let right = match step.opcode.operand_layout() {
        OperandLayout::TwoRegistersTarget => {
            Some(read(environment, step.regs[1])?)
        }
        OperandLayout::RegisterImmediate8Target
        | OperandLayout::RegisterImmediate32Target => {
            Some(unsigned(immediate(step)))
        }
        OperandLayout::EpipeRunHost => None,
        OperandLayout::RuntimeWorkRead => None,
        OperandLayout::RuntimeWorkAbort => None,
        OperandLayout::RuntimeWorkWake => None,
        OperandLayout::RuntimeWorkWakeCurrent => None,
        OperandLayout::IntegerSpill
        | OperandLayout::IntegerRestore
        | OperandLayout::PacketAbsolute
        | OperandLayout::PacketIndirect
        | OperandLayout::PacketBoundary
        | OperandLayout::PacketRange
        | OperandLayout::None
        | OperandLayout::Site
        | OperandLayout::Target
        | OperandLayout::Record
        | OperandLayout::OneRegisterRecord
        | OperandLayout::TwoRegistersRecord
        | OperandLayout::ThreeRegistersRecord
        | OperandLayout::FourRegistersRecord
        | OperandLayout::Register
        | OperandLayout::RegisterIndirect
        | OperandLayout::RegisterTarget
        | OperandLayout::RegisterDisplacement
        | OperandLayout::RegisterRelocation
        | OperandLayout::JumpTable
        | OperandLayout::TwoRegisters
        | OperandLayout::RegisterI8
        | OperandLayout::RegisterI16
        | OperandLayout::RegisterI32
        | OperandLayout::RegisterI64
        | OperandLayout::RegisterF64
        | OperandLayout::PackedRegisters
        | OperandLayout::PackedU6
        | OperandLayout::TwoRegistersU8
        | OperandLayout::TwoRegistersI8
        | OperandLayout::TwoRegistersU32
        | OperandLayout::AccumulateRegisters
        | OperandLayout::SelectRegisters
        | OperandLayout::WideMultiply
        | OperandLayout::CountedCopy
        | OperandLayout::CountedFill
        | OperandLayout::CountedCompare
        | OperandLayout::AddressOffsetLoad
        | OperandLayout::AddressOffsetStore
        | OperandLayout::AddressGuardedLoad
        | OperandLayout::AddressGuardedStore
        | OperandLayout::AddressIndexedLoad
        | OperandLayout::AddressIndexedStore
        | OperandLayout::U32
        | OperandLayout::TwoU16
        | OperandLayout::SyscallId
        | OperandLayout::RegisterU32
        | OperandLayout::RegisterU128
        | OperandLayout::ThreeRegisters
        | OperandLayout::ThreeRegistersU8
        | OperandLayout::ThreeRegistersU128
        | OperandLayout::SixRegisters
        | OperandLayout::AtomicLoad
        | OperandLayout::AtomicStore
        | OperandLayout::Atomic
        | OperandLayout::SteppedTarget
        | OperandLayout::AccumulateU32 => None,
    };
    let taken = match step.opcode {
        Opcode::BrIf => left != 0,
        Opcode::BrIfNot => left == 0,
        _ => {
            let Some(right) = right else {
                bail!(
                    InvalidData,
                    "{:?} compares a second operand, and the layout it is \
                     spelled in names nowhere to read one from",
                    step.opcode
                )
            };
            compared(step.opcode, left, right)?
        }
    };
    Ok(Some(if taken {
        Next::At(transfer(step)?)
    } else {
        Next::Onward
    }))
}

/// Answers whether one comparison holds.
///
/// Both halves of the answer come from one reading of the row. The bits the
/// comparison reads are [`Width::narrowed`]'s and the signed reading of them
/// is [`Width::signed`]'s, so a thirty-two-bit branch cuts and sign-extends
/// by the format's own sentence rather than by a mask this file wrote.
fn compared(opcode: Opcode, left: u64, right: u64) -> Result<bool> {
    let Some(family) = comparison(opcode) else {
        bail!(
            Unsupported,
            "{opcode:?} is not a comparison this interpreter performs"
        )
    };
    let Some(at) = width(opcode) else {
        bail!(
            InvalidData,
            "{opcode:?} compares two operands and the registry states no \
             width to read them at"
        )
    };
    let (left, right) = (at.narrowed(left), at.narrowed(right));
    let (low, high) = (at.signed(left), at.signed(right));
    Ok(match family {
        Family::Equal => left == right,
        Family::NotEqual => left != right,
        Family::LessSigned => low < high,
        Family::LessOrEqualSigned => low <= high,
        Family::GreaterSigned => low > high,
        Family::GreaterOrEqualSigned => low >= high,
        Family::LessUnsigned => left < right,
        Family::LessOrEqualUnsigned => left <= right,
        Family::GreaterUnsigned => left > right,
        Family::GreaterOrEqualUnsigned => left >= right,
    })
}

/// Which comparison one branch tag names.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Family {
    /// The operands are equal.
    Equal,
    /// The operands differ.
    NotEqual,
    /// The left is below the right, read as signed.
    LessSigned,
    /// The left is at most the right, read as signed.
    LessOrEqualSigned,
    /// The left is above the right, read as signed.
    GreaterSigned,
    /// The left is at least the right, read as signed.
    GreaterOrEqualSigned,
    /// The left is below the right, read as unsigned.
    LessUnsigned,
    /// The left is at most the right, read as unsigned.
    LessOrEqualUnsigned,
    /// The left is above the right, read as unsigned.
    GreaterUnsigned,
    /// The left is at least the right, read as unsigned.
    GreaterOrEqualUnsigned,
}

/// Answers which comparison one branch row performs, or nothing.
///
/// Sixty rows and nothing else, and **only the comparison**. The width
/// each row reads its operands at stood here too, in a second half that
/// doubled every arm, because `polyasm_format::width::width` answered nothing
/// for any of these rows. It answers all sixty now, so the width is asked
/// of the registry at the one place that needs it and the halves that said
/// `32` and `64` in this table are gone. What is left is the one thing the
/// registry still does not state: which of ten comparisons a row is.
///
/// The `_` arm is the one wildcard this table has, and it is the answer for
/// every row that is not a comparing branch rather than a family this lane
/// forgot: the caller reaches here only for a step whose own
/// `Step::branches` said so, and a branch this does not name is stopped by
/// name rather than compared some other way.
const fn comparison(opcode: Opcode) -> Option<Family> {
    Some(match opcode {
        Opcode::BrIfXeq32
        | Opcode::BrIfXeq64
        | Opcode::BrIfXeq32I8
        | Opcode::BrIfXeq32I32
        | Opcode::BrIfXeq64I8
        | Opcode::BrIfXeq64I32 => Family::Equal,
        Opcode::BrIfXneq32
        | Opcode::BrIfXneq64
        | Opcode::BrIfXneq32I8
        | Opcode::BrIfXneq32I32
        | Opcode::BrIfXneq64I8
        | Opcode::BrIfXneq64I32 => Family::NotEqual,
        Opcode::BrIfXslt32
        | Opcode::BrIfXslt64
        | Opcode::BrIfXslt32I8
        | Opcode::BrIfXslt32I32
        | Opcode::BrIfXslt64I8
        | Opcode::BrIfXslt64I32 => Family::LessSigned,
        Opcode::BrIfXslteq32
        | Opcode::BrIfXslteq64
        | Opcode::BrIfXslteq32I8
        | Opcode::BrIfXslteq32I32
        | Opcode::BrIfXslteq64I8
        | Opcode::BrIfXslteq64I32 => Family::LessOrEqualSigned,
        Opcode::BrIfXsgt32
        | Opcode::BrIfXsgt64
        | Opcode::BrIfXsgt32I8
        | Opcode::BrIfXsgt32I32
        | Opcode::BrIfXsgt64I8
        | Opcode::BrIfXsgt64I32 => Family::GreaterSigned,
        Opcode::BrIfXsgteq32
        | Opcode::BrIfXsgteq64
        | Opcode::BrIfXsgteq32I8
        | Opcode::BrIfXsgteq32I32
        | Opcode::BrIfXsgteq64I8
        | Opcode::BrIfXsgteq64I32 => Family::GreaterOrEqualSigned,
        Opcode::BrIfXult32
        | Opcode::BrIfXult64
        | Opcode::BrIfXult32U8
        | Opcode::BrIfXult32U32
        | Opcode::BrIfXult64U8
        | Opcode::BrIfXult64U32 => Family::LessUnsigned,
        Opcode::BrIfXulteq32
        | Opcode::BrIfXulteq64
        | Opcode::BrIfXulteq32U8
        | Opcode::BrIfXulteq32U32
        | Opcode::BrIfXulteq64U8
        | Opcode::BrIfXulteq64U32 => Family::LessOrEqualUnsigned,
        Opcode::BrIfXugt32
        | Opcode::BrIfXugt64
        | Opcode::BrIfXugt32U8
        | Opcode::BrIfXugt32U32
        | Opcode::BrIfXugt64U8
        | Opcode::BrIfXugt64U32 => Family::GreaterUnsigned,
        Opcode::BrIfXugteq32
        | Opcode::BrIfXugteq64
        | Opcode::BrIfXugteq32U8
        | Opcode::BrIfXugteq32U32
        | Opcode::BrIfXugteq64U8
        | Opcode::BrIfXugteq64U32 => Family::GreaterOrEqualUnsigned,
        _ => return None,
    })
}

/// Answers the constant one branch or arithmetic step carries.
///
/// The two branch shapes are answered here and nowhere else, because a branch
/// is the one thing that carries two numbers: the decoder puts the value
/// compared against in the auxiliary word and the step it reaches in the
/// immediate, so a reader that took the immediate would compare against the
/// destination.
/// The opcode's immediate column decides whether the auxiliary field is
/// sign extended or zero extended; its byte width alone cannot decide that.
///
/// Every other shape is [`::polytime_backend_jit::walk::immediate_of`]'s
/// answer and never a second reading of the same layouts. A copy of that
/// table stood here and disagreed with it at exactly the two shapes nothing
/// in this tree had ever run: a `U8` and an `I8` arithmetic step keep their
/// operand in the immediate and this looked in the auxiliary word, which no
/// decode ever writes for them, so `Xsub64U8` subtracted nothing and the
/// register it wrote never moved. A decode round trip cannot tell that apart,
/// because both fields survive it; only performing the step can.
///
/// The delegation is written out schema by schema and not left to a `_`,
/// because a `_` is what makes a delegation silent: a schema the format grows
/// would be handed to the walk's reading without anyone deciding that it
/// should be, which is the same silence that let a `U8` shape read the wrong
/// field for as long as it did.
fn immediate(step: &Step) -> i64 {
    match step.opcode.operand_layout() {
        OperandLayout::RegisterImmediate8Target => {
            let byte = lowest_byte_of_word(step.aux);
            match step.opcode.immediate() {
                Some(Immediate::Signed) => byte.to_signed().to_i64(),
                Some(Immediate::Unsigned) | None => byte.to_i64(),
            }
        }
        OperandLayout::RegisterImmediate32Target => {
            match step.opcode.immediate() {
                Some(Immediate::Signed) => step.aux.to_signed().to_i64(),
                Some(Immediate::Unsigned) | None => step.aux.to_i64(),
            }
        }
        OperandLayout::EpipeRunHost => 0,
        OperandLayout::RuntimeWorkRead => 0,
        OperandLayout::RuntimeWorkAbort => 0,
        OperandLayout::RuntimeWorkWake => 0,
        OperandLayout::RuntimeWorkWakeCurrent => 0,
        OperandLayout::IntegerSpill
        | OperandLayout::IntegerRestore
        | OperandLayout::PacketAbsolute
        | OperandLayout::PacketIndirect
        | OperandLayout::PacketBoundary
        | OperandLayout::PacketRange
        | OperandLayout::None
        | OperandLayout::Site
        | OperandLayout::Target
        | OperandLayout::Record
        | OperandLayout::OneRegisterRecord
        | OperandLayout::TwoRegistersRecord
        | OperandLayout::ThreeRegistersRecord
        | OperandLayout::FourRegistersRecord
        | OperandLayout::Register
        | OperandLayout::RegisterIndirect
        | OperandLayout::RegisterTarget
        | OperandLayout::RegisterDisplacement
        | OperandLayout::RegisterRelocation
        | OperandLayout::TwoRegistersTarget
        | OperandLayout::JumpTable
        | OperandLayout::TwoRegisters
        | OperandLayout::RegisterI8
        | OperandLayout::RegisterI16
        | OperandLayout::RegisterI32
        | OperandLayout::RegisterI64
        | OperandLayout::RegisterF64
        | OperandLayout::PackedRegisters
        | OperandLayout::PackedU6
        | OperandLayout::TwoRegistersU8
        | OperandLayout::TwoRegistersI8
        | OperandLayout::TwoRegistersU32
        | OperandLayout::AccumulateRegisters
        | OperandLayout::SelectRegisters
        | OperandLayout::WideMultiply
        | OperandLayout::CountedCopy
        | OperandLayout::CountedFill
        | OperandLayout::CountedCompare
        | OperandLayout::AddressOffsetLoad
        | OperandLayout::AddressOffsetStore
        | OperandLayout::AddressGuardedLoad
        | OperandLayout::AddressGuardedStore
        | OperandLayout::AddressIndexedLoad
        | OperandLayout::AddressIndexedStore
        | OperandLayout::U32
        | OperandLayout::TwoU16
        | OperandLayout::SyscallId
        | OperandLayout::RegisterU32
        | OperandLayout::RegisterU128
        | OperandLayout::ThreeRegisters
        | OperandLayout::ThreeRegistersU8
        | OperandLayout::ThreeRegistersU128
        | OperandLayout::SixRegisters
        | OperandLayout::AtomicLoad
        | OperandLayout::AtomicStore
        | OperandLayout::Atomic
        | OperandLayout::SteppedTarget
        | OperandLayout::AccumulateU32 => {
            ::polytime_backend_jit::walk::immediate_of(step)
        }
    }
}

/// Performs one arithmetic, logical or constant-placing step.
///
/// The right operand is a register for most shapes and a number for three of
/// them. Two spell that number in the step's own immediate; the third, a
/// `PackedU6` shift, spells it in the third register slot, which
/// [`::polyasm_format::bank::Banks`] declares to be no register at all.
/// Reading that slot as one made every constant shift the LLVM frontend emits
/// read whichever register the amount happened to number, so it is taken as
/// the amount it is.
///
/// **A schema that names no third slot is stopped and never read.** A `_`
/// stood where the stop is, and it read the third register slot of every
/// schema nobody had listed — of `Register`, of `Target`, of `Byte`, of
/// schemas that carry no third register at all. What that slot holds for such
/// a step is whatever the decoder left in an array it never wrote, so the
/// number handed to [`paired`] was neither the guest's nor anyone's. It was
/// harmless only because [`paired`] stops those rows for a different
/// reason, which is a second statement holding up the first. Each schema now
/// says whether it has a second operand, and one that does not is stopped
/// where that is known rather than further down.
fn performed<E>(opcode: Opcode, step: &Step, environment: &mut E) -> Result<()>
where
    E: Environment + ?Sized,
{
    if let Some(value) = placed(opcode, step) {
        write(environment, step.regs[0], value)?;
        return Ok(());
    }
    if opcode == Opcode::Xmov {
        let value = read(environment, step.regs[1])?;
        write(environment, step.regs[0], value)?;
        return Ok(());
    }
    if let Some(answer) = chosen(opcode, step, environment)? {
        write(environment, step.regs[0], answer)?;
        return Ok(());
    }
    if multiplied_wide::<E>(opcode, step, environment)? {
        return Ok(());
    }
    if floated::<E>(opcode, step, environment)? {
        return Ok(());
    }
    if wide_scalar::<E>(opcode, step, environment)? {
        return Ok(());
    }
    let left = read(environment, step.regs[1])?;
    if let Some(answer) = single(opcode, left) {
        write(environment, step.regs[0], answer)?;
        return Ok(());
    }
    let right = match step.opcode.operand_layout() {
        OperandLayout::TwoRegistersU8
        | OperandLayout::TwoRegistersU32
        | OperandLayout::TwoRegistersI8 => unsigned(immediate(step)),
        OperandLayout::PackedU6 => u64::from(step.aux),
        OperandLayout::PackedRegisters
        | OperandLayout::ThreeRegisters
        | OperandLayout::ThreeRegistersU8
        | OperandLayout::ThreeRegistersU128
        | OperandLayout::AccumulateRegisters
        | OperandLayout::SelectRegisters
        | OperandLayout::WideMultiply
        | OperandLayout::CountedCopy
        | OperandLayout::CountedFill
        | OperandLayout::CountedCompare
        | OperandLayout::SixRegisters
        | OperandLayout::AddressGuardedLoad
        | OperandLayout::AddressGuardedStore
        | OperandLayout::AtomicLoad
        | OperandLayout::AtomicStore
        | OperandLayout::Atomic => read(environment, step.regs[2])?,
        OperandLayout::EpipeRunHost => bail!(
            Unsupported,
            "`EpipeRunHost` cannot borrow the interpreter's arithmetic path"
        ),
        OperandLayout::RuntimeWorkRead => bail!(
            Unsupported,
            "`RuntimeWorkRead` cannot borrow the interpreter's arithmetic path"
        ),
        OperandLayout::RuntimeWorkAbort => bail!(
            Unsupported,
            "`RuntimeWorkAbort` cannot borrow the interpreter's arithmetic path"
        ),
        OperandLayout::RuntimeWorkWake => bail!(
            Unsupported,
            "`RuntimeWorkWake` cannot borrow the interpreter's arithmetic path"
        ),
        OperandLayout::RuntimeWorkWakeCurrent => bail!(
            Unsupported,
            "`RuntimeWorkWakeCurrent` cannot borrow the interpreter's \
             arithmetic path"
        ),
        OperandLayout::IntegerSpill
        | OperandLayout::IntegerRestore
        | OperandLayout::PacketAbsolute
        | OperandLayout::PacketIndirect
        | OperandLayout::PacketBoundary
        | OperandLayout::PacketRange
        | OperandLayout::None
        | OperandLayout::Site
        | OperandLayout::Target
        | OperandLayout::Record
        | OperandLayout::OneRegisterRecord
        | OperandLayout::TwoRegistersRecord
        | OperandLayout::ThreeRegistersRecord
        | OperandLayout::FourRegistersRecord
        | OperandLayout::Register
        | OperandLayout::RegisterIndirect
        | OperandLayout::RegisterTarget
        | OperandLayout::RegisterDisplacement
        | OperandLayout::RegisterRelocation
        | OperandLayout::TwoRegistersTarget
        | OperandLayout::RegisterImmediate8Target
        | OperandLayout::RegisterImmediate32Target
        | OperandLayout::JumpTable
        | OperandLayout::TwoRegisters
        | OperandLayout::RegisterI8
        | OperandLayout::RegisterI16
        | OperandLayout::RegisterI32
        | OperandLayout::RegisterI64
        | OperandLayout::RegisterF64
        | OperandLayout::AddressOffsetLoad
        | OperandLayout::AddressOffsetStore
        | OperandLayout::AddressIndexedLoad
        | OperandLayout::AddressIndexedStore
        | OperandLayout::U32
        | OperandLayout::TwoU16
        | OperandLayout::SyscallId
        | OperandLayout::RegisterU32
        | OperandLayout::RegisterU128
        | OperandLayout::SteppedTarget
        | OperandLayout::AccumulateU32 => bail!(
            Unsupported,
            "{opcode:?} reached the two-operand path and its schema names no \
             second operand to read one from"
        ),
    };
    let Some(answer) = paired(opcode, left, right)? else {
        bail!(
            Unsupported,
            "{opcode:?} is not a step this interpreter performs: it holds one \
             register file and PolyASM names two"
        )
    };
    write(environment, step.regs[0], answer)?;
    Ok(())
}

/// Answers the value one constant-placing step names.
///
/// Linked addresses use the address field and are handled separately.
fn placed(opcode: Opcode, step: &Step) -> Option<u64> {
    Some(match opcode {
        Opcode::Xzero => u64::ZERO,
        Opcode::Xone => u64::ONE,
        Opcode::Xconst8
        | Opcode::Xconst16
        | Opcode::Xconst32
        | Opcode::Xconst64 => unsigned(step.immediate),
        _ => return None,
    })
}

/// Answers the step one jump table's arms reach for the index in hand.
///
/// The arms are laid out the way every lane that performs this reads them:
/// the last one is where an index no arm names goes, and the ones before it
/// are named by the index itself, counting from zero. That is not a choice
/// made here — it is what [`::polytime_backend_jit::walk`] emits for the
/// same step, a comparison against each arm but the last and an
/// unconditional transfer to that last one, so a run that read the table any
/// other way would answer a different arm than the machine performing the
/// same record.
///
/// The index is the low half of the register, because the row is the
/// thirty-two bit table and a register carrying rubbish in its high half is
/// a register the table still indexes with what it names.
///
/// An arm that reaches no step is stopped rather than passed over. A table
/// whose arms nothing survived is a switch whose cases were dropped by a
/// pass, and reaching the default in its place is an answer nobody can tell
/// from the switch having been written that way.
///
/// Arms are stored as record-local indexes. The transfer loop expects a
/// program-wide index, so the selected arm is rebased through its owner's
/// window before it reaches that loop.
struct Arming<'a, E: ?Sized> {
    bodies: &'a Bodies,
    body: &'a Body,
    step: &'a Step,
    environment: &'a mut E,
}

fn armed<E>(arming: Arming<'_, E>) -> Result<u32>
where
    E: Environment + ?Sized,
{
    let Arming {
        bodies,
        body,
        step,
        environment,
    } = arming;
    let arms = bodies.table(step);
    let Some((last, named)) = arms.split_last() else {
        bail!(InvalidData, "a table names no arm to reach")
    };
    let index = low(read(environment, step.regs[0])?);
    let arm = index
        .try_to_usize()
        .and_then(|at| named.get(at))
        .copied()
        .unwrap_or(*last);
    let Some(target) = program_target(Rebasing {
        index: arm,
        window: Window {
            first: body.first,
            count: body.count,
        },
    }) else {
        bail!(InvalidData, "a table arm reaches no step in its own record")
    };
    Ok(target)
}

/// Performs one full-width multiplication, and says whether it is one.
///
/// PolyASM spells this `widemul low, high, left, right`: two destinations and
/// then the two operands, which is the one shape in the file where the first
/// two slots are both written. Both halves of a one-hundred-and-twenty-eight
/// bit product are named because that is what a caller asking whether a
/// sixty-four bit multiplication overflowed needs, and forming it as two
/// sixty-four bit steps is what this exists to avoid.
///
/// A step whose two destinations are the same register keeps the high half,
/// because the low one is written first and the high one after it, which is
/// the order every machine here emits.
fn multiplied_wide<E>(
    opcode: Opcode,
    step: &Step,
    environment: &mut E,
) -> Result<bool>
where
    E: Environment + ?Sized,
{
    let reads_signed = match opcode {
        Opcode::Xwidemul64S => true,
        Opcode::Xwidemul64U => false,
        _ => return Ok(false),
    };
    let left = read(environment, step.regs[2])?;
    let right = read(environment, step.regs[3])?;
    let product = if reads_signed {
        i128::from(signed(left)).wrapping_mul(i128::from(signed(right)))
    } else {
        u128::from(left)
            .wrapping_mul(u128::from(right))
            .cast_signed()
    };
    let [low, high] = halves(product);
    write(environment, step.regs[0], low)?;
    write(environment, step.regs[1], high)?;
    Ok(true)
}

/// Performs one step that works a value wider than a register, and says
/// whether it is one.
///
/// Four shapes, and what each one means is read off the machine that emits
/// it rather than off its spelling. `Xadd128` names six registers because a
/// hundred-and-twenty-eight bit sum takes two halves in and two halves out,
/// and the order is the one `emit_add_wide` declares: the two answers first,
/// then the left pair, then the right pair. `XMulHi64S` forms the same wide
/// product [`multiplied_wide`] does and keeps only its high half, which is
/// what makes it the one step that says whether a sixty-four bit
/// multiplication carried anything.
///
/// The LLVM lane emits three of these for every `i128` addition, subtraction
/// and multiplication a guest carries. Nothing walked any of them, which
/// leaves all three unjudged.
///
/// `Xbmask32`, `Xbmask64` and the two overflow-trapping additions are absent,
/// and stay absent: no machine in this tree emits one, so nothing here states
/// what they mean, and a reading invented at this end would be this judge
/// deciding the answer it exists to check.
fn wide_scalar<E>(
    opcode: Opcode,
    step: &Step,
    environment: &mut E,
) -> Result<bool>
where
    E: Environment + ?Sized,
{
    match opcode {
        Opcode::Xadd128 | Opcode::Xsub128 => {
            let left = joined(
                read(environment, step.regs[2])?,
                read(environment, step.regs[3])?,
            );
            let right = joined(
                read(environment, step.regs[4])?,
                read(environment, step.regs[5])?,
            );
            let answer = if opcode == Opcode::Xadd128 {
                left.wrapping_add(right)
            } else {
                left.wrapping_sub(right)
            };
            let [low, high] = halves(answer.cast_signed());
            write(environment, step.regs[0], low)?;
            write(environment, step.regs[1], high)?;
            Ok(true)
        }
        Opcode::XMulHi64S | Opcode::XMulHi64U => {
            let left = read(environment, step.regs[1])?;
            let right = read(environment, step.regs[2])?;
            let product = if opcode == Opcode::XMulHi64S {
                i128::from(signed(left)).wrapping_mul(i128::from(signed(right)))
            } else {
                u128::from(left)
                    .wrapping_mul(u128::from(right))
                    .cast_signed()
            };
            let [_, high] = halves(product);
            write(environment, step.regs[0], high)?;
            Ok(true)
        }
        Opcode::Xmadd32 | Opcode::Xmadd64 => {
            let left = read(environment, step.regs[1])?;
            let right = read(environment, step.regs[2])?;
            let addend = read(environment, step.regs[3])?;
            let answer = if opcode == Opcode::Xmadd32 {
                wide(
                    low(left)
                        .wrapping_mul(low(right))
                        .wrapping_add(low(addend)),
                )
            } else {
                left.wrapping_mul(right).wrapping_add(addend)
            };
            write(environment, step.regs[0], answer)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Answers one value wider than a register from its low and its high half.
///
/// The bytes are taken rather than shifted, for the reason [`halves`] takes
/// them: the amount that moves a high half into place is the one amount the
/// narrower type cannot name, and arithmetic written to avoid it is
/// arithmetic a reader has to check.
fn joined(low: u64, high: u64) -> u128 {
    let [a, b, c, d, e, f, g, h] = low.to_le_bytes();
    let [i, j, k, l, m, n, o, p] = high.to_le_bytes();
    u128::from_le_bytes([a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p])
}

/// Answers one wide product as its low and its high half.
///
/// The bytes are taken rather than shifted, because a shift of sixty-four is
/// the one amount a sixty-four bit shift cannot name and the arithmetic that
/// avoids it is arithmetic a reader has to check.
fn halves(product: i128) -> [u64; 2] {
    let bytes = product.to_le_bytes();
    let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] = bytes;
    [
        u64::from_le_bytes([a, b, c, d, e, f, g, h]),
        u64::from_le_bytes([i, j, k, l, m, n, o, p]),
    ]
}

/// Performs one floating step, and says whether it is one.
///
/// The operands come through [`read_slot`] and the answer goes back through
/// [`write_slot`], so which file each one belongs to is the registry's answer
/// and never this function's: `Feq64` reads two floats and writes an integer,
/// and nothing here has to say so twice.
///
/// A narrow step is performed at thirty-two bits and widened back, because a
/// register is sixty-four bits wide and an `f32` occupies its low half; doing
/// it at sixty-four would answer a number no `f32` holds.
///
/// The comparisons answer `false` on a NaN operand and never a stop, which
/// is what the ordered comparisons mean. PolyASM spells the four ordered ones
/// and leaves the unordered ones to be built out of them, so a lowering that
/// wants `UNO` writes the negation itself.
fn floated<E>(opcode: Opcode, step: &Step, environment: &mut E) -> Result<bool>
where
    E: Environment + ?Sized,
{
    if matches!(opcode, Opcode::FConst32 | Opcode::FConst64) {
        let value = if opcode == Opcode::FConst32 {
            u64::from(step.aux)
        } else {
            unsigned(step.immediate)
        };
        write_slot(environment, step, 0, value)?;
        return Ok(true);
    }
    if opcode == Opcode::Fmov {
        let source = read_slot(environment, step, 1)?;
        write_slot(environment, step, 0, source)?;
        return Ok(true);
    }
    if let Some(narrowing) = float_to_integer(opcode) {
        let source = read_slot(environment, step, 1)?;
        let held = truncated(match narrowing.source {
            Precision::Narrow => f64::from(f32::from_bits(low(source))),
            Precision::Wide => f64::from_bits(source),
        });
        let (low_end, high_end) = narrowing.range();
        let Some(whole) = (match narrowing.saturating {
            Saturation::Clamps => Some(saturated(held, low_end, high_end)),
            Saturation::Traps => exact(held, low_end, high_end),
        }) else {
            bail!(
                InvalidInput,
                "{opcode:?} is handed a value its destination cannot hold, \
                 and this spelling stops rather than saturates"
            )
        };
        write_slot(environment, step, 0, placed_whole(narrowing, whole)?)?;
        return Ok(true);
    }
    if let Some(::polyasm_format::convert::Conversion::ToFloat {
        source,
        signed,
        destination,
    }) = ::polyasm_format::convert::converted(opcode)
    {
        let held = read_slot(environment, step, 1)?;
        let (magnitude, negative) = self::magnitude(held, source, signed);
        let Some(significand) = ::polyasm_format::convert::converted(opcode)
            .and_then(::polyasm_format::convert::Conversion::significand_bits)
        else {
            bail!(
                InvalidData,
                "{opcode:?} writes a float and the registry states no \
                 significand to round at"
            )
        };
        let answer =
            self::rounded(magnitude, negative, significand, destination)?;
        write_slot(environment, step, 0, answer)?;
        return Ok(true);
    }
    if let Some(answered) = precision_change(opcode) {
        let source = read_slot(environment, step, 1)?;
        let answer = match answered {
            Precision::Narrow => wide(self::demoted(source)?),
            Precision::Wide => f64::from(f32::from_bits(low(source))).to_bits(),
        };
        write_slot(environment, step, 0, answer)?;
        return Ok(true);
    }
    if let Some(precision) = bitcast_precision(opcode) {
        let source = read_slot(environment, step, 1)?;
        let answer = match precision {
            Precision::Narrow => wide(low(source)),
            Precision::Wide => source,
        };
        write_slot(environment, step, 0, answer)?;
        return Ok(true);
    }
    if let Some(arity) = ::polytime_core::elementary::arity(opcode) {
        use ::polytime_core::elementary::{self, Arity};
        let answer = match arity {
            Arity::Unary => {
                elementary::unary(opcode, read_slot(environment, step, 1)?)
            }
            Arity::Binary => elementary::binary(
                opcode,
                read_slot(environment, step, 1)?,
                read_slot(environment, step, 2)?,
            ),
        };
        let Some(answer) = answer else {
            bail!(InvalidData, "{opcode:?} answers no elementary value")
        };
        write_slot(environment, step, 0, answer)?;
        return Ok(true);
    }
    if let Some(kind) = unary_float(opcode) {
        let source = read_slot(environment, step, 1)?;
        let answer = performed_unary_float(kind, source);
        write_slot(environment, step, 0, answer)?;
        return Ok(true);
    }
    if let Some(kind) = binary_float(opcode) {
        let left = read_slot(environment, step, 1)?;
        let right = read_slot(environment, step, 2)?;
        let answer = performed_binary_float(kind, left, right);
        write_slot(environment, step, 0, answer)?;
        return Ok(true);
    }
    if matches!(opcode, Opcode::FSelect32 | Opcode::FSelect64) {
        let Some(at) = condition_width(opcode) else {
            bail!(
                Unsupported,
                "{opcode:?} chooses between two values and the format states \
                 no width it reads its condition at"
            )
        };
        let Some(answered) = precision(opcode) else {
            bail!(
                Unsupported,
                "{opcode:?} writes the floating bank and the format states no \
                 precision for what it answers"
            )
        };
        let condition = read_slot(environment, step, 1)?;
        let when_true = read_slot(environment, step, 2)?;
        let when_false = read_slot(environment, step, 3)?;
        let held = if at.truth(condition) {
            when_true
        } else {
            when_false
        };
        write_slot(environment, step, 0, answered.answered(held))?;
        return Ok(true);
    }
    Ok(false)
}

/// How wide the value one bitcast moves between the two files is, and nothing
/// where the step is no bitcast.
///
/// A bitcast changes which file a value is read out of and nothing about the
/// value, so the only thing the step has to say is how many of the register's
/// bits belong to it. The two narrow spellings name a value that fills half a
/// register, and the half above it belongs to no part of the move. A float
/// slot holds a single-precision value in its low half, which is where
/// everything else here reads one from, so the bits above it are handed back
/// as zeroes.
const fn bitcast_precision(opcode: Opcode) -> Option<Precision> {
    match opcode {
        Opcode::BitcastIntFromFloat32 | Opcode::BitcastFloatFromInt32 => {
            Some(Precision::Narrow)
        }
        Opcode::BitcastIntFromFloat64 | Opcode::BitcastFloatFromInt64 => {
            Some(Precision::Wide)
        }
        _ => None,
    }
}

/// Whether a value the destination cannot hold is clamped or trapped.
///
/// PolyASM spells both, and the pair is WebAssembly's: `X32FromF64S` is
/// `i32.trunc_f64_s`, which traps, and `X32FromF64SSat` is
/// `i32.trunc_sat_f64_s`, which answers the nearest end. The two are read off
/// the opcode and never guessed, because a guest that relies on the trap and
/// one that relies on the clamp are both correct programs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Saturation {
    /// The nearest end of the destination, and zero for a value that is not a
    /// number.
    Clamps,
    /// A trap, which is what the trapping spelling answers.
    Traps,
}

/// Whether the destination of one narrowing reads as signed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Signedness {
    Signed,
    Unsigned,
}

/// One conversion out of the floating file into the integer one.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Narrowing {
    /// How wide the float being read is.
    source: Precision,
    /// How wide the integer being written is.
    destination: Precision,
    /// How that integer reads.
    signedness: Signedness,
    /// What happens to a value it cannot hold.
    saturating: Saturation,
}

impl Narrowing {
    /// Answers the lowest and highest whole number the destination holds.
    ///
    /// The four bounds are the destination types' own, and they are named
    /// here rather than written out because that is what they are: the range
    /// of an `i32` is what `i32` says it is, and a second spelling of it here
    /// would be a second answer to the same question.
    fn range(self) -> (i128, i128) {
        match (self.destination, self.signedness) {
            (Precision::Narrow, Signedness::Signed) => {
                (i128::from(i32::MIN), i128::from(i32::MAX))
            }
            (Precision::Narrow, Signedness::Unsigned) => {
                (i128::from(u32::MIN), i128::from(u32::MAX))
            }
            (Precision::Wide, Signedness::Signed) => {
                (i128::from(i64::MIN), i128::from(i64::MAX))
            }
            (Precision::Wide, Signedness::Unsigned) => {
                (i128::from(u64::MIN), i128::from(u64::MAX))
            }
        }
    }
}

/// What one float truncates to, toward zero, before any range is applied.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Truncated {
    /// The value is not a number, which every destination answers zero for
    /// where it saturates and stops where it does not.
    NotANumber,
    /// The value is below everything any destination holds.
    BelowEvery,
    /// The value is above everything any destination holds.
    AboveEvery,
    /// The value truncates to this, which a destination may still not hold.
    Whole(i128),
}

/// Answers which conversion out of the floating file one opcode names.
fn float_to_integer(opcode: Opcode) -> Option<Narrowing> {
    let held = |source, destination, signedness, saturating| Narrowing {
        source,
        destination,
        signedness,
        saturating,
    };
    Some(match opcode {
        Opcode::X32FromF32S => held(
            Precision::Narrow,
            Precision::Narrow,
            Signedness::Signed,
            Saturation::Traps,
        ),
        Opcode::X32FromF32U => held(
            Precision::Narrow,
            Precision::Narrow,
            Signedness::Unsigned,
            Saturation::Traps,
        ),
        Opcode::X32FromF64S => held(
            Precision::Wide,
            Precision::Narrow,
            Signedness::Signed,
            Saturation::Traps,
        ),
        Opcode::X32FromF64U => held(
            Precision::Wide,
            Precision::Narrow,
            Signedness::Unsigned,
            Saturation::Traps,
        ),
        Opcode::X64FromF32S => held(
            Precision::Narrow,
            Precision::Wide,
            Signedness::Signed,
            Saturation::Traps,
        ),
        Opcode::X64FromF32U => held(
            Precision::Narrow,
            Precision::Wide,
            Signedness::Unsigned,
            Saturation::Traps,
        ),
        Opcode::X64FromF64S => held(
            Precision::Wide,
            Precision::Wide,
            Signedness::Signed,
            Saturation::Traps,
        ),
        Opcode::X64FromF64U => held(
            Precision::Wide,
            Precision::Wide,
            Signedness::Unsigned,
            Saturation::Traps,
        ),
        Opcode::X32FromF32SSat => held(
            Precision::Narrow,
            Precision::Narrow,
            Signedness::Signed,
            Saturation::Clamps,
        ),
        Opcode::X32FromF32USat => held(
            Precision::Narrow,
            Precision::Narrow,
            Signedness::Unsigned,
            Saturation::Clamps,
        ),
        Opcode::X32FromF64SSat => held(
            Precision::Wide,
            Precision::Narrow,
            Signedness::Signed,
            Saturation::Clamps,
        ),
        Opcode::X32FromF64USat => held(
            Precision::Wide,
            Precision::Narrow,
            Signedness::Unsigned,
            Saturation::Clamps,
        ),
        Opcode::X64FromF32SSat => held(
            Precision::Narrow,
            Precision::Wide,
            Signedness::Signed,
            Saturation::Clamps,
        ),
        Opcode::X64FromF32USat => held(
            Precision::Narrow,
            Precision::Wide,
            Signedness::Unsigned,
            Saturation::Clamps,
        ),
        Opcode::X64FromF64SSat => held(
            Precision::Wide,
            Precision::Wide,
            Signedness::Signed,
            Saturation::Clamps,
        ),
        Opcode::X64FromF64USat => held(
            Precision::Wide,
            Precision::Wide,
            Signedness::Unsigned,
            Saturation::Clamps,
        ),
        _ => return None,
    })
}

/// Answers what one sixty-four bit float truncates to, toward zero.
///
/// A narrow float reaches here widened, which loses nothing: every `f32` is
/// an `f64`. So one routine answers both, and the destination's range is
/// applied after rather than woven through the decomposition.
///
/// The fields are read rather than converted, because `core` carries no
/// rounding for a float and this crate is `no_std`. Reading them is exact:
/// the significand is the mantissa with the implicit bit restored, and
/// truncation toward zero is that significand shifted by however far the
/// exponent sits from the mantissa's width.
fn truncated(held: f64) -> Truncated {
    let bits = held.to_bits();
    let exponent_field = (bits >> 52) & 0x7ff;
    let mantissa = bits & 0x000f_ffff_ffff_ffff;
    let negative = (bits & crate::consts::WIDE_FLOAT_SIGN) != 0;
    if exponent_field == 0x7ff {
        if mantissa != 0 {
            return Truncated::NotANumber;
        }
        return if negative {
            Truncated::BelowEvery
        } else {
            Truncated::AboveEvery
        };
    }
    let Ok(exponent) = i32::try_from(exponent_field) else {
        return Truncated::NotANumber;
    };
    let unbiased = exponent - 1023;
    if unbiased < 0 {
        return Truncated::Whole(0);
    }
    let significand = i128::from(mantissa | (1_u64 << 52));
    let whole = if unbiased <= 52 {
        let Ok(down) = u32::try_from(52 - unbiased) else {
            return Truncated::Whole(0);
        };
        significand >> down
    } else {
        let Ok(up) = u32::try_from(unbiased - 52) else {
            return Truncated::NotANumber;
        };
        if up > 74 {
            return if negative {
                Truncated::BelowEvery
            } else {
                Truncated::AboveEvery
            };
        }
        significand << up
    };
    Truncated::Whole(if negative { -whole } else { whole })
}

/// Answers the nearest whole number the destination holds.
///
/// A value that is not a number answers zero, which is what
/// `i32.trunc_sat_f32_s` answers and not a choice made here.
fn saturated(held: Truncated, low_end: i128, high_end: i128) -> i128 {
    match held {
        Truncated::NotANumber => i128::from(u8::MIN),
        Truncated::BelowEvery => low_end,
        Truncated::AboveEvery => high_end,
        Truncated::Whole(whole) => whole.clamp(low_end, high_end),
    }
}

/// Answers the whole number where the destination holds it, and nothing
/// where it does not.
fn exact(held: Truncated, low_end: i128, high_end: i128) -> Option<i128> {
    match held {
        Truncated::NotANumber
        | Truncated::BelowEvery
        | Truncated::AboveEvery => None,
        Truncated::Whole(whole) => {
            (whole >= low_end && whole <= high_end).then_some(whole)
        }
    }
}

/// Answers one whole number as the register that carries it.
///
/// A narrow destination answers its low half alone, the way every other
/// thirty-two bit step here answers one.
fn placed_whole(narrowing: Narrowing, whole: i128) -> Result<u64> {
    let held = match (narrowing.destination, narrowing.signedness) {
        (Precision::Narrow, Signedness::Signed) => i32::try_from(whole)
            .ok()
            .map(|held| wide(held.cast_unsigned())),
        (Precision::Narrow, Signedness::Unsigned) => {
            u32::try_from(whole).ok().map(wide)
        }
        (Precision::Wide, Signedness::Signed) => {
            i64::try_from(whole).ok().map(i64::cast_unsigned)
        }
        (Precision::Wide, Signedness::Unsigned) => u64::try_from(whole).ok(),
    };
    held.ok_or_else(|| {
        error!(
            InvalidInput,
            "a conversion answered a number its destination does not hold"
        )
    })
}

/// Answers one whole number a conversion reads as its distance from zero,
/// and whether it stood below zero.
///
/// The register is cut to the source's own width first, because a narrow
/// source is the low word of a register and the word above it belongs to no
/// part of the value. A signed narrow source is then read *at that width*
/// and widened afterwards, so a negative one arrives negative rather than as
/// the large positive number its low word spells; reading the cut word as
/// though it were the whole register is the one mistake this shape exists to
/// make unspellable.
fn magnitude(held: u64, source: Width, signed: bool) -> (u64, bool) {
    let cut = source.narrowed(held);
    if !signed {
        return (cut, false);
    }
    let Ok(narrow) = u32::try_from(cut) else {
        let whole = cut.cast_signed();
        return (whole.unsigned_abs(), whole < i64::ZERO);
    };
    let widened = i64::from(narrow.cast_signed());
    match source.is_narrowed() {
        true => (widened.unsigned_abs(), widened < i64::ZERO),
        false => (cut, false),
    }
}

/// Answers the float of the stated significand nearest one whole number,
/// with the even one where two are equally near.
///
/// Assembled out of the number's own bits and never out of a conversion this
/// crate is written against, because there is none: `core` carries no
/// rounding for a float and the one cast that would reach a host's is the
/// cast this tree does not write. So the answer is built the way
/// [`truncated`] takes one apart — a significand, an exponent and a sign —
/// and the place it is cut at is
/// [`::polyasm_format::convert::Conversion::significand_bits`]'s and not a
/// number held here.
///
/// The three fields of the encoding are derived from that one count and the
/// destination's width. How many bits the exponent occupies is what is left
/// of the slot after the significand and the sign, and the bias is the
/// midpoint of what that many bits name, so a precision this is asked about
/// carries no table of its own here.
///
/// # Why the tie is decided on the kept bit and not on the discarded ones
///
/// A value exactly halfway between two floats has to go to the one whose
/// significand is even, which is a question about the bit that stays and not
/// about the bits that go. Rounding such a value up unconditionally is the
/// rounding a machine reaches for when it adds a half and truncates, and it
/// answers a neighbour of the right answer at every tie.
fn rounded(
    magnitude: u64,
    negative: bool,
    significand: u32,
    destination: Width,
) -> Result<u64> {
    let total = destination.bits();
    let Some(sign_place) = total.checked_sub(u32::ONE) else {
        bail!(InvalidData, "a float slot with no room for a sign")
    };
    let sign = match negative {
        true => u64::ONE << sign_place,
        false => u64::ZERO,
    };
    if magnitude == u64::ZERO {
        return Ok(sign);
    }
    let Some(length) = u64::BITS.checked_sub(magnitude.leading_zeros()) else {
        bail!(
            InvalidData,
            "a whole number wider than the register it came in"
        )
    };
    let mut exponent = i64::from(length) - i64::ONE;
    let mut kept = match length.checked_sub(significand) {
        Some(u32::ZERO) | None => {
            let Some(up) = significand.checked_sub(length) else {
                bail!(InvalidData, "a significand narrower than nothing")
            };
            magnitude << up
        }
        Some(down) => {
            let Some(last) = down.checked_sub(u32::ONE) else {
                bail!(InvalidData, "a cut of no bits that discards some")
            };
            let half = u64::ONE << last;
            let rest = magnitude & ((half << u32::ONE) - u64::ONE);
            let kept = magnitude >> down;
            let up =
                rest > half || (rest == half && kept & u64::ONE == u64::ONE);
            match up {
                true => kept + u64::ONE,
                false => kept,
            }
        }
    };
    if kept >> significand != u64::ZERO {
        kept >>= u32::ONE;
        exponent += i64::ONE;
    }
    let Some(exponent_bits) = total
        .checked_sub(significand)
        .filter(|bits| *bits > u32::ONE)
    else {
        bail!(InvalidData, "a slot with no room for an exponent")
    };
    let Some(bias) = exponent_bits
        .checked_sub(u32::ONE)
        .map(|place| (i64::ONE << place) - i64::ONE)
    else {
        bail!(InvalidData, "an exponent field with no midpoint")
    };
    let Some(field) = exponent
        .checked_add(bias)
        .and_then(|field| u64::try_from(field).ok())
        .filter(|field| *field < (u64::ONE << exponent_bits) - u64::ONE)
    else {
        bail!(
            InvalidData,
            "a whole number whose exponent this precision does not name"
        )
    };
    let Some(place) = significand.checked_sub(u32::ONE) else {
        bail!(InvalidData, "a significand with no implicit bit to drop")
    };
    let Some(stored) = kept.checked_sub(u64::ONE << place) else {
        bail!(
            InvalidData,
            "a significand missing the bit no encoding stores"
        )
    };
    Ok(sign | (field << place) | stored)
}

/// Answers the single-precision float nearest one double, with the even one
/// where two are equally near.
///
/// The narrowing direction is the one that loses bits, so it is the one that
/// has to round, and it rounds here by hand for the reason [`rounded`] gives:
/// `core` carries no rounding for a float, and the one cast that would reach
/// the host's is the cast this tree does not write. The widening direction
/// needs none of this and is not here: every `f32` is an `f64` exactly.
///
/// Every field is derived from what the two precisions state about
/// themselves. `MANTISSA_DIGITS` counts the implicit bit, the exponent field
/// is what is left of the slot after the stored significand and the sign, and
/// the bias is the midpoint of what that many bits name. A figure written
/// down here instead would be this walk stating the format rather than
/// reading it.
///
/// The three exceptional shapes are answered as the format states them. An
/// infinity is answered as the destination's own infinity. A NaN keeps the
/// top of its payload and is answered quiet: a payload cut down to nothing
/// would be spelled exactly as an infinity, and a signalling NaN that arrived
/// quiet at the destination is what every machine answers for a narrowing it
/// did not signal. Every double whose exponent sits below the smallest single
/// subnormal answers a signed zero, and every double subnormal is one of
/// those.
///
/// A carry out of the rounding is followed rather than masked away: a
/// significand that rounds up to the next power of two moves the exponent,
/// and a value that rounds up past the largest single answers an infinity,
/// which is the destination's nearest value to it.
fn demoted(held: u64) -> Result<u32> {
    let Some(source_stored) = f64::MANTISSA_DIGITS.checked_sub(u32::ONE) else {
        bail!(InvalidData, "a double with no stored significand")
    };
    let Some(answer_stored) = f32::MANTISSA_DIGITS.checked_sub(u32::ONE) else {
        bail!(InvalidData, "a single with no stored significand")
    };
    let Some(discarded) = source_stored.checked_sub(answer_stored) else {
        bail!(InvalidData, "a single wider than the double it is cut from")
    };
    let Some(source_exponent_bits) = u64::BITS
        .checked_sub(source_stored)
        .and_then(|left| left.checked_sub(u32::ONE))
    else {
        bail!(InvalidData, "a double with no room for an exponent")
    };
    let Some(answer_exponent_bits) = u32::BITS
        .checked_sub(answer_stored)
        .and_then(|left| left.checked_sub(u32::ONE))
    else {
        bail!(InvalidData, "a single with no room for an exponent")
    };
    let Some(source_field_max) =
        (u64::ONE << source_exponent_bits).checked_sub(u64::ONE)
    else {
        bail!(InvalidData, "a double exponent field naming nothing")
    };
    let Some(answer_field_max) =
        (u32::ONE << answer_exponent_bits).checked_sub(u32::ONE)
    else {
        bail!(InvalidData, "a single exponent field naming nothing")
    };
    let Some(source_bias) = source_exponent_bits
        .checked_sub(u32::ONE)
        .map(|place| (i64::ONE << place) - i64::ONE)
    else {
        bail!(InvalidData, "a double exponent field with no midpoint")
    };
    let Some(answer_bias) = answer_exponent_bits
        .checked_sub(u32::ONE)
        .map(|place| (i64::ONE << place) - i64::ONE)
    else {
        bail!(InvalidData, "a single exponent field with no midpoint")
    };

    let negative = (held & crate::consts::WIDE_FLOAT_SIGN) != u64::ZERO;
    let sign = match negative {
        true => u32::try_from(crate::consts::NARROW_FLOAT_SIGN).ok(),
        false => Some(u32::ZERO),
    };
    let Some(sign) = sign else {
        bail!(InvalidData, "a single sign bit outside a single")
    };
    let field = (held >> source_stored) & source_field_max;
    let Some(fraction) = (u64::ONE << source_stored)
        .checked_sub(u64::ONE)
        .map(|mask| held & mask)
    else {
        bail!(InvalidData, "a double significand naming no bits")
    };
    let infinite = sign | (answer_field_max << answer_stored);

    if field == source_field_max {
        if fraction == u64::ZERO {
            return Ok(infinite);
        }
        let Some(quiet) = answer_stored.checked_sub(u32::ONE) else {
            bail!(InvalidData, "a single significand with no quiet bit")
        };
        let Ok(payload) = u32::try_from(fraction >> discarded) else {
            bail!(InvalidData, "a payload wider than the single that holds it")
        };
        return Ok(infinite | payload | (u32::ONE << quiet));
    }
    if field == u64::ZERO {
        return Ok(sign);
    }

    let significand = fraction | (u64::ONE << source_stored);
    let Some(exponent) =
        i64::try_from(field).ok().map(|field| field - source_bias)
    else {
        bail!(
            InvalidData,
            "a double exponent outside the field it came from"
        )
    };
    let Some(lowest_normal) = i64::ONE.checked_sub(answer_bias) else {
        bail!(InvalidData, "a single with no lowest normal exponent")
    };
    let Some(extra) = lowest_normal
        .checked_sub(exponent)
        .map(|short| short.max(i64::ZERO))
        .and_then(|short| u32::try_from(short).ok())
    else {
        bail!(
            InvalidData,
            "a double whose distance below the normals is one \
              no shift names"
        )
    };
    let Some(shift) = discarded.checked_add(extra) else {
        bail!(InvalidData, "a cut of more bits than a shift names")
    };
    if shift >= u64::BITS {
        return Ok(sign);
    }
    let Some(half) = shift.checked_sub(u32::ONE).map(|last| u64::ONE << last)
    else {
        bail!(InvalidData, "a cut of no bits that discards some")
    };
    let Some(rest) = (half << u32::ONE)
        .checked_sub(u64::ONE)
        .map(|mask| significand & mask)
    else {
        bail!(InvalidData, "a cut whose discarded bits name nothing")
    };
    let kept = significand >> shift;
    let up = rest > half || (rest == half && kept & u64::ONE == u64::ONE);
    let Some(kept) = (match up {
        true => kept.checked_add(u64::ONE),
        false => Some(kept),
    }) else {
        bail!(InvalidData, "a significand that rounded past its own width")
    };
    if extra > u32::ZERO {
        let Ok(subnormal) = u32::try_from(kept) else {
            bail!(
                InvalidData,
                "a subnormal wider than the single it is one of"
            )
        };
        return Ok(sign | subnormal);
    }

    let carried = (kept >> answer_stored) > u64::ONE;
    let (kept, exponent) = match carried {
        true => (kept >> u32::ONE, exponent.checked_add(i64::ONE)),
        false => (kept, Some(exponent)),
    };
    let Some(exponent) = exponent else {
        bail!(InvalidData, "an exponent that carried past every number")
    };
    let Some(field) = exponent
        .checked_add(answer_bias)
        .and_then(|field| u32::try_from(field).ok())
    else {
        bail!(
            InvalidData,
            "a single exponent below the field it is placed in"
        )
    };
    if field >= answer_field_max {
        return Ok(infinite);
    }
    let Some(stored) = kept
        .checked_sub(u64::ONE << answer_stored)
        .and_then(|stored| u32::try_from(stored).ok())
    else {
        bail!(
            InvalidData,
            "a significand missing the bit no encoding stores"
        )
    };
    Ok(sign | (field << answer_stored) | stored)
}

/// Which precision one step that changes precision answers at, and nothing
/// where the step changes none.
///
/// The pair PolyASM spells for moving one value between the two floating
/// widths. They are not bitcasts and not conversions to or from the integer
/// file: both ends are floats and only the precision differs, which is why
/// neither [`bitcast_precision`] nor
/// [`::polyasm_format::convert::converted`] answers for them, and why a walk
/// that asked only those two read them as steps it does not perform.
const fn precision_change(opcode: Opcode) -> Option<Precision> {
    match opcode {
        Opcode::F32FromF64 => Some(Precision::Narrow),
        Opcode::F64FromF32 => Some(Precision::Wide),
        _ => None,
    }
}

/// Which width one floating step works at.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Precision {
    /// Thirty-two bits, held in the low half of a register.
    Narrow,
    /// Sixty-four bits, the whole of one.
    Wide,
}

/// What one single-operand floating step makes of its operand.
///
/// The rounding family is absent, and its absence is the point: `sqrt`,
/// `floor`, `ceil`, `trunc` and `nearest` are not operations `core` carries,
/// and this crate is `no_std`. Answering them from arithmetic written here
/// would be this tree deciding what a rounding means, which is the one thing
/// a judge may not do. They stay stopped by name until something that owns
/// the answer is reachable.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum UnaryFloat {
    /// The operand with its sign flipped.
    Negate,
    /// The operand with its sign cleared.
    Magnitude,
    /// The binary32 exponential.
    Exponential,
    /// The correctly rounded square root.
    SquareRoot,
    /// Rounding toward zero.
    Truncate,
    /// Rounding toward negative infinity.
    Floor,
    /// Rounding toward positive infinity.
    Ceiling,
    /// Rounding to the nearest integer, ties to even.
    Nearest,
}

/// What one two-operand floating step makes of its operands.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum BinaryFloat {
    Add,
    Subtract,
    Multiply,
    Divide,
    /// The left operand carrying the right one's sign.
    CopySign,
    /// Whether the two are equal, which no NaN is to anything.
    Equal,
    /// Whether the two differ, which every NaN does from everything.
    NotEqual,
    /// Whether the left is below the right, ordered.
    Less,
    /// Whether the left is at or below the right, ordered.
    LessOrEqual,
    /// The larger operand; a NaN operand answers NaN and +0 exceeds -0.
    Maximum,
    /// The smaller operand; a NaN operand answers NaN and -0 precedes +0.
    Minimum,
}

/// Answers which single-operand floating step one opcode names.
fn unary_float(opcode: Opcode) -> Option<(UnaryFloat, Precision)> {
    Some(match opcode {
        Opcode::Fneg32 => (UnaryFloat::Negate, Precision::Narrow),
        Opcode::Fneg64 => (UnaryFloat::Negate, Precision::Wide),
        Opcode::Fabs32 => (UnaryFloat::Magnitude, Precision::Narrow),
        Opcode::Fabs64 => (UnaryFloat::Magnitude, Precision::Wide),
        Opcode::Fexp32 => (UnaryFloat::Exponential, Precision::Narrow),
        Opcode::Fsqrt32 => (UnaryFloat::SquareRoot, Precision::Narrow),
        Opcode::Fsqrt64 => (UnaryFloat::SquareRoot, Precision::Wide),
        Opcode::Ftrunc32 => (UnaryFloat::Truncate, Precision::Narrow),
        Opcode::Ftrunc64 => (UnaryFloat::Truncate, Precision::Wide),
        Opcode::Ffloor32 => (UnaryFloat::Floor, Precision::Narrow),
        Opcode::Ffloor64 => (UnaryFloat::Floor, Precision::Wide),
        Opcode::Fceil32 => (UnaryFloat::Ceiling, Precision::Narrow),
        Opcode::Fceil64 => (UnaryFloat::Ceiling, Precision::Wide),
        Opcode::Fnearest32 => (UnaryFloat::Nearest, Precision::Narrow),
        Opcode::Fnearest64 => (UnaryFloat::Nearest, Precision::Wide),
        _ => return None,
    })
}

/// Answers which two-operand floating step one opcode names.
fn binary_float(opcode: Opcode) -> Option<(BinaryFloat, Precision)> {
    Some(match opcode {
        Opcode::Fadd32 => (BinaryFloat::Add, Precision::Narrow),
        Opcode::Fadd64 => (BinaryFloat::Add, Precision::Wide),
        Opcode::Fsub32 => (BinaryFloat::Subtract, Precision::Narrow),
        Opcode::Fsub64 => (BinaryFloat::Subtract, Precision::Wide),
        Opcode::Fmul32 => (BinaryFloat::Multiply, Precision::Narrow),
        Opcode::Fmul64 => (BinaryFloat::Multiply, Precision::Wide),
        Opcode::Fdiv32 => (BinaryFloat::Divide, Precision::Narrow),
        Opcode::Fdiv64 => (BinaryFloat::Divide, Precision::Wide),
        Opcode::FCopySign32 => (BinaryFloat::CopySign, Precision::Narrow),
        Opcode::FCopySign64 => (BinaryFloat::CopySign, Precision::Wide),
        Opcode::Feq32 => (BinaryFloat::Equal, Precision::Narrow),
        Opcode::Feq64 => (BinaryFloat::Equal, Precision::Wide),
        Opcode::Fneq32 => (BinaryFloat::NotEqual, Precision::Narrow),
        Opcode::Fneq64 => (BinaryFloat::NotEqual, Precision::Wide),
        Opcode::Flt32 => (BinaryFloat::Less, Precision::Narrow),
        Opcode::Flt64 => (BinaryFloat::Less, Precision::Wide),
        Opcode::Flteq32 => (BinaryFloat::LessOrEqual, Precision::Narrow),
        Opcode::Flteq64 => (BinaryFloat::LessOrEqual, Precision::Wide),
        Opcode::Fmaximum32 => (BinaryFloat::Maximum, Precision::Narrow),
        Opcode::Fmaximum64 => (BinaryFloat::Maximum, Precision::Wide),
        Opcode::Fminimum32 => (BinaryFloat::Minimum, Precision::Narrow),
        Opcode::Fminimum64 => (BinaryFloat::Minimum, Precision::Wide),
        _ => return None,
    })
}

/// Performs one single-operand floating step.
///
/// Both are spelled as bit work, because that is what they are: a sign is one
/// bit, and flipping or clearing it is exact for every value including the
/// NaNs and the zeroes. A subtraction from zero answers something else at a
/// negative zero and at every NaN.
fn performed_unary_float(kind: (UnaryFloat, Precision), source: u64) -> u64 {
    let (operation, precision) = kind;
    let sign = match precision {
        Precision::Narrow => crate::consts::NARROW_FLOAT_SIGN,
        Precision::Wide => crate::consts::WIDE_FLOAT_SIGN,
    };
    let held = match precision {
        Precision::Narrow => wide(low(source)),
        Precision::Wide => source,
    };
    match operation {
        UnaryFloat::Negate => held ^ sign,
        UnaryFloat::Magnitude => held & !sign,
        UnaryFloat::Exponential => wide(
            ::wasm_direct_core::math::elementary::exponential(f64::from(
                f32::from_bits(low(source)),
            ))
            .to_bits(),
        ),
        UnaryFloat::SquareRoot
        | UnaryFloat::Truncate
        | UnaryFloat::Floor
        | UnaryFloat::Ceiling
        | UnaryFloat::Nearest => match precision {
            Precision::Narrow => {
                let value = f32::from_bits(low(source));
                wide(
                    match operation {
                        UnaryFloat::SquareRoot => {
                            ::core::f32::math::sqrt(value)
                        }
                        UnaryFloat::Truncate => ::core::f32::math::trunc(value),
                        UnaryFloat::Floor => ::core::f32::math::floor(value),
                        UnaryFloat::Ceiling => ::core::f32::math::ceil(value),
                        _ => ::core::f32::math::round_ties_even(value),
                    }
                    .to_bits(),
                )
            }
            Precision::Wide => {
                let value = f64::from_bits(source);
                match operation {
                    UnaryFloat::SquareRoot => ::core::f64::math::sqrt(value),
                    UnaryFloat::Truncate => ::core::f64::math::trunc(value),
                    UnaryFloat::Floor => ::core::f64::math::floor(value),
                    UnaryFloat::Ceiling => ::core::f64::math::ceil(value),
                    _ => ::core::f64::math::round_ties_even(value),
                }
                .to_bits()
            }
        },
    }
}

/// Answers the IEEE 754-2019 maximum or minimum: a NaN operand answers NaN,
/// and the signed zeroes order -0 below +0. Exact at binary32 through
/// binary64.
fn extreme(first: f64, second: f64, larger: bool) -> f64 {
    if first.is_nan() || second.is_nan() {
        return f64::NAN;
    }
    if first == second {
        let negative = if larger {
            first.is_sign_negative() && second.is_sign_negative()
        } else {
            first.is_sign_negative() || second.is_sign_negative()
        };
        return if negative { -first.abs() } else { first.abs() };
    }
    if (first > second) == larger {
        first
    } else {
        second
    }
}

/// Answers a binary64 that holds a binary32 exactly, as that binary32.
#[allow(
    clippy::as_conversions,
    reason = "the value is a widened binary32, so the narrowing keeps it whole"
)]
#[inline]
fn exact_single(value: f64) -> f32 {
    value as f32
}

/// Performs one two-operand floating step.
fn performed_binary_float(
    kind: (BinaryFloat, Precision),
    left: u64,
    right: u64,
) -> u64 {
    let (operation, precision) = kind;
    if operation == BinaryFloat::CopySign {
        let sign = match precision {
            Precision::Narrow => crate::consts::NARROW_FLOAT_SIGN,
            Precision::Wide => crate::consts::WIDE_FLOAT_SIGN,
        };
        let held = match precision {
            Precision::Narrow => wide(low(left)),
            Precision::Wide => left,
        };
        return (held & !sign) | (right & sign);
    }
    match precision {
        Precision::Narrow => {
            let first = f32::from_bits(low(left));
            let second = f32::from_bits(low(right));
            match operation {
                BinaryFloat::Add => wide((first + second).to_bits()),
                BinaryFloat::Subtract => wide((first - second).to_bits()),
                BinaryFloat::Multiply => wide((first * second).to_bits()),
                BinaryFloat::Divide => wide((first / second).to_bits()),
                BinaryFloat::Equal => held_by(first == second),
                BinaryFloat::NotEqual => held_by(first != second),
                BinaryFloat::Less => held_by(first < second),
                BinaryFloat::LessOrEqual => held_by(first <= second),
                BinaryFloat::Maximum => wide(
                    self::exact_single(extreme(
                        f64::from(first),
                        f64::from(second),
                        true,
                    ))
                    .to_bits(),
                ),
                BinaryFloat::Minimum => wide(
                    self::exact_single(extreme(
                        f64::from(first),
                        f64::from(second),
                        false,
                    ))
                    .to_bits(),
                ),
                BinaryFloat::CopySign => u64::ZERO,
            }
        }
        Precision::Wide => {
            let first = f64::from_bits(left);
            let second = f64::from_bits(right);
            match operation {
                BinaryFloat::Add => (first + second).to_bits(),
                BinaryFloat::Subtract => (first - second).to_bits(),
                BinaryFloat::Multiply => (first * second).to_bits(),
                BinaryFloat::Divide => (first / second).to_bits(),
                BinaryFloat::Equal => held_by(first == second),
                BinaryFloat::NotEqual => held_by(first != second),
                BinaryFloat::Less => held_by(first < second),
                BinaryFloat::LessOrEqual => held_by(first <= second),
                BinaryFloat::Maximum => extreme(first, second, true).to_bits(),
                BinaryFloat::Minimum => extreme(first, second, false).to_bits(),
                BinaryFloat::CopySign => u64::ZERO,
            }
        }
    }
}

/// Answers which of one choice step's two values it names, or nothing where
/// the step is no choice.
///
/// PolyASM spells a choice `select into, condition, when_true, when_false`.
/// The condition is the first source and not the last, which is what
/// [`::polyasm_format::executable::Opcode::banks`] states by declaring
/// `FSelect32` as an integer sitting between three floats, and what every
/// machine in this tree reads. A reader that took the last slot as the
/// condition still runs and still answers a number, and the number is one of
/// the two values wherever the condition happens to be zero or one, which is
/// most arguments; so the order is read from the same declaration the
/// machines read rather than from the shape of a call.
///
/// A narrow choice answers the low half alone, the way every other
/// thirty-two bit step here answers one, so that a value carried with
/// anything above it cannot reach a register through a choice.
///
/// **The condition is read at the width the format states for it**, which is
/// [`::polyasm_format::width::condition`] and this once did not read at all:
/// the whole register was compared against zero whatever the row, so a
/// thirty-two-bit choice handed a condition empty in its low word and set
/// above it took the arm the format says it does not. A judge running this
/// interpreter and `polytime-machine-host` against one record answered six
/// places where the two machines parted, and this was three of them.
///
/// The condition's width is asked apart from the row's, even where the two
/// answer alike here. They are two questions, and `FSelect32` is the proof:
/// it carries no row width at all and still tests a condition, so a body that
/// read one answer for both had nothing to read.
///
/// The floating choices are absent for the reason this whole module states:
/// there is one register file here and PolyASM names two.
fn chosen<E>(
    opcode: Opcode,
    step: &Step,
    environment: &mut E,
) -> Result<Option<u64>>
where
    E: Environment + ?Sized,
{
    match opcode {
        Opcode::XSelect32 | Opcode::XSelect64 => {}
        _ => return Ok(None),
    }
    let Some(carried) = width(opcode) else {
        bail!(
            Unsupported,
            "{opcode:?} chooses between two values and the format states no \
             width it reads its condition at"
        )
    };
    let Some(at) = condition_width(opcode) else {
        bail!(
            Unsupported,
            "{opcode:?} chooses between two values and the format states no \
             width it reads its condition at"
        )
    };
    let condition = read(environment, step.regs[1])?;
    let when_true = read(environment, step.regs[2])?;
    let when_false = read(environment, step.regs[3])?;
    let held = if at.truth(condition) {
        when_true
    } else {
        when_false
    };
    Ok(Some(carried.narrowed(held)))
}

/// Answers what one single-operand step makes of its operand.
fn single(opcode: Opcode, value: u64) -> Option<u64> {
    Some(match opcode {
        Opcode::Zext8 => lowest_byte(value).to_u64(),
        Opcode::Zext16 => lowest_half_word(value).to_u64(),
        Opcode::Zext32 => low(value).to_u64(),
        Opcode::Sext8 => sign_extended(value, Span::One),
        Opcode::Sext16 => sign_extended(value, Span::Two),
        Opcode::Sext32 => sign_extended(value, Span::Four),
        Opcode::XBnot32 => wide(!low(value)),
        Opcode::XBnot64 => !value,
        Opcode::Xneg32 => wide(low(value).wrapping_neg()),
        Opcode::Xneg64 => value.wrapping_neg(),
        Opcode::XAbs32 => wide(signed_low(value).wrapping_abs().to_unsigned()),
        Opcode::XAbs64 => signed(value).wrapping_abs().to_unsigned(),
        Opcode::Xclz32 => low(value).leading_zeros().to_u64(),
        Opcode::Xclz64 => value.leading_zeros().to_u64(),
        Opcode::Xctz32 => low(value).trailing_zeros().to_u64(),
        Opcode::Xctz64 => value.trailing_zeros().to_u64(),
        Opcode::Xpopcnt32 => low(value).count_ones().to_u64(),
        Opcode::Xpopcnt64 => value.count_ones().to_u64(),
        Opcode::Bswap16 => lowest_half_word(value).swap_bytes().to_u64(),
        Opcode::Bswap32 => wide(low(value).swap_bytes()),
        Opcode::Bswap64 => value.swap_bytes(),
        _ => return None,
    })
}

/// Answers the divisor one division names, or stops.
///
/// [`::polyasm_format::width::Width::divisor`] is the format's statement that
/// a division by zero has no answer in PolyASM, and it narrows to the width
/// the row reads at first, so a divisor of `0x1_0000_0000` divides a
/// sixty-four-bit row and is zero to a thirty-two-bit one. Each of the eight
/// division rows once writes that comparison out again, at the width its own
/// name carries, and answers absence for it, which this function's caller
/// reads as a row the interpreter does not perform. It performs all eight, so
/// the stop is the thing to correct and the arithmetic stands.
fn divided(opcode: Opcode, named: u64) -> Result<u64> {
    let Some(carried) = width(opcode) else {
        bail!(
            Unsupported,
            "{opcode:?} divides and the format states no width it reads at"
        )
    };
    carried.divisor(named).ok_or_else(|| {
        error!(
            InvalidData,
            "{opcode:?} names a divisor the width it reads at makes zero"
        )
    })
}

/// Answers what one two-operand step makes of its operands.
///
/// Three answers and not two. `Ok(None)` is a row this interpreter does not
/// perform; `Err` is a row it performs and whose operands have no answer,
/// which is every division by zero; and a number is a number.
fn paired(opcode: Opcode, left: u64, right: u64) -> Result<Option<u64>> {
    let narrow = low(left);
    let other = low(right);
    Ok(Some(match opcode {
        Opcode::Xadd32 | Opcode::Xadd32U8 | Opcode::Xadd32U32 => {
            wide(narrow.wrapping_add(other))
        }
        Opcode::Xadd64 | Opcode::Xadd64U8 | Opcode::Xadd64U32 => {
            left.wrapping_add(right)
        }
        Opcode::Xsub32 | Opcode::Xsub32U8 | Opcode::Xsub32U32 => {
            wide(narrow.wrapping_sub(other))
        }
        Opcode::Xsub64 | Opcode::Xsub64U8 | Opcode::Xsub64U32 => {
            left.wrapping_sub(right)
        }
        Opcode::XMul32 | Opcode::Xmul32S8 | Opcode::Xmul32S32 => {
            wide(narrow.wrapping_mul(other))
        }
        Opcode::XMul64 | Opcode::Xmul64S8 | Opcode::Xmul64S32 => {
            left.wrapping_mul(right)
        }
        Opcode::XBand32 | Opcode::Xband32S8 | Opcode::Xband32S32 => {
            wide(narrow & other)
        }
        Opcode::XBand64 | Opcode::Xband64S8 | Opcode::Xband64S32 => {
            left & right
        }
        Opcode::XBor32 | Opcode::Xbor32S8 | Opcode::Xbor32S32 => {
            wide(narrow | other)
        }
        Opcode::XBor64 | Opcode::Xbor64S8 | Opcode::Xbor64S32 => left | right,
        Opcode::XBxor32 | Opcode::Xbxor32S8 | Opcode::Xbxor32S32 => {
            wide(narrow ^ other)
        }
        Opcode::XBxor64 | Opcode::Xbxor64S8 | Opcode::Xbxor64S32 => {
            left ^ right
        }
        Opcode::Xshl32 | Opcode::Xshl32U6 => wide(narrow.wrapping_shl(other)),
        Opcode::Xshl64 | Opcode::Xshl64U6 => left.wrapping_shl(low(right)),
        Opcode::Xshr32U | Opcode::Xshr32UU6 => wide(narrow.wrapping_shr(other)),
        Opcode::Xshr64U | Opcode::Xshr64UU6 => left.wrapping_shr(low(right)),
        Opcode::Xshr32S | Opcode::Xshr32SU6 => {
            wide(narrow.to_signed().wrapping_shr(other).to_unsigned())
        }
        Opcode::Xshr64S | Opcode::Xshr64SU6 => {
            signed(left).wrapping_shr(low(right)).to_unsigned()
        }
        Opcode::Xrotl32 => wide(narrow.rotate_left(other % u32::BITS)),
        Opcode::Xrotl64 => left.rotate_left(low(right) % u64::BITS),
        Opcode::Xrotr32 => wide(narrow.rotate_right(other % u32::BITS)),
        Opcode::Xrotr64 => left.rotate_right(low(right) % u64::BITS),
        Opcode::XDiv32U => wide(narrow / low(divided(opcode, right)?)),
        Opcode::XDiv64U => left / divided(opcode, right)?,
        Opcode::XRem32U => wide(narrow % low(divided(opcode, right)?)),
        Opcode::XRem64U => left % divided(opcode, right)?,
        Opcode::XDiv32S => wide(
            narrow
                .to_signed()
                .wrapping_div(low(divided(opcode, right)?).to_signed())
                .to_unsigned(),
        ),
        Opcode::XDiv64S => signed(left)
            .wrapping_div(signed(divided(opcode, right)?))
            .to_unsigned(),
        Opcode::XRem32S => wide(
            narrow
                .to_signed()
                .wrapping_rem(low(divided(opcode, right)?).to_signed())
                .to_unsigned(),
        ),
        Opcode::XRem64S => signed(left)
            .wrapping_rem(signed(divided(opcode, right)?))
            .to_unsigned(),
        Opcode::Xmin32U => {
            if narrow < other {
                wide(narrow)
            } else {
                wide(other)
            }
        }
        Opcode::Xmin64U => {
            if left < right {
                left
            } else {
                right
            }
        }
        Opcode::Xmax32U => {
            if narrow > other {
                wide(narrow)
            } else {
                wide(other)
            }
        }
        Opcode::Xmax64U => {
            if left > right {
                left
            } else {
                right
            }
        }
        Opcode::Xmin32S => {
            if narrow.to_signed() < other.to_signed() {
                wide(narrow)
            } else {
                wide(other)
            }
        }
        Opcode::Xmin64S => {
            if signed(left) < signed(right) {
                left
            } else {
                right
            }
        }
        Opcode::Xmax32S => {
            if narrow.to_signed() > other.to_signed() {
                wide(narrow)
            } else {
                wide(other)
            }
        }
        Opcode::Xmax64S => {
            if signed(left) > signed(right) {
                left
            } else {
                right
            }
        }
        Opcode::Xeq32 => held_by(narrow == other),
        Opcode::Xeq64 => held_by(left == right),
        Opcode::Xneq32 => held_by(narrow != other),
        Opcode::Xneq64 => held_by(left != right),
        Opcode::Xult32 => held_by(narrow < other),
        Opcode::Xult64 => held_by(left < right),
        Opcode::Xulteq32 => held_by(narrow <= other),
        Opcode::Xulteq64 => held_by(left <= right),
        Opcode::Xslt32 => held_by(narrow.to_signed() < other.to_signed()),
        Opcode::Xslt64 => held_by(signed(left) < signed(right)),
        Opcode::Xslteq32 => held_by(narrow.to_signed() <= other.to_signed()),
        Opcode::Xslteq64 => held_by(signed(left) <= signed(right)),
        Opcode::Xugt32 => held_by(narrow > other),
        Opcode::Xugt64 => held_by(left > right),
        Opcode::Xugteq32 => held_by(narrow >= other),
        Opcode::Xugteq64 => held_by(left >= right),
        Opcode::Xsgt32 => held_by(narrow.to_signed() > other.to_signed()),
        Opcode::Xsgt64 => held_by(signed(left) > signed(right)),
        Opcode::Xsgteq32 => held_by(narrow.to_signed() >= other.to_signed()),
        Opcode::Xsgteq64 => held_by(signed(left) >= signed(right)),
        _ => return Ok(None),
    }))
}

/// Hands one host call the registers the calling convention passes in.
///
/// How many registers those are is [`::polyasm_format::syscall::arity`]'s
/// answer and never a width chosen here. The host reads that same table on
/// the far side and stops a call whose argument count is not the one the
/// operation declares, so a fixed width would stop every operation narrower
/// than it — which is every operation the standing guest reaches, the two
/// `ePipe` ends among them, and the stop would be spelled as an invalid
/// argument and never as the marshalling that made it one.
/// The host machine asks that same function before it emits a host call, so a
/// compiled body and a stepped one hand the host the same registers.
///
/// The declared width stays a ceiling and stops being the count: it says how
/// wide a call this run will marshal at all, and an operation reading past it,
/// past the register file, or past the window here is stopped by name rather
/// than handed some of its arguments.
fn host<E>(
    environment: &mut E,
    ordinal: u32,
    options: &InterpretOptions,
) -> Result<()>
where
    E: Environment + ?Sized,
{
    let Ok(names) = u8::try_from(ordinal) else {
        bail!(InvalidInput, "no host call is spelled {ordinal}")
    };
    let Some(held) = ::polyasm_format::syscall::arity(names) else {
        bail!(InvalidInput, "no host call is spelled {ordinal}")
    };
    let registers = environment.registers().len();
    let ceiling = options.host_arguments.to_usize();
    let mut arguments = [u64::ZERO; WIDEST_HOST_CALL];
    if held > ceiling || held > registers || held > arguments.len() {
        bail!(
            InvalidInput,
            "the host call spelled {ordinal} reads {held} arguments, and this \
             run marshals {ceiling} of a file of {registers} through a window \
             of {}",
            arguments.len()
        )
    }
    for (slot, value) in arguments
        .iter_mut()
        .zip(environment.registers().iter())
        .take(held)
    {
        *slot = *value;
    }
    let mut answers = [u64::ZERO; WIDEST_HOST_CALL];
    let Some(carried) = arguments.get(..held) else {
        bail!(
            InvalidInput,
            "a host call names more arguments than it holds"
        )
    };
    let written = environment.call(Calling {
        answers: &mut answers,
        arguments: carried,
        ordinal,
    })?;
    for (slot, value) in environment
        .registers()
        .iter_mut()
        .zip(answers.iter())
        .take(written.min(registers))
    {
        *slot = *value;
    }
    Ok(())
}

/// Answers which register of the integer file the guest stack pointer is.
///
/// The number is the format's, because which register the stack lives in is
/// part of the PolyASM calling contract and no one machine's choice. It is
/// asked for rather than narrowed: a register number an operand byte cannot
/// carry names a file this interpreter cannot address, and that is a stop
/// and not a value to truncate.
///
/// Nothing here keeps a stack pointer of its own beside the file. A body that
/// takes the address of one of its locals is lowered as this register plus an
/// offset, so an interpreter holding the pointer anywhere but the slot the
/// contract names would hand such a body whatever the slot happened to carry
/// while the run it was reading looked well.
#[inline]
/// Moves the frame one frame directive names, and preserves the bank it
/// names beside it.
///
/// One arm for all six frame rows, because which way a row moves the frame is
/// [`::polyasm_format::frame::frame`]'s answer and how far and what it
/// preserves is [`::polytime_backend_jit::walk::framed`]'s, which is the same
/// reading the compiler's own direction walks. Two of the six were stopped
/// here before that reading was shared, and stopped with a message about
/// register files: a body whose frontend promised a caller anything at all
/// could not be stepped.
///
/// The frame base is the stack pointer as it stood before a reservation and
/// as it stands after a release, which is the one address a save and the
/// restore answering it both name. Where each preserved register sits below
/// that base is [`::polyasm_format::saved::slot`], so a body compiled by a
/// machine and stepped here finds its registers in the same words.
fn moved_frame<E>(step: &Step, environment: &mut E) -> Result<()>
where
    E: Environment + ?Sized,
{
    let Some(moves) = ::polytime_backend_jit::walk::framed(step)? else {
        bail!(
            InvalidData,
            "{:?} reached the frame road and moves no frame",
            step.opcode
        )
    };
    let pointer = stack_pointer()?;
    let stack = read(environment, pointer)?;
    let extent = u64::from(moves.framed.bytes);
    let preserving = moves.framed.preserved;
    match moves.direction {
        FrameMove::Reserve => {
            reserved_frame::<E>(environment, pointer, stack, extent, preserving)
        }
        FrameMove::Release => {
            released_frame::<E>(environment, pointer, stack, extent, preserving)
        }
    }
}

/// Opens one frame.
///
/// The bank the row names is written into the slots standing at the pointer
/// as it is now, and the pointer then drops by the extent. That order is the
/// whole of the role: the slots a save writes are above the frame it opens,
/// so writing them after the drop would put them inside it.
fn reserved_frame<E>(
    environment: &mut E,
    pointer: Option<Register>,
    stack: u64,
    extent: u64,
    preserving: RegisterSet,
) -> Result<()>
where
    E: Environment + ?Sized,
{
    walked_bank::<E>(environment, stack, preserving, saved_register::<E>)?;
    write(environment, pointer, stack.wrapping_sub(extent))
}

/// Closes one frame.
///
/// The mirror of [`reserved_frame`] and not a second reading of it: the
/// pointer rises by the extent first, and the bank is read back out of the
/// slots that then stand at it. Both are stated as the role each is, so
/// neither carries a flag saying which way it is going.
fn released_frame<E>(
    environment: &mut E,
    pointer: Option<Register>,
    stack: u64,
    extent: u64,
    preserving: RegisterSet,
) -> Result<()>
where
    E: Environment + ?Sized,
{
    let base = stack.wrapping_add(extent);
    walked_bank::<E>(environment, base, preserving, restored_register::<E>)?;
    write(environment, pointer, base)
}

/// Walks the callee-saved bank one frame names, moving each register through
/// `each`.
///
/// Which register each bit of the word names is
/// [`::polyasm_format::saved::named`] and where the `n`th of them sits is
/// [`::polyasm_format::saved::slot`]; neither is decided here, because the
/// save one lowering writes is answered by the restore another emits and a
/// layout of this crate's own would lose every register the first slot holds.
///
/// A bit the bank does not reach is stopped rather than skipped. Skipping it
/// would leave the ordinals of every register after it one slot off, so a
/// restore would read each of them out of its neighbour's word.
///
/// **`each` is a body and not a flag.** A `storing: bool` rode this walk and
/// the walk branched on it at the one line where the two roles differ, which
/// is one function performing two roles and choosing between them from an
/// argument. The layout is still stated once, because that is the thing two
/// readings of it would drift on; what arrives per role is the role's own
/// body, so neither of them can reach the other's.
fn walked_bank<E>(
    environment: &mut E,
    base: u64,
    preserving: RegisterSet,
    each: fn(&mut E, Option<Register>, u64, Span) -> Result<()>,
) -> Result<()>
where
    E: Environment + ?Sized,
{
    let span = Span::Eight;
    let Ok(slot) = u8::try_from(STACK_SLOT_BYTES) else {
        bail!(
            InvalidInput,
            "a stack slot is wider than any span this format names"
        )
    };
    if span.bytes() != slot {
        bail!(
            InvalidData,
            "a preserved register is moved at a span of {} bytes and a stack \
             slot holds {slot}",
            span.bytes()
        )
    }
    let mut ordinal = 0_u32;
    for bit in 0..u32::BITS {
        if preserving.word() & (1_u32 << bit) == 0 {
            continue;
        }
        let Some(register) = saved::named(bit) else {
            bail!(
                InvalidData,
                "a frame promises bit {bit}, which names no register a body \
                 may keep a value in across a call"
            )
        };
        let Some(displacement) = saved::slot(ordinal) else {
            bail!(
                InvalidData,
                "a frame preserves more registers than its slots reach"
            )
        };
        each(
            environment,
            Some(register),
            base.wrapping_add(unsigned(displacement)),
            span,
        )?;
        ordinal = ordinal.wrapping_add(1);
    }
    Ok(())
}

/// Writes one callee-saved register into the frame slot that holds it.
fn saved_register<E>(
    environment: &mut E,
    register: Option<Register>,
    at: u64,
    span: Span,
) -> Result<()>
where
    E: Environment + ?Sized,
{
    let value = read(environment, register)?;
    store::<E>(environment, at, span, value)
}

/// Reads one callee-saved register back out of the frame slot that held it.
fn restored_register<E>(
    environment: &mut E,
    register: Option<Register>,
    at: u64,
    span: Span,
) -> Result<()>
where
    E: Environment + ?Sized,
{
    let value = load::<E>(environment, at, span)?;
    write(environment, register, value)
}

fn stack_pointer() -> Result<Option<Register>> {
    Ok(Some(STACK_POINTER))
}

/// Reads one guest register.
///
/// Answers a `Result` because the file is a slice: [`held`] stops a step
/// naming a register past its end before anything reads one, and this is what
/// says so at the point of the read rather than trusting that it ran.
fn read<E>(environment: &mut E, register: Option<Register>) -> Result<u64>
where
    E: Environment + ?Sized,
{
    let Some(named) = register else {
        bail!(
            InvalidInput,
            "a step reads a register slot its own row leaves unnamed, and an \
             unnamed slot is not register zero"
        )
    };
    let Some(value) = environment.registers().get(usize::from(named.number()))
    else {
        bail!(
            InvalidInput,
            "a step reads register {}, which is past the end of the file this \
             environment carries",
            named.number()
        )
    };
    Ok(*value)
}

/// Reads one operand out of the file the opcode declares for its slot.
///
/// PolyASM names two register files, and which one a slot belongs to is
/// [`::polyasm_format::executable::Opcode::banks`]'s answer and never
/// something read off the opcode's spelling: `Feq32` writes an integer and
/// `FSelect32` takes an integer condition between three floats. So the bank
/// is asked per slot, here, and a step that names a floating slot in an
/// environment carrying no floating file is stopped by name rather than
/// served the integer register at the same number.
pub(crate) fn read_slot<E>(
    environment: &mut E,
    step: &Step,
    slot: usize,
) -> Result<u64>
where
    E: Environment + ?Sized,
{
    let register = *step.regs.get(slot).ok_or_else(|| {
        error!(InvalidInput, "a step names no operand {slot}")
    })?;
    match named(step.opcode, slot) {
        Some(Bank::Vector) => bail!(
            Unsupported,
            "{:?} reads its operand {slot} from the vector file, whose \
             registers are wider than the word this answers",
            step.opcode
        ),
        Some(Bank::Float) => {
            let Some(file) = environment.floats() else {
                bail!(
                    Unsupported,
                    "{:?} reads its operand {slot} from the floating file, \
                     which this environment does not carry",
                    step.opcode
                )
            };
            let Some(named) = register else {
                bail!(
                    InvalidInput,
                    "a step reads a floating slot its own row leaves \
                     unnamed, and an unnamed slot is not register zero"
                )
            };
            let Some(value) = file.get(usize::from(named.number())) else {
                bail!(
                    InvalidInput,
                    "a step reads floating register {}, which is past the \
                     end of the file this environment carries",
                    named.number()
                )
            };
            Ok(*value)
        }
        Some(Bank::Integer) | None => read(environment, register),
    }
}

/// Writes one answer into the file the opcode declares for its slot.
///
/// The companion of [`read_slot`], and separate from [`write`] for the same
/// reason: slot zero is a floating register at `Fadd64` and an integer one at
/// `Feq64`, and only the registry says which.
pub(crate) fn write_slot<E>(
    environment: &mut E,
    step: &Step,
    slot: usize,
    value: u64,
) -> Result<()>
where
    E: Environment + ?Sized,
{
    let register = *step.regs.get(slot).ok_or_else(|| {
        error!(InvalidInput, "a step names no operand {slot}")
    })?;
    match named(step.opcode, slot) {
        Some(Bank::Vector) => bail!(
            Unsupported,
            "{:?} writes its operand {slot} into the vector file, whose \
             registers are wider than the word this carries",
            step.opcode
        ),
        Some(Bank::Float) => {
            let Some(file) = environment.floats() else {
                bail!(
                    Unsupported,
                    "{:?} writes its operand {slot} into the floating file, \
                     which this environment does not carry",
                    step.opcode
                )
            };
            let Some(named) = register else {
                bail!(
                    InvalidInput,
                    "a step writes a floating slot its own row leaves \
                     unnamed, and an unnamed slot is not register zero"
                )
            };
            let Some(cell) = file.get_mut(usize::from(named.number())) else {
                bail!(
                    InvalidInput,
                    "a step writes floating register {}, which is past the \
                     end of the file this environment carries",
                    named.number()
                )
            };
            *cell = value;
            Ok(())
        }
        Some(Bank::Integer) | None => write(environment, register, value),
    }
}

/// Answers which register file one slot of one opcode names.
///
/// A delegation to [`::polyasm_format::executable::Opcode::banks`], narrowed
/// to the one slot the caller holds. A slot past the width a step carries and
/// a slot the registry leaves unnamed both answer nothing, and a caller reads
/// that as the integer file: an unnamed slot carries a plain number, and
/// every number a step carries is a whole one.
fn named(opcode: Opcode, slot: usize) -> Option<Bank> {
    opcode.banks().slots().get(slot).copied().flatten()
}

/// Writes one guest register.
///
/// Answers a `Result` for the same reason [`read`] does: a slice has no
/// compile-time width, so the one register that is out of range is stopped
/// rather than trapping the process.
fn write<E>(
    environment: &mut E,
    register: Option<Register>,
    value: u64,
) -> Result<()>
where
    E: Environment + ?Sized,
{
    let Some(named) = register else {
        bail!(
            InvalidInput,
            "a step writes a register slot its own row leaves unnamed, and an \
             unnamed slot is not register zero"
        )
    };
    let Some(slot) =
        environment.registers().get_mut(usize::from(named.number()))
    else {
        bail!(
            InvalidInput,
            "a step writes register {}, which is past the end of the file \
             this environment carries",
            named.number()
        )
    };
    *slot = value;
    Ok(())
}

/// Reads `width` bytes of linear memory, little end first.
fn load<E>(environment: &mut E, at: u64, span: Span) -> Result<u64>
where
    E: Environment + ?Sized,
{
    let Some(cells) = environment.read_at(Ranged {
        at,
        len: usize::from(span.bytes()),
    }) else {
        bail!(
            InvalidInput,
            "a load reaches {at}, which is outside the memory this \
             environment lent"
        )
    };
    let mut bytes = [u8::ZERO; size_of::<u64>()];
    for (slot, cell) in bytes.iter_mut().zip(cells.iter()) {
        *slot = *cell;
    }
    Ok(u64::from_le_bytes(bytes))
}

/// Writes `width` bytes of linear memory, little end first.
///
/// The stop is one of three, and which one is asked rather than guessed.
/// [`Environment::write_at`] answers an absence, and an environment stops a
/// write for either of two reasons: the span is past the memory it lent, or it
/// is inside a span the image marked non-writable. A message that named both
/// stated as fact the half that may be false, and a caller reading it looked
/// for a lost base where the base was right and the span was read-only.
///
/// So the reading half is asked, and only where the write was already
/// stopped: a span an environment lends for reading and not for writing is
/// the one the image forbids, and a span it lends for neither is outside what
/// it lent. The question costs nothing on the path that succeeds, which is
/// every store a running guest takes, and it is the environment's own answer
/// both times rather than a second opinion formed here. It is answered as
/// `PermissionDenied`, which is what
/// [`::polytime_core::portable::error::ErrorKind::MemoryReadOnly`] already
/// answers as, so one stop does not have two names.
///
/// [`load`] names one fact because a read is stopped for one reason.
fn store<E>(environment: &mut E, at: u64, span: Span, value: u64) -> Result<()>
where
    E: Environment + ?Sized,
{
    let len = usize::from(span.bytes());
    if let Some(cells) = environment.write_at(Ranged { at, len }) {
        for (cell, byte) in cells.iter_mut().zip(value.to_le_bytes()) {
            *cell = byte;
        }
        return Ok(());
    }
    if environment.read_at(Ranged { at, len }).is_some() {
        bail!(
            PermissionDenied,
            "a store of {len} bytes reaches {at}, which this environment \
             lends for reading and not for writing: the image marked that \
             span non-writable"
        )
    }
    bail!(
        InvalidInput,
        "a store of {len} bytes reaches {at}, which is outside the memory \
         this environment lent"
    )
}

/// Copies a counted run of guest memory the row promises does not overlap.
///
/// One of the four rows whose length arrives in a register, and each of them
/// is walked by a body of its own here for the reason every machine answers
/// one method per row: what a register of the row *is* is the row's own
/// operand schema and nothing a shared walk can read back off a tag. The
/// schema is named by destructuring it, so the destination, the source and
/// the count are named where they are read and no slot number stands
/// anywhere.
///
/// Every byte crosses through [`load`] and [`store`], the two calls every
/// other access in this lane goes through, so a span an environment lends for
/// reading and not for writing stops exactly as it stops a store, and a
/// run reaching past the memory lent stops at the byte that reaches past it
/// rather than after the run is half done. A machine spells the same row in
/// one instruction and this walks it a byte at a time; what the two share is
/// the row, and how far each step of the run reaches is each reader's own
/// answer and no part of the instruction set.
///
/// **This row asks no direction, and that is the promise spelled.** It shared
/// a walk with [`performed_memory_move`] and handed it `false`, which made
/// the promise an argument to somebody else's body: two rows in one loop, and
/// which one it was serving decided by a flag it carried in. The run the
/// guest promised does not overlap has no direction to get wrong, so this
/// walks forwards and holds no direction at all.
fn performed_memory_copy<E>(step: &Step, environment: &mut E) -> Result<()>
where
    E: Environment + ?Sized,
{
    let [destination, source, count, ..] = step.regs;
    let to = read(environment, destination)?;
    let from = read(environment, source)?;
    let bytes = read(environment, count)?;
    for offset in 0..bytes {
        let value =
            load::<E>(environment, from.wrapping_add(offset), Span::One)?;
        store::<E>(environment, to.wrapping_add(offset), Span::One, value)?;
    }
    Ok(())
}

/// Copies a counted run of guest memory that may overlap the run it reads.
///
/// The one row whose answer depends on the direction the walk takes, and the
/// whole of what separates it from [`performed_memory_copy`]: the two spell
/// the same operands at the same schema. It is walked away from its own
/// overlap, which is backwards exactly where the destination stands above the
/// source, so no byte is read after it has been written over.
///
/// The direction is asked here because this is the row that has to ask it.
/// The row beside it does not ask, and the two therefore share no walk: a
/// loop serving both would be a body one of them borrows, and the borrower
/// would be the one carrying the promise as a flag.
fn performed_memory_move<E>(step: &Step, environment: &mut E) -> Result<()>
where
    E: Environment + ?Sized,
{
    let [destination, source, count, ..] = step.regs;
    let to = read(environment, destination)?;
    let from = read(environment, source)?;
    let bytes = read(environment, count)?;
    let descending = to > from;
    for walked in 0..bytes {
        let offset = if descending {
            bytes.wrapping_sub(walked).wrapping_sub(1)
        } else {
            walked
        };
        let value =
            load::<E>(environment, from.wrapping_add(offset), Span::One)?;
        store::<E>(environment, to.wrapping_add(offset), Span::One, value)?;
    }
    Ok(())
}

/// Fills a counted run of guest memory with one byte.
///
/// The second register is the byte and not an address, which is the whole
/// difference between this row and the two copies above it at the same
/// schema. Only the row says so, which is why it says so here.
fn performed_memory_set<E>(step: &Step, environment: &mut E) -> Result<()>
where
    E: Environment + ?Sized,
{
    let [destination, fill, count, ..] = step.regs;
    let at = read(environment, destination)?;
    let value = read(environment, fill)?;
    let bytes = read(environment, count)?;
    for offset in 0..bytes {
        store::<E>(environment, at.wrapping_add(offset), Span::One, value)?;
    }
    Ok(())
}

/// Compares two counted runs of guest memory and answers which is the greater.
///
/// The only one of the four that answers a register, and the only one that
/// reads where the others write, so its schema carries a fourth operand and
/// the answer is its first. It stops at the first pair of bytes that differ,
/// which is what makes the run it walks the shorter of "the count" and "up to
/// the difference".
fn performed_memory_compare<E>(step: &Step, environment: &mut E) -> Result<()>
where
    E: Environment + ?Sized,
{
    let [answer, left, right, count, ..] = step.regs;
    let first = read(environment, left)?;
    let second = read(environment, right)?;
    let bytes = read(environment, count)?;
    let mut ordering = Ordering::Equal;
    for offset in 0..bytes {
        let one =
            load::<E>(environment, first.wrapping_add(offset), Span::One)?;
        let other =
            load::<E>(environment, second.wrapping_add(offset), Span::One)?;
        ordering = one.cmp(&other);
        if !matches!(ordering, Ordering::Equal) {
            break;
        }
    }
    write(environment, answer, ordered(ordering))
}

/// Orders the accesses around it, which one stepping thread has already done.
///
/// The one row of the atomic family that carries no address, and — since the
/// registry stopped spelling it `Atomic` and gave it the schema of a row with
/// no operands at all — **the one that no longer reaches
/// [`performed_atomic`] through the family gate.** It was reached through it,
/// and answered by a tag re-read at the top of that function; the gate is now
/// the schema and the schema says this row carries nothing, so the fence
/// arrived at the arithmetic path and was stopped. A fixture caught it.
///
/// What it does here is nothing, and that is the whole answer rather than an
/// omission: this backend steps one program and shares no memory with another
/// stepping thread, so every access this run makes is already ordered against
/// every other one it makes. A machine emits a real barrier because its
/// silicon may reorder; a walk that takes one step after another cannot.
#[inline]
const fn performed_fence() {}

/// Answers what a comparison of two runs writes into the register its row
/// names.
///
/// One of three values and never the difference of the two bytes that
/// separated the runs. The format states the sign and states nothing about
/// the magnitude, so a lane answering a difference would answer a number the
/// machine lane never produces, and a guest that carried the value rather
/// than its sign would then run differently on the two.
#[inline]
const fn ordered(ordering: Ordering) -> u64 {
    match ordering {
        Ordering::Less => (-1_i64).cast_unsigned(),
        Ordering::Equal => 0_i64.cast_unsigned(),
        Ordering::Greater => 1_i64.cast_unsigned(),
    }
}

/// Performs one step of the atomic family.
///
/// [`::polytime_backend_jit::analysis::passes::access`] answers nothing for any
/// of them, and on purpose: the pass reading it forwards a value from one
/// access to the next, and an access another thread may be racing is exactly
/// the one it must not fold. So the shape is asked of the registry here
/// instead, which is the same reading [`::polytime_backend_jit::walk`] makes
/// before it hands one of these to a machine.
///
/// The slots are the registry's and not this walk's: slot zero is the
/// destination where the operation names one, [`ADDRESS_SLOT`] the base of
/// the address, and [`ATOMIC_SOURCE_SLOT`] the source where the operation
/// names one. A compare-and-swap reads its expected value out of the
/// destination and answers the value it observed into that same register,
/// which is the only meaning three slots leave for an operation naming four
/// things, and is what `polytime-machine-host` spells with `cmpxchg`.
///
/// The byte order is the opcode's, so a big-endian spelling is performed as
/// the big-endian one it is rather than answered as its little-endian twin,
/// which is a value nothing at run time would tell apart.
///
/// What indivisibility means here is what one stepping thread can state: no
/// other step of this run falls between the read and the write. This backend
/// steps one program and does not share the registers it holds, so an atomic
/// it walks is as indivisible as every other step it takes; a run whose
/// memory another thread is writing needs a machine, and the machine lane is
/// where that guarantee is spelled in the instruction itself.
struct AtomicPerforming<'a, E: ?Sized> {
    step: &'a Step,
    environment: &'a mut E,
    packets: &'a packet::provenance::State,
    pointer: Option<packet::provenance::Pointer>,
}

fn performed_atomic<E>(performing: AtomicPerforming<'_, E>) -> Result<()>
where
    E: Environment + ?Sized,
{
    let AtomicPerforming {
        step,
        environment,
        packets,
        pointer,
    } = performing;
    let Some(operation) = ::polyasm_format::access::access(step.opcode)
        .and_then(|shape| shape.atomic.map(|atomic| (shape, atomic)))
    else {
        bail!(
            Unsupported,
            "{:?} is spelled as an atomic and the registry declares no atomic \
             operation for it",
            step.opcode
        )
    };
    let (shape, operation) = operation;
    let span = shape.width;
    let base = read_slot::<E>(environment, step, ADDRESS_SLOT)?;
    let resolved = Offset {
        access: shape,
        base,
        displacement: step.immediate,
    }
    .resolve()?;
    let at = resolved.address;
    if pointer.is_some() && operation != AtomicOperation::Load {
        bail!(
            PermissionDenied,
            "a packet context lends no writable storage"
        )
    }
    match operation {
        AtomicOperation::Load => {
            let held = match packets.read(packet::provenance::Reading {
                pointer,
                base: resolved.base,
                address: at,
                span,
                environment,
            })? {
                Some(cells) => {
                    let mut bytes = [0; 8];
                    bytes[..cells.len()].copy_from_slice(cells);
                    u64::from_le_bytes(bytes)
                }
                None => load::<E>(environment, at, span)?,
            };
            let observed = narrowed(reordered(held, span, shape.order)?, span);
            write_slot::<E>(environment, step, VALUE_SLOT, observed)?;
        }
        AtomicOperation::Store => {
            let source = read_slot::<E>(environment, step, ATOMIC_SOURCE_SLOT)?;
            let placed = reordered(narrowed(source, span), span, shape.order)?;
            store::<E>(environment, at, span, placed)?;
        }
        folded => {
            let expected = read_slot::<E>(environment, step, VALUE_SLOT)?;
            let source = read_slot::<E>(environment, step, ATOMIC_SOURCE_SLOT)?;
            let held = load::<E>(environment, at, span)?;
            let observed = narrowed(reordered(held, span, shape.order)?, span);
            let next = folded_atomic(folded, span, observed, expected, source)?;
            let placed = reordered(next, span, shape.order)?;
            store::<E>(environment, at, span, placed)?;
            write_slot::<E>(environment, step, VALUE_SLOT, observed)?;
        }
    }
    Ok(())
}

/// Answers the value one read-modify-write leaves in memory.
///
/// Every arm is the one `polytime-machine-host`'s portable engine folds for
/// the same operation, at the width the opcode names and never at the width a
/// register holds: an `AtomicUnsignedMaxI32Little` handed a register carrying
/// something in its high half must not order that half against four bytes of
/// memory. So the two operands are narrowed on the way in, here, and the
/// answer is not narrowed on the way out: [`store`] writes the bytes the
/// access names and no more, so an `AtomicAddI32Little` whose sum carries out
/// of thirty-two bits leaves the carry behind without this restating it. A
/// narrowing spelled in both places is one nothing can tell from a narrowing
/// spelled in neither.
///
/// A compare-and-swap that observes something other than what it expected
/// leaves the value it observed, so the two outcomes differ in memory only
/// where the exchange took. The observed value is what the destination is
/// answered either way, and that is the caller's to write.
///
/// A plain load and a plain store are not folds and are answered before
/// reaching here. The arms for them stop rather than invent a third
/// meaning, because a value would say this walk read a plain access as a
/// read-modify-write and nothing downstream could tell.
fn folded_atomic(
    operation: AtomicOperation,
    span: Span,
    observed: u64,
    expected: u64,
    source: u64,
) -> Result<u64> {
    let expected = narrowed(expected, span);
    let source = narrowed(source, span);
    Ok(match operation {
        AtomicOperation::Add => observed.wrapping_add(source),
        AtomicOperation::Sub => observed.wrapping_sub(source),
        AtomicOperation::And => observed & source,
        AtomicOperation::Nand => !(observed & source),
        AtomicOperation::Or => observed | source,
        AtomicOperation::Xor => observed ^ source,
        AtomicOperation::Exchange => source,
        AtomicOperation::CompareAndSwap => {
            if observed == expected {
                source
            } else {
                observed
            }
        }
        AtomicOperation::UnsignedMax => observed.max(source),
        AtomicOperation::UnsignedMin => observed.min(source),
        AtomicOperation::SignedMax | AtomicOperation::SignedMin => {
            let left = signed(sign_extended(observed, span));
            let right = signed(sign_extended(source, span));
            let keeps = if matches!(operation, AtomicOperation::SignedMax) {
                left >= right
            } else {
                left <= right
            };
            if keeps { observed } else { source }
        }
        AtomicOperation::Load | AtomicOperation::Store => bail!(
            Unsupported,
            "{operation:?} moves bytes without folding them, so reaching this \
             is a plain access read as a read-modify-write"
        ),
    })
}

/// Keeps the low bytes of one span and clears the rest.
///
/// The companion of [`sign_extended`], for every access whose value is not
/// widened by its sign. It is spelled through the same narrowings that
/// walk names, so which bytes are kept is written down rather than
/// implied by a mask.
///
/// **Total, because the span is a closed name.** It took a `u32` and stopped
/// every number outside one, two, four and eight — a stop no judge could
/// reach, because no addressing this format carries forms a three-byte
/// access. [`Span`] deleted the question. The three spans above the register
/// keep every bit of it, which is the same answer eight gives: there is
/// nothing above a register to cut, and a value of one of those spans is a
/// vector's, which reaches [`crate::vector`] and not this.
fn narrowed(value: u64, span: Span) -> u64 {
    match span {
        Span::One => u64::from(lowest_byte(value)),
        Span::Two => u64::from(lowest_half_word(value)),
        Span::Four => wide(low(value)),
        Span::Eight | Span::Sixteen | Span::ThirtyTwo | Span::SixtyFour => {
            value
        }
    }
}

/// Turns the bytes of one big-endian access between memory and a register.
///
/// [`load`] and [`store`] move the little end first, which is what every
/// little-endian spelling means and what a big-endian one does not. The
/// reversal is within the access's own width and never the register's: a
/// two-byte big-endian access swaps two bytes, and swapping eight would put
/// the value it names in the high half of the register the guest reads.
///
/// A one-byte access names no order at all, which is why
/// [`::polyasm_format::access::Access::order`] answers an `Option` and why
/// the little-endian arm here carries it.
///
/// **The one of the three that a closed span could not make total.** Its
/// siblings answer for a span above the register because there is nothing
/// above a register to cut or to widen; a reversal has no such answer, since
/// the bytes a sixteen-byte reversal moves are not all in the value handed
/// over. Those spans are the vector's and reach [`crate::vector`], so this
/// stop is the one place in the three where the absence is real rather
/// than arithmetic.
fn reordered(value: u64, span: Span, order: Option<ByteOrder>) -> Result<u64> {
    if !matches!(order, Some(ByteOrder::Big)) {
        return Ok(value);
    }
    Ok(match span {
        Span::One => value,
        Span::Two => u64::from(lowest_half_word(value).swap_bytes()),
        Span::Four => wide(low(value).swap_bytes()),
        Span::Eight => value.swap_bytes(),
        Span::Sixteen | Span::ThirtyTwo | Span::SixtyFour => bail!(
            Unsupported,
            "a big-endian access wider than a register has no reversal a \
             register-wide value can carry: the bytes to reverse are not all \
             here"
        ),
    })
}

/// Widens a value that is read narrow and signed.
///
/// Total for the reason [`narrowed`] is: a span at or above the register has
/// no sign left to widen from, because the value already fills what it would
/// widen into.
fn sign_extended(value: u64, span: Span) -> u64 {
    match span {
        Span::One => lowest_byte(value).to_signed().to_i64().to_unsigned(),
        Span::Two => lowest_half_word(value).to_signed().to_i64().to_unsigned(),
        Span::Four => signed_low(value).to_i64().to_unsigned(),
        Span::Eight | Span::Sixteen | Span::ThirtyTwo | Span::SixtyFour => {
            value
        }
    }
}

/// Answers one comparison's result in the width a register holds.
///
/// PolyASM's comparison steps write one or zero into a 64-bit register, so
/// the two values are the whole of the answer and naming them here keeps the
/// twelve comparisons that share this shape from spelling the widening
/// twelve times.
#[inline]
fn held_by(holds: bool) -> u64 {
    if holds { u64::ONE } else { u64::ZERO }
}

/// The lowest byte of a register.
///
/// The narrowing is spelled through the bytes the value holds, and never
/// through a truncating conversion, so what is kept and what is dropped is
/// written down instead of implied.
#[inline]
const fn lowest_byte(value: u64) -> u8 {
    let [first, ..] = value.to_le_bytes();
    first
}

/// The lowest byte of a 32-bit operand field.
///
/// The value a branch of the `RegisterImmediate8Target` shape compares
/// against is stored in a 32-bit auxiliary field and means only its lowest
/// byte, so the other three are dropped here where that is visible.
#[inline]
const fn lowest_byte_of_word(value: u32) -> u8 {
    let [first, ..] = value.to_le_bytes();
    first
}

/// The lowest two bytes of a register.
#[inline]
const fn lowest_half_word(value: u64) -> u16 {
    let [first, second, ..] = value.to_le_bytes();
    u16::from_le_bytes([first, second])
}

/// The low half of a register, which is the operand a 32-bit step reads.
///
/// A 32-bit step leaves the high half of its operand out of the operation
/// entirely, so dropping it is the operation itself, and this is where that
/// is said once for every step that does it.
#[inline]
const fn low(value: u64) -> u32 {
    let [first, second, third, fourth, ..] = value.to_le_bytes();
    u32::from_le_bytes([first, second, third, fourth])
}

/// The low half of a register read as signed.
#[inline]
fn signed_low(value: u64) -> i32 {
    low(value).to_signed()
}

/// A register read as signed.
#[inline]
fn signed(value: u64) -> i64 {
    value.to_signed()
}

/// A signed answer placed back into a register.
#[inline]
fn unsigned(value: i64) -> u64 {
    value.to_unsigned()
}

/// A 32-bit answer placed back into a register, its high half cleared.
///
/// PolyASM's 32-bit steps define the high half of their result as zero, so
/// the widening is part of the step's meaning and not a convenience.
#[inline]
fn wide(value: u32) -> u64 {
    value.to_u64()
}

/// Stops a step naming an integer register the file does not carry.
///
/// Only the slots [`::polyasm_format::bank::Banks`] declares to name the
/// integer file are checked, and for two separate reasons. The slots it
/// declares to be no register at all are not register numbers: a `PackedU6`
/// shift carries its amount in the third slot as a number, and reading it as
/// a register stopped every sixty-four-bit shift by thirty-two or more, which
/// is a legal amount. The slots it declares to name the floating or vector
/// file are register numbers, but numbers in *those* files, and the width of
/// each is that file's own; holding a vector register number against the
/// integer file's length stops a legal register whenever the two files
/// differ in width, and admits one whenever the integer file is the wider.
/// Each file stops its own out-of-range register against its own length.
fn held(step: &Step, registers: usize) -> Result<()> {
    if step.regs.iter().zip(step.opcode.banks().slots()).any(
        |(register, bank)| {
            matches!(bank, Some(Bank::Integer))
                && register.is_some_and(|named| {
                    usize::from(named.number()) >= registers
                })
        },
    ) {
        bail!(
            InvalidInput,
            "a step names a register past the end of the file this \
             environment carries"
        )
    }
    Ok(())
}
