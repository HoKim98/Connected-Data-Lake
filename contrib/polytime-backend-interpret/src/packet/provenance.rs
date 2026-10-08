//! Packet pointer identities carried by one interpreter invocation.

use alloc::boxed::Box;
use alloc::{collections::BTreeMap, vec::Vec};

use ::polyasm_format::{
    access::{AddressFamily, Direction, RunExtent, Span, Value},
    bank::{Bank, SCHEMA_SLOTS},
    executable::{AtomicOperation, ByteOrder, Opcode, STACK_POINTER},
    frame::Frame,
    register::Register,
    saved,
    written::{Written, written},
};
use ::polytime_backend_jit::analysis::steps::Step;
use ::polytime_core::{
    Result,
    environment::Environment,
    packet::{Context, ContextAddress, Identity, Lookup},
};
use ::wasm_direct_core::error::{bail, error};

use crate::address::{Indexed, Offset};

/// One live contiguous allocation; fragments do not participate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Window {
    context: ContextAddress,
    identity: Identity,
    storage: u64,
    start: u64,
    end: u64,
}

impl Window {
    pub(crate) fn from_context(context: Context<'_>) -> Result<Self> {
        super::validate(context)?;
        Ok(Self {
            context: context.address,
            identity: context.identity,
            storage: context.storage.address.value,
            start: context.storage.address.value + context.data_start.bytes,
            end: context.storage.address.value
                + u64::try_from(context.storage.bytes.len()).map_err(|_| {
                    error!(InvalidInput, "packet storage length exceeds u64")
                })?,
        })
    }
}

/// An original boundary, or a bounded derivative of that same pointer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Pointer {
    window: Window,
    address: u64,
    origin: usize,
}

/// A complete provenance snapshot, independent of its register location.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Snapshot {
    pub(crate) pointer: Option<Pointer>,
    predicate: Option<Predicate>,
}

/// Operand provenance captured before an instruction changes registers.
///
/// A run before its first packet boundary carries no provenance, which is
/// every step of an ordinary record. That case holds no payload, so the
/// value each step passes along stays two words wide.
pub(crate) enum Captured {
    Empty,
    Operands(Box<Operands>),
}

pub(crate) struct Operands {
    registers: [Option<Register>; SCHEMA_SLOTS],
    values: [Snapshot; SCHEMA_SLOTS],
}

static NO_PROVENANCE: Snapshot = Snapshot { pointer: None, predicate: None };

impl core::ops::Index<usize> for Captured {
    type Output = Snapshot;

    #[inline]
    fn index(&self, register: usize) -> &Self::Output {
        let (registers, values) = match self {
            Self::Empty => return &NO_PROVENANCE,
            Self::Operands(operands) => (&operands.registers, &operands.values),
        };
        let slot = registers
            .iter()
            .position(|candidate| {
                candidate.is_some_and(|value| {
                    usize::from(value.number()) == register
                })
            })
            .expect("a captured instruction operand");
        &values[slot]
    }
}

/// The exact boundary check that produced one canonical boolean.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Predicate {
    start: Pointer,
    end: Pointer,
    length: u32,
    valid: bool,
}

#[derive(Default)]
pub(crate) struct State {
    pub(crate) registers: [Snapshot; Register::WIDTH],
    /// Provenance of addressable guest values, separate from private slots.
    memory_values: BTreeMap<u64, Snapshot>,
    /// Each boundary production owns its proof, including equal addresses.
    proofs: Vec<Option<u64>>,
}

pub(crate) struct Preparing<'a, E: ?Sized> {
    pub(crate) step: &'a Step,
    pub(crate) environment: &'a mut E,
}

pub(crate) struct Boundary {
    pub(crate) register: Register,
    pub(crate) window: Window,
    pub(crate) address: u64,
}

pub(crate) struct Checking<'a, E: ?Sized> {
    pub(crate) answer: Register,
    pub(crate) start: Option<Pointer>,
    pub(crate) end: Option<Pointer>,
    pub(crate) start_address: u64,
    pub(crate) end_address: u64,
    pub(crate) length: u32,
    pub(crate) environment: &'a mut E,
}

pub(crate) struct Reading<'a, E: ?Sized> {
    pub(crate) pointer: Option<Pointer>,
    pub(crate) base: u64,
    pub(crate) address: u64,
    pub(crate) span: Span,
    pub(crate) environment: &'a mut E,
}

impl State {
    pub(crate) fn boundary(&mut self, boundary: Boundary) {
        let origin = self.proofs.len();
        self.proofs.push(None);
        self.registers[usize::from(boundary.register.number())] = Snapshot {
            pointer: Some(Pointer {
                window: boundary.window,
                address: boundary.address,
                origin,
            }),
            predicate: None,
        };
    }

    /// Captures aliased operands before clearing or moving any destination.
    pub(crate) fn prepare<E: Environment + ?Sized>(
        &mut self,
        preparing: Preparing<'_, E>,
    ) -> Result<Captured> {
        // Every pointer and predicate descends from a boundary. Before the
        // first boundary, registers, memory and private slots carry no proof.
        if self.proofs.is_empty() {
            return Ok(Captured::Empty);
        }
        let Preparing { step, environment } = preparing;
        let before = Captured::Operands(Box::new(Operands {
            registers: step.regs,
            values: step.regs.map(|register| {
                register
                    .map(|register| {
                        self.registers[usize::from(register.number())]
                    })
                    .unwrap_or_default()
            }),
        }));
        let values = environment.registers();
        let value = |register: Option<Register>| -> Result<u64> {
            register
                .and_then(|register| values.get(usize::from(register.number())))
                .copied()
                .ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "packet tracking names an unavailable register"
                    )
                })
        };
        let held = |register: Option<Register>| -> Snapshot {
            register
                .map(|register| before[usize::from(register.number())])
                .unwrap_or_default()
        };
        match written(step.opcode) {
            Written::One(_) => {
                if step.opcode.banks().slots()[0] == Some(Bank::Integer) {
                    if let Some(register) = step.regs[0] {
                        self.registers[usize::from(register.number())] =
                            Snapshot::default();
                    }
                }
            }
            Written::Halves { .. } => {
                for register in step.regs[..2].iter().flatten() {
                    self.registers[usize::from(register.number())] =
                        Snapshot::default();
                }
            }
            Written::Nothing
            | Written::Memory
            | Written::Unnamed
            | Written::Called
            | Written::Spill => {}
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
            let base = value(step.regs[1])?;
            let resolved = if matches!(access.family, AddressFamily::Indexed) {
                Indexed {
                    access,
                    base,
                    index: value(step.regs[2])?,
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
            let address = resolved.address;
            match access.direction {
                Direction::Read => {
                    if access.width == Span::Eight
                        && step.opcode.banks().slots()[0] == Some(Bank::Integer)
                    {
                        if let Some(register) = step.regs[0] {
                            self.registers[usize::from(register.number())] =
                                self.memory_values
                                    .get(&address)
                                    .copied()
                                    .unwrap_or_default();
                        }
                    }
                }
                Direction::Write => {
                    self.invalidate(Range {
                        address,
                        length: u64::from(access.width.bytes()),
                    });
                    if access.width == Span::Eight
                        && step.opcode.banks().slots()[0] == Some(Bank::Integer)
                    {
                        let snapshot = held(step.regs[0]);
                        if snapshot != Snapshot::default() {
                            self.memory_values.insert(address, snapshot);
                        }
                    }
                }
                Direction::ReadModifyWrite => {
                    self.invalidate(Range {
                        address,
                        length: u64::from(access.width.bytes()),
                    });
                }
            }
            return Ok(before);
        }
        if let Some(run) = step.opcode.run() {
            if run.destination == Some(Direction::Write) {
                let address = value(step.regs[0])?;
                let length = match run.extent {
                    RunExtent::Counted => value(step.regs[2])?,
                    RunExtent::Fixed(span) => u64::from(span.bytes()),
                };
                let mut moved = Vec::new();
                if run.source == Some(Direction::Read) {
                    let source = value(step.regs[1])?;
                    for (&spill, &pointer) in &self.memory_values {
                        if let Some(offset) = spill.checked_sub(source) {
                            if offset
                                .checked_add(8)
                                .is_some_and(|end| end <= length)
                            {
                                if let Some(destination) =
                                    address.checked_add(offset)
                                {
                                    moved.push((destination, pointer));
                                }
                            }
                        }
                    }
                }
                self.invalidate(Range { address, length });
                self.memory_values.extend(moved);
            }
        }
        if let Some(access) = step.opcode.access() {
            if access
                .atomic
                .is_some_and(|operation| operation != AtomicOperation::Load)
            {
                self.invalidate(Range {
                    address: Offset {
                        access,
                        base: value(step.regs[1])?,
                        displacement: step.immediate,
                    }
                    .resolve()?
                    .address,
                    length: u64::from(access.width.bytes()),
                });
            } else if access.direction == Direction::Write {
                // These accesses form guarded, vector or
                // endian-specific addresses outside this
                // interpreter's plain scalar path.
                self.memory_values.clear();
            }
        }
        if let Some(movement) = ::polytime_backend_jit::walk::framed(step)? {
            let stack = value(Some(STACK_POINTER))?;
            let preserved = saved::banked(movement.framed.preserved.word())
                .ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "packet spill frame names an invalid saved bank"
                    )
                })?;
            let mut ordinal = 0;
            for register in Register::EVERY {
                if !preserved.contains(register) {
                    continue;
                }
                let displacement = saved::slot(ordinal).ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "packet spill frame exceeds saved slots"
                    )
                })?;
                ordinal += 1;
                match movement.direction {
                    Frame::Reserve => {
                        let address = stack.wrapping_add(displacement as u64);
                        self.invalidate(Range { address, length: 8 });
                        let snapshot =
                            self.registers[usize::from(register.number())];
                        if snapshot != Snapshot::default() {
                            self.memory_values.insert(address, snapshot);
                        }
                    }
                    Frame::Release => {
                        let address = stack
                            .wrapping_add(u64::from(movement.framed.bytes))
                            .wrapping_add(displacement as u64);
                        self.registers[usize::from(register.number())] = self
                            .memory_values
                            .get(&address)
                            .copied()
                            .unwrap_or_default();
                    }
                }
            }
            self.registers[usize::from(STACK_POINTER.number())] =
                Snapshot::default();
        }
        match step.opcode {
            Opcode::Xmov => {
                if let Some(register) = step.regs[0] {
                    self.registers[usize::from(register.number())] =
                        held(step.regs[1]);
                }
            }
            Opcode::XSelect64 => {
                let source = if value(step.regs[1])? != 0 {
                    step.regs[2]
                } else {
                    step.regs[3]
                };
                if let Some(register) = step.regs[0] {
                    self.registers[usize::from(register.number())] =
                        held(source);
                }
            }
            Opcode::Xadd64 | Opcode::Xadd64U8 | Opcode::Xadd64U32 => {
                let offset = if step.opcode == Opcode::Xadd64 {
                    value(step.regs[2])?
                } else {
                    ::polytime_backend_jit::walk::immediate_of(step) as u64
                };
                if let (Some(register), Some(mut pointer)) =
                    (step.regs[0], held(step.regs[1]).pointer)
                {
                    let address = pointer.address.wrapping_add(offset);
                    if address >= pointer.window.start
                        && address <= pointer.window.end
                    {
                        pointer.address = address;
                        self.registers[usize::from(register.number())] =
                            Snapshot {
                                pointer: Some(pointer),
                                predicate: None,
                            };
                    }
                }
            }
            Opcode::Xmadd64 => {
                // Rust array indexing forms base + index * element size.
                // Only the addend may carry the original packet pointer.
                if let (Some(register), None, None, Some(mut pointer)) = (
                    step.regs[0],
                    held(step.regs[1]).pointer,
                    held(step.regs[2]).pointer,
                    held(step.regs[3]).pointer,
                ) {
                    if let Some(address) = value(step.regs[1])?
                        .checked_mul(value(step.regs[2])?)
                        .and_then(|offset| pointer.address.checked_add(offset))
                        .filter(|address| {
                            *address >= pointer.window.start
                                && *address <= pointer.window.end
                        })
                    {
                        pointer.address = address;
                        self.registers[usize::from(register.number())] =
                            Snapshot {
                                pointer: Some(pointer),
                                predicate: None,
                            };
                    }
                }
            }
            Opcode::Call1 | Opcode::Call2 | Opcode::Call3 | Opcode::Call4 => {
                for (destination, source) in
                    [Register::R0, Register::R1, Register::R2, Register::R3]
                        .into_iter()
                        .zip(step.regs.iter().flatten())
                {
                    self.registers[usize::from(destination.number())] =
                        held(Some(*source));
                }
            }
            // The interpreter answers an operator row itself, and the
            // answer word in `x0` carries no packet provenance.
            ::polyasm_format::operator_rows!() => {
                self.registers[usize::from(Register::R0.number())] =
                    Snapshot::default();
            }
            Opcode::CallIndirectHost => {
                self.registers.fill(Snapshot::default());
                self.memory_values.clear();
                self.proofs.fill(None);
            }
            _ => {}
        }
        Ok(before)
    }

    pub(crate) fn check<E: Environment + ?Sized>(
        &mut self,
        checking: Checking<'_, E>,
    ) -> Result<u64> {
        let Checking {
            answer,
            start,
            end,
            start_address,
            end_address,
            length,
            environment,
        } = checking;
        let (Some(start), Some(end)) = (start, end) else {
            bail!(
                InvalidInput,
                "PacketDataRange requires original packet boundary provenance"
            )
        };
        if start.window != end.window
            || start.address != start_address
            || end.address != end_address
        {
            bail!(
                InvalidInput,
                "PacketDataRange received mismatched packet boundaries"
            )
        }
        let Some(context) = environment.packet(Lookup {
            address: start.window.context,
        }) else {
            bail!(
                InvalidInput,
                "PacketDataRange names an unavailable packet context"
            )
        };
        if Window::from_context(context)? != start.window {
            bail!(
                InvalidInput,
                "PacketDataRange received an expired packet window"
            )
        }
        let limit = start_address.checked_add(u64::from(length));
        let valid = start_address <= end_address
            && start_address == start.window.start
            && end_address == start.window.end
            && limit.is_some_and(|limit| limit <= end_address);
        if valid {
            self.proofs[start.origin] = Some(
                self.proofs[start.origin]
                    .unwrap_or(start_address)
                    .max(limit.unwrap()),
            );
        }
        self.registers[usize::from(answer.number())] = Snapshot {
            pointer: None,
            predicate: Some(Predicate {
                start,
                end,
                length,
                valid,
            }),
        };
        Ok(u64::from(valid))
    }

    pub(crate) fn read<'a, E: Environment + ?Sized>(
        &self,
        reading: Reading<'a, E>,
    ) -> Result<Option<&'a [u8]>> {
        let Reading {
            pointer,
            base,
            address,
            span,
            environment,
        } = reading;
        let Some(pointer) = pointer else {
            return Ok(None);
        };
        if base != pointer.address {
            bail!(
                InvalidInput,
                "a memory address cannot truncate packet provenance"
            )
        }
        let Some(limit) = self.proofs.get(pointer.origin).copied().flatten()
        else {
            bail!(
                InvalidInput,
                "a packet pointer load has no successful prefix proof"
            )
        };
        if address < pointer.window.start
            || address
                .checked_add(u64::from(span.bytes()))
                .is_none_or(|end| end > limit)
        {
            bail!(InvalidInput, "a packet load exceeds its proven prefix")
        }
        let Some(context) = environment.packet(Lookup {
            address: pointer.window.context,
        }) else {
            bail!(InvalidInput, "a proven packet load lost its context")
        };
        if Window::from_context(context)? != pointer.window {
            bail!(
                InvalidInput,
                "a proven packet load received an expired window"
            )
        }
        let offset = usize::try_from(address - pointer.window.storage)
            .map_err(|_| {
                error!(InvalidInput, "a packet load offset exceeds usize")
            })?;
        let length = usize::from(span.bytes());
        Ok(Some(&context.storage.bytes[offset..offset + length]))
    }

    fn invalidate(&mut self, range: Range) {
        self.memory_values.retain(|address, _| {
            *address >= range.address.saturating_add(range.length)
                || address.saturating_add(8) <= range.address
        });
    }
}

struct Range {
    address: u64,
    length: u64,
}
