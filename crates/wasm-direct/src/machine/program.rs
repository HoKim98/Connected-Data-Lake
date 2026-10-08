//! Link a real Rust-produced PolyASM container for a machine's record ABI.

use super::*;
use polyasm_format::executable::{
    InstructionRecord, InstructionStream, OperandLayout, instructions,
};
use polyasm_format::ir::{Program as _, Site};
use polyasm_format::plugin::Role;
use polytime_backend_jit::{
    analysis::Bodies,
    walk::{self, Directing},
};
use polytime_core::{
    machine::Machine,
    plugin::{Guard, Stopped},
    portable::{container, link},
};
use wasm_direct_core::error::error;

pub(super) struct Opening<'a> {
    pub source: &'a Path,
    pub entry: Option<u32>,
    pub memory: Option<&'a Path>,
    /// The width of the machine the image lands on, which picks the port of
    /// a width-unfixed image.
    pub width: polyasm_format::syscall::PointerWidth,
}
pub(super) struct Program {
    bodies: Bodies,
    pub code: Vec<u8>,
    pub data_placements: Vec<link::DataPlacement>,
    pub entry: u32,
    pub linked_data_bytes: usize,
    pub memory: Vec<u8>,
    pub records: Vec<polytime_machine_verilog::machine::Body>,
}
pub(super) struct Emission<'a, M: Machine> {
    pub bodies: &'a Bodies,
    pub machine: &'a mut M,
}
struct Required<'a> {
    bodies: &'a Bodies,
}
impl Guard for Required<'_> {
    #[inline]
    fn name(&self) -> Role {
        Role::Noop
    }

    #[inline]
    fn stopped(&self, halt: Stopped) -> Result<()> {
        let step = self
            .bodies
            .bodies()
            .iter()
            .find(|body| body.record == halt.site.function)
            .and_then(|body| {
                self.bodies
                    .window(body)
                    .iter()
                    .find(|step| step.pc == halt.site.pc)
            });
        bail!(
            Unsupported,
            "machine stopped at record {} pc {}: {:?}; step {step:?}",
            halt.site.function,
            halt.site.pc,
            halt.stop
        )
    }
}
impl Program {
    pub(super) fn open(opening: Opening<'_>) -> Result<Self> {
        let Opening {
            source,
            entry,
            memory,
            width,
        } = opening;
        if source
            .extension()
            .is_none_or(|extension| extension != "poly")
        {
            bail!(
                InvalidInput,
                "this machine needs a .poly container: {}",
                source.display()
            )
        }
        let read = std::fs::read(source)?;
        let bytes = match polyasm_format::port::port(&read, width) {
            Ok(bytes) => bytes,
            Err(error) => bail!(
                InvalidData,
                "porting the image to a {}-bit machine answered {error}",
                u8::from(width)
            ),
        };
        let opened = match container::decode(bytes) {
            Ok(opened) => opened,
            Err(error) => {
                bail!(InvalidData, "invalid PolyASM container: {error}")
            }
        };
        let linked = match link::link(link::Linkable {
            sections: &opened.sections,
            header: opened.header,
            heap_end: polytime_core::geometry::stack_base(),
        }) {
            Ok(linked) => linked,
            Err(error) => bail!(InvalidData, "PolyASM link failed: {error}"),
        };
        if linked.lifecycle.is_some() {
            bail!(
                InvalidInput,
                "this container declares runtime works; the selected machine \
                 requires a record ABI"
            )
        }
        let Some(entry) = entry.or(opened.header.entry) else {
            bail!(
                InvalidInput,
                "the container declares no machine entry; use --machine-record"
            )
        };
        if !linked
            .functions
            .iter()
            .any(|function| function.record == entry)
        {
            bail!(InvalidInput, "the container has no record {entry}")
        }
        let Ok(memory_bytes) = usize::try_from(opened.header.memory_bytes)
        else {
            bail!(OutOfMemory, "machine memory does not fit this process")
        };
        let initial = memory.map(std::fs::read).transpose()?;
        // A record may borrow caller-owned memory without declaring a guest
        // allocation. The explicit input file supplies that invocation's
        // extent before execution begins.
        let memory_bytes =
            memory_bytes.max(initial.as_ref().map_or(0, Vec::len));
        let mut linear = Vec::new();
        linear
            .try_reserve_exact(memory_bytes)
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
        linear.resize(memory_bytes, 0);
        let Some(data) = linear.get_mut(..linked.data.len()) else {
            bail!(InvalidData, "linked data exceeds declared linear memory")
        };
        data.copy_from_slice(&linked.data);
        if let Some(initial) = initial {
            linear[..initial.len()].copy_from_slice(&initial);
        }
        let mut bodies = Bodies::open(bytes)?;
        bodies.mark_landings();
        let mut code = Vec::new();
        let mut records = Vec::new();
        for function in &linked.functions {
            if usize::try_from(function.record).ok() != Some(records.len()) {
                bail!(
                    Unsupported,
                    "machine execution requires contiguous defined record \
                     ordinals"
                )
            }
            let Ok(offset) = u32::try_from(code.len()) else {
                bail!(OutOfMemory, "instruction image exceeds 32-bit offsets")
            };
            let frames = match instructions(&function.code, function.code_size)
            {
                Ok(frames) => frames,
                Err(error) => bail!(
                    InvalidData,
                    "record {} does not frame: {error}",
                    function.record
                ),
            };
            let mut normalized = Vec::new();
            for (index, frame) in frames.enumerate() {
                let mut operands = frame.operands().to_vec();
                // This stream uses record-local program counters. Preserve
                // the linked address of a PC-relative constant when its
                // instruction is moved from the linked image into a record.
                if frame.opcode().operand_layout()
                    == OperandLayout::RegisterDisplacement
                {
                    let word =
                        operands.last_chunk_mut::<4>().ok_or_else(|| {
                            error!(
                                InvalidData,
                                "an address has no displacement"
                            )
                        })?;
                    let displacement = i64::from(i32::from_le_bytes(*word))
                        + i64::from(function.start);
                    *word = i32::try_from(displacement)
                        .map_err(|_| {
                            error!(
                                Unsupported,
                                "a linked address lies beyond the reach of a \
                                 displacement relative to its record"
                            )
                        })?
                        .to_le_bytes();
                }
                // Linking resolves a direct call to a global program counter,
                // while this machine enters callees through record ordinals.
                // Bodies is the typed resolution shared with the lowering
                // walk, so only a proven direct-call operand is relocated.
                if let Some(record) = bodies.callee(Site {
                    record: function.record,
                    index: u32::try_from(index).map_err(|_| {
                        Error::from_kind(ErrorKind::OutOfMemory)
                    })?,
                }) {
                    let Some(target) = operands.last_chunk_mut::<4>() else {
                        bail!(
                            InvalidData,
                            "a direct call has no record operand"
                        )
                    };
                    *target = record.to_le_bytes();
                }
                normalized.push(InstructionRecord {
                    advance: frame.advance(),
                    opcode: frame.opcode(),
                    operand_offset: frame.operand_offset(),
                    operands,
                });
            }
            let stream = match InstructionStream::try_encoded(&normalized) {
                Ok(stream) => stream,
                Err(error) => bail!(
                    InvalidData,
                    "normalized record {} does not frame: {error}",
                    function.record
                ),
            };
            if stream.code_size() != function.code_size {
                bail!(InvalidData, "a normalized record changed its counter")
            }
            let length = u32::try_from(stream.bytes().len())
                .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
            records.push(::polytime_machine_verilog::machine::Body {
                offset: offset,
                length: length,
                code_size: stream.code_size(),
            });
            code.extend_from_slice(stream.bytes());
        }
        Ok(Self {
            bodies,
            code,
            data_placements: linked.data_placements,
            entry,
            linked_data_bytes: linked.data.len(),
            memory: linear,
            records,
        })
    }

    #[inline]
    pub(super) fn emit(&self, machine: &mut impl Machine) -> Result<()> {
        self.emit_bodies(Emission {
            bodies: &self.bodies,
            machine,
        })
    }

    #[inline]
    pub(super) const fn bodies(&self) -> &Bodies {
        &self.bodies
    }

    /// Conservatively bounds one invocation's statically reserved frame.
    pub(super) fn frame_bytes(&self) -> Result<u32> {
        let mut largest = 0_u32;
        for body in self.bodies.bodies() {
            let mut bytes = 0_u32;
            for step in self.bodies.window(body).iter().filter(|step| step.live)
            {
                let reserved = match step.opcode {
                    polyasm_format::executable::Opcode::PushFrameSave => {
                        u32::try_from(step.immediate).map_err(|_| {
                            error!(
                                InvalidData,
                                "frame extent lies beyond the guest address \
                                 range"
                            )
                        })?
                    }
                    polyasm_format::executable::Opcode::StackAlloc32 => {
                        step.aux
                    }
                    _ => continue,
                };
                bytes = bytes.checked_add(reserved).ok_or_else(|| {
                    error!(
                        InvalidData,
                        "frame reservations exceed the guest address range"
                    )
                })?;
            }
            largest = largest.max(bytes);
        }
        Ok(largest)
    }

    #[inline]
    pub(super) fn emit_bodies(
        &self,
        emission: Emission<'_, impl Machine>,
    ) -> Result<()> {
        let Emission { bodies, machine } = emission;
        let mut scratch = Vec::new();
        let mut reachable = vec![self.entry];
        let mut next = 0;
        while let Some(&record) = reachable.get(next) {
            next += 1;
            let Some(body) =
                bodies.bodies().iter().find(|body| body.record == record)
            else {
                bail!(
                    Unsupported,
                    "record {record} has no defined machine body; host imports \
                     require a host service"
                )
            };
            for index in 0..body.count {
                if let Some(callee) = bodies.callee(Site { record, index })
                    && !reachable.contains(&callee)
                {
                    reachable.push(callee);
                }
            }
            if let Err(error) = walk::direct(Directing {
                bodies,
                body,
                plugin: &Required { bodies },
                machine,
                scratch: &mut scratch,
                placed: &[],
                here: 0,
                forwarding: false,
                widening: false,
                turning: false,
                ending: false,
            }) {
                bail!(
                    Unsupported,
                    "machine could not lower record {record} ({}): {error}",
                    String::from_utf8_lossy(bodies.name(body))
                )
            }
        }
        Ok(())
    }
}
