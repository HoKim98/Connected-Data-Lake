//! Standalone Linux ELF images compiled from a PolyASM record entry.
//!
//! The process initializes the guest register banks and linear memory, enters
//! the selected record, and exits with the low byte of integer register R0.
//! Guest host-service imports require a service runtime and stop here.

pub(crate) mod packet;
pub(crate) mod window;

pub use packet::Input as PacketInput;

use alloc::{vec, vec::Vec};
use polyasm_format::{
    ir::{Program as _, Site},
    operands::OpCode,
    plugin::Role,
};
use polytime_backend_jit::{
    analysis::Bodies,
    walk::{self, Directing},
};
use polytime_core::{
    Result,
    capability::Capabilities,
    machine::Machine,
    plugin::{Guard, Stopped},
    portable::{container, link},
};
use wasm_direct_core::{
    error::{bail, error},
    primitive::U64Primitive,
};

use crate::{
    NativeMachineInput, NativeMachineOptions, native::Pending, record::Waiting,
};

/// The instruction set of an ELF image, independent of the compiling host.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Architecture {
    X86_64,
    Aarch64,
    Riscv64,
}

/// One standalone process image requested by its named inputs.
pub struct Build<'a> {
    /// Encoded PolyASM container produced by a frontend.
    pub container: &'a [u8],
    /// Instruction set of the resulting Linux ELF executable.
    pub architecture: Architecture,
    /// Record ordinal; absent selects the container's declared entry.
    pub entry: Option<u32>,
}

impl Build<'_> {
    /// Compiles every reachable record and links a static executable.
    pub fn build(self) -> Result<Vec<u8>> {
        self.compile(None)
    }

    /// Binds independently owned packet storage and initial scalar arguments.
    pub fn with_packet(self, input: PacketInput<'_>) -> Result<Vec<u8>> {
        if self.architecture != Architecture::X86_64 {
            bail!(Unsupported, "this CPU has no standalone packet ABI")
        }
        self.compile(Some(packet::Owned::new(input)?))
    }

    fn compile(self, packet: Option<packet::Owned>) -> Result<Vec<u8>> {
        let opened = container::decode(self.container).map_err(|failure| {
            error!(InvalidData, "invalid PolyASM container: {failure}")
        })?;
        let memory_bytes = opened.header.memory_bytes;
        let linked = link::link(link::Linkable {
            sections: &opened.sections,
            header: opened.header,
            heap_end: Some(memory_bytes),
        })
        .map_err(|failure| {
            error!(InvalidData, "PolyASM link failed: {failure}")
        })?;
        if linked.lifecycle.is_some() {
            bail!(
                InvalidInput,
                "standalone CPU compilation requires a record entry; this image carries work lifecycle entries"
            )
        }
        let entry = match self.entry {
            Some(record) => record,
            None => linked
                .functions
                .iter()
                .find(|function| Some(function.start) == linked.entry)
                .map(|function| function.record)
                .ok_or_else(|| {
                    error!(InvalidData, "the entry PC names no defined record")
                })?,
        };
        if !linked
            .functions
            .iter()
            .any(|function| function.record == entry)
        {
            bail!(InvalidInput, "the CPU image has no entry record {entry}")
        }
        if linked.data.len().to_u64() > memory_bytes {
            bail!(InvalidData, "CPU image data exceeds declared memory")
        }
        // Preserve symbolic function ordinals from the original relocations.
        // Process data below uses the explicitly sized link performed above.
        let mut bodies = Bodies::open(self.container)?;
        bodies.mark_landings();
        let mut records = vec![entry];
        let mut next = 0;
        while let Some(&record) = records.get(next) {
            next += 1;
            let body = bodies
                .bodies()
                .iter()
                .find(|body| body.record == record)
                .ok_or_else(|| {
                    error!(
                        Unsupported,
                        "CPU record {record} requires an imported host service"
                    )
                })?;
            for index in 0..body.count {
                let site = Site { record, index };
                let callee = match bodies.at(site) {
                    Some(OpCode::FunctionAddress(address)) => {
                        if address.target_offset != 0 {
                            bail!(
                                Unsupported,
                                "standalone function addresses require a record entry"
                            )
                        }
                        Some(address.target_index)
                    }
                    Some(OpCode::Xpcadd(address)) => linked
                        .functions
                        .iter()
                        .find(|function| function.start == address.address)
                        .map(|function| function.record),
                    _ => bodies.callee(site),
                };
                if let Some(callee) = callee
                    && !records.contains(&callee)
                {
                    records.push(callee);
                }
            }
        }
        // Standalone executables need an independently reserved guest stack
        // even when the container declares only data memory. Bound it by the
        // sum of reachable frame reservations; the bound stops at paths
        // exceeding it.
        let stack_bottom =
            memory_bytes.checked_next_multiple_of(16).ok_or_else(|| {
                error!(OutOfMemory, "guest stack alignment overflow")
            })?;
        let mut stack_bytes = 0_u64;
        for &record in &records {
            for index in 0..bodies.length(record) {
                let extent = match bodies.at(Site { record, index }) {
                    Some(OpCode::PushFrameSave(row)) => {
                        row.extent.map(|n| n.get()).unwrap_or(0)
                    }
                    Some(OpCode::StackAlloc32(row)) => row.word,
                    _ => 0,
                };
                stack_bytes =
                    stack_bytes.checked_add(u64::from(extent)).ok_or_else(
                        || error!(OutOfMemory, "guest stack extent overflow"),
                    )?;
            }
        }
        let stack_top = stack_bottom
            .checked_add(stack_bytes)
            .and_then(|n| n.checked_next_multiple_of(16))
            .filter(|n| *n <= i64::MAX.cast_unsigned())
            .ok_or_else(|| {
                error!(OutOfMemory, "guest stack address overflow")
            })?;
        let plan = Plan {
            stack_bottom,
            stack_top,
            bodies,
            records,
            entry,
            data: linked.data,
            data_placements: linked.data_placements,
            function_entries: linked
                .functions
                .iter()
                .map(|function| FunctionEntry {
                    record: function.record,
                    address: function.start,
                })
                .collect(),
            memory_bytes,
            packet,
        };
        match self.architecture {
            Architecture::X86_64 => {
                crate::arch::x86_64::Machine::executable(&plan)
            }
            Architecture::Aarch64 => {
                crate::arch::aarch64::Machine::executable(&plan)
            }
            Architecture::Riscv64 => {
                crate::arch::riscv64::Machine::executable(&plan)
            }
        }
    }
}

pub(crate) struct Plan {
    pub(crate) bodies: Bodies,
    pub(crate) records: Vec<u32>,
    pub(crate) entry: u32,
    pub(crate) data: Vec<u8>,
    pub(crate) data_placements: Vec<link::DataPlacement>,
    pub(crate) function_entries: Vec<FunctionEntry>,
    pub(crate) memory_bytes: u64,
    pub(crate) stack_bottom: u64,
    pub(crate) stack_top: u64,
    pub(crate) packet: Option<packet::Owned>,
}

pub(crate) struct FunctionEntry {
    pub(crate) record: u32,
    pub(crate) address: u32,
}

pub(crate) struct IndirectAddress {
    pub(crate) key: u64,
    pub(crate) entry: u64,
}

pub(crate) struct Storage {
    pub(crate) code: Vec<u8>,
    file: Vec<u64>,
    landings: Vec<Option<usize>>,
    linear: Vec<u8>,
    pending: Vec<Option<Pending>>,
    waiting: Vec<Option<Waiting>>,
}
impl Storage {
    pub(crate) fn create(plan: &Plan) -> Result<Self> {
        let instructions = plan
            .records
            .iter()
            .filter_map(|record| {
                plan.bodies
                    .bodies()
                    .iter()
                    .find(|body| body.record == *record)
            })
            .try_fold(0usize, |sum, body| {
                sum.checked_add(usize::try_from(body.count).ok()?)
            })
            .ok_or_else(|| {
                error!(OutOfMemory, "CPU instruction count overflowed")
            })?;
        let code_bytes = instructions
            .checked_mul(2048)
            .and_then(|size| size.checked_add(STARTUP_BYTES + PAGE))
            .ok_or_else(|| {
                error!(OutOfMemory, "CPU instruction image overflowed")
            })?;
        Ok(Self {
            code: vec![0; code_bytes],
            file: vec![0; crate::file::register_file_bytes() / 8],
            landings: vec![None; instructions * 8 + 1],
            linear: Vec::new(),
            pending: vec![None; instructions * 4 + 1],
            waiting: vec![None; instructions * 8 + 1],
        })
    }

    pub(crate) fn input(
        &mut self,
        capabilities: Capabilities,
    ) -> NativeMachineInput<'_> {
        NativeMachineInput {
            code: &mut self.code,
            capabilities,
            register_file: &mut self.file,
            landings: &mut self.landings,
            linear_memory: &mut self.linear,
            options: NativeMachineOptions {
                status_returned: 0,
                status_trapped: 1,
                ..NativeMachineOptions::default()
            },
            pending_relocations: &mut self.pending,
            waiting_transfers: &mut self.waiting,
        }
    }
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
    fn stopped(&self, stopped: Stopped) -> Result<()> {
        let opcode = self
            .bodies
            .steps()
            .iter()
            .find(|step| step.pc == stopped.site.pc)
            .map(|step| step.opcode);
        bail!(
            Unsupported,
            "CPU stopped at record {} at PC {} ({opcode:?}): {:?}",
            stopped.site.function,
            stopped.site.pc,
            stopped.stop
        )
    }
}
pub(crate) struct Lowering<'a, M> {
    pub(crate) machine: &'a mut M,
    pub(crate) plan: &'a Plan,
    pub(crate) record: u32,
}
pub(crate) fn lower<M: Machine>(lowering: Lowering<'_, M>) -> Result<()> {
    let Lowering {
        machine,
        plan,
        record,
    } = lowering;
    let body = plan
        .bodies
        .bodies()
        .iter()
        .find(|body| body.record == record)
        .ok_or_else(|| error!(InvalidData, "CPU record disappeared"))?;
    walk::direct(Directing {
        bodies: &plan.bodies,
        body,
        plugin: &Required {
            bodies: &plan.bodies,
        },
        machine,
        scratch: &mut Vec::new(),
        placed: &[],
        here: 0,
        forwarding: false,
        widening: false,
        turning: false,
        ending: false,
    })?;
    Ok(())
}

use crate::consts::executable::PAGE;
pub(crate) use crate::consts::executable::STARTUP_BYTES;
pub(crate) use crate::sys::linux::executable::{Layout, Packing, pack};
