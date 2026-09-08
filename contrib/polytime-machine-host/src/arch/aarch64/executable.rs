//! Linux process startup and static binding for this instruction set.

use crate::{
    executable::{
        self, Architecture, Layout, Lowering, Packing, Plan, STARTUP_BYTES,
        Storage,
    },
    native::Entered,
    record::Resolved,
};
use alloc::vec::Vec;
use polytime_core::Result;
use wasm_direct_core::error::{bail, error};

impl super::Machine<'_> {
    pub(crate) fn executable(plan: &Plan) -> Result<Vec<u8>> {
        let mut storage = Storage::create(plan)?;
        let mut machine = super::Machine::create(storage.input(
            polytime_core::capability::Capabilities {
                arch: polytime_core::capability::Arch::Aarch64,
                instructions:
                    polytime_core::capability::Instructions::FOLD_IMMEDIATE,
                ..Default::default()
            },
        ))?;
        machine.assembler.written = STARTUP_BYTES;
        let mut placements = Vec::new();
        for &record in &plan.records {
            executable::lower(Lowering {
                machine: &mut machine,
                plan,
                record,
            })?;
            let offset = machine.output().record_offset.ok_or_else(|| {
                error!(InvalidData, "CPU record has no emitted entry")
            })?;
            placements.push((record, offset));
        }
        let pending = machine
            .output()
            .pending_relocations
            .iter()
            .flatten()
            .copied()
            .collect::<Vec<_>>();
        for relocation in pending {
            let Entered::Record(record) = relocation.entered else {
                bail!(
                    Unsupported,
                    "standalone CPU image needs an external service: {:?}",
                    relocation.entered
                )
            };
            let landing = placements
                .iter()
                .find(|(candidate, _)| *candidate == record)
                .map(|(_, offset)| *offset)
                .ok_or_else(|| {
                    error!(InvalidData, "CPU callee {record} was not emitted")
                })?;
            machine.assembler.resolve(Resolved {
                transfer: relocation.transfer,
                landing,
            })?;
        }
        let entry = placements
            .iter()
            .find(|(record, _)| *record == plan.entry)
            .map(|(_, offset)| *offset)
            .ok_or_else(|| error!(InvalidData, "CPU entry was not emitted"))?;
        let text_bytes = machine.assembler.written;
        let layout = Layout::after(text_bytes)?;
        machine.assembler.written = 0;
        machine.linux_startup(Startup { layout, entry })?;
        if machine.assembler.written > STARTUP_BYTES {
            bail!(InvalidData, "CPU startup overlaps the first record")
        }
        machine.assembler.written = text_bytes;
        executable::pack(Packing {
            plan,
            text: machine.output().code,
            architecture: Architecture::Aarch64,
        })
    }
}
struct Startup {
    layout: Layout,
    entry: usize,
}
impl super::Machine<'_> {
    fn linux_startup(&mut self, startup: Startup) -> Result<()> {
        use super::{GuestLoad, Immediate, Register, Width};
        self.assembler.immediate(Immediate {
            destination: super::register_file(),
            value: startup.layout.register_file,
        })?;
        self.assembler.immediate(Immediate {
            destination: Register::X20,
            value: startup.layout.linear_memory,
        })?;
        let call = self.assembler.pending_call()?;
        self.assembler.resolve(Resolved {
            transfer: call,
            landing: startup.entry,
        })?;
        // Compare the machine status before reading the guest result.
        self.assembler
            .word(0xf100_001f | (Register::X0.bits() << 5))?;
        let fault = self
            .assembler
            .pending_conditional(super::Condition::NotEqual)?;
        self.assembler.load_guest(GuestLoad {
            destination: Register::X0,
            source: polyasm_format::register::Register::R0,
            width: Width::Doubleword,
        })?;
        let exit = self.assembler.pending_jump()?;
        self.assembler.resolve(Resolved {
            transfer: fault,
            landing: self.assembler.written,
        })?;
        self.assembler.immediate(Immediate {
            destination: Register::X0,
            value: crate::sys::linux::executable::TRAPPED,
        })?;
        self.assembler.resolve(Resolved {
            transfer: exit,
            landing: self.assembler.written,
        })?;
        self.assembler.immediate(Immediate {
            destination: Register::X8,
            value: crate::sys::linux::executable::EXIT_AARCH64,
        })?;
        self.assembler.word(0xd400_0001)
    }
}
