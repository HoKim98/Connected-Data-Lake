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
                arch: polytime_core::capability::Arch::X86_64,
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
            architecture: Architecture::X86_64,
        })
    }
}
struct Startup {
    layout: Layout,
    entry: usize,
}
impl super::Machine<'_> {
    fn linux_startup(&mut self, startup: Startup) -> Result<()> {
        use super::{
            Byte, Extended, Folded, ImmediateDoubleword, ImmediateQuadword,
            ModRm, Mode, OperandSize, Primary, Register, Rex,
        };
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: super::register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister.folded(Folded {
                register: super::register_file(),
            }),
        })?;
        self.assembler.immediate_quadword(ImmediateQuadword {
            value: startup.layout.register_file as i64,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: super::linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister.folded(Folded {
                register: super::linear_memory(),
            }),
        })?;
        self.assembler.immediate_quadword(ImmediateQuadword {
            value: startup.layout.linear_memory as i64,
        })?;
        self.assembler.byte(Byte { value: 0xe8 })?;
        let call = self.assembler.pending()?;
        self.assembler.resolve(Resolved {
            transfer: call,
            landing: startup.entry,
        })?;
        self.assembler.byte(Byte { value: 0x85 })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: Register::Rax.field(),
            memory: Register::Rax.field(),
        })?;
        self.assembler.byte(Byte { value: 0x75 })?;
        self.assembler.byte(Byte { value: 5 })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Register::Rdi.extended(),
            index: Extended::Low,
            base: super::register_file().extended(),
        })?;
        self.assembler.byte(Byte { value: 0x8b })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Indirect,
            register: Register::Rdi.field(),
            memory: super::register_file().field(),
        })?;
        self.assembler.byte(Byte { value: 0xeb })?;
        self.assembler.byte(Byte { value: 5 })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister.folded(Folded {
                register: Register::Rdi,
            }),
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: crate::sys::linux::executable::TRAPPED as i32,
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister.folded(Folded {
                register: Register::Rax,
            }),
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: crate::sys::linux::executable::EXIT_X86_64 as i32,
        })?;
        self.assembler.byte(Byte { value: 0x0f })?;
        self.assembler.byte(Byte { value: 0x05 })
    }
}
