//! Linux process startup and static binding for this instruction set.

use crate::{
    executable::{
        self, Architecture, Layout, Lowering, Packing, Plan, STARTUP_BYTES,
        Storage,
    },
    native::{Entered, NativeIndirectStub, NativeStubTarget},
    record::{Resolved, Transfer},
};
use alloc::vec::Vec;
use polytime_core::Result;
use wasm_direct_core::{
    error::{bail, error},
    primitive::U64Primitive,
};

impl super::Machine<'_> {
    pub(crate) fn executable(plan: &Plan) -> Result<Vec<u8>> {
        let window = crate::executable::window::Admission::establish(plan)?;
        let mut storage = Storage::create(plan)?;
        let mut machine = super::Machine::create(storage.input(
            polytime_core::capability::Capabilities {
                arch: polytime_core::capability::Arch::X86_64,
                instructions:
                    polytime_core::capability::Instructions::FOLD_IMMEDIATE,
                ..Default::default()
            },
        ))?;
        machine.bind_data(crate::NativeDataBindings {
            placements: &plan.data_placements,
        });
        machine.packet = plan.packet.as_ref().map(|packet| packet.bound);
        machine.window = window.as_ref();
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
            let record = match relocation.entered {
                Entered::Record(record) => record,
                Entered::Function {
                    target_index,
                    target_offset: 0,
                } => target_index,
                Entered::Function { .. } => bail!(
                    Unsupported,
                    "standalone function addresses require a record entry"
                ),
                _ => bail!(
                    Unsupported,
                    "standalone CPU image needs an external service: {:?}",
                    relocation.entered
                ),
            };
            let landing = placements
                .iter()
                .find(|(candidate, _)| *candidate == record)
                .map(|(_, offset)| *offset)
                .ok_or_else(|| {
                    error!(
                        InvalidData,
                        "CPU callee {record} is missing from the emitted image"
                    )
                })?;
            machine.assembler.resolve(Resolved {
                transfer: relocation.transfer,
                landing,
            })?;
        }
        let stub = machine.emit_indirect_stub(NativeIndirectStub {
            indexed_records: u32::try_from(placements.len() * 2).map_err(
                |_| error!(OutOfMemory, "CPU indirect index is too large"),
            )?,
        })?;
        let dispatcher = machine.assembler.written;
        let index = (dispatcher + stub.code.len()).next_multiple_of(8);
        let end = index
            .checked_add(placements.len() * 32)
            .filter(|end| *end <= machine.assembler.into.len())
            .ok_or_else(|| {
                error!(OutOfMemory, "CPU indirect index exceeds the image")
            })?;
        machine.assembler.into[dispatcher..dispatcher + stub.code.len()]
            .copy_from_slice(&stub.code);
        for relocation in stub.relocations {
            if relocation.target != NativeStubTarget::IndirectIndex {
                bail!(
                    InvalidData,
                    "CPU indirect dispatcher names an external symbol"
                )
            }
            let patch = dispatcher
                + usize::try_from(relocation.offset).map_err(|_| {
                    error!(InvalidData, "CPU stub offset is too large")
                })?;
            machine.assembler.resolve(Resolved {
                transfer: Transfer {
                    patch,
                    after: patch + 4,
                },
                landing: index,
            })?;
        }
        let mut addresses = Vec::new();
        for (record, offset) in &placements {
            let native =
                crate::sys::linux::executable::TEXT_ADDRESS + offset.to_u64();
            let guest = plan
                .function_entries
                .iter()
                .find(|function| function.record == *record)
                .map(|function| u64::from(function.address))
                .ok_or_else(|| {
                    error!(InvalidData, "CPU function has no linked entry")
                })?;
            addresses.push(executable::IndirectAddress {
                key: guest,
                entry: native,
            });
            addresses.push(executable::IndirectAddress {
                key: native,
                entry: native,
            });
        }
        addresses.sort_unstable_by_key(|address| address.key);
        for pair in addresses.windows(2) {
            if pair[0].key == pair[1].key && pair[0].entry != pair[1].entry {
                bail!(InvalidData, "CPU indirect address identities collide")
            }
        }
        for (position, executable::IndirectAddress { key, entry }) in
            addresses.into_iter().enumerate()
        {
            let row = index + position * 16;
            machine.assembler.into[row..row + 8]
                .copy_from_slice(&key.to_le_bytes());
            machine.assembler.into[row + 8..row + 16]
                .copy_from_slice(&entry.to_le_bytes());
        }
        machine.assembler.written = end;
        let entry = placements
            .iter()
            .find(|(record, _)| *record == plan.entry)
            .map(|(_, offset)| *offset)
            .ok_or_else(|| {
                error!(
                    InvalidData,
                    "CPU entry is missing from the emitted image"
                )
            })?;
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
            dispatcher,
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
            value: startup.layout.register_file.cast_signed(),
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
            value: startup.layout.linear_memory.cast_signed(),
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
            value: i32::from(crate::sys::linux::executable::TRAPPED),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister.folded(Folded {
                register: Register::Rax,
            }),
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(crate::sys::linux::executable::EXIT_X86_64),
        })?;
        self.assembler.byte(Byte { value: 0x0f })?;
        self.assembler.byte(Byte { value: 0x05 })
    }
}
