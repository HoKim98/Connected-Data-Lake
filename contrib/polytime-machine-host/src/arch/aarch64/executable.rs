//! Linux process startup and static binding for this instruction set.

use crate::{
    executable::{
        self, Architecture, Layout, Lowering, Packing, Plan, STARTUP_BYTES,
        Storage,
    },
    native::{Entered, NativeIndirectStub, NativeStubTarget},
    record::Resolved,
};
use alloc::vec::Vec;
use polytime_core::Result;
use wasm_direct_core::{
    error::{bail, error},
    primitive::{SplitPrimitive, U64Primitive},
};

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
        machine.bind_data(crate::NativeDataBindings {
            placements: &plan.data_placements,
        });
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
                        "CPU callee {record} is missing from the emission"
                    )
                })?;
            match relocation.entered {
                Entered::Function { .. } => {
                    machine.resolve_function_address(Resolved {
                        transfer: relocation.transfer,
                        landing,
                    })?
                }
                _ => machine.assembler.resolve(Resolved {
                    transfer: relocation.transfer,
                    landing,
                })?,
            }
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
                error!(OutOfMemory, "CPU indirect index overflows the image")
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
            let original = u32::from_le_bytes(
                machine.assembler.into[patch..patch + 4].try_into().unwrap(),
            );
            let encoded = if original & 0x9f00_0000 == 0x9000_0000 {
                let pages =
                    ((index & !4095).to_i64() - (patch & !4095).to_i64()) >> 12;
                if !(-(1_i64 << 20)..(1_i64 << 20)).contains(&pages) {
                    bail!(Unsupported, "CPU indirect index exceeds ADRP range")
                }
                (original & 0x9f00_001f)
                    | ((pages.cast_unsigned().low_half() & 3) << 29)
                    | (((pages.cast_unsigned().low_half() >> 2) & 0x7ffff) << 5)
            } else {
                (original & !(0xfff << 10))
                    | ((index.to_u64().low_half() & 0xfff) << 10)
            };
            machine.assembler.into[patch..patch + 4]
                .copy_from_slice(&encoded.to_le_bytes());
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
                error!(InvalidData, "CPU entry is missing from the emission")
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
            architecture: Architecture::Aarch64,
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
            value: u64::from(crate::sys::linux::executable::TRAPPED),
        })?;
        self.assembler.resolve(Resolved {
            transfer: exit,
            landing: self.assembler.written,
        })?;
        self.assembler.immediate(Immediate {
            destination: Register::X8,
            value: u64::from(crate::sys::linux::executable::EXIT_AARCH64),
        })?;
        self.assembler.word(0xd400_0001)
    }
}

impl super::Machine<'_> {
    fn resolve_function_address(&mut self, resolved: Resolved) -> Result<()> {
        let Resolved { transfer, landing } = resolved;
        let delta = landing.to_i64() - transfer.patch.to_i64();
        if !(-(1_i64 << 20)..(1_i64 << 20)).contains(&delta) {
            bail!(Unsupported, "CPU function address exceeds ADR range")
        }
        let bytes = self
            .assembler
            .into
            .get_mut(transfer.patch..transfer.patch + 4)
            .ok_or_else(|| {
                error!(
                    InvalidData,
                    "CPU function address patch is outside text"
                )
            })?;
        let original = u32::from_le_bytes(bytes.try_into().unwrap());
        let immediate = delta.cast_unsigned().low_half();
        let encoded = (original & 0x9f00_001f)
            | ((immediate & 3) << 29)
            | (((immediate >> 2) & 0x7ffff) << 5);
        bytes.copy_from_slice(&encoded.to_le_bytes());
        Ok(())
    }
}
