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
    primitive::{SplitPrimitive, U64Primitive},
};

impl super::Machine<'_> {
    pub(crate) fn executable(plan: &Plan) -> Result<Vec<u8>> {
        let mut storage = Storage::create(plan)?;
        let mut machine = super::Machine::create(storage.input(
            polytime_core::capability::Capabilities {
                arch: polytime_core::capability::Arch::Riscv64,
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
            machine.resolve_function_address(Resolved {
                transfer: Transfer {
                    patch,
                    after: patch + 8,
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
            architecture: Architecture::Riscv64,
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
            Branch, BranchCondition, GuestLoad, Immediate, Link, Register,
            Width,
        };
        self.assembler.immediate(Immediate {
            destination: super::register_file(),
            value: startup.layout.register_file,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::linear_memory(),
            value: startup.layout.linear_memory,
        })?;
        let call = self.assembler.pending_jump(Link::Yes)?;
        self.assembler.resolve(Resolved {
            transfer: call,
            landing: startup.entry,
        })?;
        let fault = self.assembler.pending_branch(Branch {
            condition: BranchCondition::NotEqual,
            lhs: Register::A0,
            rhs: Register::Zero,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: Register::A0,
            source: polyasm_format::register::Register::R0,
            width: Width::Doubleword,
        })?;
        let exit = self.assembler.pending_jump(Link::No)?;
        self.assembler.resolve(Resolved {
            transfer: fault,
            landing: self.assembler.written,
        })?;
        self.assembler.addi(super::IntegerImmediate {
            destination: Register::A0,
            source: Register::Zero,
            immediate: i32::from(crate::sys::linux::executable::TRAPPED),
        })?;
        self.assembler.resolve(Resolved {
            transfer: exit,
            landing: self.assembler.written,
        })?;
        self.assembler.addi(super::IntegerImmediate {
            destination: Register::A7,
            source: Register::Zero,
            immediate: i32::from(crate::sys::linux::executable::EXIT_RISCV64),
        })?;
        self.assembler.word(0x0000_0073)
    }
}

impl super::Machine<'_> {
    fn resolve_function_address(&mut self, resolved: Resolved) -> Result<()> {
        let Resolved { transfer, landing } = resolved;
        let delta = landing.to_u64().cast_signed()
            - transfer.patch.to_u64().cast_signed();
        let high = (delta + 0x800) >> 12;
        if !(-(1_i64 << 19)..(1_i64 << 19)).contains(&high) {
            bail!(Unsupported, "CPU function address exceeds AUIPC range")
        }
        let low = delta - (high << 12);
        let bytes = self
            .assembler
            .into
            .get_mut(transfer.patch..transfer.patch + 8)
            .ok_or_else(|| {
                error!(
                    InvalidData,
                    "CPU function address patch is outside text"
                )
            })?;
        let upper = u32::from_le_bytes(bytes[..4].try_into().unwrap());
        let lower = u32::from_le_bytes(bytes[4..].try_into().unwrap());
        bytes[..4].copy_from_slice(
            &((upper & 0xfff) | (high.cast_unsigned().low_half() << 12))
                .to_le_bytes(),
        );
        bytes[4..].copy_from_slice(
            &((lower & 0xfffff)
                | ((low.cast_unsigned().low_half() & 0xfff) << 20))
                .to_le_bytes(),
        );
        Ok(())
    }
}
