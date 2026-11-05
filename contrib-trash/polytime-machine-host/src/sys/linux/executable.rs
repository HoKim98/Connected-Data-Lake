//! Linux ELF load segments and process termination numbers.

use alloc::{vec, vec::Vec};

use polyasm_format::register::Register;
use polytime_core::Result;
use wasm_direct_core::{
    error::{bail, error},
    primitive::U64Primitive,
};

pub(crate) use crate::consts::sys::linux::executable::{
    EXIT_AARCH64, EXIT_RISCV64, EXIT_X86_64, TEXT_ADDRESS, TRAPPED,
};
use crate::{
    consts::{executable::PAGE, sys::linux::executable::LOAD_ADDRESS},
    executable::{Architecture, Plan},
};

pub(crate) struct Layout {
    pub(crate) file_offset: usize,
    pub(crate) register_file: u64,
    pub(crate) linear_memory: u64,
}
impl Layout {
    pub(crate) fn after(text_bytes: usize) -> Result<Self> {
        let file_offset = PAGE
            .checked_add(text_bytes)
            .and_then(|end| end.checked_next_multiple_of(PAGE))
            .ok_or_else(|| error!(OutOfMemory, "ELF text extent overflowed"))?;
        let register_file = LOAD_ADDRESS + file_offset.to_u64();
        Ok(Self {
            file_offset,
            register_file,
            linear_memory: register_file
                + crate::file::register_file_bytes()
                    .next_multiple_of(16)
                    .to_u64(),
        })
    }
}

pub(crate) struct Packing<'a> {
    pub(crate) plan: &'a Plan,
    pub(crate) text: &'a [u8],
    pub(crate) architecture: Architecture,
    pub(crate) dispatcher: usize,
}
pub(crate) fn pack(packing: Packing<'_>) -> Result<Vec<u8>> {
    let Packing {
        plan,
        text,
        architecture,
        dispatcher,
    } = packing;
    let layout = Layout::after(text.len())?;
    let linear_offset = usize::try_from(layout.linear_memory - LOAD_ADDRESS)
        .map_err(|_| error!(OutOfMemory, "ELF data offset overflowed"))?;
    let length = linear_offset
        .checked_add(plan.data.len())
        .ok_or_else(|| error!(OutOfMemory, "ELF file length overflowed"))?;
    let mapped_memory_bytes = (layout.linear_memory - layout.register_file)
        .checked_add(plan.memory_bytes.max(plan.stack_top))
        .filter(|bytes| layout.register_file.checked_add(*bytes).is_some())
        .ok_or_else(|| error!(OutOfMemory, "ELF memory extent overflowed"))?;
    let packet_offset = length
        .checked_next_multiple_of(PAGE)
        .ok_or_else(|| error!(OutOfMemory, "ELF packet offset overflowed"))?;
    let file_length = match &plan.packet {
        Some(packet) => {
            if layout.register_file + mapped_memory_bytes
                > crate::executable::packet::ADDRESS
            {
                bail!(InvalidInput, "linear memory overlaps the packet segment")
            }
            packet_offset
                .checked_add(packet.bytes.len().max(1))
                .ok_or_else(|| {
                    error!(OutOfMemory, "ELF packet length overflowed")
                })?
        }
        None => length,
    };
    let mut elf = vec![0; file_length];
    elf[..16].copy_from_slice(b"\x7fELF\x02\x01\x01\x03\0\0\0\0\0\0\0\0");
    elf[16..18].copy_from_slice(&2_u16.to_le_bytes());
    let machine: u16 = match architecture {
        Architecture::X86_64 => 62,
        Architecture::Aarch64 => 183,
        Architecture::Riscv64 => 243,
    };
    elf[18..20].copy_from_slice(&machine.to_le_bytes());
    elf[20..24].copy_from_slice(&1_u32.to_le_bytes());
    elf[24..32].copy_from_slice(&(LOAD_ADDRESS + PAGE.to_u64()).to_le_bytes());
    elf[32..40].copy_from_slice(&64_u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64_u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56_u16.to_le_bytes());
    elf[56..58].copy_from_slice(
        &(if plan.packet.is_some() { 3_u16 } else { 2_u16 }).to_le_bytes(),
    );
    // Both load segments have the same file-to-address mapping; text is RX,
    // register banks and linear memory are RW. BSS is zeroed by the loader.
    for (header, offset, file_bytes, memory_bytes, flags) in [
        (
            64,
            0,
            PAGE + text.len(),
            (PAGE + text.len()).to_u64(),
            5_u32,
        ),
        (
            120,
            layout.file_offset,
            length - layout.file_offset,
            mapped_memory_bytes,
            6_u32,
        ),
    ] {
        elf[header..header + 4].copy_from_slice(&1_u32.to_le_bytes());
        elf[header + 4..header + 8].copy_from_slice(&flags.to_le_bytes());
        elf[header + 8..header + 16]
            .copy_from_slice(&offset.to_u64().to_le_bytes());
        elf[header + 16..header + 24]
            .copy_from_slice(&(LOAD_ADDRESS + offset.to_u64()).to_le_bytes());
        elf[header + 24..header + 32]
            .copy_from_slice(&(LOAD_ADDRESS + offset.to_u64()).to_le_bytes());
        elf[header + 32..header + 40]
            .copy_from_slice(&file_bytes.to_u64().to_le_bytes());
        elf[header + 40..header + 48]
            .copy_from_slice(&memory_bytes.to_le_bytes());
        elf[header + 48..header + 56]
            .copy_from_slice(&PAGE.to_u64().to_le_bytes());
    }
    elf[PAGE..PAGE + text.len()].copy_from_slice(text);
    if let Some(packet) = &plan.packet {
        let header = 176;
        let address = crate::executable::packet::ADDRESS;
        let size = packet.bytes.len().max(1).to_u64();
        elf[header..header + 4].copy_from_slice(&1_u32.to_le_bytes());
        elf[header + 4..header + 8].copy_from_slice(&4_u32.to_le_bytes());
        elf[header + 8..header + 16]
            .copy_from_slice(&packet_offset.to_u64().to_le_bytes());
        elf[header + 16..header + 24].copy_from_slice(&address.to_le_bytes());
        elf[header + 24..header + 32].copy_from_slice(&address.to_le_bytes());
        elf[header + 32..header + 40].copy_from_slice(&size.to_le_bytes());
        elf[header + 40..header + 48].copy_from_slice(&size.to_le_bytes());
        elf[header + 48..header + 56]
            .copy_from_slice(&PAGE.to_u64().to_le_bytes());
        elf[packet_offset..packet_offset + packet.bytes.len()]
            .copy_from_slice(&packet.bytes);
        elf[layout.file_offset..layout.file_offset + 8]
            .copy_from_slice(&packet.bound.token.to_le_bytes());
        for (register, value) in &packet.registers {
            let offset =
                layout.file_offset + usize::from(register.number()) * 8;
            elf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
    }
    let stack_slot =
        layout.file_offset + usize::from(Register::R30.number()) * 8;
    elf[stack_slot..stack_slot + 8]
        .copy_from_slice(&plan.stack_top.to_le_bytes());
    let dispatch_slot =
        layout.file_offset + crate::file::Region::IndirectDispatch.offset();
    elf[dispatch_slot..dispatch_slot + 8]
        .copy_from_slice(&(TEXT_ADDRESS + dispatcher.to_u64()).to_le_bytes());
    elf[linear_offset..length].copy_from_slice(&plan.data);
    Ok(elf)
}
