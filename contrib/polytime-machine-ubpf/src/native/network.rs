//! Linux network context and packet storage for canonical native BPF images.
//!
//! Low-address storage preserves the UAPI's 32-bit packet pointer fields while
//! keeping the submitted instruction bytes intact. The caller supplies the
//! context's scalar fields and the packet and metadata starting offsets.

use core::{ffi::c_void, ptr::NonNull};
use polytime_machine_ebpf::Insn;
use std::{format, string::String, vec::Vec};

#[derive(Clone, Copy, Debug)]
pub enum NetworkContext {
    Skb,
    Xdp,
}

pub struct NetworkMemory {
    address: NonNull<c_void>,
    length: usize,
    packet: usize,
    packet_length: usize,
    tail: usize,
}

/// One map value inside the owned mapping's tail storage.
#[derive(Clone, Copy, Debug)]
pub struct MapRegion {
    pub fd: i32,
    pub offset: usize,
    pub length: usize,
}

impl NetworkMemory {
    pub fn new(
        kind: NetworkContext,
        fields: &[u8],
        packet: &[u8],
        data_offset: usize,
        metadata_offset: usize,
    ) -> Result<Self, String> {
        Self::with_tail(kind, fields, packet, data_offset, metadata_offset, &[])
    }

    /// Adds aligned initialized storage for direct map values to the same
    /// owned address extent as the context and packet.
    pub fn with_tail(
        kind: NetworkContext,
        fields: &[u8],
        packet: &[u8],
        data_offset: usize,
        metadata_offset: usize,
        tail: &[u8],
    ) -> Result<Self, String> {
        let context_bytes = match kind {
            NetworkContext::Skb => 192,
            NetworkContext::Xdp => 24,
        };
        if fields.len() != context_bytes
            || metadata_offset > data_offset
            || data_offset > packet.len()
        {
            return Err(format!(
                "network context dimensions: {} / {context_bytes}",
                fields.len()
            ));
        }
        let packet_offset = 258usize;
        let packet_end = packet_offset
            .checked_add(packet.len())
            .ok_or_else(|| format!("network packet extent"))?;
        let tail_offset = packet_end
            .checked_add(7)
            .map(|n| n & !7)
            .ok_or_else(|| format!("network tail alignment"))?;
        let length = tail_offset
            .checked_add(tail.len())
            .filter(|&n| n <= i32::MAX as usize)
            .ok_or_else(|| format!("network address extent"))?;
        // SAFETY: This creates a fresh, private RW mapping with an OS-selected
        // address. Its complete extent belongs to this owner until Drop.
        let raw = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                length,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_32BIT,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(format!(
                "network mapping: {}",
                std::io::Error::last_os_error()
            ));
        }
        let fits = (raw as usize)
            .checked_add(length)
            .is_some_and(|end| end <= u32::MAX as usize);
        let Some(address) = NonNull::new(raw).filter(|_| fits) else {
            // SAFETY: mmap returned this live allocation and its exact extent.
            unsafe {
                libc::munmap(raw, length);
            }
            return Err(format!("network mapping exceeds UAPI address width"));
        };
        let mut memory = Self {
            address,
            length,
            packet: packet_offset,
            packet_length: packet.len(),
            tail: tail_offset,
        };
        let start = address.as_ptr() as usize + packet_offset;
        let data = (start + data_offset) as u32;
        let metadata = (start + metadata_offset) as u32;
        let end = (start + packet.len()) as u32;
        let bytes = memory.memory_mut();
        bytes[..context_bytes].copy_from_slice(fields);
        bytes[packet_offset..packet_end].copy_from_slice(packet);
        bytes[tail_offset..].copy_from_slice(tail);
        let offsets = match kind {
            NetworkContext::Skb => [76, 80, 140],
            NetworkContext::Xdp => [0, 4, 8],
        };
        for (offset, value) in offsets.into_iter().zip([data, end, metadata]) {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        Ok(memory)
    }

    /// Resolves pseudo-map-value operands into this owner's live allocation.
    /// The returned image retains these addresses and shares this owner's
    /// lifetime requirement when passed to native execution.
    pub fn map_image(
        &self,
        image: &[Insn],
        regions: &[MapRegion],
    ) -> Result<Vec<Insn>, String> {
        let mut words = image.to_vec();
        let mut pc = 0;
        while pc < words.len() {
            let word = words[pc];
            if word.opcode != 0x18 {
                pc += 1;
                continue;
            }
            if pc + 1 == words.len() {
                return Err(format!("map image continuation"));
            }
            let source = word.registers >> 4;
            if source == 0 {
                pc += 2;
                continue;
            }
            if source != 2 {
                return Err(format!("native map operand kind {source}"));
            }
            let mut candidates =
                regions.iter().filter(|m| m.fd == word.immediate);
            let region = candidates.next().ok_or_else(|| {
                format!("native map descriptor {}", word.immediate)
            })?;
            if candidates.next().is_some() {
                return Err(format!("native map descriptor ambiguity"));
            }
            let offset = words[pc + 1].immediate as u32 as usize;
            if offset >= region.length
                || region
                    .offset
                    .checked_add(region.length)
                    .is_none_or(|n| n > self.length - self.tail)
            {
                return Err(format!("native map storage bounds"));
            }
            let address = self.address.as_ptr() as usize
                + self.tail
                + region.offset
                + offset;
            words[pc].registers &= 15;
            words[pc].immediate = address as i32;
            words[pc + 1].immediate = (address as u64 >> 32) as i32;
            pc += 2;
        }
        Ok(words)
    }

    pub fn tail(&self) -> &[u8] {
        // SAFETY: The aligned tail belongs to this initialized live mapping.
        unsafe {
            core::slice::from_raw_parts(
                self.address.as_ptr().cast::<u8>().add(self.tail),
                self.length - self.tail,
            )
        }
    }

    pub fn memory_mut(&mut self) -> &mut [u8] {
        // SAFETY: Exclusive access to the owner grants exclusive access to
        // its initialized mapping. The slice stays within the live extent.
        unsafe {
            core::slice::from_raw_parts_mut(
                self.address.as_ptr().cast(),
                self.length,
            )
        }
    }

    pub fn packet(&self) -> &[u8] {
        // SAFETY: The packet lies within this owner's initialized mapping.
        unsafe {
            core::slice::from_raw_parts(
                self.address.as_ptr().cast::<u8>().add(self.packet),
                self.packet_length,
            )
        }
    }
}

impl Drop for NetworkMemory {
    fn drop(&mut self) {
        // SAFETY: This owner holds the original live mmap allocation.
        unsafe {
            libc::munmap(self.address.as_ptr(), self.length);
        }
    }
}
