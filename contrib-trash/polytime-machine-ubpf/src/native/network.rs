//! Linux network context and packet storage for canonical native BPF images.
//!
//! Low-address storage preserves the UAPI's 32-bit packet pointer fields while
//! keeping the submitted instruction bytes intact. The caller supplies the
//! context's scalar fields and the packet and metadata starting offsets.

use super::skb::{SkbBuffer, SkbHeaders};
use super::xdp::{XdpBuffer, XdpFragment, XdpFragments, XdpLayout};
use core::{ffi::c_void, ptr::NonNull};
use polytime_machine_ebpf::Insn;
use std::{boxed::Box, format, string::String, vec::Vec};

#[derive(Copy, Clone, Debug)]
pub enum NetworkContext {
    Skb,
    Xdp,
    Raw,
}

pub struct NetworkMemory {
    address: NonNull<c_void>,
    length: usize,
    packet: usize,
    packet_length: usize,
    data_offset: usize,
    tail: usize,
    xdp: Option<XdpBuffer>,
    xdp_fragments: Option<Box<XdpFragments>>,
    skb: Option<SkbBuffer>,
    skb_headers: Option<Box<SkbHeaders>>,
    flow: Option<FlowInput>,
}

struct FlowInput {
    network_offset: u16,
    protocol: [u8; 2],
    flags: u32,
}

/// One map value inside the owned mapping's tail storage.
#[derive(Copy, Clone, Debug)]
pub struct MapRegion {
    pub fd: i32,
    pub offset: usize,
    pub length: usize,
}

#[derive(Copy, Clone, Debug)]
pub struct MapHandle {
    pub fd: i32,
    pub handle: u64,
}

#[derive(Copy, Clone, Debug)]
pub struct KernelSymbol {
    pub fd: i32,
    pub id: u32,
    pub address: u64,
}

impl NetworkMemory {
    pub fn with_flow_dissector(
        packet: &[u8],
        network_offset: u16,
        protocol: [u8; 2],
        flags: u32,
        tail: &[u8],
    ) -> Result<Self, String> {
        if usize::from(network_offset) > packet.len()
            || packet.len() > usize::from(u16::MAX)
        {
            return Err("flow packet extent".into());
        }
        let mut memory = Self::with_tail(
            NetworkContext::Skb,
            &[0; 192],
            packet,
            0,
            0,
            tail,
        )?;
        let keys = memory.address.as_ptr() as u64 + 192;
        memory.memory_mut()[144..152].copy_from_slice(&keys.to_ne_bytes());
        memory.flow = Some(FlowInput {
            network_offset,
            protocol,
            flags,
        });
        memory.reset_flow_dissector()?;
        Ok(memory)
    }

    pub fn reset_flow_dissector(&mut self) -> Result<(), String> {
        let input = self.flow.as_ref().ok_or("flow invocation owner")?;
        let mut keys = [0; 56];
        keys[..2].copy_from_slice(&input.network_offset.to_ne_bytes());
        keys[2..4].copy_from_slice(&input.network_offset.to_ne_bytes());
        keys[10..12].copy_from_slice(&input.protocol);
        keys[48..52].copy_from_slice(&input.flags.to_ne_bytes());
        self.memory_mut()[192..248].copy_from_slice(&keys);
        Ok(())
    }

    pub fn flow_keys_output(&mut self) -> Result<[u8; 56], String> {
        let lower = self
            .flow
            .as_ref()
            .ok_or("flow invocation owner")?
            .network_offset;
        let upper = self.packet_length as u16;
        let keys = &mut self.memory_mut()[192..248];
        let network =
            u16::from_ne_bytes([keys[0], keys[1]]).clamp(lower, upper);
        let transport =
            u16::from_ne_bytes([keys[2], keys[3]]).clamp(network, upper);
        keys[..2].copy_from_slice(&network.to_ne_bytes());
        keys[2..4].copy_from_slice(&transport.to_ne_bytes());
        Ok(keys.try_into().unwrap())
    }

    pub fn with_raw_context(
        fields: &[u8],
        tail: &[u8],
    ) -> Result<Self, String> {
        Self::with_tail(NetworkContext::Raw, fields, &[], 0, 0, tail)
    }

    pub fn with_raw_packet(
        fields: &[u8],
        packet: &[u8],
        tail: &[u8],
    ) -> Result<Self, String> {
        Self::with_tail(NetworkContext::Raw, fields, packet, 0, 0, tail)
    }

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
        Self::allocate(
            kind,
            fields,
            packet,
            data_offset,
            metadata_offset,
            tail,
            (None, None, None),
        )
    }

    pub fn with_xdp_frame(
        fields: &[u8],
        packet: &[u8],
        data_offset: usize,
        metadata_offset: usize,
        tail: &[u8],
        layout: XdpLayout,
    ) -> Result<Self, String> {
        Self::allocate(
            NetworkContext::Xdp,
            fields,
            packet,
            data_offset,
            metadata_offset,
            tail,
            (Some(layout), None, None),
        )
    }

    pub fn with_xdp_fragments(
        fields: &[u8],
        packet: &[u8],
        data_offset: usize,
        metadata_offset: usize,
        linear_length: usize,
        tail: &[u8],
        layout: XdpLayout,
    ) -> Result<Self, String> {
        Self::allocate(
            NetworkContext::Xdp,
            fields,
            packet,
            data_offset,
            metadata_offset,
            tail,
            (Some(layout), None, Some(linear_length)),
        )
    }

    pub fn with_skb_frame(
        fields: &[u8],
        packet: &[u8],
        tail: &[u8],
        headroom: usize,
    ) -> Result<Self, String> {
        Self::allocate(
            NetworkContext::Skb,
            fields,
            packet,
            0,
            0,
            tail,
            (None, Some(headroom), None),
        )
    }

    pub fn with_skb_segments(
        fields: &[u8],
        packet: &[u8],
        data_offset: usize,
        linear_length: usize,
        tail: &[u8],
    ) -> Result<Self, String> {
        if linear_length < data_offset || linear_length > packet.len() {
            return Err("skb linear payload extent".into());
        }
        let mut memory = Self::with_tail(
            NetworkContext::Skb,
            fields,
            packet,
            data_offset,
            data_offset,
            tail,
        )?;
        let context = memory.address.as_ptr().cast::<u8>();
        let start = context as usize + memory.packet;
        memory.memory_mut()[80..84]
            .copy_from_slice(&((start + linear_length) as u32).to_ne_bytes());
        // SAFETY: This owner retains the complete context and frame mapping.
        memory.skb = Some(unsafe {
            SkbBuffer::with_segments(
                context,
                start as *mut u8,
                (start + packet.len()) as *mut u8,
                data_offset,
            )
        }?);
        Ok(memory)
    }

    pub fn with_skb_headroom(
        fields: &[u8],
        packet: &[u8],
        data_offset: usize,
        linear_length: usize,
        tail: &[u8],
        headroom: usize,
        maximum_length: u32,
    ) -> Result<Self, String> {
        if linear_length < data_offset || linear_length > packet.len() {
            return Err("skb linear payload extent".into());
        }
        let mut memory = Self::allocate(
            NetworkContext::Skb,
            fields,
            packet,
            data_offset,
            data_offset,
            tail,
            (None, Some(headroom), None),
        )?;
        let context = memory.address.as_ptr().cast::<u8>();
        let start = context as usize + memory.packet;
        memory.memory_mut()[80..84]
            .copy_from_slice(&((start + linear_length) as u32).to_ne_bytes());
        // SAFETY: This owner keeps the complete packet and its shared header
        // state at stable addresses throughout all synchronous helper calls.
        let mut buffer = unsafe {
            SkbBuffer::with_segments(
                context,
                context.add(258),
                (start + packet.len()) as *mut u8,
                data_offset,
            )
        }?;
        let mut headers = Box::new(
            unsafe { buffer.initial_headers(maximum_length) }
                .ok_or("skb initial header positions")?,
        );
        unsafe {
            buffer.attach_headers(&mut *headers);
        }
        memory.skb = Some(buffer);
        memory.skb_headers = Some(headers);
        Ok(memory)
    }

    fn allocate(
        kind: NetworkContext,
        fields: &[u8],
        packet: &[u8],
        data_offset: usize,
        metadata_offset: usize,
        tail: &[u8],
        frame: (Option<XdpLayout>, Option<usize>, Option<usize>),
    ) -> Result<Self, String> {
        let (layout, skb_headroom, linear_length) = frame;
        let context_bytes = match kind {
            NetworkContext::Skb => 192,
            NetworkContext::Xdp => 24,
            NetworkContext::Raw => fields.len(),
        };
        let linear_length = linear_length.unwrap_or(packet.len());
        if fields.len() != context_bytes
            || metadata_offset > data_offset
            || data_offset > linear_length
            || linear_length > packet.len()
            || linear_length != packet.len() && layout.is_none()
            || matches!(kind, NetworkContext::Raw)
                && (layout.is_some() || skb_headroom.is_some())
        {
            return Err(format!(
                "network context dimensions: {} / {context_bytes}",
                fields.len()
            ));
        }
        let hard_start = 66usize;
        let packet_offset = if matches!(kind, NetworkContext::Raw) {
            context_bytes
                .max(1)
                .checked_add(7)
                .map(|n| n & !7)
                .ok_or("raw context extent")?
        } else if let Some(layout) = layout {
            hard_start
                .checked_add(
                    layout
                        .headroom
                        .checked_sub(data_offset)
                        .ok_or("XDP metadata headroom")?,
                )
                .ok_or("XDP headroom extent")?
        } else {
            258usize
                .checked_add(skb_headroom.unwrap_or(0))
                .ok_or("skb headroom extent")?
        };
        let packet_end = packet_offset
            .checked_add(linear_length)
            .ok_or_else(|| String::from("network packet extent"))?;
        let frame = if let Some(layout) = layout {
            let end = hard_start
                .checked_add(layout.frame_bytes)
                .ok_or("XDP frame extent")?;
            let upper = end
                .checked_sub(layout.reserved_tail_bytes)
                .ok_or("XDP reserved tail extent")?;
            let lower = hard_start
                .checked_add(layout.frame_prefix_bytes)
                .ok_or("XDP prefix extent")?;
            if lower > packet_offset + metadata_offset
                || packet_end > upper
                || data_offset - metadata_offset > layout.metadata_limit
                || !(data_offset - metadata_offset).is_multiple_of(4)
            {
                return Err("XDP frame geometry".into());
            }
            Some((lower, upper, end))
        } else {
            None
        };
        let fragment_offset = frame
            .map_or(packet_end, |(_, _, end)| end)
            .checked_add(7)
            .map(|n| n & !7)
            .ok_or_else(|| String::from("network tail alignment"))?;
        let fragment_length = packet.len() - linear_length;
        let fragment_capacity = if fragment_length == 0 {
            0
        } else {
            let page = layout.ok_or("XDP fragment layout")?.frame_bytes;
            if page == 0 {
                return Err("XDP fragment page size".into());
            }
            fragment_length
                .checked_next_multiple_of(page)
                .ok_or("XDP fragment allocation")?
        };
        let tail_offset = fragment_offset
            .checked_add(fragment_capacity)
            .ok_or("XDP fragment tail extent")?;
        let length = tail_offset
            .checked_add(tail.len())
            .filter(|&n| n <= i32::MAX as usize)
            .ok_or_else(|| String::from("network address extent"))?;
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
            return Err("network mapping exceeds UAPI address width".into());
        };
        let mut memory = Self {
            address,
            length,
            packet: packet_offset,
            packet_length: linear_length,
            data_offset,
            tail: tail_offset,
            xdp: None,
            xdp_fragments: None,
            skb: None,
            skb_headers: None,
            flow: None,
        };
        let start = address.as_ptr() as usize + packet_offset;
        let data = (start + data_offset) as u32;
        let metadata = (start + metadata_offset) as u32;
        let end = (start + linear_length) as u32;
        let bytes = memory.memory_mut();
        bytes[..context_bytes].copy_from_slice(fields);
        bytes[packet_offset..packet_end]
            .copy_from_slice(&packet[..linear_length]);
        bytes[fragment_offset..fragment_offset + fragment_length]
            .copy_from_slice(&packet[linear_length..]);
        bytes[tail_offset..].copy_from_slice(tail);
        let offsets: &[usize] = match kind {
            NetworkContext::Skb => &[76, 80, 140],
            NetworkContext::Xdp => &[0, 4, 8],
            NetworkContext::Raw => &[],
        };
        for (&offset, value) in offsets.iter().zip([data, end, metadata]) {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        if let (Some(layout), Some((lower, upper, _))) = (layout, frame) {
            // SAFETY: The private mapping owns the context and disjoint
            // initialized packet extent until this owner is dropped.
            memory.xdp = Some(unsafe {
                XdpBuffer::new(
                    address.as_ptr().cast(),
                    address.as_ptr().cast::<u8>().add(lower),
                    address.as_ptr().cast::<u8>().add(upper),
                    layout.metadata_limit,
                )
            }?);
            if fragment_length != 0 {
                let mut entries = Vec::new();
                let mut consumed = 0;
                while consumed < fragment_length {
                    let count =
                        (fragment_length - consumed).min(layout.frame_bytes);
                    entries.push(XdpFragment {
                        data: address.as_ptr() as usize
                            + fragment_offset
                            + consumed,
                        length: count,
                        capacity: layout.frame_bytes,
                    });
                    consumed += count;
                }
                let mut fragments = Box::new(XdpFragments { entries });
                unsafe {
                    memory
                        .xdp
                        .as_mut()
                        .unwrap()
                        .attach_fragments(&mut *fragments)?;
                }
                memory.xdp_fragments = Some(fragments);
            }
        }
        if skb_headroom.is_some() {
            memory.skb = Some(unsafe {
                SkbBuffer::new(
                    address.as_ptr().cast(),
                    address.as_ptr().cast::<u8>().add(258),
                    address.as_ptr().cast::<u8>().add(packet_end),
                )
            }?);
        }
        Ok(memory)
    }

    pub fn xdp_buffer(&self) -> Option<XdpBuffer> {
        self.xdp
    }

    pub fn skb_buffer(&self) -> Option<SkbBuffer> {
        self.skb
    }

    pub fn skb_output(&self) -> Result<&[u8], String> {
        let buffer = self.skb.ok_or("skb frame owner")?;
        // SAFETY: Immutable access retains this owner's initialized allocation.
        let (data, _, end) =
            unsafe { buffer.payload() }.ok_or("skb output geometry")?;
        Ok(unsafe {
            core::slice::from_raw_parts(data as *const u8, end - data)
        })
    }

    pub fn xdp_output(&self) -> Result<Vec<u8>, String> {
        let buffer = self.xdp.ok_or("XDP frame owner")?;
        // SAFETY: This owner retains the complete allocation and immutable
        // access excludes a concurrent native invocation through memory_mut.
        let (data, end, metadata) =
            unsafe { buffer.positions() }.ok_or("XDP output geometry")?;
        let start = metadata.min(data);
        let mut output = unsafe {
            core::slice::from_raw_parts(start as *const u8, end - start)
        }
        .to_vec();
        unsafe {
            buffer.append_fragments(&mut output);
        }
        Ok(output)
    }

    /// Resolves pseudo-map-value operands into this owner's live allocation.
    /// The returned image retains these addresses and shares this owner's
    /// lifetime requirement when passed to native execution.
    pub fn map_image(
        &self,
        image: &[Insn],
        regions: &[MapRegion],
    ) -> Result<Vec<Insn>, String> {
        self.map_image_with_handles(image, regions, &[])
    }

    /// Resolves both map descriptors and direct map value operands.
    pub fn map_image_with_handles(
        &self,
        image: &[Insn],
        regions: &[MapRegion],
        handles: &[MapHandle],
    ) -> Result<Vec<Insn>, String> {
        self.map_image_with_symbols(image, regions, handles, &[])
    }

    pub fn map_image_with_symbols(
        &self,
        image: &[Insn],
        regions: &[MapRegion],
        handles: &[MapHandle],
        symbols: &[KernelSymbol],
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
                return Err("map image continuation".into());
            }
            let source = word.registers >> 4;
            if matches!(source, 0 | 4) {
                pc += 2;
                continue;
            }
            if source == 3 {
                let fd = words[pc + 1].immediate;
                let mut matches = symbols.iter().filter(|symbol| {
                    symbol.fd == fd && symbol.id == word.immediate as u32
                });
                let address = matches
                    .next()
                    .ok_or("native kernel symbol binding")?
                    .address;
                if address == 0 || matches.next().is_some() {
                    return Err("native kernel symbol ambiguity".into());
                }
                words[pc].registers &= 15;
                words[pc].immediate = address as i32;
                words[pc + 1].immediate = (address >> 32) as i32;
                pc += 2;
                continue;
            }
            if source == 1 {
                if words[pc + 1].immediate != 0 {
                    return Err("native map handle continuation".into());
                }
                let mut matches =
                    handles.iter().filter(|m| m.fd == word.immediate);
                let handle = matches
                    .next()
                    .ok_or_else(|| String::from("native map handle"))?
                    .handle;
                if handle == 0 || matches.next().is_some() {
                    return Err("native map handle ambiguity".into());
                }
                words[pc].registers &= 15;
                words[pc].immediate = handle as i32;
                words[pc + 1].immediate = (handle >> 32) as i32;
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
                return Err("native map descriptor ambiguity".into());
            }
            let offset = words[pc + 1].immediate as u32 as usize;
            if offset >= region.length
                || region
                    .offset
                    .checked_add(region.length)
                    .is_none_or(|n| n > self.length - self.tail)
            {
                return Err("native map storage bounds".into());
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

    pub fn tail_offset(&self) -> usize {
        self.tail
    }

    pub fn packet_bounds(
        &self,
        network_offset: usize,
        link_offset: Option<usize>,
    ) -> Result<super::PacketBounds, String> {
        if network_offset > self.packet_length
            || link_offset.is_some_and(|offset| offset > self.packet_length)
        {
            return Err("packet header extent".into());
        }
        Ok(super::PacketBounds {
            start: self.packet,
            data: self.packet + self.data_offset,
            network: self.packet + network_offset,
            link: link_offset.map(|offset| self.packet + offset),
            end: self.packet + self.packet_length,
        })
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
