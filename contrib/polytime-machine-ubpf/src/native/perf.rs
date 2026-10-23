//! Synchronous PERF_SAMPLE_RAW output with owned per-event circular storage.

use super::{
    NativeHelper,
    linux::{MemoryContext, memory_helper},
};
use core::{ffi::c_void, ptr};
use std::{collections::BTreeSet, string::String, vec::Vec};

pub struct PerfMap {
    pub handle: u64,
    /// Each occupied entry identifies an event in the invocation's event list.
    pub entries: Vec<Option<usize>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PerfRecord {
    /// The byte array includes the UAPI raw field's alignment padding.
    Sample(Vec<u8>),
    Lost {
        id: u64,
        count: u64,
    },
}

pub struct PerfEvent {
    pub id: u64,
    pub kind: u32,
    pub config: u64,
    /// The CPU on which the event is active; inactive events carry None.
    pub cpu: Option<u32>,
    bytes: Vec<u8>,
    consumer: u64,
    producer: u64,
    lost: u64,
    total_lost: u64,
}

impl PerfEvent {
    /// Creates an ordinary forward ring with PERF_SAMPLE_RAW and sample_id_all
    /// cleared. Other sample layouts use a separate output owner.
    pub fn new(
        id: u64,
        kind: u32,
        config: u64,
        cpu: Option<u32>,
        capacity: usize,
    ) -> Result<Self, String> {
        if capacity < 8
            || !capacity.is_power_of_two()
            || capacity > u32::MAX as usize
        {
            return Err("performance event ring capacity".into());
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(capacity)
            .map_err(|_| "performance event ring allocation")?;
        bytes.resize(capacity, 0);
        Ok(Self {
            id,
            kind,
            config,
            cpu,
            bytes,
            consumer: 0,
            producer: 0,
            lost: 0,
            total_lost: 0,
        })
    }

    pub fn positions(&self) -> (u64, u64) {
        (self.consumer, self.producer)
    }

    pub fn pending_lost(&self) -> u64 {
        self.lost
    }

    pub fn total_lost(&self) -> u64 {
        self.total_lost
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn restore(
        &mut self,
        consumer: u64,
        producer: u64,
        lost: u64,
        total_lost: u64,
        bytes: &[u8],
    ) -> Result<(), String> {
        if bytes.len() != self.bytes.len()
            || consumer % 8 != 0
            || producer % 8 != 0
            || producer.wrapping_sub(consumer) >= bytes.len() as u64
        {
            return Err("performance event ring positions".into());
        }
        self.bytes.copy_from_slice(bytes);
        self.consumer = consumer;
        self.producer = producer;
        self.lost = lost;
        self.total_lost = total_lost;
        self.records()?;
        Ok(())
    }

    fn read(&self, at: u64, size: usize) -> Vec<u8> {
        (0..size)
            .map(|i| {
                self.bytes[at.wrapping_add(i as u64) as usize
                    & (self.bytes.len() - 1)]
            })
            .collect()
    }

    pub fn records(&self) -> Result<Vec<PerfRecord>, String> {
        let mut at = self.consumer;
        let mut output = Vec::new();
        while at != self.producer {
            let header = self.read(at, 8);
            let kind = u32::from_ne_bytes(header[..4].try_into().unwrap());
            let size =
                u16::from_ne_bytes(header[6..8].try_into().unwrap()) as usize;
            if size < 8
                || size % 8 != 0
                || size as u64 > self.producer.wrapping_sub(at)
            {
                return Err("performance event record extent".into());
            }
            match kind {
                9 if size >= 16 => {
                    let length = u32::from_ne_bytes(
                        self.read(at.wrapping_add(8), 4).try_into().unwrap(),
                    ) as usize;
                    if length + 12 != size {
                        return Err("performance raw record extent".into());
                    }
                    output.push(PerfRecord::Sample(
                        self.read(at.wrapping_add(12), length),
                    ));
                }
                2 if size == 24 => {
                    let data = self.read(at.wrapping_add(8), 16);
                    output.push(PerfRecord::Lost {
                        id: u64::from_ne_bytes(data[..8].try_into().unwrap()),
                        count: u64::from_ne_bytes(
                            data[8..].try_into().unwrap(),
                        ),
                    });
                }
                _ => return Err("performance event record layout".into()),
            }
            at = at.wrapping_add(size as u64);
        }
        Ok(output)
    }

    pub fn consume(&mut self) {
        self.consumer = self.producer;
    }

    fn put(&mut self, bytes: &[u8]) {
        let mask = self.bytes.len() - 1;
        for &value in bytes {
            self.bytes[self.producer as usize & mask] = value;
            self.producer = self.producer.wrapping_add(1);
        }
    }

    fn output(&mut self, data: &[u8], packet: &[u8]) -> Result<u64, ()> {
        let raw_size = data.len().checked_add(packet.len()).ok_or(())?;
        let size = raw_size.checked_add(19).ok_or(())? & !7;
        // The native owner preserves an explicit coverage outcome for records
        // beyond the UAPI header size.
        if size > u16::MAX as usize {
            return Err(());
        }
        let required = size + if self.lost == 0 { 0 } else { 24 };
        let used = self.producer.wrapping_sub(self.consumer) as usize;
        if required >= self.bytes.len() - used {
            self.lost = self.lost.wrapping_add(1);
            self.total_lost = self.total_lost.wrapping_add(1);
            return Ok((-libc::ENOSPC as i64) as u64);
        }
        if self.lost != 0 {
            self.put(&2u32.to_ne_bytes());
            self.put(&0u16.to_ne_bytes());
            self.put(&24u16.to_ne_bytes());
            self.put(&self.id.to_ne_bytes());
            self.put(&self.lost.to_ne_bytes());
            self.lost = 0;
        }
        self.put(&9u32.to_ne_bytes());
        self.put(&1u16.to_ne_bytes());
        self.put(&(size as u16).to_ne_bytes());
        self.put(&((size - 12) as u32).to_ne_bytes());
        self.put(data);
        self.put(packet);
        self.producer =
            self.producer.wrapping_add((size - 12 - raw_size) as u64);
        Ok(0)
    }
}

pub struct PerfContext<'a> {
    maps: &'a [PerfMap],
    events: &'a mut [PerfEvent],
    memory: MemoryContext,
    program: u32,
    context: u64,
    cpu: u32,
    packet: *const u8,
    packet_length: usize,
    data_offset: usize,
    network_offset: usize,
    link_offset: Option<usize>,
    xdp: Option<super::xdp::XdpBuffer>,
    skb: Option<super::skb::SkbBuffer>,
}

impl<'a> PerfContext<'a> {
    /// # Safety
    /// MemoryContext's ownership requirements hold throughout the invocation.
    /// Packet storage contains initialized bytes, stays live, and is disjoint
    /// from every event ring. The program's admitted arguments refer to the
    /// provided context, data and stack. Helpers execute synchronously with
    /// exclusive access to this owner.
    pub unsafe fn new(
        maps: &'a [PerfMap],
        events: &'a mut [PerfEvent],
        memory: MemoryContext,
        program: u32,
        context: u64,
        cpu: u32,
        packet: *const u8,
        packet_length: usize,
    ) -> Result<Self, String> {
        let mut handles = BTreeSet::new();
        if packet.is_null() && packet_length != 0
            || (packet as usize).checked_add(packet_length).is_none()
        {
            return Err("performance packet extent".into());
        }
        for map in maps {
            if map.handle == 0
                || !handles.insert(map.handle)
                || map.entries.iter().flatten().any(|&i| i >= events.len())
            {
                return Err("performance map identity or entry".into());
            }
        }
        Ok(Self {
            maps,
            events,
            memory,
            program,
            context,
            cpu,
            packet,
            packet_length,
            data_offset: 0,
            network_offset: 0,
            link_offset: None,
            xdp: None,
            skb: None,
        })
    }

    pub fn set_packet_headers(
        &mut self,
        data: usize,
        network: usize,
        link: Option<usize>,
    ) -> Result<(), String> {
        if data > self.packet_length
            || network > self.packet_length
            || link.is_some_and(|offset| offset > self.packet_length)
        {
            return Err("packet header extent".into());
        }
        self.data_offset = data;
        self.network_offset = network;
        self.link_offset = link;
        Ok(())
    }

    fn packet_span(
        &self,
    ) -> Option<(usize, usize, usize, Option<usize>, usize)> {
        if let Some(buffer) = self.xdp {
            let (data, end, meta) = unsafe { buffer.positions() }?;
            Some((meta, data, data, None, end))
        } else if let Some(buffer) = self.skb {
            let (data, end) = unsafe { buffer.positions() }?;
            Some((data, data, data + 14, Some(data), end))
        } else {
            let base = self.packet as usize;
            Some((
                base,
                base + self.data_offset,
                base + self.network_offset,
                self.link_offset.map(|offset| base + offset),
                base + self.packet_length,
            ))
        }
    }

    fn read_address(&self, address: u64, length: usize) -> Option<*const u8> {
        if let Some(pointer) = self.memory.address(address, length) {
            return Some(pointer);
        }
        let (start, _, _, _, end) = self.packet_span()?;
        let address = usize::try_from(address).ok()?;
        (address >= start && address <= end && length <= end - address)
            .then_some(address as *const u8)
    }

    /// # Safety
    /// Buffer keeps its allocation live and exclusively owned, with packet
    /// storage disjoint from the event rings throughout the invocation.
    pub unsafe fn set_xdp(
        &mut self,
        buffer: super::xdp::XdpBuffer,
    ) -> Result<(), String> {
        if self.program != 6 || self.context != buffer.context() {
            return Err("performance XDP context identity".into());
        }
        unsafe { buffer.positions() }.ok_or("performance XDP geometry")?;
        self.xdp = Some(buffer);
        Ok(())
    }

    /// # Safety
    /// Buffer keeps its exclusively owned storage live and disjoint from
    /// event rings throughout the synchronous invocation.
    pub unsafe fn set_skb(
        &mut self,
        buffer: super::skb::SkbBuffer,
    ) -> Result<(), String> {
        if !matches!(self.program, 3 | 4) || self.context != buffer.context() {
            return Err("performance skb context identity".into());
        }
        unsafe { buffer.positions() }.ok_or("performance skb geometry")?;
        self.skb = Some(buffer);
        Ok(())
    }
}

/// # Safety
/// Owner points to a live exclusively borrowed PerfContext; arguments holds
/// five words and status points to writable storage, as required by
/// NativeHelper.
pub unsafe extern "C" fn perf_helper(
    owner: *mut c_void,
    ordinal: u32,
    arguments: *const u64,
    status: *mut u32,
) -> u64 {
    if owner.is_null() {
        unsafe {
            *status = 4;
        }
        return 0;
    }
    let owner = unsafe { &mut *owner.cast::<PerfContext<'_>>() };
    let args = unsafe { core::slice::from_raw_parts(arguments, 5) };
    if ordinal == 28 {
        let mut buffers: [&[u8]; 2] = [&[], &[]];
        for (index, register) in [0, 2].into_iter().enumerate() {
            let length = args[register + 1] as u32 as usize;
            if length == 0 {
                continue;
            }
            let Some(pointer) = owner.read_address(args[register], length)
            else {
                unsafe {
                    *status = 5;
                }
                return 0;
            };
            buffers[index] =
                unsafe { core::slice::from_raw_parts(pointer, length) };
        }
        return super::linux::checksum_difference(
            buffers[0],
            buffers[1],
            args[4] as u32,
        );
    }
    if matches!(ordinal, 26 | 68) {
        if args[0] != owner.context {
            unsafe {
                *status = 5;
            }
            return 0;
        }
        let length = args[3] as u32 as usize;
        let Some(destination) = owner.memory.address(args[2], length) else {
            unsafe {
                *status = 5;
            }
            return 0;
        };
        let Some((_, data, network, link, end)) = owner.packet_span() else {
            unsafe {
                *status = 5;
            }
            return 0;
        };
        let offset = args[1] as u32;
        let base = if ordinal == 26 {
            (offset <= i32::MAX as u32).then_some(data)
        } else if offset > u16::MAX as u32 {
            None
        } else {
            match args[4] as u32 {
                0 => link,
                1 => Some(network),
                _ => None,
            }
        };
        let source = base
            .and_then(|base| base.checked_add(offset as usize))
            .filter(|&source| source <= end && length <= end - source);
        if let Some(source) = source {
            unsafe {
                ptr::copy(source as *const u8, destination, length);
            }
            return 0;
        }
        unsafe {
            ptr::write_bytes(destination, 0, length);
        }
        return (-libc::EFAULT as i64) as u64;
    }
    if ordinal != 25 {
        return unsafe {
            memory_helper(
                (&mut owner.memory as *mut MemoryContext).cast(),
                ordinal,
                arguments,
                status,
            )
        };
    }
    let args = unsafe { core::slice::from_raw_parts(arguments, 5) };
    if args[0] != owner.context {
        unsafe {
            *status = 5;
        }
        return 0;
    }
    let packet_output =
        matches!(owner.program, 1 | 3 | 4 | 6 | 8 | 10 | 11 | 12 | 14 | 19);
    let mask = if packet_output {
        (0xfffffu64 << 32) | u32::MAX as u64
    } else {
        u32::MAX as u64
    };
    if args[2] & !mask != 0 {
        return (-libc::EINVAL as i64) as u64;
    }
    let packet_length = if packet_output {
        (args[2] >> 32) as usize
    } else {
        0
    };
    let (packet, available) = if let Some(buffer) = owner.xdp {
        let Some((data, end, _)) = (unsafe { buffer.positions() }) else {
            unsafe {
                *status = 5;
            }
            return 0;
        };
        (data as *const u8, end - data)
    } else if let Some(buffer) = owner.skb {
        let Some((data, end)) = (unsafe { buffer.positions() }) else {
            unsafe {
                *status = 5;
            }
            return 0;
        };
        (data as *const u8, end - data)
    } else {
        (
            unsafe { owner.packet.add(owner.data_offset) },
            owner.packet_length - owner.data_offset,
        )
    };
    if packet_length > available {
        return (-libc::EFAULT as i64) as u64;
    }
    let Some(map) = owner.maps.iter().find(|m| m.handle == args[1]) else {
        unsafe {
            *status = 5;
        }
        return 0;
    };
    let index = if args[2] as u32 == u32::MAX {
        owner.cpu
    } else {
        args[2] as u32
    } as usize;
    let Some(entry) = map.entries.get(index) else {
        return (-libc::E2BIG as i64) as u64;
    };
    let Some(index) = *entry else {
        return (-libc::ENOENT as i64) as u64;
    };
    let event = &mut owner.events[index];
    if event.kind != 1 || event.config != 10 {
        return (-libc::EINVAL as i64) as u64;
    }
    if event.cpu != Some(owner.cpu) {
        return (-libc::EOPNOTSUPP as i64) as u64;
    }
    let Ok(length) = usize::try_from(args[4]) else {
        unsafe {
            *status = 5;
        }
        return 0;
    };
    let Some(data) = owner.memory.address(args[3], length) else {
        unsafe {
            *status = 5;
        }
        return 0;
    };
    let data = unsafe { core::slice::from_raw_parts(data, length) };
    let packet = if packet_length == 0 {
        &[]
    } else {
        unsafe { core::slice::from_raw_parts(packet, packet_length) }
    };
    match event.output(data, packet) {
        Ok(value) => value,
        Err(()) => {
            unsafe {
                ptr::write(status, 4);
            }
            0
        }
    }
}

const _: NativeHelper = perf_helper;
