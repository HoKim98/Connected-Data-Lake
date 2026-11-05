//! Synchronous PERF_SAMPLE_RAW output with owned per-event circular storage.

pub use super::sockets::LookupSocket;
use super::{
    NativeHelper,
    linux::{MemoryContext, memory_helper},
};
use core::{ffi::c_void, ptr};
use std::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec::Vec,
};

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
    counter: Option<PerfCounter>,
}

#[derive(Clone, Debug)]
pub struct PerfCounter {
    pub task: Option<u32>,
    pub cpu: Option<u32>,
    pub active_cpu: Option<u32>,
    pub inherit: bool,
    pub pinned: bool,
    pub values: [u64; 3],
}

impl PerfEvent {
    pub fn with_counter(
        id: u64,
        kind: u32,
        config: u64,
        counter: PerfCounter,
    ) -> Self {
        Self {
            id,
            kind,
            config,
            cpu: counter.active_cpu,
            bytes: Vec::new(),
            consumer: 0,
            producer: 0,
            lost: 0,
            total_lost: 0,
            counter: Some(counter),
        }
    }

    pub fn counter(&self) -> Option<&PerfCounter> {
        self.counter.as_ref()
    }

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
            counter: None,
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
            || !consumer.is_multiple_of(8)
            || !producer.is_multiple_of(8)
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
                || !size.is_multiple_of(8)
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

    fn output<'a>(
        &mut self,
        data: &[u8],
        packet_length: usize,
        packet: impl Iterator<Item = &'a [u8]>,
    ) -> Result<u64, ()> {
        if self.bytes.is_empty() {
            return Err(());
        }
        let raw_size = data.len().checked_add(packet_length).ok_or(())?;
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
        let mut remaining = packet_length;
        for chunk in packet {
            let length = chunk.len().min(remaining);
            self.put(&chunk[..length]);
            remaining -= length;
            if remaining == 0 {
                break;
            }
        }
        if remaining != 0 {
            return Err(());
        }
        self.producer =
            self.producer.wrapping_add((size - 12 - raw_size) as u64);
        Ok(0)
    }
}

pub use super::flow::FlowLayout;
pub use super::tunnel::PacketEffects;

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
    xdp_object: Option<u64>,
    skb: Option<super::skb::SkbBuffer>,
    netfilter_skb: Option<u64>,
    network_namespaces: Option<BTreeSet<i32>>,
    network_cookies: Option<(u64, u64)>,
    network_devices: Option<BTreeMap<u32, (u32, u16)>>,
    sockets: Option<super::sockets::SocketTable>,
    transport_header: Option<bool>,
    flow: Option<(FlowLayout, [u64; 2])>,
    effects: PacketEffects,
    counter_task: Option<u32>,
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
            xdp_object: None,
            skb: None,
            netfilter_skb: None,
            network_namespaces: None,
            network_cookies: None,
            network_devices: None,
            sockets: None,
            transport_header: None,
            flow: None,
            effects: PacketEffects::default(),
            counter_task: None,
        })
    }

    pub fn replace_effects(&mut self, effects: PacketEffects) -> PacketEffects {
        core::mem::replace(&mut self.effects, effects)
    }

    pub fn set_counter_task(&mut self, pid: u32) {
        self.counter_task = Some(pid);
    }

    pub fn trace_messages(&self) -> &[Vec<u8>] {
        self.memory.trace_messages()
    }

    pub fn formatted_outputs(&self) -> Option<&[(u64, Vec<u8>)]> {
        self.memory.formatted_outputs()
    }

    fn counter_read(
        &self,
        handle: u64,
        flags: u64,
    ) -> Result<Result<[u64; 3], i32>, ()> {
        if flags >> 32 != 0 {
            return Ok(Err(libc::EINVAL));
        }
        let map = self
            .maps
            .iter()
            .find(|map| map.handle == handle)
            .ok_or(())?;
        let index = if flags as u32 == u32::MAX {
            self.cpu
        } else {
            flags as u32
        };
        let Some(entry) = map.entries.get(index as usize) else {
            return Ok(Err(libc::E2BIG));
        };
        let Some(index) = *entry else {
            return Ok(Err(libc::ENOENT));
        };
        let counter = self.events[index].counter.as_ref().ok_or(())?;
        if counter.inherit {
            return Ok(Err(libc::EOPNOTSUPP));
        }
        if let Some(task) = counter.task {
            if self.counter_task.ok_or(())? != task {
                return Ok(Err(libc::EINVAL));
            }
        } else if counter.cpu != Some(self.cpu) {
            return Ok(Err(libc::EINVAL));
        }
        if counter.pinned && counter.active_cpu != Some(self.cpu) {
            return Ok(Err(libc::EBUSY));
        }
        Ok(Ok(counter.values))
    }

    pub fn set_network_namespaces(
        &mut self,
        ids: BTreeSet<i32>,
    ) -> Result<(), String> {
        if ids.iter().any(|&id| id < 0) {
            return Err("relative network namespace identity".into());
        }
        self.network_namespaces = Some(ids);
        Ok(())
    }

    pub fn set_network_cookies(&mut self, initial: u64, packet: u64) {
        self.network_cookies = Some((initial, packet));
    }

    pub fn set_sockets(
        &mut self,
        sockets: Vec<LookupSocket>,
    ) -> Result<(), String> {
        if sockets.iter().any(|socket| {
            self.memory.kernel_address(socket.address, 1).is_none()
        }) {
            return Err("socket lookup memory ownership".into());
        }
        self.sockets = Some(super::sockets::SocketTable::new(sockets)?);
        Ok(())
    }

    pub fn finish_sockets(&self) -> Result<(), String> {
        self.sockets
            .as_ref()
            .map_or(Ok(()), |sockets| sockets.finish())
    }

    pub fn set_skb_transport_header(&mut self, present: bool) {
        self.transport_header = Some(present);
    }

    pub fn set_network_devices(
        &mut self,
        devices: BTreeMap<u32, (u32, u16)>,
    ) -> Result<(), String> {
        if devices.iter().any(|(&index, &(mtu, header))| {
            index == 0
                || mtu
                    .checked_add(u32::from(header))
                    .is_none_or(|length| length > i32::MAX as u32)
        }) {
            return Err("network device dimensions".into());
        }
        self.network_devices = Some(devices);
        Ok(())
    }

    pub fn set_flow(&mut self, layout: FlowLayout, key: [u64; 2]) {
        self.flow = Some((layout, key));
    }

    pub fn set_netfilter_skb(&mut self, address: u64) -> Result<(), String> {
        if self.program != 32
            || address == 0
            || self.memory.kernel_address(address, 1).is_none()
        {
            return Err("netfilter packet object binding".into());
        }
        self.netfilter_skb = Some(address);
        Ok(())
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
            let (start, data, end) = unsafe { buffer.payload() }?;
            let (network, link) = unsafe { buffer.headers() }?;
            Some((start, data, network, Some(link), end))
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
        if let Some(buffer) = self.xdp {
            return unsafe { buffer.address(address, length) }
                .map(|pointer| pointer.cast_const());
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
    /// Object names the invocation's live kernel-layout XDP view. Buffer
    /// retains the exclusive storage ownership required by set_xdp.
    pub unsafe fn set_xdp_trace(
        &mut self,
        buffer: super::xdp::XdpBuffer,
        object: u64,
    ) -> Result<(), String> {
        if !matches!(self.program, 26 | 29 | 31) || object == 0 {
            return Err("performance XDP tracing identity".into());
        }
        unsafe { buffer.positions() }.ok_or("performance XDP geometry")?;
        self.xdp = Some(buffer);
        self.xdp_object = Some(object);
        Ok(())
    }

    /// # Safety
    /// Buffer keeps its exclusively owned storage live and disjoint from
    /// event rings throughout the synchronous invocation.
    pub unsafe fn set_skb(
        &mut self,
        buffer: super::skb::SkbBuffer,
    ) -> Result<(), String> {
        if !matches!(self.program, 1 | 3 | 4 | 8 | 10 | 11 | 12)
            || self.context != buffer.context()
        {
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
    if matches!(ordinal, 22 | 55) {
        let output = if ordinal == 55 {
            let length = args[3] as u32 as usize;
            let Some(pointer) = owner.memory.address(args[2], length) else {
                unsafe { *status = 5 };
                return 0;
            };
            if length != 24 {
                unsafe { ptr::write_bytes(pointer, 0, length) };
                return (-i64::from(libc::EINVAL)) as u64;
            }
            Some(pointer)
        } else {
            None
        };
        let reading = match owner.counter_read(args[0], args[1]) {
            Ok(reading) => reading,
            Err(()) => {
                unsafe { *status = 4 };
                return 0;
            }
        };
        return match reading {
            Ok(values) => {
                if let Some(output) = output {
                    for (index, value) in values.into_iter().enumerate() {
                        unsafe {
                            ptr::write_unaligned(
                                output.add(index * 8).cast::<u64>(),
                                value,
                            )
                        };
                    }
                    0
                } else {
                    values[0]
                }
            }
            Err(error) => {
                if let Some(output) = output {
                    unsafe { ptr::write_bytes(output, 0, 24) };
                }
                (-i64::from(error)) as u64
            }
        };
    }
    if ordinal == 34 && matches!(owner.program, 3 | 4 | 10 | 11 | 12) {
        if args[0] != owner.context {
            unsafe { *status = 5 };
            return 0;
        }
        let Some((layout, key)) = &owner.flow else {
            unsafe { *status = 4 };
            return 0;
        };
        let context = owner.context as *mut u8;
        let cached =
            unsafe { ptr::read_unaligned(context.add(68).cast::<u32>()) };
        if owner.effects.flow_cached && cached != 0 {
            return u64::from(cached);
        }
        let vlan =
            unsafe { ptr::read_unaligned(context.add(20).cast::<u32>()) };
        if vlan != 0 {
            unsafe { *status = 4 };
            return 0;
        }
        let Some((_, _, network, _, end)) = owner.packet_span() else {
            unsafe { *status = 5 };
            return 0;
        };
        let protocol = u16::from_be(unsafe {
            ptr::read_unaligned(context.add(16).cast::<u16>())
        });
        let packet = unsafe {
            core::slice::from_raw_parts(network as *const u8, end - network)
        };
        match layout.value(packet, protocol, *key) {
            Ok(value) => {
                unsafe {
                    ptr::write_unaligned(context.add(68).cast::<u32>(), value)
                };
                owner.effects.flow_cached = true;
                return u64::from(value);
            }
            Err(()) => {
                unsafe { *status = 4 };
                return 0;
            }
        }
    }
    if ordinal == 122 && matches!(owner.program, 1 | 3 | 4 | 8 | 10 | 11 | 12) {
        if args[0] != 0 && args[0] != owner.context {
            unsafe { *status = 5 };
            return 0;
        }
        let Some((initial, packet)) = owner.network_cookies else {
            unsafe { *status = 4 };
            return 0;
        };
        return if args[0] == 0 { initial } else { packet };
    }
    if ordinal == 40 && matches!(owner.program, 3 | 4 | 10 | 11 | 12) {
        if args[0] != owner.context {
            unsafe { *status = 5 };
            return 0;
        }
        let Some(sum) = owner.effects.checksum.get() else {
            return (-524i64) as u64;
        };
        let (sum, carry) = sum.overflowing_add(args[1] as u32);
        let sum = sum.wrapping_add(u32::from(carry));
        owner.effects.checksum.set(Some(sum));
        return u64::from(sum);
    }
    if ordinal == 163 && matches!(owner.program, 3 | 4 | 6) {
        if args[0] != owner.context {
            unsafe { *status = 5 };
            return 0;
        }
        let flags = args[4];
        if flags & !1 != 0 || owner.program == 6 && flags != 0 {
            return (-i64::from(libc::EINVAL)) as u64;
        }
        let Some(output) = owner.memory.address(args[2], 4) else {
            unsafe { *status = 5 };
            return 0;
        };
        let input = unsafe { ptr::read_unaligned(output.cast::<u32>()) };
        let difference = args[3] as u32 as i32;
        if flags == 1 && (input != 0 || difference != 0) {
            return (-i64::from(libc::EINVAL)) as u64;
        }
        let Some(devices) = &owner.network_devices else {
            unsafe { *status = 4 };
            return 0;
        };
        let index = if args[1] as u32 == 0 {
            unsafe {
                ptr::read_unaligned(
                    (owner.context as *const u8)
                        .add(if owner.program == 6 { 12 } else { 40 })
                        .cast::<u32>(),
                )
            }
        } else {
            args[1] as u32
        };
        let Some(&(mtu, header)) = devices.get(&index) else {
            return (-i64::from(libc::ENODEV)) as u64;
        };
        let Some((_, data, _, _, end)) = owner.packet_span() else {
            unsafe { *status = 5 };
            return 0;
        };
        let length = if input == 0 {
            (end - data) as u32
        } else {
            input.wrapping_add(u32::from(header))
        };
        let length = (length as i32).wrapping_add(difference);
        let mut result = u64::from(length > (mtu + u32::from(header)) as i32);
        if result != 0 && owner.program != 6 {
            let gso = unsafe {
                ptr::read_unaligned(
                    (owner.context as *const u8).add(176).cast::<u32>(),
                )
            };
            if gso != 0 {
                if flags == 1 {
                    if owner.transport_header == Some(false) {
                        return (-i64::from(libc::EINVAL)) as u64;
                    }
                    unsafe { *status = 4 };
                    return 0;
                }
                result = 0;
            }
        }
        unsafe { ptr::write_unaligned(output.cast::<u32>(), mtu) };
        return result;
    }
    if ordinal == 135 && matches!(owner.program, 3 | 4) {
        if args[0] != owner.context {
            unsafe { *status = 5 };
            return 0;
        }
        match args[1] {
            0 => {
                return owner
                    .effects
                    .checksum_level
                    .map_or((-i64::from(libc::EACCES)) as u64, u64::from);
            }
            1 => {
                if let Some(level) = &mut owner.effects.checksum_level {
                    *level = level.saturating_add(1).min(3);
                } else if owner.effects.checksum.get().is_none() {
                    owner.effects.checksum_level = Some(0);
                }
            }
            2 => {
                owner.effects.checksum_level = owner
                    .effects
                    .checksum_level
                    .and_then(|level| level.checked_sub(1));
            }
            3 => owner.effects.checksum_level = None,
            _ => return (-i64::from(libc::EINVAL)) as u64,
        }
        return 0;
    }
    if matches!(ordinal, 84 | 85 | 99) && matches!(owner.program, 3 | 4) {
        if args[0] != owner.context {
            unsafe { *status = 5 };
            return 0;
        }
        let namespace = args[3] as i32;
        if !matches!(args[2] as u32, 12 | 36)
            || args[4] != 0
            || namespace >= 0 && args[3] > i32::MAX as u64
        {
            return 0;
        }
        if namespace >= 0
            && owner
                .network_namespaces
                .as_ref()
                .is_some_and(|ids| !ids.contains(&namespace))
        {
            return 0;
        }
        if namespace >= 0 {
            unsafe { *status = 4 };
            return 0;
        }
        let length = args[2] as u32 as usize;
        let Some(pointer) = owner.read_address(args[1], length) else {
            unsafe { *status = 5 };
            return 0;
        };
        let tuple = unsafe { core::slice::from_raw_parts(pointer, length) };
        let device = unsafe {
            ptr::read_unaligned(
                (owner.context as *const u8).add(40).cast::<u32>(),
            )
        };
        let Some(sockets) = &mut owner.sockets else {
            unsafe { *status = 4 };
            return 0;
        };
        return match sockets.lookup(
            tuple,
            ordinal != 85,
            ordinal == 99,
            device,
            owner.cpu,
        ) {
            Ok(address) => address,
            Err(()) => {
                unsafe { *status = 4 };
                0
            }
        };
    }
    if ordinal == 86 && owner.sockets.is_some() {
        return match owner.sockets.as_mut().unwrap().release(args[0]) {
            Ok(()) => 0,
            Err(()) => {
                unsafe { *status = 5 };
                0
            }
        };
    }
    if ordinal == 69 {
        if !matches!(owner.program, 3 | 4 | 6) || args[0] != owner.context {
            unsafe { *status = 5 };
            return 0;
        }
        // The UAPI bpf_fib_lookup record occupies 64 bytes. Its six flags
        // are checked before the kernel reads the parameter memory.
        if (args[2] as u32 as i32) < 64 || args[3] as u32 & !0x3f != 0 {
            return (-libc::EINVAL as i64) as u64;
        }
        let Some(parameters) = owner.read_address(args[1], 64) else {
            unsafe { *status = 5 };
            return 0;
        };
        if !matches!(unsafe { *parameters }, 2 | 10) {
            return (-libc::EAFNOSUPPORT as i64) as u64;
        }
    }
    if ordinal == 23 && matches!(owner.program, 3 | 4) {
        if args[1] & !1 != 0 {
            return 2;
        }
        owner.effects.redirect = Some((args[0] as u32, args[1]));
        return 7;
    }
    if matches!(ordinal, 20 | 21 | 29 | 30) {
        if !matches!(owner.program, 3 | 4) || args[0] != owner.context {
            unsafe { *status = 4 };
            return 0;
        }
        let size = args[2] as u32 as usize;
        let pointer = if matches!(ordinal, 21 | 30) {
            owner
                .read_address(args[1], size)
                .map(|pointer| pointer.cast_mut())
        } else {
            owner.memory.address(args[1], size)
        };
        let Some(pointer) = pointer else {
            unsafe { *status = 5 };
            return 0;
        };
        let result = match ordinal {
            21 => super::tunnel::Tunnel::new(
                unsafe { core::slice::from_raw_parts(pointer, size) },
                args[3],
            )
            .map(|tunnel| {
                owner.effects.tunnel = Some(tunnel);
                0
            }),
            20 => {
                let result = owner
                    .effects
                    .tunnel
                    .as_ref()
                    .ok_or(libc::EINVAL)
                    .and_then(|tunnel| tunnel.key(size, args[3]));
                match result {
                    Ok(bytes) => {
                        unsafe { ptr::copy(bytes.as_ptr(), pointer, size) };
                        Ok(0)
                    }
                    Err(error) => {
                        unsafe { ptr::write_bytes(pointer, 0, size) };
                        Err(error)
                    }
                }
            }
            30 => owner
                .effects
                .tunnel
                .as_mut()
                .ok_or(libc::EINVAL)
                .and_then(|tunnel| {
                    tunnel.set_options(unsafe {
                        core::slice::from_raw_parts(pointer, size)
                    })
                })
                .map(|()| 0),
            _ => {
                let result = owner
                    .effects
                    .tunnel
                    .as_ref()
                    .ok_or(libc::ENOENT)
                    .and_then(|tunnel| tunnel.options(size));
                unsafe { ptr::write_bytes(pointer, 0, size) };
                result.map(|bytes| {
                    unsafe { ptr::copy(bytes.as_ptr(), pointer, bytes.len()) };
                    bytes.len() as u64
                })
            }
        };
        return result.unwrap_or_else(|error| (-i64::from(error)) as u64);
    }
    if ordinal == 182 {
        let result = unsafe {
            super::linux::compare_strings(
                args[0],
                args[2],
                args[1] as u32,
                |address, size| {
                    owner
                        .read_address(address, size)
                        .or_else(|| owner.memory.kernel_address(address, size))
                },
            )
        };
        if let Some(value) = result {
            return value.cast_unsigned();
        }
        unsafe { *status = 5 };
        return 0;
    }
    let skb = if matches!(owner.program, 1 | 3 | 4 | 8 | 10 | 11 | 12)
        || owner.program == 32 && owner.netfilter_skb.is_some()
    {
        owner.packet_span().map(|(_, data, _, _, end)| {
            super::dynptr::LinearSkb {
                context: owner.netfilter_skb.unwrap_or(owner.context),
                data: data as *mut u8,
                length: end - data,
                readonly: !matches!(owner.program, 3 | 4 | 12 | 32),
                checksum: &owner.effects.checksum,
                metadata: if let Some(buffer) = owner.skb {
                    unsafe { buffer.metadata() }
                } else if matches!(owner.program, 3 | 4) {
                    let metadata = unsafe {
                        ptr::read_unaligned(
                            (owner.context as *const u8).add(140).cast::<u32>(),
                        )
                    } as usize;
                    (metadata == data).then_some((data as *mut u8, 0))
                } else {
                    None
                },
            }
        })
    } else {
        None
    };
    if ordinal == 9 {
        let Some(packet) =
            skb.filter(|packet| packet.context == args[0] && !packet.readonly)
        else {
            unsafe { *status = 5 };
            return 0;
        };
        let length = args[3] as u32 as usize;
        let Some(source) = owner.read_address(args[2], length) else {
            unsafe { *status = 5 };
            return 0;
        };
        return match unsafe {
            packet.store(args[1] as u32, source, length, args[4])
        } {
            Ok(value) => value,
            Err(()) => {
                unsafe { *status = 4 };
                0
            }
        };
    }
    if let Some(result) = unsafe {
        super::dynptr::dispatch(
            ordinal,
            args,
            &owner.memory,
            owner.xdp,
            skb,
            owner.program,
            owner.context,
        )
    } {
        return match result {
            Ok(value) => value,
            Err(()) => {
                unsafe { *status = 4 };
                0
            }
        };
    }
    if matches!(ordinal, 188..=190) {
        let Some(buffer) = owner.xdp.filter(|buffer| {
            if ordinal == 188 && owner.xdp_object.is_some() {
                Some(args[0]) == owner.xdp_object
            } else {
                owner.program == 6 && args[0] == buffer.context()
            }
        }) else {
            unsafe {
                *status = 5;
            }
            return 0;
        };
        if ordinal == 188 {
            return match unsafe { buffer.length() } {
                Some(length) => length as u64,
                None => {
                    unsafe {
                        *status = 5;
                    }
                    0
                }
            };
        }
        let length = args[3] as u32;
        let external = if ordinal == 189 {
            owner.memory.address(args[2], length as usize)
        } else {
            owner
                .read_address(args[2], length as usize)
                .map(|pointer| pointer.cast_mut())
        };
        let Some(external) = external else {
            unsafe {
                *status = 5;
            }
            return 0;
        };
        return match unsafe {
            buffer.copy_bytes(args[1] as u32, external, length, ordinal == 190)
        } {
            Ok(value) => value,
            Err(()) => {
                unsafe {
                    *status = 5;
                }
                0
            }
        };
    }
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
        if owner.program == 22 && owner.skb.is_none() {
            unsafe { ptr::write_bytes(destination, 0, length) };
            return (-i64::from(libc::EFAULT)) as u64;
        }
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
    if !matches!(ordinal, 25 | 121) {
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
    if if ordinal == 121 {
        Some(args[0]) != owner.xdp_object
    } else {
        args[0] != owner.context
    } {
        unsafe {
            *status = 5;
        }
        return 0;
    }
    let packet_output = ordinal == 121
        || matches!(owner.program, 1 | 3 | 4 | 6 | 8 | 10 | 11 | 12 | 14 | 19);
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
        let Some((data, _, _)) = (unsafe { buffer.positions() }) else {
            unsafe {
                *status = 5;
            }
            return 0;
        };
        let Some(length) = (unsafe { buffer.length() }) else {
            unsafe {
                *status = 5;
            }
            return 0;
        };
        (data as *const u8, length)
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
    let outcome = if let Some(buffer) = owner.xdp {
        let Some(chunks) = (unsafe { buffer.packet_chunks() }) else {
            unsafe {
                *status = 5;
            }
            return 0;
        };
        event.output(data, packet_length, chunks)
    } else {
        let packet = if packet_length == 0 {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(packet, packet_length) }
        };
        event.output(data, packet_length, core::iter::once(packet))
    };
    match outcome {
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
