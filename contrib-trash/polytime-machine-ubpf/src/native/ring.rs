//! Synchronous ring reservations over invocation-owned linear memory.

use super::{
    NativeHelper, NativeImage, NativeOutcome, PacketBounds, PacketGeometry,
    maps::MapTable,
};
use core::{ffi::c_void, ptr};
use std::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec::Vec,
};

use crate::consts::native::ring::{BUSY, DISCARD};

/// Two adjacent copies of a power-of-two data region form the linear ring
/// address space. The caller provides the initial bytes and both positions.
pub struct RingMap {
    handle: u64,
    storage_offset: usize,
    capacity: usize,
    consumer: u64,
    producer: u64,
    address_base: Option<u64>,
    reservations: BTreeMap<usize, (u32, u64)>,
}

impl RingMap {
    pub fn handle(&self) -> u64 {
        self.handle
    }

    pub fn positions(&self) -> (u64, u64) {
        (self.consumer, self.producer)
    }

    pub fn new(
        handle: u64,
        storage_offset: usize,
        capacity: usize,
        consumer: u64,
        producer: u64,
    ) -> Result<Self, String> {
        if handle == 0
            || capacity < 8
            || !capacity.is_power_of_two()
            || capacity > u32::MAX as usize
            || !storage_offset.is_multiple_of(8)
            || !consumer.is_multiple_of(8)
            || !producer.is_multiple_of(8)
            || producer.wrapping_sub(consumer) >= capacity as u64
        {
            return Err("ring dimensions or positions".into());
        }
        Ok(Self {
            handle,
            storage_offset,
            capacity,
            consumer,
            producer,
            address_base: None,
            reservations: BTreeMap::new(),
        })
    }

    pub fn bind_address(mut self, base: u64) -> Result<Self, String> {
        let size = (self.capacity as u64).checked_mul(2);
        if base == 0
            || !base.is_multiple_of(8)
            || size.and_then(|size| base.checked_add(size)).is_none()
            || !self.reservations.is_empty()
        {
            return Err("ring address extent or live reservation".into());
        }
        self.address_base = Some(base);
        Ok(self)
    }

    fn offset(
        &self,
        memory: *mut u8,
        address: u64,
        size: usize,
    ) -> Option<usize> {
        let base = self.address_base.unwrap_or(
            (memory as u64).checked_add(self.storage_offset as u64)?,
        );
        let relative = usize::try_from(address.checked_sub(base)?).ok()?;
        let end = relative.checked_add(size)?;
        (end <= self.capacity.checked_mul(2)?)
            .then_some(self.storage_offset.checked_add(relative)?)
    }
}

pub struct RingTable {
    maps: Vec<RingMap>,
}

impl RingTable {
    pub fn new(maps: Vec<RingMap>) -> Result<Self, String> {
        let mut handles = BTreeSet::new();
        let mut extents = Vec::new();
        let mut addresses = Vec::new();
        for map in &maps {
            if !handles.insert(map.handle) {
                return Err("ambiguous ring handle".into());
            }
            let end = map
                .capacity
                .checked_mul(2)
                .and_then(|size| map.storage_offset.checked_add(size))
                .ok_or("ring storage overflow")?;
            if extents.iter().any(|&(start, previous)| {
                map.storage_offset < previous && start < end
            }) {
                return Err("overlapping ring storage".into());
            }
            extents.push((map.storage_offset, end));
            if let Some(base) = map.address_base {
                let end = base
                    .checked_add((map.capacity as u64) * 2)
                    .ok_or("ring address overflow")?;
                if addresses
                    .iter()
                    .any(|&(start, previous)| base < previous && start < end)
                {
                    return Err("overlapping ring addresses".into());
                }
                addresses.push((base, end));
            }
        }
        Ok(Self { maps })
    }

    pub fn maps(&self) -> &[RingMap] {
        &self.maps
    }

    /// Runs ordinary maps, ring helpers, and the supplied helper namespace.
    /// This owner has one synchronous producer and an unchanged consumer.
    ///
    /// # Safety
    /// The caller meets `MapTable::execute_packet_with_helpers`' requirements.
    /// Ring extents belong exclusively to this owner, occupy disjoint memory
    /// from ordinary maps/context/packet, and contain matching initial copies.
    /// The code has admitted helper arguments, lifetimes, and memory accesses.
    /// Concurrent access and overwrite-mode maps require a different owner.
    pub unsafe fn execute_packet_with_maps(
        &mut self,
        maps: &mut MapTable,
        image: &NativeImage,
        entry: *const u8,
        memory: &mut [u8],
        stack: &mut [u8],
        helper: Option<NativeHelper>,
        helper_owner: *mut c_void,
        fuel: u64,
        packet: Option<PacketBounds>,
    ) -> Result<NativeOutcome, String> {
        let packet = PacketGeometry::new(memory.len(), packet)?;
        unsafe {
            self.execute_packet_geometry_with_maps(
                maps,
                image,
                entry,
                memory,
                stack,
                helper,
                helper_owner,
                fuel,
                &packet,
            )
        }
    }

    /// # Safety
    /// The caller meets execute_packet_with_maps and NativeImage's
    /// execute_packet_geometry_at ownership requirements.
    pub unsafe fn execute_packet_geometry_with_maps(
        &mut self,
        maps: &mut MapTable,
        image: &NativeImage,
        entry: *const u8,
        memory: &mut [u8],
        stack: &mut [u8],
        helper: Option<NativeHelper>,
        helper_owner: *mut c_void,
        fuel: u64,
        packet: *const PacketGeometry,
    ) -> Result<NativeOutcome, String> {
        unsafe {
            self.execute_selected_with_maps(
                maps,
                image,
                entry,
                memory,
                stack,
                helper,
                helper_owner,
                fuel,
                packet,
                None,
            )
        }
    }

    /// # Safety
    /// The caller supplies execute_packet_geometry_with_maps's ownership
    /// and the live admitted objects designated by callback arguments.
    pub unsafe fn execute_selected_with_maps(
        &mut self,
        maps: &mut MapTable,
        image: &NativeImage,
        entry: *const u8,
        memory: &mut [u8],
        stack: &mut [u8],
        helper: Option<NativeHelper>,
        helper_owner: *mut c_void,
        fuel: u64,
        packet: *const PacketGeometry,
        callback: Option<super::CallbackEntry>,
    ) -> Result<NativeOutcome, String> {
        for map in &self.maps {
            if map.storage_offset + map.capacity * 2 > memory.len()
                || !(memory.as_ptr() as usize + map.storage_offset)
                    .is_multiple_of(8)
            {
                return Err("ring storage bounds or alignment".into());
            }
            let first =
                &memory[map.storage_offset..map.storage_offset + map.capacity];
            let second = &memory[map.storage_offset + map.capacity
                ..map.storage_offset + 2 * map.capacity];
            if first != second {
                return Err("ring storage copies".into());
            }
        }
        let mut owner = Invocation {
            maps: &mut self.maps,
            memory: memory.as_mut_ptr(),
            length: memory.len(),
            stack: stack.as_mut_ptr(),
            stack_length: stack.len(),
            stack_top: image.stack_top,
            helper,
            helper_owner,
        };
        // SAFETY: The caller owns all storage and admitted code. This owner
        // stays live while the nested dispatch executes synchronously.
        unsafe {
            maps.execute_selected_with_helpers(
                image,
                entry,
                memory,
                stack,
                Some(dispatch),
                (&mut owner as *mut Invocation<'_>).cast(),
                fuel,
                packet,
                callback,
            )
        }
    }
}

struct Invocation<'a> {
    maps: &'a mut [RingMap],
    memory: *mut u8,
    length: usize,
    stack: *mut u8,
    stack_length: usize,
    stack_top: Option<u64>,
    helper: Option<NativeHelper>,
    helper_owner: *mut c_void,
}

impl Invocation<'_> {
    fn address(&self, address: u64, size: usize) -> Option<*mut u8> {
        if let Some(pointer) = super::stack_memory_address(
            self.stack,
            self.stack_length,
            self.stack_top,
            address,
            size,
        ) {
            return Some(pointer);
        }
        if let Some(offset) = self
            .maps
            .iter()
            .find_map(|map| map.offset(self.memory, address, size))
        {
            // SAFETY: invocation setup bounds each ring in its owned
            // allocation.
            return Some(unsafe { self.memory.add(offset) });
        }
        let address = usize::try_from(address).ok()?;
        [(self.memory, self.length), (self.stack, self.stack_length)]
            .into_iter()
            .find_map(|(base, length)| {
                let offset = address.checked_sub(base as usize)?;
                let end = offset.checked_add(size)?;
                (end <= length).then_some(address as *mut u8)
            })
    }
}

// Every byte touched here belongs to a checked ring extent. A reservation
// spans at most one turn of the ring; the two regions overlap only logically.
unsafe fn mirror(memory: *mut u8, map: &RingMap, start: usize, length: usize) {
    let first = length.min(map.capacity - start);
    unsafe {
        let base = memory.add(map.storage_offset);
        ptr::copy(base.add(start), base.add(map.capacity + start), first);
        if length > first {
            ptr::copy(base.add(map.capacity), base, length - first);
        }
    }
}

unsafe fn reserve(
    memory: *mut u8,
    map: &mut RingMap,
    size: u64,
    flags: u64,
) -> u64 {
    if flags != 0 || size > (u32::MAX / 4) as u64 {
        return 0;
    }
    let length = (size as usize + 15) & !7;
    let producer = map.producer.wrapping_add(length as u64);
    if length > map.capacity
        || producer.wrapping_sub(map.consumer) >= map.capacity as u64
    {
        return 0;
    }
    let start = map.producer as usize & (map.capacity - 1);
    let offset = map.storage_offset + start + 8;
    // SAFETY: execute bounds the doubled ring, and length is one ring or less.
    unsafe {
        ptr::write_unaligned(
            memory.add(map.storage_offset + start).cast::<u32>(),
            size as u32 | BUSY,
        );
        // The second header word is an allocator-private locator. Native
        // releases resolve ownership through the reservation table.
        ptr::write_unaligned(
            memory.add(map.storage_offset + start + 4).cast::<u32>(),
            0,
        );
        mirror(memory, map, start, 8);
    }
    map.reservations.insert(offset, (size as u32, map.producer));
    map.producer = producer;
    // SAFETY: offset points at the reserved payload in the owned extent.
    map.address_base.map_or_else(
        || unsafe { memory.add(offset) as u64 },
        |base| base + start as u64 + 8,
    )
}

unsafe fn commit(
    memory: *mut u8,
    map: &mut RingMap,
    offset: usize,
    discarded: bool,
) -> bool {
    let Some((size, position)) = map.reservations.remove(&offset) else {
        return false;
    };
    let start = position as usize & (map.capacity - 1);
    // SAFETY: reserve established this live record and bounded payload.
    unsafe {
        ptr::write_unaligned(
            memory.add(map.storage_offset + start).cast::<u32>(),
            size | if discarded { DISCARD } else { 0 },
        );
        mirror(memory, map, start, (size as usize + 15) & !7);
    }
    true
}

unsafe extern "C" fn dispatch(
    owner: *mut c_void,
    ordinal: u32,
    arguments: *const u64,
    status: *mut u32,
) -> u64 {
    // SAFETY: The nested native entry supplies live cells and this synchronous
    // owner's unique pointer. Helpers retain none of these borrowed values.
    let owner = unsafe { &mut *owner.cast::<Invocation<'_>>() };
    if !matches!(ordinal, 130..=134 | 198..=200) {
        if let Some(helper) = owner.helper {
            return unsafe {
                helper(owner.helper_owner, ordinal, arguments, status)
            };
        }
        unsafe {
            *status = 4;
        }
        return 0;
    }
    let args = unsafe { core::slice::from_raw_parts(arguments, 5) };
    if matches!(ordinal, 198..=200) {
        use super::dynptr::{Descriptor, SIZE_MASK};
        let address = if ordinal == 198 { args[3] } else { args[0] };
        let Some(pointer) = owner.address(address, 16) else {
            unsafe { *status = 5 };
            return 0;
        };
        let pointer = pointer.cast::<Descriptor>();
        if ordinal == 198 {
            let size = args[1] as u32;
            let error = if args[2] != 0 {
                libc::EINVAL
            } else if size > SIZE_MASK {
                libc::E2BIG
            } else {
                0
            };
            unsafe { ptr::write_unaligned(pointer, Descriptor::default()) };
            if error != 0 {
                return (-i64::from(error)) as u64;
            }
            let Some(map) =
                owner.maps.iter_mut().find(|map| map.handle == args[0])
            else {
                unsafe { *status = 5 };
                return 0;
            };
            let data =
                unsafe { reserve(owner.memory, map, u64::from(size), 0) };
            if data == 0 {
                return (-i64::from(libc::EINVAL)) as u64;
            }
            unsafe {
                ptr::write_unaligned(
                    pointer,
                    Descriptor {
                        data,
                        size: size | (2 << 28),
                        offset: 0,
                    },
                )
            };
            return 0;
        }
        let descriptor = unsafe { ptr::read_unaligned(pointer) };
        if descriptor.data == 0 {
            return 0;
        }
        for map in owner.maps.iter_mut() {
            let Some(offset) = map.offset(owner.memory, descriptor.data, 0)
            else {
                continue;
            };
            if map.reservations.contains_key(&offset) {
                unsafe {
                    commit(owner.memory, map, offset, ordinal == 200);
                    ptr::write_unaligned(pointer, Descriptor::default());
                }
                return 0;
            }
        }
        unsafe { *status = 5 };
        return 0;
    }
    if matches!(ordinal, 132 | 133) {
        for map in owner.maps.iter_mut() {
            let Some(offset) = map.offset(owner.memory, args[0], 0) else {
                continue;
            };
            if map.reservations.contains_key(&offset) {
                unsafe {
                    commit(owner.memory, map, offset, ordinal == 133);
                }
                return 0;
            }
        }
        unsafe {
            *status = 5;
        }
        return 0;
    }
    let source = if ordinal == 130 {
        usize::try_from(args[2])
            .ok()
            .and_then(|size| owner.address(args[1], size))
    } else {
        None
    };
    let Some(map) = owner.maps.iter_mut().find(|map| map.handle == args[0])
    else {
        unsafe {
            *status = 5;
        }
        return 0;
    };
    if ordinal == 134 {
        return match args[1] {
            0 => map.producer.wrapping_sub(map.consumer),
            1 => map.capacity as u64,
            2 => map.consumer,
            3 => map.producer,
            _ => 0,
        };
    }
    if ordinal == 131 {
        return unsafe { reserve(owner.memory, map, args[1], args[2]) };
    }
    if args[3] & !3 != 0 {
        return (-22i64) as u64;
    }
    let size = args[2];
    if source.is_none() && !(size == 0 && args[1] == 0) {
        unsafe {
            *status = 5;
        }
        return 0;
    }
    let destination = unsafe { reserve(owner.memory, map, size, 0) };
    if destination == 0 {
        return (-11i64) as u64;
    }
    let Some(offset) = map.offset(owner.memory, destination, size as usize)
    else {
        unsafe {
            *status = 5;
        }
        return 0;
    };
    if size != 0 {
        // SAFETY: source lies within invocation storage; reserve bounded the
        // destination. copy also covers an admitted aliased source span.
        unsafe {
            ptr::copy(source.unwrap(), owner.memory.add(offset), size as usize);
        }
    }
    unsafe {
        commit(owner.memory, map, offset, false);
    }
    0
}
