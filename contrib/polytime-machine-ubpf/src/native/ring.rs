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

const BUSY: u32 = 1 << 31;
const DISCARD: u32 = 1 << 30;

/// Two adjacent copies of a power-of-two data region form the linear ring
/// address space. The caller provides the initial bytes and both positions.
pub struct RingMap {
    handle: u64,
    storage_offset: usize,
    capacity: usize,
    consumer: u64,
    producer: u64,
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
            || storage_offset % 8 != 0
            || consumer % 8 != 0
            || producer % 8 != 0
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
            reservations: BTreeMap::new(),
        })
    }
}

pub struct RingTable {
    maps: Vec<RingMap>,
}

impl RingTable {
    pub fn new(maps: Vec<RingMap>) -> Result<Self, String> {
        let mut handles = BTreeSet::new();
        let mut extents = Vec::new();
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
        for map in &self.maps {
            if map.storage_offset + map.capacity * 2 > memory.len()
                || (memory.as_ptr() as usize + map.storage_offset) % 8 != 0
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
            helper,
            helper_owner,
        };
        // SAFETY: The caller owns all storage and admitted code. This owner
        // stays live while the nested dispatch executes synchronously.
        unsafe {
            maps.execute_packet_geometry_with_helpers(
                image,
                entry,
                memory,
                stack,
                Some(dispatch),
                (&mut owner as *mut Invocation<'_>).cast(),
                fuel,
                packet,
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
    helper: Option<NativeHelper>,
    helper_owner: *mut c_void,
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
    unsafe { memory.add(offset) as u64 }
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
    if !(130..=134).contains(&ordinal) {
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
    if matches!(ordinal, 132 | 133) {
        let Some(offset) =
            (args[0] as usize).checked_sub(owner.memory as usize)
        else {
            unsafe {
                *status = 5;
            }
            return 0;
        };
        for map in owner.maps.iter_mut() {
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
    let source = [
        (owner.memory, owner.length),
        (owner.stack, owner.stack_length),
    ]
    .into_iter()
    .find_map(|(base, length)| {
        let offset = (args[1] as usize).checked_sub(base as usize)?;
        let end = offset.checked_add(usize::try_from(size).ok()?)?;
        (end <= length).then_some(args[1] as *const u8)
    });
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
    if size != 0 {
        // SAFETY: source lies within invocation storage; reserve bounded the
        // destination. copy also covers an admitted aliased source span.
        unsafe {
            ptr::copy(source.unwrap(), destination as *mut u8, size as usize);
        }
    }
    unsafe {
        commit(
            owner.memory,
            map,
            destination as usize - owner.memory as usize,
            false,
        );
    }
    0
}
