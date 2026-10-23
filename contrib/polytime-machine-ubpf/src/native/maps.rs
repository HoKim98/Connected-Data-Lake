//! Invocation-local map operations over owned native memory.

use super::{
    NativeHelper, NativeImage, NativeOutcome, PacketBounds, PacketGeometry,
};
use core::{ffi::c_void, ptr};
use std::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec::Vec,
};

/// A key and the offset of its value in the invocation's memory slice.
#[derive(Clone, Debug)]
pub struct MapEntry {
    pub key: Vec<u8>,
    pub value_offset: usize,
}

/// An opaque map handle, with entries that share the invocation's storage.
#[derive(Clone, Debug)]
pub struct NativeMap {
    pub handle: u64,
    pub key_size: usize,
    pub value_size: usize,
    pub entries: Vec<MapEntry>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapKind {
    Array,
    Hash { preallocated: bool },
}

struct Mutation {
    kind: MapKind,
    maximum: usize,
    free: Vec<usize>,
    replacement: Option<usize>,
}

pub struct MapTable {
    maps: Vec<NativeMap>,
    mutations: BTreeMap<u64, Mutation>,
}

impl MapTable {
    pub fn new(maps: Vec<NativeMap>) -> Result<Self, String> {
        let mut handles = BTreeSet::new();
        for map in &maps {
            if map.handle == 0
                || !handles.insert(map.handle)
                || map.key_size == 0
                || map.value_size == 0
            {
                return Err("map handle or dimensions".into());
            }
            let mut keys = BTreeSet::new();
            for entry in &map.entries {
                if entry.key.len() != map.key_size || !keys.insert(&entry.key) {
                    return Err("map key dimensions or ambiguity".into());
                }
            }
        }
        Ok(Self {
            maps,
            mutations: BTreeMap::new(),
        })
    }

    pub fn maps(&self) -> &[NativeMap] {
        &self.maps
    }

    /// Supplies disjoint value slots for hash insertions and replacements.
    /// Preallocated maps rotate the calling CPU's replacement slot and reuse
    /// deleted slots. Dynamically allocated maps reuse freed slots in the
    /// calling CPU's cache. Array values retain their address. Storage bounds
    /// every lookup pointer throughout the invocation.
    pub fn enable_mutations(
        &mut self,
        handle: u64,
        kind: MapKind,
        maximum: usize,
        mut slots: Vec<usize>,
    ) -> Result<(), String> {
        let map = self
            .maps
            .iter()
            .find(|map| map.handle == handle)
            .ok_or("map mutation handle")?;
        if maximum == 0
            || map.entries.len() > maximum
            || self.mutations.contains_key(&handle)
        {
            return Err("map mutation capacity or ownership".into());
        }
        if kind == MapKind::Array
            && (map.key_size != 4
                || maximum > u32::MAX as usize
                || map.entries.len() != maximum
                || !slots.is_empty()
                || map.entries.iter().any(|entry| {
                    u32::from_le_bytes(entry.key[..4].try_into().unwrap())
                        as usize
                        >= maximum
                }))
        {
            return Err("array key domain".into());
        }
        if kind == (MapKind::Hash { preallocated: true })
            && slots.len() < maximum - map.entries.len() + 1
        {
            return Err("preallocated map storage capacity".into());
        }
        let mut extents = Vec::new();
        for present in &self.maps {
            for entry in &present.entries {
                let end = entry
                    .value_offset
                    .checked_add(present.value_size)
                    .ok_or("map value storage overflow")?;
                extents.push((entry.value_offset, end));
            }
            if let Some(mutation) = self.mutations.get(&present.handle) {
                for &offset in mutation.free.iter().chain(&mutation.replacement)
                {
                    let end = offset
                        .checked_add(present.value_size)
                        .ok_or("map value storage overflow")?;
                    extents.push((offset, end));
                }
            }
        }
        for &offset in &slots {
            let end = offset
                .checked_add(map.value_size)
                .ok_or("map mutation storage overflow")?;
            if offset % 8 != 0 {
                return Err("map mutation storage alignment".into());
            }
            extents.push((offset, end));
        }
        extents.sort_unstable();
        if extents.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return Err("map mutation storage overlap".into());
        }
        self.mutations.insert(
            handle,
            Mutation {
                kind,
                maximum,
                replacement: if kind == (MapKind::Hash { preallocated: true }) {
                    slots.pop()
                } else {
                    None
                },
                free: slots,
            },
        );
        Ok(())
    }

    /// Runs with map helpers and invocation-local key/value ownership.
    ///
    /// # Safety
    /// The caller meets `NativeImage::execute_at`'s code, memory, aliasing and
    /// race requirements. Map values occupy the declared live memory ranges.
    /// The instruction image uses this table's handles and map permissions.
    pub unsafe fn execute_at(
        &mut self,
        image: &NativeImage,
        entry: *const u8,
        memory: &mut [u8],
        stack: &mut [u8],
        fuel: u64,
    ) -> Result<NativeOutcome, String> {
        // SAFETY: The caller supplies the invocation preconditions; this
        // entry uses the lookup namespace alone.
        unsafe {
            self.execute_with_helpers(
                image,
                entry,
                memory,
                stack,
                None,
                core::ptr::null_mut(),
                fuel,
            )
        }
    }

    /// Runs map lookup and a caller-owned helper dispatcher in one invocation.
    ///
    /// # Safety
    /// The caller meets `execute_at`'s preconditions. The additional helper
    /// and owner stay live throughout execution and respect all memory,
    /// aliasing, race and permission requirements of the admitted program.
    pub unsafe fn execute_with_helpers(
        &mut self,
        image: &NativeImage,
        entry: *const u8,
        memory: &mut [u8],
        stack: &mut [u8],
        helper: Option<NativeHelper>,
        helper_owner: *mut c_void,
        fuel: u64,
    ) -> Result<NativeOutcome, String> {
        // SAFETY: The caller supplies the invocation preconditions.
        unsafe {
            self.execute_packet_with_helpers(
                image,
                entry,
                memory,
                stack,
                helper,
                helper_owner,
                fuel,
                None,
            )
        }
    }

    /// Runs map and scalar helpers with stable linear packet geometry.
    ///
    /// # Safety
    /// The caller meets `execute_with_helpers`' requirements and preserves
    /// the supplied packet extent and header positions throughout execution.
    pub unsafe fn execute_packet_with_helpers(
        &mut self,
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
            self.execute_packet_geometry_with_helpers(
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
    /// The caller meets execute_with_helpers and NativeImage's
    /// execute_packet_geometry_at ownership requirements.
    pub unsafe fn execute_packet_geometry_with_helpers(
        &mut self,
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
            for entry in &map.entries {
                if entry
                    .value_offset
                    .checked_add(map.value_size)
                    .is_none_or(|end| end > memory.len())
                {
                    return Err("map value storage bounds".into());
                }
            }
            if let Some(mutation) = self.mutations.get(&map.handle) {
                for &offset in mutation.free.iter().chain(&mutation.replacement)
                {
                    if offset
                        .checked_add(map.value_size)
                        .is_none_or(|end| end > memory.len())
                    {
                        return Err("map mutation storage bounds".into());
                    }
                }
            }
        }
        let mut owner = MapInvocation {
            table: self,
            memory: memory.as_mut_ptr(),
            length: memory.len(),
            stack: stack.as_mut_ptr(),
            stack_length: stack.len(),
            helper,
            helper_owner,
        };
        // SAFETY: The caller supplies the executable image and valid guest
        // accesses. This stack-local owner and its bounded storage outlive the
        // synchronous entry; lookup retains neither keys nor borrowed values.
        let outcome = unsafe {
            image.execute_packet_geometry_at(
                entry,
                memory,
                stack,
                Some(dispatch),
                (&mut owner as *mut MapInvocation<'_>).cast(),
                fuel,
                packet,
            )
        };
        Ok(outcome)
    }
}

struct MapInvocation<'a> {
    table: &'a mut MapTable,
    memory: *mut u8,
    length: usize,
    stack: *mut u8,
    stack_length: usize,
    helper: Option<NativeHelper>,
    helper_owner: *mut c_void,
}

unsafe extern "C" fn dispatch(
    owner: *mut c_void,
    ordinal: u32,
    arguments: *const u64,
    status: *mut u32,
) -> u64 {
    // SAFETY: NativeImage supplies five live arguments and a live status cell;
    // MapTable::execute_at supplies this synchronous invocation owner.
    let owner = unsafe { &mut *owner.cast::<MapInvocation<'_>>() };
    if ordinal == 194 {
        let arguments = unsafe { core::slice::from_raw_parts(arguments, 5) };
        let Some(offset) = arguments[0]
            .checked_sub(owner.memory as u64)
            .and_then(|n| usize::try_from(n).ok())
        else {
            unsafe {
                *status = 5;
            }
            return 0;
        };
        let valid = arguments[0] % 8 == 0
            && offset.checked_add(8).is_some_and(|end| end <= owner.length)
            && owner.table.maps.iter().any(|map| {
                map.entries.iter().any(|entry| {
                    offset.checked_sub(entry.value_offset).is_some_and(
                        |within| {
                            within
                                .checked_add(8)
                                .is_some_and(|end| end <= map.value_size)
                        },
                    )
                })
            });
        if !valid {
            unsafe {
                *status = 5;
            }
            return 0;
        }
        // SAFETY: The live, aligned word belongs to one exclusively owned
        // map value throughout this synchronous invocation.
        return unsafe {
            core::sync::atomic::AtomicU64::from_ptr(
                owner.memory.add(offset).cast(),
            )
        }
        .swap(arguments[1], core::sync::atomic::Ordering::SeqCst);
    }
    if !(1..=3).contains(&ordinal) {
        if let Some(helper) = owner.helper {
            // SAFETY: execute_with_helpers' caller owns the additional
            // dispatch namespace and its synchronous owner lifetime.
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
    let Some(map) = owner.table.maps.iter_mut().find(|m| m.handle == args[0])
    else {
        unsafe {
            *status = 5;
        }
        return 0;
    };
    let address = |value: u64, size: usize| {
        [
            (owner.memory, owner.length),
            (owner.stack, owner.stack_length),
        ]
        .into_iter()
        .find_map(|(base, length)| {
            let offset =
                usize::try_from(value).ok()?.checked_sub(base as usize)?;
            (offset.checked_add(size)? <= length)
                .then(|| unsafe { base.add(offset) })
        })
    };
    let key = address(args[1], map.key_size);
    let Some(key) = key else {
        unsafe {
            *status = 5;
        }
        return 0;
    };
    // SAFETY: address bounded the readable key in live invocation storage.
    let key =
        unsafe { core::slice::from_raw_parts(key, map.key_size) }.to_vec();
    let existing = map.entries.iter().position(|entry| entry.key == key);
    if ordinal == 1 {
        return existing.map_or(0, |index| unsafe {
            owner.memory.add(map.entries[index].value_offset) as u64
        });
    }
    let Some(mutation) = owner.table.mutations.get_mut(&map.handle) else {
        unsafe {
            *status = 4;
        }
        return 0;
    };
    if ordinal == 3 {
        if mutation.kind == MapKind::Array {
            return (-22i64) as u64;
        }
        let Some(index) = existing else {
            return (-2i64) as u64;
        };
        let offset = map.entries.swap_remove(index).value_offset;
        mutation.free.push(offset);
        return 0;
    }
    let Some(source) = address(args[2], map.value_size) else {
        unsafe {
            *status = 5;
        }
        return 0;
    };
    if args[3] & !4 > 2 {
        return (-22i64) as u64;
    }
    if mutation.kind == MapKind::Array && existing.is_none() {
        return (-7i64) as u64;
    }
    if mutation.kind == MapKind::Array && args[3] & 1 != 0 {
        return (-17i64) as u64;
    }
    if args[3] & 4 != 0 {
        return (-22i64) as u64;
    }
    if existing.is_some() && args[3] == 1 {
        return (-17i64) as u64;
    }
    if existing.is_none() && args[3] == 2 {
        return (-2i64) as u64;
    }
    if existing.is_none() && map.entries.len() == mutation.maximum {
        return (-7i64) as u64;
    }
    let offset = if mutation.kind == MapKind::Array {
        map.entries[existing.unwrap()].value_offset
    } else if mutation.kind == (MapKind::Hash { preallocated: true })
        && existing.is_some()
    {
        mutation.replacement.unwrap()
    } else if let Some(offset) = mutation.free.pop() {
        offset
    } else {
        return (-12i64) as u64;
    };
    // SAFETY: All current and spare value slots were bounded before entry.
    // copy preserves valid input aliases, including an array's current value.
    unsafe {
        ptr::copy(source, owner.memory.add(offset), map.value_size);
    }
    if mutation.kind != MapKind::Array {
        if let Some(index) = existing {
            if mutation.kind == (MapKind::Hash { preallocated: true }) {
                mutation.replacement = Some(map.entries[index].value_offset);
            } else {
                mutation.free.push(map.entries[index].value_offset);
            }
            map.entries[index].value_offset = offset;
        } else {
            map.entries.push(MapEntry {
                key,
                value_offset: offset,
            });
        }
    }
    0
}
