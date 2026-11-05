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

pub(super) use crate::consts::native::maps::{ITERATION_KEY, ITERATION_VALUE};

mod iteration;
use iteration::{DictionaryCursor, DictionaryIteration};
mod bloom;
pub use bloom::NativeBloom;
mod local;
pub use local::LocalKind;
mod lru;
pub use lru::{LruList, LruLocal, NativeLru};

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

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MapKind {
    Array,
    Hash { preallocated: bool },
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum QueueKind {
    Queue,
    Stack,
}

#[derive(Clone, Debug)]
pub struct NativeQueue {
    handle: u64,
    kind: QueueKind,
    value_size: usize,
    capacity: usize,
    value_offset: usize,
    head: usize,
    tail: usize,
}

impl NativeQueue {
    pub fn new(
        handle: u64,
        kind: QueueKind,
        value_size: usize,
        capacity: usize,
        value_offset: usize,
        head: usize,
        tail: usize,
    ) -> Result<Self, String> {
        if handle == 0
            || value_size == 0
            || capacity == 0
            || capacity >= u32::MAX as usize
            || head > capacity
            || tail > capacity
        {
            return Err("queue map dimensions or positions".into());
        }
        let size = (capacity + 1)
            .checked_mul(value_size)
            .ok_or("queue map storage overflow")?;
        value_offset
            .checked_add(size)
            .ok_or("queue map offset overflow")?;
        Ok(Self {
            handle,
            kind,
            value_size,
            capacity,
            value_offset,
            head,
            tail,
        })
    }

    pub fn handle(&self) -> u64 {
        self.handle
    }

    pub fn positions(&self) -> (usize, usize) {
        (self.head, self.tail)
    }

    fn extent(&self) -> (usize, usize) {
        (
            self.value_offset,
            self.value_offset + (self.capacity + 1) * self.value_size,
        )
    }
}

struct Mutation {
    kind: MapKind,
    maximum: usize,
    free: Vec<usize>,
    replacement: Option<usize>,
}

#[derive(Copy, Clone)]
struct PerCpu {
    count: u32,
    stride: usize,
    width: usize,
    current: Option<u32>,
}

struct ArrayIteration {
    key_offset: usize,
    frames: usize,
}

struct MapReferences {
    key_size: usize,
    entries: BTreeMap<Vec<u8>, u64>,
}

pub struct MapTable {
    maps: Vec<NativeMap>,
    mutations: BTreeMap<u64, Mutation>,
    per_cpu: BTreeMap<u64, PerCpu>,
    queues: Vec<NativeQueue>,
    array_iterations: BTreeMap<u64, ArrayIteration>,
    dictionary_iterations: BTreeMap<u64, DictionaryIteration>,
    references: BTreeMap<u64, MapReferences>,
    blooms: Vec<NativeBloom>,
    owned_pointers: bool,
    managed: BTreeSet<u64>,
    local: BTreeMap<u64, local::LocalMap>,
    lru: BTreeMap<u64, NativeLru>,
    cgroup_storage: BTreeMap<u64, (usize, usize)>,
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
            per_cpu: BTreeMap::new(),
            queues: Vec::new(),
            array_iterations: BTreeMap::new(),
            dictionary_iterations: BTreeMap::new(),
            references: BTreeMap::new(),
            blooms: Vec::new(),
            owned_pointers: false,
            managed: BTreeSet::new(),
            local: BTreeMap::new(),
            lru: BTreeMap::new(),
            cgroup_storage: BTreeMap::new(),
        })
    }

    pub fn maps(&self) -> &[NativeMap] {
        &self.maps
    }

    /// Returns the callback key storage associated with a live value slot.
    /// Keyed maps retain this address through deletion and slot reuse. Array
    /// callbacks use their owner's scratch word because their index is fixed.
    pub fn callback_key_offset(
        &self,
        handle: u64,
        value_offset: usize,
        scratch: usize,
        memory: &mut [u8],
    ) -> Result<usize, String> {
        let map = self
            .maps
            .iter()
            .find(|map| map.handle == handle)
            .ok_or("callback key map owner")?;
        let entry = map
            .entries
            .iter()
            .find(|entry| entry.value_offset == value_offset)
            .ok_or("callback key value owner")?;
        let offset =
            if let Some(iteration) = self.dictionary_iterations.get(&handle) {
                iteration
                    .key_offset(value_offset)
                    .ok_or("callback key slot owner")?
            } else if self
                .mutations
                .get(&handle)
                .is_some_and(|policy| policy.kind == MapKind::Array)
            {
                let end = scratch
                    .checked_add(map.key_size)
                    .ok_or("callback key extent")?;
                if self
                    .storage_extents()?
                    .iter()
                    .any(|&(start, limit)| scratch < limit && start < end)
                {
                    return Err("callback key scratch overlap".into());
                }
                scratch
            } else {
                return Err("callback key allocation storage".into());
            };
        let end = offset
            .checked_add(map.key_size)
            .ok_or("callback key extent")?;
        memory
            .get_mut(offset..end)
            .ok_or("callback key memory extent")?
            .copy_from_slice(&entry.key);
        Ok(offset)
    }

    pub fn bind_cgroup_storage(
        &mut self,
        handle: u64,
        offset: usize,
        length: usize,
    ) -> Result<(), String> {
        let end = offset.checked_add(length).ok_or("cgroup storage extent")?;
        if handle == 0
            || length == 0
            || self.cgroup_storage.contains_key(&handle)
            || self.maps.iter().any(|map| map.handle == handle)
            || self.references.contains_key(&handle)
            || self.queues.iter().any(|map| map.handle == handle)
            || self.blooms.iter().any(|map| map.handle == handle)
            || self
                .storage_extents()?
                .iter()
                .any(|&(start, limit)| offset < limit && start < end)
        {
            return Err("cgroup storage ownership".into());
        }
        self.cgroup_storage.insert(handle, (offset, end));
        Ok(())
    }

    pub fn delegate_owned_pointers(&mut self) {
        self.owned_pointers = true;
    }

    /// The caller binds every current and spare value to the object dispatcher.
    pub fn manage_fields(&mut self, handle: u64) -> Result<(), String> {
        if !self.maps.iter().any(|map| map.handle == handle) {
            return Err("managed map handle".into());
        }
        self.managed.insert(handle);
        Ok(())
    }

    pub fn enable_lru(
        &mut self,
        handle: u64,
        state: NativeLru,
    ) -> Result<(), String> {
        let map = self
            .maps
            .iter()
            .find(|map| map.handle == handle)
            .ok_or("LRU map handle")?;
        let live = map
            .entries
            .iter()
            .map(|entry| entry.value_offset)
            .collect::<BTreeSet<_>>();
        if self.lru.contains_key(&handle)
            || self.mutations.contains_key(&handle)
            || self.dictionary_iterations.contains_key(&handle)
            || state.live() != live
        {
            return Err("LRU storage membership".into());
        }
        let mut extents = self.storage_extents()?;
        for offset in state.offsets().filter(|offset| !live.contains(offset)) {
            extents.push((
                offset,
                offset
                    .checked_add(self.value_width(map))
                    .ok_or("LRU storage overflow")?,
            ));
        }
        extents.sort_unstable();
        if extents.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return Err("LRU storage overlap".into());
        }
        self.lru.insert(handle, state);
        Ok(())
    }

    pub fn queues(&self) -> &[NativeQueue] {
        &self.queues
    }

    pub fn add_references(
        &mut self,
        handle: u64,
        key_size: usize,
        entries: BTreeMap<Vec<u8>, u64>,
    ) -> Result<(), String> {
        if handle == 0
            || key_size == 0
            || self.maps.iter().any(|map| map.handle == handle)
            || self.queues.iter().any(|map| map.handle == handle)
            || self.references.contains_key(&handle)
            || self.blooms.iter().any(|map| map.handle == handle)
            || self.cgroup_storage.contains_key(&handle)
            || entries
                .iter()
                .any(|(key, &value)| key.len() != key_size || value == 0)
        {
            return Err("map reference dimensions or ownership".into());
        }
        self.references
            .insert(handle, MapReferences { key_size, entries });
        Ok(())
    }

    pub fn references(&self, handle: u64) -> Option<&BTreeMap<Vec<u8>, u64>> {
        self.references.get(&handle).map(|map| &map.entries)
    }

    pub fn dictionary_order(
        &self,
        handle: u64,
    ) -> Result<Option<Vec<Vec<u8>>>, String> {
        self.dictionary_iterations
            .get(&handle)
            .map(DictionaryIteration::order)
            .transpose()
    }

    pub fn add_queue(&mut self, queue: NativeQueue) -> Result<(), String> {
        if self.maps.iter().any(|map| map.handle == queue.handle)
            || self.queues.iter().any(|map| map.handle == queue.handle)
            || self.references.contains_key(&queue.handle)
            || self.blooms.iter().any(|map| map.handle == queue.handle)
            || self.cgroup_storage.contains_key(&queue.handle)
        {
            return Err("queue map handle ownership".into());
        }
        let mut extents = self.storage_extents()?;
        extents.push(queue.extent());
        extents.sort_unstable();
        if extents.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return Err("queue map storage overlap".into());
        }
        self.queues.push(queue);
        Ok(())
    }

    pub fn add_bloom(&mut self, bloom: NativeBloom) -> Result<(), String> {
        if self.maps.iter().any(|map| map.handle == bloom.handle)
            || self.queues.iter().any(|map| map.handle == bloom.handle)
            || self.references.contains_key(&bloom.handle)
            || self.blooms.iter().any(|map| map.handle == bloom.handle)
            || self.cgroup_storage.contains_key(&bloom.handle)
        {
            return Err("bloom map handle ownership".into());
        }
        let mut extents = self.storage_extents()?;
        extents.push(bloom.extent());
        extents.sort_unstable();
        if extents.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return Err("bloom map storage overlap".into());
        }
        self.blooms.push(bloom);
        Ok(())
    }

    pub fn enable_array_iteration(
        &mut self,
        handle: u64,
        key_offset: usize,
        frames: usize,
    ) -> Result<(), String> {
        if !(1..=32).contains(&frames)
            || !key_offset.is_multiple_of(8)
            || self.array_iterations.contains_key(&handle)
            || self
                .mutations
                .get(&handle)
                .is_none_or(|policy| policy.kind != MapKind::Array)
        {
            return Err("array iteration storage or map policy".into());
        }
        let end = key_offset
            .checked_add(frames * 8)
            .ok_or("array iteration storage overflow")?;
        let mut extents = self.storage_extents()?;
        extents.push((key_offset, end));
        extents.sort_unstable();
        if extents.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return Err("array iteration storage overlap".into());
        }
        self.array_iterations
            .insert(handle, ArrayIteration { key_offset, frames });
        Ok(())
    }

    pub fn enable_dictionary_iteration(
        &mut self,
        handle: u64,
        seed: u32,
        bucket_count: usize,
        order: Vec<Vec<u8>>,
        slots: Vec<(usize, usize)>,
    ) -> Result<(), String> {
        if self.dictionary_iterations.contains_key(&handle)
            || self.array_iterations.contains_key(&handle)
        {
            return Err("dictionary iteration ownership".into());
        }
        let map = self
            .maps
            .iter()
            .find(|map| map.handle == handle)
            .ok_or("dictionary iteration map")?;
        let iteration = DictionaryIteration::new(
            map,
            self.mutations.get(&handle),
            self.lru.get(&handle),
            seed,
            bucket_count,
            order,
            slots,
        )?;
        let mut extents = self.storage_extents()?;
        extents.extend(iteration.extents());
        extents.sort_unstable();
        if extents.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return Err("dictionary iteration storage overlap".into());
        }
        self.dictionary_iterations.insert(handle, iteration);
        Ok(())
    }

    fn storage_extents(&self) -> Result<Vec<(usize, usize)>, String> {
        let mut extents = self
            .queues
            .iter()
            .map(NativeQueue::extent)
            .collect::<Vec<_>>();
        extents.extend(self.blooms.iter().map(NativeBloom::extent));
        extents.extend(self.cgroup_storage.values().copied());
        for iteration in self.array_iterations.values() {
            extents.push((
                iteration.key_offset,
                iteration.key_offset + iteration.frames * 8,
            ));
        }
        for iteration in self.dictionary_iterations.values() {
            extents.extend(iteration.extents());
        }
        for map in &self.maps {
            let mut add = |offset: usize| -> Result<(), String> {
                let end = offset
                    .checked_add(self.value_width(map))
                    .ok_or("map value storage overflow")?;
                extents.push((offset, end));
                Ok(())
            };
            if let Some(state) = self.lru.get(&map.handle) {
                for offset in state.offsets() {
                    add(offset)?;
                }
            } else {
                for entry in &map.entries {
                    add(entry.value_offset)?;
                }
            }
            if let Some(mutation) = self.mutations.get(&map.handle) {
                for &offset in mutation.free.iter().chain(&mutation.replacement)
                {
                    add(offset)?;
                }
            }
        }
        Ok(extents)
    }

    pub fn enable_per_cpu(
        &mut self,
        handle: u64,
        count: u32,
        current: Option<u32>,
    ) -> Result<(), String> {
        let map = self
            .maps
            .iter()
            .find(|map| map.handle == handle)
            .ok_or("per CPU map handle")?;
        if count == 0
            || current.is_some_and(|cpu| cpu >= count)
            || self.per_cpu.contains_key(&handle)
            || !self.mutations.is_empty()
        {
            return Err("per CPU map layout or ownership".into());
        }
        let stride = map
            .value_size
            .checked_add(7)
            .ok_or("per CPU value stride overflow")?
            & !7;
        let width = stride
            .checked_mul(count as usize)
            .ok_or("per CPU value storage overflow")?;
        self.per_cpu.insert(
            handle,
            PerCpu {
                count,
                stride,
                width,
                current,
            },
        );
        Ok(())
    }

    fn value_width(&self, map: &NativeMap) -> usize {
        self.per_cpu
            .get(&map.handle)
            .map_or(map.value_size, |cpu| cpu.width)
    }

    /// Supplies disjoint value slots for keyed-map insertions and replacements.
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
            || self.lru.contains_key(&handle)
            || self.dictionary_iterations.contains_key(&handle)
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
        let replacement = kind == (MapKind::Hash { preallocated: true })
            && !self.per_cpu.contains_key(&handle);
        if kind == (MapKind::Hash { preallocated: true })
            && slots.len()
                < maximum - map.entries.len() + usize::from(replacement)
        {
            return Err("preallocated map storage capacity".into());
        }
        let mut extents = self.storage_extents()?;
        for &offset in &slots {
            let end = offset
                .checked_add(self.value_width(map))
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
                replacement: if replacement { slots.pop() } else { None },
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
        unsafe {
            self.execute_selected_with_helpers(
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
    /// The caller supplies execute_packet_geometry_with_helpers's ownership
    /// and the live admitted objects designated by callback arguments.
    pub unsafe fn execute_selected_with_helpers(
        &mut self,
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
        if !self.queues.is_empty()
            || !self.cgroup_storage.is_empty()
            || !self.lru.is_empty()
            || !self.blooms.is_empty()
            || !self.array_iterations.is_empty()
            || !self.dictionary_iterations.is_empty()
        {
            let mut extents = self.storage_extents()?;
            extents.sort_unstable();
            if extents.iter().any(|&(_, end)| end > memory.len())
                || extents.windows(2).any(|pair| pair[0].1 > pair[1].0)
            {
                return Err("queue map storage ownership".into());
            }
        }
        for map in &self.maps {
            for entry in &map.entries {
                if entry
                    .value_offset
                    .checked_add(self.value_width(map))
                    .is_none_or(|end| end > memory.len())
                {
                    return Err("map value storage bounds".into());
                }
            }
            if let Some(mutation) = self.mutations.get(&map.handle) {
                for &offset in mutation.free.iter().chain(&mutation.replacement)
                {
                    if offset
                        .checked_add(self.value_width(map))
                        .is_none_or(|end| end > memory.len())
                    {
                        return Err("map mutation storage bounds".into());
                    }
                }
            }
        }
        for iteration in self.dictionary_iterations.values() {
            // SAFETY: Every key extent was bounded in the exclusively owned
            // invocation memory above.
            unsafe {
                iteration.write_keys(memory.as_mut_ptr());
            }
        }
        let mut owner = MapInvocation {
            table: self,
            memory: memory.as_mut_ptr(),
            length: memory.len(),
            stack: stack.as_mut_ptr(),
            stack_length: stack.len(),
            stack_top: image.stack_top,
            helper,
            helper_owner,
            dictionary_cursors: BTreeMap::new(),
        };
        // SAFETY: The caller supplies the executable image and valid guest
        // accesses. This stack-local owner and its bounded storage outlive the
        // synchronous entry; lookup retains neither keys nor borrowed values.
        let outcome = unsafe {
            image.execute_selected_at(
                entry,
                memory,
                stack,
                Some(dispatch),
                (&mut owner as *mut MapInvocation<'_>).cast(),
                fuel,
                packet,
                callback,
            )
        };
        Ok(outcome)
    }

    /// Reclaims unlinked local values at an explicit grace-period boundary.
    ///
    /// # Safety
    /// All readers of retired values have quiesced. The invocation storage,
    /// object bindings and helper owner retain their original identities.
    pub unsafe fn reclaim_local(
        &mut self,
        memory: &mut [u8],
        helper: NativeHelper,
        helper_owner: *mut c_void,
    ) -> Result<(), String> {
        let mut owner = MapInvocation {
            table: self,
            memory: memory.as_mut_ptr(),
            length: memory.len(),
            stack: ptr::null_mut(),
            stack_length: 0,
            stack_top: None,
            helper: Some(helper),
            helper_owner,
            dictionary_cursors: BTreeMap::new(),
        };
        unsafe { local::finish(&mut owner) }
    }
}

struct MapInvocation<'a> {
    table: &'a mut MapTable,
    memory: *mut u8,
    length: usize,
    stack: *mut u8,
    stack_length: usize,
    stack_top: Option<u64>,
    helper: Option<NativeHelper>,
    helper_owner: *mut c_void,
    dictionary_cursors: BTreeMap<usize, DictionaryCursor>,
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
    if ordinal == super::objects::TIMER_KEY {
        let args = unsafe { core::slice::from_raw_parts(arguments, 5) };
        let answer = (|| -> Result<u64, String> {
            let value = usize::try_from(
                args[1]
                    .checked_sub(owner.memory as u64)
                    .ok_or("timer key value address")?,
            )
            .map_err(|_| "timer key value extent")?;
            if let Some(iteration) = owner.table.array_iterations.get(&args[0])
            {
                let frame =
                    usize::try_from(args[2]).map_err(|_| "timer key frame")?;
                if frame >= iteration.frames {
                    return Err("timer key frame extent".into());
                }
                let map = owner
                    .table
                    .maps
                    .iter()
                    .find(|map| map.handle == args[0])
                    .ok_or("timer key array")?;
                let entry = map
                    .entries
                    .iter()
                    .find(|entry| entry.value_offset == value)
                    .ok_or("timer key array value")?;
                if entry.key.len() != 4 {
                    return Err("timer key array width".into());
                }
                let offset = iteration.key_offset + frame * 8;
                unsafe {
                    ptr::copy_nonoverlapping(
                        entry.key.as_ptr(),
                        owner.memory.add(offset),
                        4,
                    );
                }
                return Ok(unsafe { owner.memory.add(offset) } as u64);
            }
            let memory = unsafe {
                core::slice::from_raw_parts_mut(owner.memory, owner.length)
            };
            let offset =
                owner.table.callback_key_offset(args[0], value, 0, memory)?;
            Ok(unsafe { owner.memory.add(offset) } as u64)
        })();
        return match answer {
            Ok(value) => value,
            Err(_) => {
                unsafe {
                    *status = 5;
                }
                0
            }
        };
    }
    if ordinal == 81 {
        let args = unsafe { core::slice::from_raw_parts(arguments, 5) };
        if let Some(&(offset, end)) = owner.table.cgroup_storage.get(&args[0]) {
            if args[1] == 0 && end <= owner.length {
                return unsafe { owner.memory.add(offset) as u64 };
            }
        }
        unsafe { *status = 5 };
        return 0;
    }
    if matches!(ordinal, 107 | 108 | 145 | 146 | 156 | 157 | 210 | 211) {
        let args = unsafe { core::slice::from_raw_parts(arguments, 5) };
        return match unsafe { local::invoke(owner, ordinal, args, status) } {
            Ok(value) => value,
            Err(()) => {
                unsafe { *status = 4 };
                0
            }
        };
    }
    if matches!(ordinal, ITERATION_KEY | ITERATION_VALUE) {
        let args = unsafe { core::slice::from_raw_parts(arguments, 5) };
        if let Some(iteration) = owner.table.dictionary_iterations.get(&args[0])
        {
            if args[2] >= 32 {
                unsafe {
                    *status = 5;
                }
                return 0;
            }
            let frame = args[2] as usize;
            if ordinal == ITERATION_KEY && args[1] == 0 {
                owner
                    .dictionary_cursors
                    .insert(frame, DictionaryCursor::new(args[0]));
            }
            let Some(cursor) = owner
                .dictionary_cursors
                .get_mut(&frame)
                .filter(|cursor| cursor.handle == args[0])
            else {
                unsafe {
                    *status = 5;
                }
                return 0;
            };
            if ordinal == ITERATION_KEY {
                return match iteration.advance(cursor, args[1]) {
                    // SAFETY: The configured dictionary key lies in the owned
                    // invocation storage and survives callback mutations.
                    Ok(Some(offset)) => unsafe {
                        owner.memory.add(offset) as u64
                    },
                    Ok(None) => 0,
                    Err(_) => {
                        unsafe {
                            *status = 5;
                        }
                        0
                    }
                };
            }
            let Some(offset) =
                cursor.current.filter(|_| cursor.index == args[1])
            else {
                unsafe {
                    *status = 5;
                }
                return 0;
            };
            let within = if let Some(cpu) = owner.table.per_cpu.get(&args[0]) {
                let Some(current) = cpu.current else {
                    unsafe {
                        *status = 4;
                    }
                    return 0;
                };
                current as usize * cpu.stride
            } else {
                0
            };
            // SAFETY: Each dictionary node identifies a configured live or
            // spare value slot retained for the synchronous invocation.
            return unsafe { owner.memory.add(offset + within) as u64 };
        }
        let Some(iteration) = owner.table.array_iterations.get(&args[0]) else {
            unsafe {
                *status = 4;
            }
            return 0;
        };
        let maximum = owner.table.mutations[&args[0]].maximum;
        if args[1] >= maximum as u64 {
            return 0;
        }
        let index = args[1] as u32;
        if ordinal == ITERATION_KEY {
            if args[2] >= iteration.frames as u64 {
                unsafe {
                    *status = 5;
                }
                return 0;
            }
            // SAFETY: Each active callback frame owns a distinct bounded key
            // word. Nested iterations preserve their caller's current key.
            let key = unsafe {
                owner
                    .memory
                    .add(iteration.key_offset + args[2] as usize * 8)
            };
            unsafe {
                ptr::write_unaligned(key.cast::<u32>(), index);
            }
            return key as u64;
        }
        let map = owner
            .table
            .maps
            .iter()
            .find(|map| map.handle == args[0])
            .unwrap();
        let Some(entry) = map
            .entries
            .iter()
            .find(|entry| entry.key == index.to_le_bytes())
        else {
            unsafe {
                *status = 5;
            }
            return 0;
        };
        let within = if let Some(cpu) = owner.table.per_cpu.get(&args[0]) {
            let Some(current) = cpu.current else {
                unsafe {
                    *status = 4;
                }
                return 0;
            };
            current as usize * cpu.stride
        } else {
            0
        };
        // SAFETY: The configured array entry and CPU slice occupy live storage.
        return unsafe { owner.memory.add(entry.value_offset + within) as u64 };
    }
    if matches!(ordinal, 87..=89) {
        let args = unsafe { core::slice::from_raw_parts(arguments, 5) };
        if let Some(map) =
            owner.table.blooms.iter().find(|map| map.handle == args[0])
        {
            if ordinal == 88 {
                return (-95i64) as u64;
            }
            if ordinal == 87 && args[2] != 0 {
                return (-22i64) as u64;
            }
            let value = super::stack_memory_address(
                owner.stack,
                owner.stack_length,
                owner.stack_top,
                args[1],
                map.value_size,
            )
            .or_else(|| {
                [
                    (owner.memory, owner.length),
                    (owner.stack, owner.stack_length),
                ]
                .into_iter()
                .find_map(|(base, length)| {
                    let offset = usize::try_from(args[1])
                        .ok()?
                        .checked_sub(base as usize)?;
                    (offset.checked_add(map.value_size)? <= length)
                        .then(|| unsafe { base.add(offset) })
                })
            });
            let Some(value) = value else {
                unsafe {
                    *status = 5;
                }
                return 0;
            };
            let (start, end) = map.extent();
            let start = owner.memory as usize + start;
            let end = owner.memory as usize + end;
            if (value as usize) < end && start < value as usize + map.value_size
            {
                unsafe {
                    *status = 5;
                }
                return 0;
            }
            // SAFETY: The input lies in owned storage disjoint from this
            // bitset.
            let value =
                unsafe { core::slice::from_raw_parts(value, map.value_size) };
            for index in 0..map.functions {
                let bit =
                    iteration::key_mix(value, map.seed.wrapping_add(index))
                        & map.mask;
                // SAFETY: The masked bit lies in the exclusively owned bitset.
                let byte =
                    unsafe { owner.memory.add(map.offset + bit as usize / 8) };
                let mask = 1u8 << (bit % 8);
                if ordinal == 87 {
                    unsafe {
                        *byte |= mask;
                    }
                } else if unsafe { *byte & mask } == 0 {
                    return (-2i64) as u64;
                }
            }
            return 0;
        }
        let Some(map) = owner
            .table
            .queues
            .iter_mut()
            .find(|map| map.handle == args[0])
        else {
            unsafe {
                *status = 5;
            }
            return 0;
        };
        if ordinal == 87 && !matches!(args[2], 0 | 2) {
            return (-22i64) as u64;
        }
        let value = super::stack_memory_address(
            owner.stack,
            owner.stack_length,
            owner.stack_top,
            args[1],
            map.value_size,
        )
        .or_else(|| {
            [
                (owner.memory, owner.length),
                (owner.stack, owner.stack_length),
            ]
            .into_iter()
            .find_map(|(base, length)| {
                let offset = usize::try_from(args[1])
                    .ok()?
                    .checked_sub(base as usize)?;
                (offset.checked_add(map.value_size)? <= length)
                    .then(|| unsafe { base.add(offset) })
            })
        });
        let Some(value) = value else {
            unsafe {
                *status = 5;
            }
            return 0;
        };
        let advance = |position: usize| {
            if position == map.capacity {
                0
            } else {
                position + 1
            }
        };
        if ordinal == 87 {
            let next = advance(map.head);
            if next == map.tail {
                if args[2] == 0 {
                    return (-7i64) as u64;
                }
                map.tail = advance(map.tail);
            }
            // SAFETY: The queue's ring and input value occupy live bounded
            // invocation storage. Exclusively owned positions select the slot.
            unsafe {
                ptr::copy(
                    value,
                    owner
                        .memory
                        .add(map.value_offset + map.head * map.value_size),
                    map.value_size,
                );
            }
            map.head = next;
            return 0;
        }
        if map.head == map.tail {
            // SAFETY: The destination spans one complete owned map value.
            unsafe {
                ptr::write_bytes(value, 0, map.value_size);
            }
            return (-2i64) as u64;
        }
        let index = match map.kind {
            QueueKind::Queue => map.tail,
            QueueKind::Stack => {
                if map.head == 0 {
                    map.capacity
                } else {
                    map.head - 1
                }
            }
        };
        // SAFETY: Both source slot and output value have bounded live storage.
        unsafe {
            ptr::copy(
                owner.memory.add(map.value_offset + index * map.value_size),
                value,
                map.value_size,
            );
        }
        if ordinal == 88 {
            match map.kind {
                QueueKind::Queue => map.tail = advance(map.tail),
                QueueKind::Stack => map.head = index,
            }
        }
        return 0;
    }
    if ordinal == 194 && !owner.table.owned_pointers {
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
                            let within = if let Some(cpu) =
                                owner.table.per_cpu.get(&map.handle)
                            {
                                if within >= cpu.width {
                                    return false;
                                }
                                within % cpu.stride
                            } else {
                                within
                            };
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
    if !(1..=3).contains(&ordinal) && ordinal != 195 {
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
    if owner.table.lru.contains_key(&args[0]) {
        return match unsafe { lru::invoke(owner, ordinal, args) } {
            Ok(value) => value,
            Err(_) => {
                unsafe {
                    *status = 4;
                }
                0
            }
        };
    }
    if let Some(map) = owner.table.references.get(&args[0]) {
        if ordinal != 1 {
            unsafe {
                *status = 4;
            }
            return 0;
        }
        let key = super::stack_memory_address(
            owner.stack,
            owner.stack_length,
            owner.stack_top,
            args[1],
            map.key_size,
        )
        .map(|pointer| unsafe {
            core::slice::from_raw_parts(pointer, map.key_size)
        })
        .or_else(|| {
            [
                (owner.memory, owner.length),
                (owner.stack, owner.stack_length),
            ]
            .into_iter()
            .find_map(|(base, length)| {
                let offset = usize::try_from(args[1])
                    .ok()?
                    .checked_sub(base as usize)?;
                (offset.checked_add(map.key_size)? <= length).then(|| unsafe {
                    core::slice::from_raw_parts(base.add(offset), map.key_size)
                })
            })
        });
        let Some(key) = key else {
            unsafe {
                *status = 5;
            }
            return 0;
        };
        return map.entries.get(key).copied().unwrap_or(0);
    }
    let managed = owner.table.managed.contains(&args[0]);
    let field_operation = |ordinal, offset, source, length| {
        let Some(helper) = owner.helper else {
            unsafe { *status = 4 };
            return false;
        };
        // SAFETY: Map storage and the source extent are bounded by this
        // dispatcher.
        unsafe {
            helper(
                owner.helper_owner,
                ordinal,
                [owner.memory.add(offset) as u64, source, length as u64, 0, 0]
                    .as_ptr(),
                status,
            )
        };
        unsafe { *status == 0 }
    };
    let Some(map) = owner.table.maps.iter_mut().find(|m| m.handle == args[0])
    else {
        unsafe {
            *status = 5;
        }
        return 0;
    };
    let address = |value: u64, size: usize| {
        if let Some(pointer) = super::stack_memory_address(
            owner.stack,
            owner.stack_length,
            owner.stack_top,
            value,
            size,
        ) {
            return Some(pointer);
        }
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
    let per_cpu = owner.table.per_cpu.get(&map.handle).copied();
    if ordinal == 1 || ordinal == 195 {
        let Some(index) = existing else {
            return 0;
        };
        let within = if let Some(cpu) = per_cpu {
            let current = if ordinal == 195 {
                Some(args[2] as u32)
            } else {
                cpu.current
            };
            let Some(current) = current else {
                unsafe {
                    *status = 4;
                }
                return 0;
            };
            if current >= cpu.count {
                return 0;
            }
            current as usize * cpu.stride
        } else if ordinal == 195 {
            unsafe {
                *status = 4;
            }
            return 0;
        } else {
            0
        };
        // SAFETY: Entry storage spans every configured CPU value and stays
        // live for the invocation. Both lookup forms share the same bytes.
        return unsafe {
            owner.memory.add(map.entries[index].value_offset + within) as u64
        };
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
        let offset = map.entries[index].value_offset;
        if managed
            && !field_operation(
                super::objects::CLEAR_SLOT,
                offset,
                0,
                per_cpu.map_or(map.value_size, |cpu| cpu.width),
            )
        {
            return 0;
        }
        if let Some(iteration) =
            owner.table.dictionary_iterations.get_mut(&map.handle)
            && iteration.remove(offset).is_err()
        {
            unsafe {
                *status = 5;
            }
            return 0;
        }
        map.entries.swap_remove(index);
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
    let within = if let Some(cpu) = per_cpu {
        let Some(current) = cpu.current else {
            unsafe {
                *status = 4;
            }
            return 0;
        };
        current as usize * cpu.stride
    } else {
        0
    };
    if let Some(cpu) = per_cpu.filter(|_| mutation.kind != MapKind::Array) {
        let offset = if let Some(index) = existing {
            map.entries[index].value_offset
        } else if let Some(offset) = mutation.free.pop() {
            offset
        } else {
            unsafe {
                *status = 4;
            }
            return 0;
        };
        if existing.is_some() {
            if managed {
                field_operation(
                    super::objects::UPDATE_SLOT,
                    offset + within,
                    source as u64,
                    map.value_size,
                );
                return 0;
            }
            // SAFETY: The current CPU value and input source occupy bounded
            // live storage. An in-place update retains every lookup alias.
            unsafe {
                ptr::copy(
                    source,
                    owner.memory.add(offset + within),
                    map.value_size,
                );
            }
        } else {
            let Some(source) = address(args[2], cpu.stride) else {
                unsafe {
                    *status = 5;
                }
                return 0;
            };
            for index in 0..cpu.count as usize {
                let position = index * cpu.stride;
                if managed {
                    let success = if position == within {
                        field_operation(
                            super::objects::COPY_SLOT,
                            offset + position,
                            source as u64,
                            map.value_size,
                        )
                    } else {
                        field_operation(
                            super::objects::ZERO_SLOT,
                            offset + position,
                            0,
                            map.value_size,
                        )
                    };
                    if !success {
                        return 0;
                    }
                    continue;
                }
                // SAFETY: The free slot spans every possible CPU value.
                // CPU order preserves aliases with a previously deleted slot.
                unsafe {
                    let destination = owner.memory.add(offset + position);
                    if position == within {
                        for byte in (0..cpu.stride).step_by(8) {
                            let word = ptr::read_unaligned(
                                source.add(byte).cast::<u64>(),
                            );
                            ptr::write_unaligned(
                                destination.add(byte).cast::<u64>(),
                                word,
                            );
                        }
                    } else {
                        ptr::write_bytes(destination, 0, map.value_size);
                    }
                }
            }
            if let Some(iteration) =
                owner.table.dictionary_iterations.get_mut(&map.handle)
            {
                // SAFETY: The inserted key and value slots were bounded before
                // entry.
                if unsafe { iteration.insert(offset, &key, owner.memory) }
                    .is_err()
                {
                    unsafe {
                        *status = 5;
                    }
                    return 0;
                }
            }
            map.entries.push(MapEntry {
                key,
                value_offset: offset,
            });
        }
        return 0;
    }
    let offset = if mutation.kind == MapKind::Array {
        map.entries[existing.unwrap()].value_offset + within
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
    if managed {
        if !field_operation(
            if mutation.kind == MapKind::Array {
                super::objects::UPDATE_SLOT
            } else {
                super::objects::COPY_SLOT
            },
            offset,
            source as u64,
            map.value_size,
        ) {
            return 0;
        }
    } else {
        unsafe {
            ptr::copy(source, owner.memory.add(offset), map.value_size);
        }
    }
    if mutation.kind != MapKind::Array {
        if let Some(index) = existing {
            if managed
                && !field_operation(
                    super::objects::CLEAR_SLOT,
                    map.entries[index].value_offset,
                    0,
                    map.value_size,
                )
            {
                return 0;
            }
        }
        if let Some(iteration) =
            owner.table.dictionary_iterations.get_mut(&map.handle)
            && (existing.is_some_and(|index| iteration.remove(map.entries[index].value_offset).is_err())
                // SAFETY: Both key and value storage belong to this invocation.
                || unsafe { iteration.insert(offset, &key, owner.memory) }.is_err())
        {
            unsafe {
                *status = 5;
            }
            return 0;
        }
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
