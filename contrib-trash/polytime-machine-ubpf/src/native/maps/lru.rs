// SPDX-License-Identifier: MIT

use super::{MapEntry, MapInvocation};
use std::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec::Vec,
};

#[derive(Clone, Debug)]
pub struct LruList {
    pub lists: [Vec<usize>; 3],
    pub next_inactive: Option<usize>,
}

#[derive(Clone, Debug)]
pub struct LruLocal {
    pub lists: [Vec<usize>; 2],
    pub next_steal: usize,
}

struct Node {
    group: usize,
    kind: usize,
    referenced: bool,
    live: bool,
}

pub struct NativeLru {
    lists: Vec<LruList>,
    locals: Vec<LruLocal>,
    nodes: BTreeMap<usize, Node>,
    current: usize,
    target: usize,
    scans: usize,
    lockless_local_free: bool,
}

impl NativeLru {
    /// List entries name value offsets, ordered from head to tail.
    pub fn new(
        lists: Vec<LruList>,
        locals: Vec<LruLocal>,
        referenced: BTreeSet<usize>,
        live: BTreeSet<usize>,
        current: usize,
        target: usize,
        scans: usize,
    ) -> Result<Self, String> {
        let cpus = if locals.is_empty() {
            lists.len()
        } else {
            locals.len()
        };
        if cpus == 0
            || current >= cpus
            || target == 0
            || scans == 0
            || (!locals.is_empty() && lists.len() != 1)
            || locals.iter().any(|local| local.next_steal >= cpus)
        {
            return Err("LRU list dimensions".into());
        }
        let mut nodes = BTreeMap::new();
        for (group, list) in lists.iter().enumerate() {
            if list
                .next_inactive
                .is_some_and(|offset| !list.lists[1].contains(&offset))
            {
                return Err("LRU rotation position".into());
            }
            for (kind, entries) in list.lists.iter().enumerate() {
                for &offset in entries {
                    if nodes
                        .insert(
                            offset,
                            Node {
                                group,
                                kind,
                                referenced: referenced.contains(&offset),
                                live: live.contains(&offset),
                            },
                        )
                        .is_some()
                    {
                        return Err("LRU repeated node".into());
                    }
                }
            }
        }
        for (group, list) in locals.iter().enumerate() {
            for (kind, entries) in list.lists.iter().enumerate() {
                for &offset in entries {
                    if nodes
                        .insert(
                            offset,
                            Node {
                                group,
                                kind: kind + 3,
                                referenced: referenced.contains(&offset),
                                live: live.contains(&offset),
                            },
                        )
                        .is_some()
                    {
                        return Err("LRU repeated local node".into());
                    }
                }
            }
        }
        if live
            .iter()
            .chain(&referenced)
            .any(|offset| !nodes.contains_key(offset))
            || nodes
                .values()
                .any(|node| node.live != matches!(node.kind, 0 | 1 | 4))
        {
            return Err("LRU entry membership".into());
        }
        Ok(Self {
            lists,
            locals,
            nodes,
            current,
            target,
            scans,
            lockless_local_free: false,
        })
    }

    /// Selects the llist-based per-CPU free pool. A harvested batch is moved
    /// through a temporary doubly linked list, then pushed onto the llist.
    pub fn with_lockless_local_free(mut self) -> Self {
        self.lockless_local_free = true;
        self
    }

    pub(super) fn offsets(&self) -> impl Iterator<Item = usize> + '_ {
        self.nodes.keys().copied()
    }

    pub(super) fn live(&self) -> BTreeSet<usize> {
        self.nodes
            .iter()
            .filter_map(|(&offset, node)| node.live.then_some(offset))
            .collect()
    }

    fn detach(&mut self, offset: usize) {
        let node = &self.nodes[&offset];
        let (group, kind) = (node.group, node.kind);
        let list = if kind < 3 {
            &mut self.lists[group].lists[kind]
        } else {
            &mut self.locals[group].lists[kind - 3]
        };
        let index = list.iter().position(|&value| value == offset).unwrap();
        let previous = index.checked_sub(1).map(|index| list[index]);
        list.remove(index);
        if kind == 1 && self.lists[group].next_inactive == Some(offset) {
            self.lists[group].next_inactive = previous;
        }
    }

    fn move_to(
        &mut self,
        offset: usize,
        group: usize,
        kind: usize,
        clear: bool,
    ) {
        self.detach(offset);
        let node = self.nodes.get_mut(&offset).unwrap();
        node.group = group;
        node.kind = kind;
        if clear {
            node.referenced = false;
        }
        let list = if kind < 3 {
            &mut self.lists[group].lists[kind]
        } else {
            &mut self.locals[group].lists[kind - 3]
        };
        list.insert(0, offset);
    }

    fn rotate(&mut self, group: usize) {
        if self.lists[group].lists[1].len() < self.lists[group].lists[0].len() {
            let scan = self.lists[group].lists[0]
                .iter()
                .rev()
                .take(self.scans)
                .copied()
                .collect::<Vec<_>>();
            for offset in scan {
                self.move_to(
                    offset,
                    group,
                    usize::from(!self.nodes[&offset].referenced),
                    true,
                );
            }
        }
        if self.lists[group].lists[1].is_empty() {
            return;
        }
        let list = &self.lists[group].lists[1];
        let mut cursor = self.lists[group].next_inactive;
        let last = cursor
            .and_then(|offset| list.iter().position(|&entry| entry == offset))
            .and_then(|index| list.get(index + 1))
            .or_else(|| list.first())
            .copied();
        let mut next = None;
        for _ in 0..self.scans {
            let Some(offset) =
                cursor.or_else(|| self.lists[group].lists[1].last().copied())
            else {
                break;
            };
            let list = &self.lists[group].lists[1];
            let index = list.iter().position(|&entry| entry == offset).unwrap();
            next = index.checked_sub(1).map(|index| list[index]);
            if self.nodes[&offset].referenced {
                self.move_to(offset, group, 0, true);
            }
            if Some(offset) == last {
                break;
            }
            cursor = next;
        }
        self.lists[group].next_inactive = next;
    }

    fn evict(&mut self, offset: usize, removed: &mut Vec<usize>) -> bool {
        let node = self.nodes.get_mut(&offset).unwrap();
        if !node.live {
            return false;
        }
        node.live = false;
        removed.push(offset);
        true
    }

    fn shrink(
        &mut self,
        group: usize,
        target: usize,
        free_group: usize,
        free_kind: usize,
        removed: &mut Vec<usize>,
    ) {
        let mut count = 0;
        let scan = self.lists[group].lists[1]
            .iter()
            .rev()
            .take(self.scans)
            .copied()
            .collect::<Vec<_>>();
        for offset in scan {
            if self.nodes[&offset].referenced {
                self.move_to(offset, group, 0, true);
            } else if self.evict(offset, removed) {
                self.move_to(offset, free_group, free_kind, false);
                count += 1;
                if count == target {
                    return;
                }
            }
        }
        if count != 0 {
            return;
        }
        let kind = usize::from(!self.lists[group].lists[1].is_empty());
        let scan = self.lists[group].lists[kind]
            .iter()
            .rev()
            .copied()
            .collect::<Vec<_>>();
        for offset in scan {
            if self.evict(offset, removed) {
                self.move_to(offset, free_group, free_kind, false);
                break;
            }
        }
    }

    fn reserve(&mut self) -> (Option<usize>, Vec<usize>) {
        let mut removed = Vec::new();
        let cpu = self.current;
        if self.locals.is_empty() {
            self.rotate(cpu);
            if self.lists[cpu].lists[2].is_empty() {
                self.shrink(cpu, self.target, cpu, 2, &mut removed);
            }
            let offset = self.lists[cpu].lists[2].first().copied();
            if let Some(offset) = offset {
                self.move_to(offset, cpu, 1, true);
            }
            return (offset, removed);
        }
        if self.locals[cpu].lists[0].is_empty() {
            let pending = self.locals[cpu].lists[1]
                .iter()
                .rev()
                .copied()
                .collect::<Vec<_>>();
            for offset in pending {
                self.move_to(
                    offset,
                    0,
                    usize::from(!self.nodes[&offset].referenced),
                    true,
                );
            }
            self.rotate(0);
            let free = self.lists[0].lists[2]
                .iter()
                .take(self.target)
                .copied()
                .collect::<Vec<_>>();
            let count = free.len();
            for offset in free {
                self.move_to(offset, cpu, 3, false);
            }
            if count < self.target {
                self.shrink(0, self.target - count, cpu, 3, &mut removed);
            }
            if self.lockless_local_free {
                self.locals[cpu].lists[0].reverse();
            }
        }
        if let Some(offset) = self.locals[cpu].lists[0].first().copied() {
            self.move_to(offset, cpu, 4, true);
            return (Some(offset), removed);
        }
        let first = self.locals[cpu].next_steal;
        for step in 0..self.locals.len() {
            let steal = (first + step) % self.locals.len();
            let mut offset = self.locals[steal].lists[0].first().copied();
            if offset.is_none() {
                offset = self.locals[steal].lists[1]
                    .iter()
                    .rev()
                    .copied()
                    .find(|entry| {
                        self.nodes[entry].live && !self.nodes[entry].referenced
                    })
                    .or_else(|| {
                        self.locals[steal].lists[1]
                            .iter()
                            .rev()
                            .copied()
                            .find(|entry| self.nodes[entry].live)
                    });
                if let Some(offset) = offset {
                    self.evict(offset, &mut removed);
                }
            }
            self.locals[cpu].next_steal = (steal + 1) % self.locals.len();
            if let Some(offset) = offset {
                self.move_to(offset, cpu, 4, true);
                return (Some(offset), removed);
            }
        }
        (None, removed)
    }

    fn release(&mut self, offset: usize) {
        let node = &mut self.nodes.get_mut(&offset).unwrap();
        node.live = false;
        let group = node.group;
        let kind = if node.kind == 4 { 3 } else { 2 };
        self.move_to(offset, group, kind, true);
    }
}

unsafe fn fields(
    owner: &mut MapInvocation<'_>,
    handle: u64,
    operation: u32,
    offset: usize,
    source: u64,
    length: usize,
) -> Result<(), String> {
    if !owner.table.managed.contains(&handle) {
        return Ok(());
    }
    let helper = owner.helper.ok_or("LRU object dispatcher")?;
    let mut status = 0;
    unsafe {
        helper(
            owner.helper_owner,
            operation,
            [owner.memory.add(offset) as u64, source, length as u64, 0, 0]
                .as_ptr(),
            &mut status,
        );
    }
    if status != 0 {
        return Err("LRU managed field operation".into());
    }
    Ok(())
}

unsafe fn remove(
    owner: &mut MapInvocation<'_>,
    index: usize,
    offset: usize,
    width: usize,
) -> Result<(), String> {
    let handle = owner.table.maps[index].handle;
    unsafe {
        fields(
            owner,
            handle,
            super::super::objects::CLEAR_SLOT,
            offset,
            0,
            width,
        )?;
    }
    if let Some(iteration) = owner.table.dictionary_iterations.get_mut(&handle)
    {
        iteration.remove(offset)?;
    }
    let entries = &mut owner.table.maps[index].entries;
    let entry = entries
        .iter()
        .position(|entry| entry.value_offset == offset)
        .ok_or("LRU unlinked value")?;
    entries.swap_remove(entry);
    Ok(())
}

pub(super) unsafe fn invoke(
    owner: &mut MapInvocation<'_>,
    ordinal: u32,
    args: &[u64],
) -> Result<u64, String> {
    let index = owner
        .table
        .maps
        .iter()
        .position(|map| map.handle == args[0])
        .ok_or("LRU map handle")?;
    let handle = args[0];
    let map = &owner.table.maps[index];
    let value_size = map.value_size;
    let per_cpu = owner.table.per_cpu.get(&handle).copied();
    let width = per_cpu.map_or(value_size, |cpu| cpu.width);
    let address = |value: u64, size: usize| -> Result<*mut u8, String> {
        if let Some(pointer) = super::super::stack_memory_address(
            owner.stack,
            owner.stack_length,
            owner.stack_top,
            value,
            size,
        ) {
            return Ok(pointer);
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
        .ok_or_else(|| "LRU input range".into())
    };
    let key = unsafe {
        core::slice::from_raw_parts(
            address(args[1], map.key_size)?,
            map.key_size,
        )
    }
    .to_vec();
    let lookup = |owner: &MapInvocation<'_>| {
        owner.table.maps[index]
            .entries
            .iter()
            .find(|entry| entry.key == key)
            .map(|entry| entry.value_offset)
    };
    if matches!(ordinal, 1 | 195) {
        let Some(offset) = lookup(owner) else {
            return Ok(0);
        };
        let within = if let Some(cpu) = per_cpu {
            let current = if ordinal == 195 {
                args[2] as u32
            } else {
                cpu.current.ok_or("LRU current CPU")?
            };
            if current >= cpu.count {
                return Ok(0);
            }
            current as usize * cpu.stride
        } else if ordinal == 195 {
            return Err("LRU CPU lookup kind".into());
        } else {
            0
        };
        owner
            .table
            .lru
            .get_mut(&handle)
            .unwrap()
            .nodes
            .get_mut(&offset)
            .unwrap()
            .referenced = true;
        return Ok(unsafe { owner.memory.add(offset + within) } as u64);
    }
    if ordinal == 3 {
        let Some(offset) = lookup(owner) else {
            return Ok((-2i64) as u64);
        };
        unsafe {
            remove(owner, index, offset, width)?;
        }
        owner.table.lru.get_mut(&handle).unwrap().release(offset);
        return Ok(0);
    }
    if ordinal != 2 {
        return Err("LRU operation".into());
    }
    if args[3] > 2 {
        return Ok((-22i64) as u64);
    }
    let source =
        address(args[2], per_cpu.map_or(value_size, |cpu| cpu.stride))?;
    let managed = owner.table.managed.contains(&handle);
    let reserved = if per_cpu.is_none() || args[3] != 2 {
        let (offset, removed) =
            owner.table.lru.get_mut(&handle).unwrap().reserve();
        for offset in removed {
            unsafe {
                remove(owner, index, offset, width)?;
            }
        }
        let Some(offset) = offset else {
            return Ok((-12i64) as u64);
        };
        if per_cpu.is_none() {
            if managed {
                unsafe {
                    fields(
                        owner,
                        handle,
                        super::super::objects::COPY_SLOT,
                        offset,
                        source as u64,
                        value_size,
                    )?;
                }
            } else {
                unsafe {
                    core::ptr::copy(
                        source,
                        owner.memory.add(offset),
                        value_size,
                    );
                }
            }
        }
        Some(offset)
    } else {
        None
    };
    let old = lookup(owner);
    let error = if old.is_some() && args[3] == 1 {
        Some(-17i64)
    } else if old.is_none() && args[3] == 2 {
        Some(-2)
    } else {
        None
    };
    if let Some(error) = error {
        if let Some(offset) = reserved {
            if per_cpu.is_none() {
                unsafe {
                    fields(
                        owner,
                        handle,
                        super::super::objects::CLEAR_SLOT,
                        offset,
                        0,
                        width,
                    )?;
                }
            }
            owner.table.lru.get_mut(&handle).unwrap().release(offset);
        }
        return Ok(error as u64);
    }
    let offset = if per_cpu.is_some() {
        old.or(reserved).ok_or("LRU CPU allocation")?
    } else {
        reserved.unwrap()
    };
    if let Some(cpu) = per_cpu {
        let current = cpu.current.ok_or("LRU update CPU")? as usize;
        if old.is_some() {
            owner
                .table
                .lru
                .get_mut(&handle)
                .unwrap()
                .nodes
                .get_mut(&offset)
                .unwrap()
                .referenced = true;
            if managed {
                unsafe {
                    fields(
                        owner,
                        handle,
                        super::super::objects::UPDATE_SLOT,
                        offset + current * cpu.stride,
                        source as u64,
                        value_size,
                    )?;
                }
            } else {
                unsafe {
                    core::ptr::copy(
                        source,
                        owner.memory.add(offset + current * cpu.stride),
                        value_size,
                    );
                }
            }
        } else {
            for cpu_index in 0..cpu.count as usize {
                let destination = offset + cpu_index * cpu.stride;
                if managed {
                    let operation = if cpu_index == current {
                        super::super::objects::COPY_SLOT
                    } else {
                        super::super::objects::ZERO_SLOT
                    };
                    unsafe {
                        fields(
                            owner,
                            handle,
                            operation,
                            destination,
                            if cpu_index == current {
                                source as u64
                            } else {
                                0
                            },
                            value_size,
                        )?;
                    }
                } else if cpu_index == current {
                    for byte in (0..cpu.stride).step_by(8) {
                        unsafe {
                            core::ptr::write_unaligned(
                                owner
                                    .memory
                                    .add(destination + byte)
                                    .cast::<u64>(),
                                core::ptr::read_unaligned(
                                    source.add(byte).cast::<u64>(),
                                ),
                            );
                        }
                    }
                } else {
                    unsafe {
                        core::ptr::write_bytes(
                            owner.memory.add(destination),
                            0,
                            value_size,
                        );
                    }
                }
            }
        }
    }
    if old.is_none() || per_cpu.is_none() {
        if let Some(old) = old {
            owner
                .table
                .lru
                .get_mut(&handle)
                .unwrap()
                .nodes
                .get_mut(&offset)
                .unwrap()
                .referenced = true;
            unsafe {
                remove(owner, index, old, width)?;
            }
            owner.table.lru.get_mut(&handle).unwrap().release(old);
        }
        if let Some(iteration) =
            owner.table.dictionary_iterations.get_mut(&handle)
        {
            unsafe {
                iteration.insert(offset, &key, owner.memory)?;
            }
        }
        owner.table.maps[index].entries.push(MapEntry {
            key,
            value_offset: offset,
        });
        owner
            .table
            .lru
            .get_mut(&handle)
            .unwrap()
            .nodes
            .get_mut(&offset)
            .unwrap()
            .live = true;
    } else if let Some(offset) = reserved {
        owner.table.lru.get_mut(&handle).unwrap().release(offset);
    }
    Ok(0)
}
