// SPDX-License-Identifier: MIT

use super::*;
use std::vec;

struct Node {
    key: Vec<u8>,
    next: Option<usize>,
}

pub(super) struct DictionaryIteration {
    seed: u32,
    heads: Vec<Option<usize>>,
    nodes: BTreeMap<usize, Node>,
    key_slots: BTreeMap<usize, usize>,
    key_size: usize,
}

pub(super) struct DictionaryCursor {
    pub handle: u64,
    pub index: u64,
    bucket: usize,
    next: Option<usize>,
    pub current: Option<usize>,
}

impl DictionaryCursor {
    pub fn new(handle: u64) -> Self {
        Self {
            handle,
            index: 0,
            bucket: 0,
            next: None,
            current: None,
        }
    }
}

impl DictionaryIteration {
    pub fn new(
        map: &NativeMap,
        mutation: Option<&Mutation>,
        lru: Option<&NativeLru>,
        seed: u32,
        bucket_count: usize,
        order: Vec<Vec<u8>>,
        slots: Vec<(usize, usize)>,
    ) -> Result<Self, String> {
        if !bucket_count.is_power_of_two()
            || bucket_count > u32::MAX as usize
            || mutation.is_some_and(|m| m.kind == MapKind::Array)
        {
            return Err("dictionary iteration bucket layout".into());
        }
        let mut expected = map
            .entries
            .iter()
            .map(|entry| entry.value_offset)
            .collect::<BTreeSet<_>>();
        if let Some(mutation) = mutation {
            expected.extend(
                mutation.free.iter().chain(&mutation.replacement).copied(),
            );
        }
        if let Some(state) = lru {
            expected.extend(state.offsets());
        }
        let mut key_slots = BTreeMap::new();
        for (value, key) in slots {
            if !expected.remove(&value)
                || key_slots.insert(value, key).is_some()
            {
                return Err("dictionary iteration value ownership".into());
            }
            key.checked_add(map.key_size)
                .ok_or("dictionary key storage overflow")?;
        }
        if !expected.is_empty() || order.len() != map.entries.len() {
            return Err("dictionary iteration complete storage".into());
        }
        let mut present = BTreeSet::new();
        let mut previous = 0;
        for key in &order {
            let bucket = key_mix(key, seed) as usize & (bucket_count - 1);
            if key.len() != map.key_size
                || !present.insert(key.clone())
                || bucket < previous
                || !map.entries.iter().any(|entry| entry.key == *key)
            {
                return Err("dictionary iteration captured ordering".into());
            }
            previous = bucket;
        }
        let mut result = Self {
            seed,
            heads: vec![None; bucket_count],
            nodes: BTreeMap::new(),
            key_slots,
            key_size: map.key_size,
        };
        for key in order.into_iter().rev() {
            let offset = map
                .entries
                .iter()
                .find(|entry| entry.key == key)
                .unwrap()
                .value_offset;
            let bucket = result.bucket(&key);
            let next = result.heads[bucket];
            result.nodes.insert(offset, Node { key, next });
            result.heads[bucket] = Some(offset);
        }
        Ok(result)
    }

    fn bucket(&self, key: &[u8]) -> usize {
        key_mix(key, self.seed) as usize & (self.heads.len() - 1)
    }

    pub fn extents(&self) -> impl Iterator<Item = (usize, usize)> + '_ {
        self.key_slots
            .values()
            .map(|&offset| (offset, offset + self.key_size))
    }

    pub fn key_offset(&self, value: usize) -> Option<usize> {
        self.key_slots.get(&value).copied()
    }

    pub fn order(&self) -> Result<Vec<Vec<u8>>, String> {
        let mut order = Vec::new();
        let mut seen = BTreeSet::new();
        for &head in &self.heads {
            let mut at = head;
            while let Some(offset) = at {
                if !seen.insert(offset) {
                    return Err("dictionary bucket cycle".into());
                }
                let node =
                    self.nodes.get(&offset).ok_or("dictionary bucket node")?;
                order.push(node.key.clone());
                at = node.next;
            }
        }
        Ok(order)
    }

    pub unsafe fn write_keys(&self, memory: *mut u8) {
        for (&value, node) in &self.nodes {
            // SAFETY: The caller owns the entire configured key storage.
            unsafe {
                ptr::copy_nonoverlapping(
                    node.key.as_ptr(),
                    memory.add(self.key_slots[&value]),
                    self.key_size,
                );
            }
        }
    }

    pub fn advance(
        &self,
        cursor: &mut DictionaryCursor,
        index: u64,
    ) -> Result<Option<usize>, String> {
        let mut selected = None;
        if index == 0 {
            cursor.bucket = 0;
        } else {
            if cursor.index.checked_add(1) != Some(index)
                || cursor.current.is_none()
            {
                return Err("dictionary callback cursor sequence".into());
            }
            selected = cursor.next;
            if selected.is_none() {
                cursor.bucket += 1;
            }
        }
        while selected.is_none() && cursor.bucket < self.heads.len() {
            selected = self.heads[cursor.bucket];
            if selected.is_none() {
                cursor.bucket += 1;
            }
        }
        cursor.index = index;
        cursor.current = selected;
        cursor.next = selected
            .map(|offset| {
                self.nodes
                    .get(&offset)
                    .map(|node| node.next)
                    .ok_or("dictionary callback node lifetime")
            })
            .transpose()?
            .flatten();
        Ok(selected.map(|offset| self.key_slots[&offset]))
    }

    pub fn remove(&mut self, offset: usize) -> Result<(), String> {
        let node = self.nodes.get(&offset).ok_or("dictionary removal node")?;
        let bucket = self.bucket(&node.key);
        let next = node.next;
        if self.heads[bucket] == Some(offset) {
            self.heads[bucket] = next;
            return Ok(());
        }
        let mut at = self.heads[bucket];
        let mut budget = self.nodes.len();
        while let Some(position) = at {
            if budget == 0 {
                return Err("dictionary removal chain".into());
            }
            budget -= 1;
            let previous = self
                .nodes
                .get_mut(&position)
                .ok_or("dictionary removal predecessor")?;
            if previous.next == Some(offset) {
                previous.next = next;
                return Ok(());
            }
            at = previous.next;
        }
        Err("dictionary removal membership".into())
    }

    pub unsafe fn insert(
        &mut self,
        offset: usize,
        key: &[u8],
        memory: *mut u8,
    ) -> Result<(), String> {
        let key_offset = *self
            .key_slots
            .get(&offset)
            .ok_or("dictionary insertion key storage")?;
        if key.len() != self.key_size {
            return Err("dictionary insertion key dimensions".into());
        }
        let bucket = self.bucket(key);
        let next = self.heads[bucket];
        self.nodes.insert(
            offset,
            Node {
                key: key.to_vec(),
                next,
            },
        );
        self.heads[bucket] = Some(offset);
        // SAFETY: The caller owns the configured bounded key slot and the
        // supplied key remains live and disjoint from that storage.
        unsafe {
            ptr::copy_nonoverlapping(
                key.as_ptr(),
                memory.add(key_offset),
                self.key_size,
            );
        }
        Ok(())
    }
}

pub(super) fn key_mix(mut key: &[u8], seed: u32) -> u32 {
    let initial = 0xdeadbeefu32
        .wrapping_add(key.len() as u32)
        .wrapping_add(seed);
    let (mut a, mut b, mut c) = (initial, initial, initial);
    while key.len() > 12 {
        a = a.wrapping_add(u32::from_le_bytes(key[..4].try_into().unwrap()));
        b = b.wrapping_add(u32::from_le_bytes(key[4..8].try_into().unwrap()));
        c = c.wrapping_add(u32::from_le_bytes(key[8..12].try_into().unwrap()));
        a = a.wrapping_sub(c) ^ c.rotate_left(4);
        c = c.wrapping_add(b);
        b = b.wrapping_sub(a) ^ a.rotate_left(6);
        a = a.wrapping_add(c);
        c = c.wrapping_sub(b) ^ b.rotate_left(8);
        b = b.wrapping_add(a);
        a = a.wrapping_sub(c) ^ c.rotate_left(16);
        c = c.wrapping_add(b);
        b = b.wrapping_sub(a) ^ a.rotate_left(19);
        a = a.wrapping_add(c);
        c = c.wrapping_sub(b) ^ b.rotate_left(4);
        b = b.wrapping_add(a);
        key = &key[12..];
    }
    if !key.is_empty() {
        for (index, &byte) in key.iter().enumerate() {
            let value = u32::from(byte) << (index % 4 * 8);
            match index / 4 {
                0 => a = a.wrapping_add(value),
                1 => b = b.wrapping_add(value),
                _ => c = c.wrapping_add(value),
            }
        }
        c = (c ^ b).wrapping_sub(b.rotate_left(14));
        a = (a ^ c).wrapping_sub(c.rotate_left(11));
        b = (b ^ a).wrapping_sub(a.rotate_left(25));
        c = (c ^ b).wrapping_sub(b.rotate_left(16));
        a = (a ^ c).wrapping_sub(c.rotate_left(4));
        b = (b ^ a).wrapping_sub(a.rotate_left(14));
        c = (c ^ b).wrapping_sub(b.rotate_left(24));
    }
    c
}
