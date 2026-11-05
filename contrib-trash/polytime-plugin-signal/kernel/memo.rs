// SPDX-License-Identifier: GPL-2.0-or-later
//! Bounded reuse of successful judgments over complete immutable inputs.

use crate::types;
use kernel::{
    alloc::{flags::GFP_KERNEL_ACCOUNT, KVVec},
    prelude::*,
    uaccess::{UserPtr, UserSlice},
};

const KEY_LIMIT: usize = 1 << 20;
const BYTE_LIMIT: usize = 8 << 20;
const ENTRIES: usize = 128;
pub(crate) const IOCTL: u32 = 0xc0305307;

struct Entry {
    key: KVVec<u8>,
    outcome: types::Outcome,
    graph: Option<KVVec<u8>>,
}

impl Entry {
    fn bytes(&self) -> usize {
        self.key.len() + self.graph.as_ref().map_or(0, |graph| graph.len())
    }
}

struct Cache {
    entries: [Option<Entry>; ENTRIES],
    cursor: usize,
    bytes: usize,
    hits: u64,
    misses: u64,
    insertions: u64,
}

kernel::sync::global_lock! {
    // SAFETY: Module initialization precedes registration of every entry point.
    unsafe(uninit) static CACHE: Mutex<Cache> = Cache {
        entries: [const { None }; ENTRIES],
        cursor: 0,
        bytes: 0,
        hits: 0,
        misses: 0,
        insertions: 0,
    };
}

pub(crate) unsafe fn init() {
    // SAFETY: The module calls this exactly once before publishing callbacks.
    unsafe { CACHE.init() };
}

pub(crate) fn clear() {
    let mut cache = CACHE.lock();
    for entry in &mut cache.entries {
        *entry = None;
    }
    cache.cursor = 0;
    cache.bytes = 0;
    cache.hits = 0;
    cache.misses = 0;
    cache.insertions = 0;
}

pub(crate) fn key(
    image: &[u8],
    rules: &[types::Rule],
    circuit: Option<(&[types::Gate], &[u32; 64])>,
    operation: u8,
) -> Option<KVVec<u8>> {
    let gate_count = circuit.map_or(0, |(gates, _)| gates.len());
    let size = 25usize.checked_add(image.len())?
        .checked_add(rules.len().checked_mul(types::Rule::ENCODED_BYTES)?)?
        .checked_add(gate_count.checked_mul(12)?)?
        .checked_add(if circuit.is_some() { 256 } else { 0 })?;
    if size > KEY_LIMIT {
        return None;
    }
    let mut key = KVVec::with_capacity(size, GFP_KERNEL_ACCOUNT).ok()?;
    key.push(operation, GFP_KERNEL_ACCOUNT).ok()?;
    for length in [image.len(), rules.len(), gate_count] {
        key.extend_from_slice(&(length as u64).to_le_bytes(), GFP_KERNEL_ACCOUNT).ok()?;
    }
    key.extend_from_slice(image, GFP_KERNEL_ACCOUNT).ok()?;
    for rule in rules {
        key.extend_from_slice(&rule.to_le_bytes(), GFP_KERNEL_ACCOUNT).ok()?;
    }
    if let Some((gates, outputs)) = circuit {
        for output in outputs {
            key.extend_from_slice(&output.to_le_bytes(), GFP_KERNEL_ACCOUNT).ok()?;
        }
        for gate in gates {
            for word in [gate.condition, gate.when_clear, gate.when_set] {
                key.extend_from_slice(&word.to_le_bytes(), GFP_KERNEL_ACCOUNT).ok()?;
            }
        }
    }
    Some(key)
}

fn copy(bytes: &[u8]) -> Option<KVVec<u8>> {
    let mut output = KVVec::with_capacity(bytes.len(), GFP_KERNEL_ACCOUNT).ok()?;
    output.extend_from_slice(bytes, GFP_KERNEL_ACCOUNT).ok()?;
    Some(output)
}

pub(crate) fn run(
    key: Option<KVVec<u8>>,
    compute: impl FnOnce() -> Result<(types::Outcome, Option<KVVec<u8>>)>,
) -> Result<(types::Outcome, Option<KVVec<u8>>)> {
    let Some(key) = key else { return compute(); };
    // Admission owns a sleeping context. Retaining this mutex through bounded
    // analysis coalesces simultaneous requests from independently loaded owners.
    // The signal engine allocates private memory and never enters this cache.
    let mut cache = CACHE.lock();
    let entry = cache.entries.iter().flatten()
        .find(|entry| entry.key.as_slice() == key.as_slice());
    let result = entry.and_then(|entry| {
        let graph = match &entry.graph { Some(graph) => Some(copy(graph)?), None => None };
        Some((entry.outcome, graph))
    });
    if let Some(result) = result {
        cache.hits = cache.hits.saturating_add(1);
        return Ok(result);
    }
    cache.misses = cache.misses.saturating_add(1);
    let result = compute()?;
    if result.0.status == 0 {
        match &result.1 {
            Some(graph) => if let Some(graph) = copy(graph) {
                insert(&mut cache, key, result.0, Some(graph));
            },
            None => insert(&mut cache, key, result.0, None),
        }
    }
    Ok(result)
}

fn insert(cache: &mut Cache, key: KVVec<u8>, outcome: types::Outcome, graph: Option<KVVec<u8>>) {
    let size = key.len().saturating_add(graph.as_ref().map_or(0, |graph| graph.len()));
    if outcome.status != 0 || key.len() > KEY_LIMIT || size > BYTE_LIMIT {
        return;
    }
    if cache.entries.iter().flatten().any(|entry| entry.key.as_slice() == key.as_slice()) {
        return;
    }
    while cache.bytes + size > BYTE_LIMIT {
        let index = cache.cursor;
        if let Some(old) = cache.entries[index].take() {
            cache.bytes -= old.bytes();
        }
        cache.cursor = (index + 1) % ENTRIES;
    }
    let index = cache.cursor;
    if let Some(old) = cache.entries[index].take() {
        cache.bytes -= old.bytes();
    }
    cache.bytes += size;
    cache.entries[index] = Some(Entry { key, outcome, graph });
    cache.cursor = (index + 1) % ENTRIES;
    cache.insertions = cache.insertions.saturating_add(1);
}

pub(crate) fn control(argument: usize) -> Result<isize> {
    let (mut reader, mut writer) = UserSlice::new(UserPtr::from_addr(argument), 48).reader_writer();
    let mut request = [0u8; 48];
    reader.read_slice(&mut request)?;
    let reset = u64::from_ne_bytes(request[..8].try_into().map_err(|_| EINVAL)?);
    if reset > 1 || request[8..].iter().any(|&byte| byte != 0) {
        return Err(EINVAL);
    }
    if reset == 1 {
        clear();
    }
    let cache = CACHE.lock();
    let values = [reset, cache.hits, cache.misses,
        cache.entries.iter().flatten().count() as u64, cache.bytes as u64, cache.insertions];
    drop(cache);
    for (word, bytes) in values.into_iter().zip(request.chunks_exact_mut(8)) {
        bytes.copy_from_slice(&word.to_ne_bytes());
    }
    writer.write_slice(&request)?;
    Ok(0)
}
