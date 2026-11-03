//! The values a forward walk keeps for the locals of one body.
//!
//! A walk keeps one state at the entry of each block, and each state copies
//! the state of a predecessor with a few locals changed. A state holds its
//! values in chunks of [`CHUNK`] locals that every copy shares until one copy
//! writes into a chunk, so an entry costs the chunks its block changes. Each
//! chunk marks the locals whose value differs from the open value, so a scan
//! over the stated values passes a chunk of open values at once.

use crate::prelude::*;
use std::fmt;
use std::rc::Rc;

/// The locals one chunk holds.
const CHUNK: usize = 64;

/// The value that states nothing of a local: every local of a fresh state
/// holds it, and a scan over the stated values passes it.
pub(super) trait Open: Clone + PartialEq {
    fn open() -> Self;
}

impl<T: Clone + PartialEq> Open for Option<T> {
    fn open() -> Self {
        None
    }
}

#[derive(Clone)]
struct Chunk<T> {
    values: Vec<T>,
    /// Bit `slot` stands where `values[slot]` differs from the open value.
    stated: u64,
}

impl<T: Open> Chunk<T> {
    fn open() -> Rc<Self> {
        Rc::new(Self { values: vec![T::open(); CHUNK], stated: 0 })
    }
}

/// Writes `value` into `slot` of a chunk, which a chunk other copies share
/// takes as a copy of its own first.
fn put<T: Open>(chunk: &mut Rc<Chunk<T>>, slot: usize, value: T) {
    let chunk = Rc::make_mut(chunk);
    if value == T::open() {
        chunk.stated &= !(1 << slot);
    } else {
        chunk.stated |= 1 << slot;
    }
    chunk.values[slot] = value;
}

/// The value of each local of one body.
#[derive(Clone)]
pub(super) struct Locals<T> {
    chunks: Vec<Rc<Chunk<T>>>,
    len: usize,
}

impl<T: Open> Locals<T> {
    /// The state of `len` locals, each holding the open value.
    pub(super) fn new(len: usize) -> Self {
        if len == 0 {
            return Self { chunks: Vec::new(), len };
        }
        let open = Chunk::open();
        Self { chunks: vec![open; len.div_ceil(CHUNK)], len }
    }

    pub(super) fn get(&self, index: usize) -> Option<&T> {
        (index < self.len).then(|| &self.chunks[index / CHUNK].values[index % CHUNK])
    }

    pub(super) fn set(&mut self, index: usize, value: T) {
        assert!(index < self.len, "local {index} of {} locals", self.len);
        let chunk = &mut self.chunks[index / CHUNK];
        if chunk.values[index % CHUNK] != value {
            put(chunk, index % CHUNK, value);
        }
    }

    /// Gives every local the open value.
    pub(super) fn open_all(&mut self) {
        if self.chunks.iter().all(|chunk| chunk.stated == 0) {
            return;
        }
        let open = Chunk::open();
        for chunk in &mut self.chunks {
            if chunk.stated != 0 {
                *chunk = Rc::clone(&open);
            }
        }
    }

    /// Replaces each stated value with the value `rewrite` answers for it,
    /// where it answers one.
    pub(super) fn rewrite(&mut self, mut rewrite: impl FnMut(&T) -> Option<T>) {
        for chunk in &mut self.chunks {
            for slot in Slots(chunk.stated) {
                if let Some(value) = rewrite(&chunk.values[slot])
                    && value != chunk.values[slot]
                {
                    put(chunk, slot, value);
                }
            }
        }
    }

    /// Each stated value with the index of its local, lowest first.
    pub(super) fn stated(&self) -> impl Iterator<Item = (usize, &T)> {
        self.chunks.iter().enumerate().flat_map(|(at, chunk)| {
            Slots(chunk.stated).map(move |slot| (at * CHUNK + slot, &chunk.values[slot]))
        })
    }

    /// Joins each value of `other` into the value of the same local, and
    /// answers whether some value changed. `join` answers the value it is
    /// given for two equal values and the open value for two open values,
    /// so a chunk both states share and a pair of open values stay as they
    /// are.
    pub(super) fn join(&mut self, other: &Self, mut join: impl FnMut(&T, &T) -> T) -> bool {
        let mut changed = false;
        for (chunk, incoming) in self.chunks.iter_mut().zip(&other.chunks) {
            if Rc::ptr_eq(chunk, incoming) {
                continue;
            }
            for slot in Slots(chunk.stated | incoming.stated) {
                let joined = join(&chunk.values[slot], &incoming.values[slot]);
                if joined != chunk.values[slot] {
                    put(chunk, slot, joined);
                    changed = true;
                }
            }
        }
        changed
    }
}

impl<T> std::ops::Index<usize> for Locals<T> {
    type Output = T;

    fn index(&self, index: usize) -> &T {
        assert!(index < self.len, "local {index} of {} locals", self.len);
        &self.chunks[index / CHUNK].values[index % CHUNK]
    }
}

impl<T: PartialEq> PartialEq for Locals<T> {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len
            && self.chunks.iter().zip(&other.chunks).all(|(lhs, rhs)| {
                Rc::ptr_eq(lhs, rhs) || (lhs.stated == rhs.stated && lhs.values == rhs.values)
            })
    }
}

impl<T: Eq> Eq for Locals<T> {}

impl<T: fmt::Debug> fmt::Debug for Locals<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_map()
            .entries(self.chunks.iter().enumerate().flat_map(|(at, chunk)| {
                Slots(chunk.stated).map(move |slot| (at * CHUNK + slot, &chunk.values[slot]))
            }))
            .finish()
    }
}

/// The slots whose bits stand in a chunk mask, lowest first.
struct Slots(u64);

impl Iterator for Slots {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        if self.0 == 0 {
            return None;
        }
        let slot = self.0.trailing_zeros() as usize;
        self.0 &= self.0 - 1;
        Some(slot)
    }
}
