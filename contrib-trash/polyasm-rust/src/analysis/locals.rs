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

/// The locals one chunk holds, and chunks one shared page holds.
const CHUNK: usize = 8;
const PAGE: usize = 32;

pub(super) trait Open: Clone + PartialEq {
    fn open() -> Self;
}

impl<T: Clone + PartialEq> Open for Option<T> {
    fn open() -> Self { None }
}

#[derive(Clone)]
struct Chunk<T> {
    values: [T; CHUNK],
    stated: u64,
}

#[derive(Clone)]
struct Page<T> {
    chunks: [Rc<Chunk<T>>; PAGE],
    stated: u64,
}

impl<T: Open> Page<T> {
    fn open() -> Rc<Self> {
        let chunk = Rc::new(Chunk {
            values: std::array::from_fn(|_| T::open()), stated: 0,
        });
        Rc::new(Self { chunks: std::array::from_fn(|_| chunk.clone()), stated: 0 })
    }
}

fn put<T: Open>(page: &mut Rc<Page<T>>, part: usize, slot: usize, value: T) {
    let page = Rc::make_mut(page);
    let chunk = Rc::make_mut(&mut page.chunks[part]);
    if value == T::open() { chunk.stated &= !(1 << slot); }
    else { chunk.stated |= 1 << slot; }
    chunk.values[slot] = value;
    if chunk.stated == 0 { page.stated &= !(1 << part); }
    else { page.stated |= 1 << part; }
}

/// Each copy shares pages, then chunks, until a write changes their values.
#[derive(Clone)]
pub(super) struct Locals<T> {
    pages: Vec<Rc<Page<T>>>,
    len: usize,
}

impl<T: Open> Locals<T> {
    pub(super) fn new(len: usize) -> Self {
        Self {
            pages: if len == 0 { Vec::new() } else { vec![Page::open(); len.div_ceil(CHUNK * PAGE)] },
            len,
        }
    }

    pub(super) fn get(&self, index: usize) -> Option<&T> {
        (index < self.len).then(|| &self[index])
    }

    pub(super) fn set(&mut self, index: usize, value: T) {
        assert!(index < self.len, "local {index} of {} locals", self.len);
        if self[index] != value {
            put(&mut self.pages[index / (CHUNK * PAGE)], index / CHUNK % PAGE, index % CHUNK, value);
        }
    }

    pub(super) fn open_all(&mut self) {
        if self.pages.iter().all(|page| page.stated == 0) { return; }
        let open = Page::open();
        for page in &mut self.pages {
            if page.stated != 0 { *page = open.clone(); }
        }
    }

    pub(super) fn retain(&mut self, mut keep: impl FnMut(usize) -> bool) {
        for (index, page) in self.pages.iter_mut().enumerate() {
            for part in Slots(page.stated) {
                for slot in Slots(page.chunks[part].stated) {
                    if !keep((index * PAGE + part) * CHUNK + slot) {
                        put(page, part, slot, T::open());
                    }
                }
            }
        }
    }

    pub(super) fn rewrite(&mut self, mut rewrite: impl FnMut(&T) -> Option<T>) {
        for page in &mut self.pages {
            for part in Slots(page.stated) {
                for slot in Slots(page.chunks[part].stated) {
                    if let Some(value) = rewrite(&page.chunks[part].values[slot])
                        && value != page.chunks[part].values[slot]
                    { put(page, part, slot, value); }
                }
            }
        }
    }

    pub(super) fn stated(&self) -> impl Iterator<Item = (usize, &T)> {
        self.pages.iter().enumerate().flat_map(|(at, page)| {
            Slots(page.stated).flat_map(move |part| {
                let chunk = &page.chunks[part];
                Slots(chunk.stated).map(move |slot|
                    ((at * PAGE + part) * CHUNK + slot, &chunk.values[slot]))
            })
        })
    }

    pub(super) fn join(&mut self, other: &Self, mut join: impl FnMut(&T, &T) -> T) -> bool {
        self.join_indexed(other, |_, lhs, rhs| join(lhs, rhs))
    }

    pub(super) fn join_indexed(
        &mut self, other: &Self, mut join: impl FnMut(usize, &T, &T) -> T,
    ) -> bool {
        let mut changed = false;
        for (index, (page, incoming)) in self.pages.iter_mut().zip(&other.pages).enumerate() {
            if Rc::ptr_eq(page, incoming) { continue; }
            for part in Slots(page.stated | incoming.stated) {
                if Rc::ptr_eq(&page.chunks[part], &incoming.chunks[part]) { continue; }
                for slot in Slots(page.chunks[part].stated | incoming.chunks[part].stated) {
                    let joined = join((index * PAGE + part) * CHUNK + slot,
                        &page.chunks[part].values[slot], &incoming.chunks[part].values[slot]);
                    if joined != page.chunks[part].values[slot] {
                        put(page, part, slot, joined);
                        changed = true;
                    }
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
        &self.pages[index / (CHUNK * PAGE)].chunks[index / CHUNK % PAGE].values[index % CHUNK]
    }
}

impl<T: PartialEq> PartialEq for Locals<T> {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len && self.pages.iter().zip(&other.pages).all(|(lhs, rhs)| {
            Rc::ptr_eq(lhs, rhs) || (lhs.stated == rhs.stated
                && Slots(lhs.stated).all(|part| {
                    let (lhs, rhs) = (&lhs.chunks[part], &rhs.chunks[part]);
                    Rc::ptr_eq(lhs, rhs) || (lhs.stated == rhs.stated && lhs.values == rhs.values)
                }))
        })
    }
}
impl<T: Eq> Eq for Locals<T> {}

impl<T: fmt::Debug> fmt::Debug for Locals<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_map().entries(self.pages.iter().enumerate().flat_map(|(at, page)| {
            Slots(page.stated).flat_map(move |part| {
                let chunk = &page.chunks[part];
                Slots(chunk.stated).map(move |slot|
                    ((at * PAGE + part) * CHUNK + slot, &chunk.values[slot]))
            })
        })).finish()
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
