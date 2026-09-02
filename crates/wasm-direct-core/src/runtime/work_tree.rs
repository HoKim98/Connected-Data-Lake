extern crate alloc;

use alloc::vec::Vec;
use core::pin::Pin;

use slab::Slab;

use crate::primitive::{Primitive, ShortPrimitive};

use super::{
    work::{Work, WorkBuilder},
    work_id::{RawWorkId, WorkId},
};

const NIL: RawWorkId = WorkId::NIL.0;

#[inline]
const fn unwrap_id(id: RawWorkId) -> Option<RawWorkId> {
    if id == NIL { None } else { Some(id) }
}

#[derive(Debug)]
struct Entry<K, V> {
    value: V,
    prev: K,
    next: K,
    parent: K,
    child_first: K,
    child_last: K,
}

#[derive(Debug)]
pub struct WorkTree {
    entries: Slab<Entry<RawWorkId, Work>>,
    remove_stack: Vec<RawWorkId>,
}

impl Default for WorkTree {
    #[inline]
    fn default() -> Self {
        Self::with_capacity(32)
    }
}

impl WorkTree {
    #[inline]
    fn with_capacity(capacity: RawWorkId) -> Self {
        Self {
            entries: Slab::with_capacity(capacity.to_usize()),
            remove_stack: Vec::with_capacity(8),
        }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.entries.contains(NIL.to_usize()) {
            self.remove(WorkId(NIL))
        }
    }

    /// # Safety
    ///
    /// The work's lifetime should be handled carefully.
    #[inline]
    pub(super) unsafe fn get<'a>(
        &self,
        work_id: WorkId,
    ) -> Option<Pin<&'a Work>> {
        match self.entries.get(work_id.0.to_usize()) {
            // SAFETY: The work was pinned.
            Some(entry) => Some(unsafe {
                Pin::new_unchecked(super::utils::erase_lifetime_ref(
                    &entry.value,
                ))
            }),
            None => None,
        }
    }

    /// Returns the work if it is a leaf.
    #[inline]
    pub(super) fn get_leaf(&self, id: WorkId) -> Option<&Work> {
        let entry = self.entries.get(id.0.to_usize())?;
        if entry.child_last == NIL {
            Some(&entry.value)
        } else {
            None
        }
    }

    /// Returns the parent work if exists.
    #[inline]
    pub(super) fn get_parent(&self, id: WorkId) -> Option<&Work> {
        let entry = self.entries.get(id.0.to_usize())?;
        if entry.parent != NIL {
            // The parent node should be exist.
            Some(&self.entries[entry.parent.to_usize()].value)
        } else {
            None
        }
    }

    /// Returns `true` if the target work if the child of the source work. It
    /// does not check if it is itself.
    pub(super) fn is_child(&self, source: WorkId, target: WorkId) -> bool {
        let mut cursor = target.0;
        loop {
            let entry = match self.entries.get(cursor.to_usize()) {
                Some(entry) => entry,
                None => return false,
            };
            if entry.parent == source.0 {
                return true;
            }
            if entry.parent == NIL {
                return false; // System node
            }
            cursor = entry.parent;
        }
    }

    /// Returns [`None`] if there is no more slots.
    pub(super) fn insert(
        &mut self,
        parent: WorkId,
        value: WorkBuilder,
    ) -> Option<WorkId> {
        // Boundary check
        if self.entries.len() == RawWorkId::MAX.to_usize() {
            return None;
        }

        // Enqueue
        let entry = Entry {
            value: value.build(),
            prev: NIL,
            next: NIL,
            parent: NIL,
            child_first: NIL,
            child_last: NIL,
        };
        // SAFETY: The key should be in `RawWorkId::TWO..=RawWorkId::MAX`
        let work_id = unsafe {
            RawWorkId::from_usize_unchecked(self.entries.insert(entry))
        };

        // Initialize
        // SAFETY: The entry must be exist.
        let entry = &mut self.entries[work_id.to_usize()];
        entry.value.set_work_id(WorkId(work_id));
        entry.parent = parent.0;

        // Link
        let parent = &mut self.entries[parent.0.to_usize()];
        if parent.child_last == NIL {
            // parent: nil
            parent.child_last = work_id; // parent: [now] -> nil
            parent.child_first = work_id; // parent: [now]
        } else {
            // parent: ... -> prev -> nil
            let neighbor_id = parent.child_last; // [prev]
            parent.child_last = work_id; // parent: ... -> prev -> [now] -> nil
            self.entries[work_id.to_usize()].prev = neighbor_id; // prev -> [now]
            self.entries[neighbor_id.to_usize()].next = work_id; // [prev] -> now
        }
        Some(WorkId(work_id))
    }

    #[inline]
    pub(super) fn len(&self) -> RawWorkId {
        // SAFETY: The length should be equal or less than `RawWorkId::MAX`
        unsafe { RawWorkId::from_usize_unchecked(self.entries.len()) }
    }

    pub(super) fn remove(&mut self, work_id: WorkId) {
        let mut entry = self.remove_leaf_inner(work_id);

        // Start propagation
        if let Some(child_id) = unwrap_id(entry.child_first) {
            self.remove_stack.push(child_id)
        }

        while let Some(work_id) = self.remove_stack.pop() {
            entry = self.entries.remove(work_id.to_usize());
            if let Some(neighbor_id) = unwrap_id(entry.next) {
                self.remove_stack.push(neighbor_id)
            }
            if let Some(child_id) = unwrap_id(entry.child_first) {
                self.remove_stack.push(child_id)
            }
        }
    }

    #[inline]
    pub(super) fn remove_leaf(&mut self, work_id: WorkId) {
        let entry = self.remove_leaf_inner(work_id);
        debug_assert_eq!(
            entry.child_first, NIL,
            "entry must not have children",
        );
    }

    fn remove_leaf_inner(&mut self, work_id: WorkId) -> Entry<RawWorkId, Work> {
        debug_assert!(self.remove_stack.is_empty());
        let work_id = work_id.0;
        {
            let entry = self.entries.remove(work_id.to_usize()); // [now]
            let parent_id = entry.parent;
            let prev = unwrap_id(entry.prev); // [prev]
            let next = unwrap_id(entry.next); // [next]

            // Do nothing if the node is root
            if work_id == NIL {
                return entry;
            }

            // Update parent
            {
                let parent = &mut self.entries[parent_id.to_usize()]; // [parent]
                match (prev, next) {
                    // parent: ... -> prev -> now -> next -> ...
                    (Some(_), Some(_)) => {
                        // no-op
                    }
                    // parent: ... -> prev -> now -> nil
                    (Some(neighbor_id), None) => {
                        // parent: ... -> [prev] -> nil
                        parent.child_last = neighbor_id;
                    }
                    // parent: now -> next -> ...
                    (None, Some(neighbor_id)) => {
                        // parent: [next] -> ...
                        parent.child_first = neighbor_id;
                    }
                    // parent: now -> nil
                    (None, None) => {
                        parent.child_last = NIL; // parent: ... -> [nil]
                        parent.child_first = NIL; // parent: [nil]
                    }
                }
            }

            // Update neighbors
            {
                if let Some(neighbor_id) = prev {
                    // [prev] -> {next, nil}
                    self.entries[neighbor_id.to_usize()].next = entry.next;
                }
                if let Some(neighbor_id) = next {
                    // {prev, nil} -> [next]
                    self.entries[neighbor_id.to_usize()].prev = entry.prev;
                }
            }
            entry
        }
    }
}

impl Drop for WorkTree {
    #[inline]
    fn drop(&mut self) {
        self.clear()
    }
}
