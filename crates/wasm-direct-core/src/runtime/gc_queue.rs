extern crate alloc;

use core::fmt;

use alloc::collections::VecDeque;

use super::work_id::WorkId;

/// An universal runtime state.
#[derive(Default)]
pub struct GarbageQueue(VecDeque<WorkId>);

impl fmt::Debug for GarbageQueue {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl GarbageQueue {
    #[inline]
    pub(super) fn dequeue(&mut self) -> Option<WorkId> {
        self.0.pop_front()
    }

    #[inline]
    pub(super) fn enqueue(&mut self, id: WorkId) {
        self.0.push_back(id)
    }

    #[inline]
    pub(super) fn len(&self) -> usize {
        self.0.len()
    }
}
