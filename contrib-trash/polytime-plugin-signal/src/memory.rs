// SPDX-License-Identifier: GPL-2.0-or-later
use alloc::{
    alloc::{alloc, dealloc},
    sync::Arc,
};
use core::{
    alloc::{GlobalAlloc, Layout},
    fmt,
    ptr::NonNull,
};

#[derive(Clone)]
pub(crate) struct Memory {
    allocator: Arc<dyn GlobalAlloc + Send + Sync>,
    checkpoint: Arc<dyn Fn() -> bool + Send + Sync>,
}

struct Heap;

// SAFETY: Each request reaches the global allocator with its original layout,
// and each release returns the same exclusively owned allocation.
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: The caller supplies a positive layout.
        unsafe { alloc(layout) }
    }

    unsafe fn dealloc(&self, allocation: *mut u8, layout: Layout) {
        // SAFETY: The caller relinquishes this allocation and its original
        // layout.
        unsafe { dealloc(allocation, layout) }
    }
}

impl Default for Memory {
    fn default() -> Self {
        Self::from((Heap, || true))
    }
}

impl fmt::Debug for Memory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Memory")
    }
}

impl<A, C> From<(A, C)> for Memory
where
    A: GlobalAlloc + Send + Sync + 'static,
    C: Fn() -> bool + Send + Sync + 'static,
{
    fn from((allocator, checkpoint): (A, C)) -> Self {
        Self {
            allocator: Arc::new(allocator),
            checkpoint: Arc::new(checkpoint),
        }
    }
}

// SAFETY: The supplied GlobalAlloc owns aligned, disjoint allocations. This
// adapter returns each allocation through the same allocator and layout.
unsafe impl super::engine::Memory for Memory {
    fn allocate(&self, layout: Layout) -> Option<NonNull<u8>> {
        // SAFETY: Engine buffers supply positive, well-formed layouts.
        NonNull::new(unsafe { self.allocator.alloc(layout) })
    }

    unsafe fn release(&self, allocation: NonNull<u8>, layout: Layout) {
        // SAFETY: The engine relinquishes this original allocation once.
        unsafe { self.allocator.dealloc(allocation.as_ptr(), layout) }
    }

    fn checkpoint(&self) -> bool {
        (self.checkpoint)()
    }
}
