//! The global allocator and panic handler of the wasm32 lane of a `.poly`
//! container (feature `wasm-arena`).
//!
//! That lane links one 64 KiB page of heap between the initialized data and
//! the private stack, and DOOM needs megabytes. So this build takes both
//! language items over from `wasm-direct-core` (`foreign-lang-items`) and
//! runs dlmalloc over one static arena the linker places in zeroed data.

use core::{
    alloc::{GlobalAlloc, Layout},
    cell::{Cell, UnsafeCell},
    ptr::NonNull,
};

use dlmalloc::{Allocator, Dlmalloc};

/// Bytes the arena holds.
pub const ARENA_BYTES: usize = 96 << 20;

/// The page dlmalloc sizes its segments in.
const PAGE_BYTES: usize = 64 * 1024;

#[repr(C, align(65536))]
struct Arena([u8; ARENA_BYTES]);

static mut ARENA: Arena = Arena([0; ARENA_BYTES]);

/// Hands the arena to dlmalloc once, as its single segment.
struct ArenaSystem {
    donated: Cell<bool>,
}

// SAFETY: one guest thread allocates.
unsafe impl Send for ArenaSystem {}

unsafe impl Allocator for ArenaSystem {
    fn alloc(&self, size: usize) -> Option<(NonNull<u8>, usize, u32)> {
        if size == 0 || size > ARENA_BYTES || self.donated.get() {
            return None;
        }
        self.donated.set(true);
        let base = NonNull::new((&raw mut ARENA).cast::<u8>())?;
        Some((base, ARENA_BYTES, 0))
    }

    fn remap(&self, _ptr: *mut u8, _oldsize: usize, _newsize: usize, _can_move: bool) -> *mut u8 {
        core::ptr::null_mut()
    }

    fn free_part(&self, _ptr: *mut u8, _oldsize: usize, _newsize: usize) -> bool {
        false
    }

    fn free(&self, _ptr: *mut u8, _size: usize) -> bool {
        false
    }

    fn can_release_part(&self, _flags: u32) -> bool {
        false
    }

    fn allocates_zeros(&self) -> bool {
        true
    }

    fn page_size(&self) -> usize {
        PAGE_BYTES
    }
}

struct Heap(UnsafeCell<Dlmalloc<ArenaSystem>>);

// SAFETY: one guest thread allocates.
unsafe impl Sync for Heap {}

#[global_allocator]
static HEAP: Heap = Heap(UnsafeCell::new(Dlmalloc::new_with_allocator(ArenaSystem {
    donated: Cell::new(false),
})));

unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { (*self.0.get()).malloc(layout.size(), layout.align()) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { (*self.0.get()).calloc(layout.size(), layout.align()) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { (*self.0.get()).free(ptr, layout.size(), layout.align()) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        unsafe { (*self.0.get()).realloc(ptr, layout.size(), layout.align(), new_size) }
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    core::intrinsics::abort()
}

// The `wasm-direct` allocator exports, which `foreign-lang-items` leaves to
// the crate that owns the global allocator.

#[unsafe(export_name = "wasm-direct::alloc::alloc")]
extern "C" fn export_alloc(size: usize, align: usize) -> *mut u8 {
    match Layout::from_size_align(size, align) {
        // SAFETY: a valid layout.
        Ok(layout) => unsafe { HEAP.alloc(layout) },
        Err(_) => core::ptr::null_mut(),
    }
}

#[unsafe(export_name = "wasm-direct::alloc::alloc-zeroed")]
extern "C" fn export_alloc_zeroed(size: usize, align: usize) -> *mut u8 {
    match Layout::from_size_align(size, align) {
        // SAFETY: a valid layout.
        Ok(layout) => unsafe { HEAP.alloc_zeroed(layout) },
        Err(_) => core::ptr::null_mut(),
    }
}

#[unsafe(export_name = "wasm-direct::alloc::dealloc")]
extern "C" fn export_dealloc(ptr: *mut u8, size: usize, align: usize) {
    if let Ok(layout) = Layout::from_size_align(size, align) {
        // SAFETY: the caller hands back a block this heap gave out.
        unsafe { HEAP.dealloc(ptr, layout) }
    }
}

#[unsafe(export_name = "wasm-direct::alloc::realloc")]
extern "C" fn export_realloc(ptr: *mut u8, old_size: usize, old_align: usize, new_size: usize) -> *mut u8 {
    match Layout::from_size_align(old_size, old_align) {
        // SAFETY: the caller hands back a block this heap gave out.
        Ok(layout) => unsafe { HEAP.realloc(ptr, layout, new_size) },
        Err(_) => core::ptr::null_mut(),
    }
}
