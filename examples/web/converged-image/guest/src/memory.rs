//! Connects the work ABI to the standard allocator used by the PNG decoder.

use std::{alloc::Layout, ptr};

/// Allocates the host's work-layout buffer inside guest memory.
#[unsafe(export_name = "wasm-direct::alloc::alloc")]
extern "C" fn allocate(size: usize, align: usize) -> *mut u8 {
    match Layout::from_size_align(size, align) {
        Ok(layout) => unsafe { std::alloc::alloc(layout) },
        Err(_) => ptr::null_mut(),
    }
}

/// Allocates a cleared buffer through the same allocator.
#[unsafe(export_name = "wasm-direct::alloc::alloc-zeroed")]
extern "C" fn allocate_zeroed(size: usize, align: usize) -> *mut u8 {
    match Layout::from_size_align(size, align) {
        Ok(layout) => unsafe { std::alloc::alloc_zeroed(layout) },
        Err(_) => ptr::null_mut(),
    }
}

/// Releases a buffer allocated through the work ABI.
#[unsafe(export_name = "wasm-direct::alloc::dealloc")]
extern "C" fn release(pointer: *mut u8, size: usize, align: usize) {
    if let Ok(layout) = Layout::from_size_align(size, align) {
        unsafe { std::alloc::dealloc(pointer, layout) };
    }
}

/// Grows a buffer while retaining its existing contents.
#[unsafe(export_name = "wasm-direct::alloc::realloc")]
extern "C" fn resize(
    pointer: *mut u8,
    old_size: usize,
    old_align: usize,
    new_size: usize,
) -> *mut u8 {
    match Layout::from_size_align(old_size, old_align) {
        Ok(layout) => unsafe { std::alloc::realloc(pointer, layout, new_size) },
        Err(_) => ptr::null_mut(),
    }
}
