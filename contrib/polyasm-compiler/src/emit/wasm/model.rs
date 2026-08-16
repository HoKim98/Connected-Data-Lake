extern crate alloc;

use alloc::vec::Vec;

use crate::graph::{AtomicOperator, ByteOrder, MemoryWidth};

pub(super) const WASM_MAGIC: &[u8; 4] = b"\0asm";
pub(super) const WASM_VERSION: &[u8; 4] = &[1, 0, 0, 0];
pub(super) const WASM_MAX_PAGES: u32 = 65_536;
/// Custom-section name for import-free internal atomic markers.
pub const ATOMIC_SECTION: &[u8] = b"polyasm.atomics";
/// Custom-section name for the internal callable entry index.
pub const ENTRY_SECTION: &[u8] = b"polyasm.entry";
/// Custom-section name for import-free internal syscall markers.
pub const SYSCALL_SECTION: &[u8] = b"polyasm.syscalls";

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) struct AtomicMarker {
    pub(super) function: u32,
    pub(super) offset: u32,
    pub(super) operator: AtomicOperator,
    pub(super) width: MemoryWidth,
    pub(super) order: ByteOrder,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) struct SyscallMarker {
    pub(super) function: u32,
    pub(super) number: u16,
    pub(super) offset: u32,
}

#[derive(Default)]
pub(super) struct CodeMarkers {
    pub(super) atomics: Vec<AtomicMarker>,
    pub(super) syscalls: Vec<SyscallMarker>,
}

#[derive(Default)]
pub(super) struct FunctionMarkers {
    pub(super) atomics: Vec<(u32, AtomicOperator, MemoryWidth, ByteOrder)>,
    pub(super) syscalls: Vec<(u32, u16)>,
}
