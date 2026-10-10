//! The relocatable work lifecycle one object carries.
//!
//! The compiler names every guest work by the symbols of its five lifecycle
//! records, and the final link turns those names into the function indexes of
//! the [`polyasm_format::work`] table.

use alloc::{string::String, vec::Vec};

/// One guest work, named by the symbols of its five lifecycle records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkRecord {
    /// The record that reserves the work's memory.
    pub alloc: String,

    /// The record that releases the work's memory.
    pub dealloc: String,

    /// The record that tears the work down.
    pub drop: String,

    /// The number the work is known by.
    pub id: u32,

    /// The manifest bytes, carrying zero NUL bytes of their own.
    pub manifest: Vec<u8>,

    /// The record that advances the work.
    pub poll: String,

    /// The record that begins the work.
    pub start: String,
}

/// Every work one object defines, beside the guest heap they share.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fragment {
    /// The guest heap allocator's symbol.
    pub heap_alloc: String,

    /// The guest heap deallocator's symbol.
    pub heap_dealloc: String,

    /// The works, in ascending identity.
    pub works: Vec<WorkRecord>,
}
