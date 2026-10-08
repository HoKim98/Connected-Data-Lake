//! Fixed sizes and reserved spellings of the `.poly` domain records.
//!
//! A container's payload is domain records followed by the section table, and
//! these are the numbers a writer and a reader of those records both advance
//! by. They live in this crate because they are the format's own and not one
//! producer's: a frontend emitting `.poly` and a runtime reading it have to
//! agree byte for byte, and a size restated in either of them is a size the
//! two can come to disagree about.
//!
//! The reserved spellings here are what a fixed-width field carries where the
//! thing it names is absent. Each one stops at the decoder, which answers an
//! `Option`, so no reader downstream can mistake a reserved number for an
//! index it may look something up by.

pub use crate::consts::{
    ALWAYS_CAPABILITY_MASK, ALWAYS_SCOPE_SIZE, DEBUG_PROJECTION_SIZE,
    DEBUG_RANGE_SIZE, DEBUG_SCOPE_SIZE, DEBUG_VARIABLE_HEADER_SIZE, HINT_SIZE,
    INSTRUCTION_SIZE, LOCATION_SIZE, NO_ARCHITECTURE, NO_PARENT_SCOPE,
    NO_REGISTER, NO_RESULT_TYPE, NO_SCOPE_SITE, NO_SOURCE,
    RECORD_FUNCTION_HEADER_BYTES, SOURCE_HEADER_SIZE,
};

/// The capability bits an `Always` scope report carries.
///
/// One bit per lane a body may be lowered onto, the vocabulary both the
/// compiler's evidence checks and its semantic-graph closure read, so a
/// capability a source requires and one a body is derived to have are one
/// number. Every bit lies below [`ALWAYS_CAPABILITY_MASK`].
pub mod always {
    pub use crate::consts::always::{
        ACCELERATOR, CUDA, DPA, EBPF, HARDWARE, LINUX_SAFE, LLVM_BRIDGE,
        NAMED, NATIVE, P4, POINTER_ACCELERATORS, PTX, RUST, STATIC_CLOCK,
        STATIC_MEMORY, STATIC_MEMORY_UPPER, VERILOG, WASM, XDP,
    };
}
