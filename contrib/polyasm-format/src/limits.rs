//! Public limits shared by PolyASM wire-format producers and consumers.

/// Maximum bytes in a symbol name.
pub const MAX_NAME_BYTES: usize = u16::MAX as usize;

/// Maximum encoded payload bytes, excluding the fixed container header.
pub const MAX_PAYLOAD_BYTES: usize = u32::MAX as usize;

/// Maximum functions in one canonical Pulley32 executable section.
pub const MAX_PULLEY_FUNCTIONS: usize = u16::MAX as usize;

/// Maximum data objects in one canonical Pulley32 executable section.
pub const MAX_PULLEY_DATA: usize = u16::MAX as usize;

/// Maximum relocations attached to one Pulley32 function or data object.
pub const MAX_PULLEY_RELOCATIONS: usize = 16_777_216;

/// Maximum bytes in one independently checksummed section.
pub const MAX_SECTION_BYTES: usize = 1_073_741_824;

/// Maximum sections in one module.
pub const MAX_SECTIONS: usize = u16::MAX as usize;

/// Maximum work lifecycles in one module.
pub const MAX_WORKS: usize = u16::MAX as usize;
