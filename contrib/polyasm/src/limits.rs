//! Public limits shared by `.poly` construction, encoding, and decoding.

pub use polyasm_format::limits::{
    MAX_EXECUTABLE_DATA, MAX_EXECUTABLE_FUNCTIONS,
    MAX_EXECUTABLE_RELOCATIONS, MAX_NAME_BYTES, MAX_SECTION_BYTES,
    MAX_SECTIONS,
};

/// Maximum instructions in one function.
pub const MAX_CODE: usize = 16_777_216;

/// Maximum compiler-issued `Always` scopes in one function.
pub const MAX_ALWAYS_SCOPES: usize = MAX_CODE + 1;

/// Maximum functions in one module.
pub const MAX_FUNCTIONS: usize = u16::MAX as usize;

/// Maximum optimization hints in one function.
pub const MAX_HINTS: usize = 1_048_576;

/// Maximum debug locations in one function.
pub const MAX_LOCATIONS: usize = 4_194_304;

/// Maximum place projections in one debug variable.
pub const MAX_DEBUG_PROJECTIONS: usize = u16::MAX as usize;

/// Maximum live ranges in one debug variable.
pub const MAX_DEBUG_RANGES: usize = u16::MAX as usize;

/// Maximum lexical debug scopes in one function.
pub const MAX_DEBUG_SCOPES: usize = 1_048_576;

/// Maximum lexical debug variables in one function.
pub const MAX_DEBUG_VARIABLES: usize = 1_048_576;

/// Maximum fixed linear-memory pages.
pub const MAX_MEMORY_PAGES: u32 = 65_536;

/// Maximum parameter registers in one function.
pub const MAX_PARAMETERS: usize = u16::MAX as usize;

/// Maximum bytes in a source path.
pub const MAX_PATH_BYTES: usize = u16::MAX as usize;

/// Maximum encoded payload bytes, excluding the container header.
pub const MAX_PAYLOAD_BYTES: usize = u32::MAX as usize;

/// Maximum virtual registers in one function.
pub const MAX_REGISTERS: usize = u16::MAX as usize;

/// Maximum exact source bytes in one debug record.
pub const MAX_SOURCE_BYTES: usize = 268_435_456;

/// Maximum source records in one module.
pub const MAX_SOURCES: usize = u16::MAX as usize;
