//! The two numbers `.poly` states, re-exported from the format.
//!
//! Both are numbers to read. `crate::encode` states what a field spells,
//! `crate::decode` states what the remaining bytes hold, and `crate::verify`
//! weighs every count against the field and the bytes alone.

pub use polyasm_format::limits::{MAX_EXECUTABLE_FUNCTIONS, MAX_MEMORY_BYTES};
