//! The program this frontend answers.
//!
//! [`Image`] is the container read back as the program it spells, and it now
//! lives in `polytime-core` rather than here. Nothing about it is ever this
//! frontend's: it reads the `polyasm-format` container through the loader's
//! own link and decode, so a Cranelift frontend that also ends with a
//! container needs exactly the same type. A second copy would be a
//! second reading of the container format, and the two would have drifted.
//!
//! The name stays reachable at this path so that a caller holding
//! `llvm::ir::Image` keeps working, and because this is still where a reader
//! of this crate looks for what its `translate` answers.
pub use ::polytime_core::ir::{Image, LinkedBytes};
