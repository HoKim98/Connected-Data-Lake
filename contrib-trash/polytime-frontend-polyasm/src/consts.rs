//! Every constant this crate defines.
//!
//! A value this frontend answers with is a constant, so it lives here rather
//! than beside the method that answers it: a reader asking what this
//! frontend assumes reads one file.

/// The language this frontend accepts.
///
/// `polyasm`, the name the bytecode carries in this tree: the frontend reads
/// a finished `.poly` container, so the source language is the bytecode
/// itself.
pub(crate) const LANGUAGE: &str = "polyasm";
