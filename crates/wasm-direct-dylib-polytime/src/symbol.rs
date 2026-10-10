//! Reading a work's name back out of the record the compiler named after it.
//!
//! # Why a name is read off a record
//!
//! A work's numeric identity is folded one-way from its namespace and name, so
//! the table holds the identity alone. A manifest is what the guest declares
//! about a work (a route pattern, for the works a gateway serves), so the
//! record name is the one place the pair stands.
//!
//! The compiler names the five records a lifecycle points at after the work
//! itself, `wasm-direct::guest::<namespace>::<name>::<role>`, and the linker
//! keeps a body's name beside its bytes. That name is therefore the one
//! spelling of the pair that survives into a loaded image, and this is the
//! inverse of [`::wasm_direct_core::dylib::get_symbol`], which writes it.

pub(crate) use ::polyasm_format::work::work_label;
