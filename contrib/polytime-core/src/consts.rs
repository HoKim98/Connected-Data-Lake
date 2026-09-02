//! Every constant this crate defines.
//!
//! Isolated here so that a value the whole pipeline agrees on has one
//! declaration and one place to read why it holds. Each is re-exported from
//! the module that owns its subject, so no public path changes by living
//! here.

/// The machine index every caller offers first, and the one a placement
/// answers when it declines to move a record.
///
/// Zero, because the machine set is a slice and the first element is the one
/// a caller can always supply: the target it was going to build for anyway.
/// A caller must make that machine accept every record, which is what lets
/// [`crate::placement::Placement::machine_for`] be total -- a record no
/// accelerator will take is not a failed compilation, only one that stayed
/// home.
pub const DEFAULT_MACHINE: u16 = 0;

