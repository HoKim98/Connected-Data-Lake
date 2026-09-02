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

/// The name the frontend that reads nothing answers.
///
/// The empty string, because a frontend that accepts no language must not
/// claim one, and no source unit is written in a language with no name. A
/// caller that dispatches on [`crate::frontend::Frontend::language`] therefore
/// never routes a unit to the frontend that would discard it.
pub const LANGUAGE_NONE: &str = "";

/// The machine index that names no machine at all.
///
/// `u32::MAX`, which no offer can reach: a caller holds its machines in a
/// slice, and a slice of four thousand million machines is not a thing anyone
/// has. It is what a cross-machine call carries where the callee was placed
/// nowhere -- that is, where it is interpreted -- so a machine writing that
/// seam can tell "elsewhere on a device" from "nowhere, stepped by the
/// runtime" without a second directive.
pub const NO_MACHINE: u32 = u32::MAX;
