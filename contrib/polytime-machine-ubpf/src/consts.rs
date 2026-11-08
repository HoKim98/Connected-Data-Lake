//! Every constant of this crate.

/// The bytes the frame of one call spans.
pub(crate) const FRAME: usize = 512;

/// The frames a run spans at most, the frame of the entry among them.
pub(crate) const FRAMES: usize = 8;

/// The bit from which an address names its place: 1 the stack, 2 linear
/// memory and 3 the globals.
pub(crate) const PLACE: u32 = 40;
