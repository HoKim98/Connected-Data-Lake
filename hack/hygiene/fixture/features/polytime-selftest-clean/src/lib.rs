//! A crate whose declared empty default stands.
//!
//! It carries the same empty default and the same feature name as its planted
//! neighbour. The difference is that the feature adds an item instead of
//! deciding whether one exists, so turning it on takes nothing away and both
//! configurations compile.

/// Exists in every configuration, so nothing that reaches for it depends on a
/// feature being named.
pub const fn clean_reach() -> u32 {
    1
}

/// What the feature adds. Nothing outside the feature reaches for it, so the
/// configuration the empty default names is whole without it.
#[cfg(feature = "std")]
pub const fn clean_extra() -> u32 {
    clean_reach() + 1
}

/// Reaches only for what every configuration has.
pub const fn clean_call() -> u32 {
    clean_reach()
}
