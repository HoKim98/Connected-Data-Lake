//! A crate whose declared empty default does not stand.
//!
//! The feature below decides whether an item exists at all, and the caller
//! reaches for it in every configuration, so `--no-default-features` refuses
//! and `--all-features` accepts. That is the split the feature judge has to
//! notice, and this crate exists so the judge can be shown noticing it.

/// Exists only when `std` is on, so the caller below has nothing to reach in
/// the configuration the empty default names.
#[cfg(feature = "std")]
pub const fn planted_reach() -> u32 {
    1
}

/// Reaches for it unconditionally, which is what makes the declared default
/// refuse rather than merely build something smaller.
pub const fn planted_call() -> u32 {
    planted_reach()
}
