//! The named guest bodies this frontend's benchmarks and emission checks
//! translate.
//!
//! Each one is named for the shape it exercises (a copy of one word, a copy
//! inside a loop, a host call whose result is returned, two chained host
//! calls), because what a translation of it shows is how the translator
//! handles that shape. The bodies live here, in the library both of those
//! crates link, so one table serves them both.

pub use crate::consts::scenario::SCENARIOS;

/// One named source unit.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Scenario {
    /// The shape this body exercises.
    pub name: &'static str,
    /// The record inside the unit the body is entered at.
    pub record: &'static str,
    /// The unit's source.
    pub source: &'static str,
}
