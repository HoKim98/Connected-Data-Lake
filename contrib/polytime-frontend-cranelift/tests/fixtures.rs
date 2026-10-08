//! The lookups and the extra body the emission checks reach beside the
//! library's [`SCENARIOS`].
//!
//! The library holds the named bodies, so the benchmarks and these checks
//! translate one table. What stays here serves the emission checks alone: a
//! lookup by name, and a body that names one mid-end optimization.

use ::polytime_frontend_cranelift::scenario::{SCENARIOS, Scenario};

/// Answers the entry of [`SCENARIOS`] one name reaches.
pub fn find(name: &str) -> Option<&'static Scenario> {
    SCENARIOS.iter().find(|scenario| scenario.name == name)
}

/// Answers the entry of [`SCENARIOS`] one name reaches, and panics naming
/// what it looked for when that entry is absent.
///
/// A caller wanting one particular shape goes through this rather than
/// through a position, so an entry renamed or removed stops the run where it
/// is named, ahead of whichever entry now sits at that position.
///
/// # Panics
///
/// Panics when no entry carries `name`, which is the whole of what it
/// answers: every caller here names an entry of [`SCENARIOS`].
pub fn expect(name: &str) -> &'static Scenario {
    find(name).unwrap_or_else(|| panic!("no scenario is named `{name}`"))
}

/// A guest body that reads one cell twice, so a test may insist on one read.
///
/// Unlike the entries of [`SCENARIOS`], this body mirrors no guest export: it
/// exists only to name one mid-end optimization. Both loads address the same
/// cell with nothing in between that could store to it, so Cranelift is free
/// to forward the first result to the second use, and a test can assert that
/// exactly one load reaches the emitted code.
pub const REDUNDANT_LOAD: &str = "\
; The second read of one cell should never be emitted.
record redundant-load
  load first base 0
  load second base 0
  add total first second
  ret total
end
";
