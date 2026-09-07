//! The compiled guest every assertion in this directory is made against.
//!
//! One statement of where the subject comes from, shared by the test binaries
//! rather than written once per file. A path repeated in two places is two
//! statements of one thing, which is the shape this whole directory exists to
//! avoid.

use std::{env, fs, path::PathBuf};

/// The variable naming the compiled guest these assertions read.
///
/// A path and not a checked-in file. The guest is a real artifact of a real
/// compilation, so it is built by the same script that builds it for a
/// measurement and handed here by name; a copy kept beside these files would
/// be the second statement they exist to avoid.
pub const GUEST: &str = "POLYTIME_GUEST_POLY";

/// What to run when the variable names nothing.
///
/// Written out because a test that cannot find its subject has to say how to
/// produce one. A test that quietly passed instead would be a place that is
/// green whether or not the thing it guards is true.
pub const HOW: &str = "run `benchmarks/progressing/agent-slot-guard.sh`, which builds the \
     guest and sets POLYTIME_GUEST_POLY to it";

/// Reads one compiled guest named by its validation variable.
pub fn guest_named(variable: &str, how: &str) -> Vec<u8> {
    let Some(named) = env::var_os(variable).map(PathBuf::from) else {
        panic!("{variable} names no guest: {how}")
    };
    let Ok(bytes) = fs::read(&named) else {
        panic!(
            "{variable} names {} and nothing reads it: {how}",
            named.display()
        )
    };
    bytes
}

/// Reads the guest the assertions are made against.
pub fn guest() -> Vec<u8> {
    guest_named(GUEST, HOW)
}
