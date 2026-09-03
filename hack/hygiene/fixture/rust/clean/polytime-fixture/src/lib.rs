//! The shapes of `../../planted/polytime-fixture/src/lib.rs` written the way
//! the rules ask. Every call to tracing stands behind a feature gate, every
//! conversion answers as a value, no binding takes the reserved name, no
//! condition is constant, and every test holds or delegates a judgment.
//!
//! The census reports nothing here and still counts three tests and four
//! tracing lines, so a census that answers zero tests on this tree has stopped
//! looking, and the three is what says it looked.

/// The gated call, which is the shape both of the planted calls answer to.
pub fn gated(record: u32) {
    #[cfg(feature = "tracing")]
    ::tracing::debug!(record, "a gated call is not counted");
    let _held = record;
}

/// The second gated call, standing where the ungated one stood.
pub fn also_gated(record: u32) {
    #[cfg(feature = "tracing")]
    ::tracing::debug!(record, "the second gated call is not counted either");
    let _held = record;
}

/// The conversion that answers as a value rather than truncating in silence.
pub fn narrowed(value: u64) -> u32 {
    u32::try_from(value).unwrap_or(0)
}

/// The value this function answers with, under a condition that reads the
/// argument where the planted one reads a literal.
pub fn discarded(value: u64) -> u64 {
    let held = value;
    if held == 0 {
        return 0;
    }
    held
}

/// Asserts what its argument holds, so a test that calls it is a test that
/// can fail even though its own body names no assertion.
fn helper_that_asserts(value: u64) {
    assert_eq!(value, 0);
}

/// Calls the helper without asserting itself, so the delegation is one step
/// further than a single level of calls reaches.
fn helper_that_delegates(value: u64) {
    helper_that_asserts(value);
}

#[cfg(test)]
mod tests {
    use super::{helper_that_delegates, narrowed};

    #[test]
    fn holds_its_own_assertion() {
        assert_eq!(narrowed(0), 0);
    }

    #[test]
    fn delegates_its_assertion_two_steps() {
        helper_that_delegates(0);
    }

    #[test]
    fn holds_an_assertion_where_the_planted_tree_holds_none() {
        assert_eq!(narrowed(0), 0);
    }
}
