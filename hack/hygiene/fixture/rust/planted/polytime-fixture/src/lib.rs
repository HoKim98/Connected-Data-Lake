//! Text whose Rust census is known by construction: one ungated tracing call,
//! one cast, one binding to the reserved name, one constant condition and one
//! test that cannot fail stand here, each beside a control written the way the
//! rule asks. The clean tree beside this one holds the same shapes with every
//! defect removed, so planting raises a number and removing lowers it back.
//!
//! The file is not a crate: it carries no manifest and no compiler reads it,
//! because the census reads text and text is what it has to be given.

/// The gated call, which is the control: no number moves for it.
pub fn gated(record: u32) {
    #[cfg(feature = "tracing")]
    ::tracing::debug!(record, "a gated call is not counted");
    let _held = record;
}

/// The ungated call, which is the subject.
pub fn ungated(record: u32) {
    ::tracing::debug!(record, "an ungated call is counted");
    let _held = record;
}

/// The cast, which the census counts, beside the conversion that it does not.
pub fn narrowed(value: u64) -> u32 {
    let counted = value as u32;
    let uncounted = u32::try_from(value).unwrap_or(0);
    counted.wrapping_add(uncounted)
}

/// The binding to the reserved name, and the constant condition.
pub fn discarded(value: u64) -> u64 {
    let _ = value;
    if true {
        return 0;
    }
    value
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
    fn holds_no_assertion_at_all() {
        let outcome = 1_u32.wrapping_add(1);
        drop(outcome);
    }
}
