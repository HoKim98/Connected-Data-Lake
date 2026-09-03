//! Seven shapes a census of test judgment has to tell apart, written so that
//! four of them hold no judgment at all.
//!
//! The clean neighbour of this file carries the same seven shapes with the
//! four repaired, so the difference between the two answers is the defect and
//! nothing else. Nothing here is compiled; the census reads the text.

/// Names no judgment, so a test that only calls it inherits none.
pub fn quiet_helper() -> u32 {
    1
}

/// Names a judgment, so a test that calls it inherits one.
pub fn helper_that_asserts() {
    assert_eq!(quiet_helper(), 1);
}

/// Calls the helper above, so a test that calls this one has to be found by
/// following the delegation twice rather than once.
pub fn helper_two_steps_away() {
    helper_that_asserts();
}

#[cfg(test)]
mod tests {
    use super::{helper_that_asserts, helper_two_steps_away, quiet_helper};

    /// Calls a helper that judges nothing, so the run is green whatever
    /// `quiet_helper` answers.
    #[test]
    fn holds_no_judgment_at_all() {
        quiet_helper();
    }

    /// The name carries an assertion word and the body does not, so a census
    /// that reads the whole function rather than the body from its opening
    /// brace would miss this one.
    #[test]
    fn assert_eq_is_only_in_the_name() {
        quiet_helper();
    }

    /// Judges directly, so it must not be counted.
    #[test]
    fn judges_directly() {
        assert_eq!(quiet_helper(), 1);
    }

    /// Judges through one helper, so it must not be counted.
    #[test]
    fn delegates_one_step() {
        helper_that_asserts();
    }

    /// Judges through two helpers, so it must not be counted and the fixed
    /// point has to be reached rather than a single round taken.
    #[test]
    fn delegates_two_steps() {
        helper_two_steps_away();
    }

    /// A harness line with no judgment behind it is a harness line either way,
    /// so the tokio spelling has to be read too.
    #[tokio::test]
    async fn tokio_holds_no_judgment() {
        quiet_helper();
    }

    /// The only judgment token in this body is inside a string, which is text
    /// the program prints and not a judgment, so this one holds none.
    #[test]
    fn only_a_string_names_a_judgment() {
        let printed = "assert_eq! unwrap expect(";
        quiet_helper();
        drop(printed);
    }

    /// Carries no token in its body, and needs none: `should_panic` is the
    /// judgment, and the run fails when the body returns quietly.
    #[test]
    #[should_panic]
    fn should_panic_is_the_judgment() {
        quiet_helper();
    }
}
