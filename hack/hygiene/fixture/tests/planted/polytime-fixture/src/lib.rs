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

    /// Judges through two helpers, so it must not be counted, and finding
    /// that takes the delegation to its fixed point over several rounds.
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

    /// A raw byte string on one line whose text carries quotes and judgment
    /// words, with a real judgment after it. A blanking that does not know
    /// raw strings ends the line one quote out of step and loses the real
    /// judgment, so this one must not be counted.
    #[test]
    fn a_one_line_raw_string_does_not_hide_what_follows() {
        let document = br#"{"a":"assert_eq!","b":"unwrap"}"#;
        assert_eq!(document.len(), 31);
    }

    /// The same shape held open across lines, which a blanking that resets at
    /// every line cannot follow. It judges, so it must not be counted.
    #[test]
    fn a_multiline_raw_string_does_not_hide_what_follows() {
        let document = br#"{
          "quoted": "\"",
          "word": "assert_eq!"
        }"#;
        assert!(document.len() > 1);
    }

    /// A character literal holding a quote, which opens a string for a
    /// blanking that does not know character literals. It judges, so it must
    /// not be counted.
    #[test]
    fn a_quote_character_does_not_hide_what_follows() {
        let quote = '"';
        assert_eq!(quote, '"');
    }

    /// The mirror of the three above: the only judgment words are inside a
    /// raw string, so this one holds none and must be counted.
    #[test]
    fn only_a_raw_string_names_a_judgment() {
        let printed = r#"assert_eq! unwrap expect("#;
        quiet_helper();
        drop(printed);
    }

    /// A plain string continued across lines by a trailing backslash, holding
    /// a brace it never closes and a judgment word. A blanking that starts
    /// each line in code again reads that brace as the body opening one, so
    /// every function after it closes at the wrong line, and reads the word
    /// as a judgment this test does not make. It does judge, on the line
    /// after the string, so it must not be counted.
    #[test]
    fn a_continued_string_does_not_hide_what_follows() {
        let source = "fn f() {\n\
            assert_eq!(1, 1);\n\
        ";
        assert_eq!(source.len(), 31);
    }

    /// The mirror of it: every judgment word is inside the continued string,
    /// so this one holds none and must be counted.
    #[test]
    fn only_a_continued_string_names_a_judgment() {
        let printed = "assert_eq! {\n\
            unwrap expect(\n\
        ";
        quiet_helper();
        drop(printed);
    }
}
