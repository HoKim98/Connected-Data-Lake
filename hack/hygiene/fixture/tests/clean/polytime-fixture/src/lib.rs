//! The same eight shapes as the planted neighbour with the four judgment-free
//! ones repaired, so a census that answers the same number on both trees is
//! not reading the defect at all.
//!
//! Nothing here is compiled; the census reads the text.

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

    /// The repair of the first planted shape: what the helper answers is now
    /// judged instead of discarded.
    #[test]
    fn holds_no_judgment_at_all() {
        assert_eq!(quiet_helper(), 1);
    }

    /// The repair of the second: the name is unchanged and the body now judges.
    #[test]
    fn assert_eq_is_only_in_the_name() {
        assert_eq!(quiet_helper(), 1);
    }

    /// Judges directly, unchanged from the planted tree.
    #[test]
    fn judges_directly() {
        assert_eq!(quiet_helper(), 1);
    }

    /// Judges through one helper, unchanged from the planted tree.
    #[test]
    fn delegates_one_step() {
        helper_that_asserts();
    }

    /// Judges through two helpers, unchanged from the planted tree.
    #[test]
    fn delegates_two_steps() {
        helper_two_steps_away();
    }

    /// The repair of the third: the tokio spelling now judges too.
    #[tokio::test]
    async fn tokio_holds_no_judgment() {
        assert_eq!(quiet_helper(), 1);
    }

    /// The repair of the fourth: the string is still text the program prints,
    /// and the judgment beside it is a real one.
    #[test]
    fn only_a_string_names_a_judgment() {
        let printed = "assert_eq! unwrap expect(";
        assert_eq!(quiet_helper(), 1);
        drop(printed);
    }

    /// Carries no token in its body, and needs none, unchanged from the
    /// planted tree.
    #[test]
    #[should_panic]
    fn should_panic_is_the_judgment() {
        quiet_helper();
    }

    /// Judges after a one line raw byte string, unchanged from the planted
    /// tree.
    #[test]
    fn a_one_line_raw_string_does_not_hide_what_follows() {
        let document = br#"{"a":"assert_eq!","b":"unwrap"}"#;
        assert_eq!(document.len(), 31);
    }

    /// Judges after a raw byte string held open across lines, unchanged from
    /// the planted tree.
    #[test]
    fn a_multiline_raw_string_does_not_hide_what_follows() {
        let document = br#"{
          "quoted": "\"",
          "word": "assert_eq!"
        }"#;
        assert!(document.len() > 1);
    }

    /// Judges after a character literal holding a quote, unchanged from the
    /// planted tree.
    #[test]
    fn a_quote_character_does_not_hide_what_follows() {
        let quote = '"';
        assert_eq!(quote, '"');
    }

    /// The repair of the fifth: the raw string is still text the program
    /// prints, and the judgment beside it is a real one.
    #[test]
    fn only_a_raw_string_names_a_judgment() {
        let printed = r#"assert_eq! unwrap expect("#;
        assert_eq!(quiet_helper(), 1);
        drop(printed);
    }

    /// Judges after a string continued across lines, unchanged from the
    /// planted tree.
    #[test]
    fn a_continued_string_does_not_hide_what_follows() {
        let source = "fn f() {\n\
            assert_eq!(1, 1);\n\
        ";
        assert_eq!(source.len(), 31);
    }

    /// The repair of the sixth: the continued string is still text the program
    /// prints, and the judgment beside it is a real one.
    #[test]
    fn only_a_continued_string_names_a_judgment() {
        let printed = "assert_eq! {\n\
            unwrap expect(\n\
        ";
        assert_eq!(quiet_helper(), 1);
        drop(printed);
    }
}
