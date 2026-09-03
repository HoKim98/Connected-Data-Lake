//! Text whose every column `count.py` prints is known by construction.
//!
//! `count.py --self-test` reads this tree and compares what it counts against
//! what this file was written to hold. A rule that stops holding moves one of
//! the six numbers, and the move is what names which rule fell. The file is
//! not a crate: it carries no manifest and no compiler reads it, because the
//! counter reads text and text is what it has to be given.
//!
//! The line comments below are the subject, not a lapse. A counter of line
//! comments has to be handed line comments to count.

/// A doc comment is not a line comment, and its example may hold `//` freely.
pub const NAMED: usize = 4;

// a counted comment standing alone
pub fn commented() -> usize {
    // a counted comment inside a body
    let seen = NAMED; // a counted comment trailing code
    seen
}

// SAFETY: a safety note is not counted, and it runs to as many lines as the
// argument needs, so this line continues the same note and is not counted.
pub fn safety_noted() -> usize {
    2
}

pub const TABLE: [u8; 3] = [7, 8, 9];

pub const BRACED: u8 = {
    let picked = TABLE[1];
    picked
};

pub const FLAT: u8 = TABLE[2];

pub fn indexes(data: &[u8], at: usize) -> (u8, usize, u8) {
    let fixed: [u8; 4] = [0, 1, 2, 3];
    let [first, _second, _third, _fourth] = fixed;
    let by_literal = fixed[2];
    let by_range = &data[0..2];
    let by_variable = data[at];
    (by_literal, by_range.len() + usize::from(first), by_variable)
}

pub fn quoted() -> usize {
    let cooked = "panic! assert!(x) .unwrap() data[i] // not a comment";
    let raw = r#"unreachable!() todo!() b[k] // not a comment"#;
    let ch = '"';
    cooked.len() + raw.len() + usize::from(ch == '"')
}

pub struct Parser;

impl Parser {
    pub fn expect(&mut self, tag: &[u8]) -> Result<(), ()> {
        let held = tag;
        drop(held);
        Ok(())
    }

    pub fn walk(&mut self) -> Result<(), ()> {
        self.expect(b">")?;
        Ok(())
    }
}

pub fn ends(a: Option<u8>, b: Result<u8, ()>, c: Result<u8, ()>, d: Result<u8, ()>) -> u8 {
    let w = a.unwrap();
    let x = b.expect("a message the crate does not answer for");
    let y = c.unwrap_err();
    let z = d.expect_err("another message that ends the run");
    if w == 0 {
        panic!("ends on a value the type still admits");
    }
    if x == 0 {
        todo!()
    }
    if y == z {
        unimplemented!()
    }
    w
}

pub fn claims(x: u8) {
    assert!(x > 0);
    assert_eq!(x, 1);
    assert_ne!(x, 2);
    debug_assert!(x > 0);
    debug_assert_eq!(x, 1);
    debug_assert_ne!(x, 2);
    match x {
        0 => unreachable!(),
        _ => (),
    }
}

#[cfg(test)]
mod bare_test_gate {
    #[test]
    fn dropped_because_the_gate_names_test() {
        assert!(true);
        assert_eq!(1, 1);
        let held: Option<u8> = Some(1);
        held.unwrap();
        panic!("dropped");
    }
}

#[cfg(all(test, feature = "std"))]
mod all_test_gate {
    #[test]
    fn dropped_because_all_names_test() {
        assert!(true);
        assert_eq!(1, 1);
        panic!("dropped");
    }
}

#[cfg(any(test, feature = "std"))]
mod any_gate {
    pub fn kept_because_any_also_builds_outside_a_test() {
        assert!(true);
        panic!("kept");
    }
}

#[cfg(not(test))]
mod not_gate {
    pub fn kept_because_not_test_is_what_ships() {
        assert_ne!(1, 2);
        panic!("kept");
    }
}
