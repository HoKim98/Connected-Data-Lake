//! The compiler-intrinsic symbols the registry answers with one row each.
//!
//! Every PolyASM instruction a guest reaches is declared once, in
//! `core::polyasm::intrinsics`, under the snake-case spelling of its row
//! (`gemm` is [`Opcode::Gemm`], `f32_from_bf16` is [`Opcode::F32FromBf16`]),
//! and both codegen backends lower a call of it to a call of
//! `__polyasm_<name>`. An instruction whose intrinsic carries a portable body
//! names that body as the row's record: the Cranelift lane after a `.` in the
//! symbol, the LLVM lane as the call's last operand. [`instruction`] reads the
//! row and the record off the symbol, and the row off the registry itself, so
//! both frontends answer every instruction with zero tables of names and a
//! new registry row reaches both lanes through its intrinsic alone.

use core::fmt::{self, Write};

use crate::executable::Opcode;

/// The prefix of every instruction symbol a codegen backend calls.
pub const PREFIX: &str = "__polyasm_";

/// Answers the row one instruction symbol calls, and the symbol of the
/// record its portable body is where the symbol names one.
#[must_use]
pub fn instruction(symbol: &str) -> Option<(Opcode, Option<&str>)> {
    let spelled = symbol.strip_prefix(PREFIX)?;
    let (name, record) = match spelled.split_once('.') {
        Some((name, record)) => (name, Some(record)),
        None => (spelled, None),
    };
    Some((row(name)?, record))
}

/// Answers the row whose snake-case spelling is `name`.
///
/// The spelling of a row is its registry name in lower case with an
/// underscore in front of each capital that follows a lower-case letter or a
/// digit, the rule `core::polyasm::intrinsics` names its intrinsics by.
#[must_use]
pub fn row(name: &str) -> Option<Opcode> {
    (0..=u16::MAX)
        .filter_map(Opcode::from_tag)
        .find(|opcode| spells(*opcode, name))
}

/// Answers whether `name` is the snake-case spelling of `opcode`.
fn spells(opcode: Opcode, name: &str) -> bool {
    let mut reading = Reading { rest: name.as_bytes(), previous: None, equal: true };
    write!(reading, "{opcode:?}").is_ok() && reading.equal && reading.rest.is_empty()
}

/// Compares a registry name, as it is written, against a snake-case
/// spelling, one character at a time.
struct Reading<'a> {
    rest: &'a [u8],
    previous: Option<u8>,
    equal: bool,
}

impl Reading<'_> {
    fn expect(&mut self, byte: u8) {
        match self.rest.split_first() {
            Some((&held, rest)) if held == byte => self.rest = rest,
            _ => self.equal = false,
        }
    }
}

impl Write for Reading<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for byte in text.bytes() {
            if !self.equal {
                return Ok(());
            }
            if byte.is_ascii_uppercase()
                && self.previous.is_some_and(|previous| {
                    previous.is_ascii_lowercase() || previous.is_ascii_digit()
                })
            {
                self.expect(b'_');
            }
            self.expect(byte.to_ascii_lowercase());
            self.previous = Some(byte);
        }
        Ok(())
    }
}
