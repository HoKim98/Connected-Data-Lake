//! The buffer emitted text is written into.
//!
//! A compilation answers a length, so everything the
//! generator writes goes through one fail-closed writer over the caller's
//! slice. Nothing here allocates, not even to spell a number.

use ::polyasm_format::register::Register;
use ::polytime_core::Result;
use ::wasm_direct_core::error::bail;

use crate::consts::{
    ASCII_DIGIT_ZERO, ASCII_LOWER_A, DECIMAL_DIGIT_COUNT, DECIMAL_RADIX,
    DIGITS, HEXADECIMAL_RADIX,
};

/// One appending writer over a buffer the caller owns.
pub struct Sink<'a> {
    bytes: &'a mut [u8],
    written: usize,
}

impl<'a> Sink<'a> {
    /// Writes into the buffer given, from its first byte.
    #[inline]
    pub const fn new(bytes: &'a mut [u8]) -> Self {
        Self { bytes, written: 0 }
    }

    /// Answers how many bytes are written.
    #[inline]
    pub const fn written(&self) -> usize {
        self.written
    }

    /// Appends one string.
    pub fn text(&mut self, text: &str) -> Result<()> {
        self.bytes_of(text.as_bytes())
    }

    /// Appends one decimal number.
    pub fn decimal(&mut self, value: u64) -> Result<()> {
        let mut digits = [b'0'; DIGITS];
        let mut position = DIGITS;
        let mut rest = value;
        loop {
            position -= 1;
            let Some(slot) = digits.get_mut(position) else {
                bail!(OutOfMemory, "a decimal number outgrew its digit buffer")
            };
            *slot = ASCII_DIGIT_ZERO + lowest_byte(rest % DECIMAL_RADIX);
            rest /= DECIMAL_RADIX;
            if rest == 0 {
                break;
            }
        }
        let Some(written) = digits.get(position..) else {
            bail!(OutOfMemory, "a number outgrew its digit buffer")
        };
        self.bytes_of(written)
    }

    /// Appends one hexadecimal number.
    pub fn hexadecimal(&mut self, value: u64) -> Result<()> {
        let mut digits = [b'0'; DIGITS];
        let mut position = DIGITS;
        let mut rest = value;
        loop {
            position -= 1;
            let digit = lowest_byte(rest % HEXADECIMAL_RADIX);
            let Some(slot) = digits.get_mut(position) else {
                bail!(
                    OutOfMemory,
                    "a hexadecimal number outgrew its digit buffer"
                )
            };
            *slot = match digit {
                0..=9 => ASCII_DIGIT_ZERO + digit,
                digit => ASCII_LOWER_A + digit - DECIMAL_DIGIT_COUNT,
            };
            rest /= HEXADECIMAL_RADIX;
            if rest == 0 {
                break;
            }
        }
        let Some(written) = digits.get(position..) else {
            bail!(OutOfMemory, "a number outgrew its digit buffer")
        };
        self.bytes_of(written)
    }

    /// Appends one sized decimal literal, as `<width>'d<value>`.
    #[inline]
    pub fn sized_decimal(&mut self, width: u32, value: u64) -> Result<()> {
        self.decimal(u64::from(width))?;
        self.text("'d")?;
        self.decimal(value)
    }

    /// Appends one sized hexadecimal literal, as `<width>'h<value>`.
    #[inline]
    pub fn sized_hexadecimal(&mut self, width: u32, value: u64) -> Result<()> {
        self.decimal(u64::from(width))?;
        self.text("'h")?;
        self.hexadecimal(value)
    }

    /// Appends one register file reference.
    #[inline]
    pub fn register(&mut self, index: Register) -> Result<()> {
        if Some(index)
            == ::polyasm_format::frame::frames_cell(
                ::polyasm_format::executable::Opcode::PushFrame,
            )
        {
            return self.text("sp");
        }
        self.text("x[")?;
        self.decimal(u64::from(index.number()))?;
        self.text("]")
    }

    /// Appends one level of indentation, four spaces at a time.
    #[inline]
    pub fn indent(&mut self, depth: u32) -> Result<()> {
        for _ in 0..depth {
            self.text("    ")?;
        }
        Ok(())
    }

    /// Ends the line.
    #[inline]
    pub fn newline(&mut self) -> Result<()> {
        self.text("\n")
    }

    pub(crate) fn bytes_of(&mut self, bytes: &[u8]) -> Result<()> {
        let Some(end) = self.written.checked_add(bytes.len()) else {
            bail!(StorageFull, "the object buffer is too small")
        };
        let Some(cell) = self.bytes.get_mut(self.written..end) else {
            bail!(StorageFull, "the object buffer is too small")
        };
        cell.copy_from_slice(bytes);
        self.written = end;
        Ok(())
    }
}

/// The lowest byte of a register-wide value.
///
/// Every digit this sink writes is a remainder below its radix, so the byte
/// is the whole of the value. Reading it out of the little-endian bytes says
/// that where a cast would only truncate.
#[inline]
const fn lowest_byte(value: u64) -> u8 {
    let [first, ..] = value.to_le_bytes();
    first
}
