//! The buffer emitted text is written into.
//!
//! A compilation answers a length rather than an image, so everything the
//! generator writes goes through one fail-closed writer over the caller's
//! slice. Nothing here allocates, not even to spell a number.

use ::polytime_core::Result;
use ::wasm_direct_core::error::bail;

use crate::consts::DIGITS;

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

    /// Answers how many bytes have been written.
    #[inline]
    pub const fn written(&self) -> usize {
        self.written
    }

    /// Appends one string.
    pub fn text(&mut self, text: &str) -> Result<()> {
        let end = self.written + text.len();
        if end > self.bytes.len() {
            bail!(StorageFull, "the object buffer is too small")
        }
        self.bytes[self.written..end].copy_from_slice(text.as_bytes());
        self.written = end;
        Ok(())
    }

    /// Appends one decimal number.
    pub fn decimal(&mut self, value: u64) -> Result<()> {
        let mut digits = [b'0'; DIGITS];
        let mut position = DIGITS;
        let mut rest = value;
        loop {
            position -= 1;
            digits[position] = b'0' + (rest % 10) as u8;
            rest /= 10;
            if rest == 0 {
                break;
            }
        }
        self.bytes_of(&digits[position..])
    }

    /// Appends one hexadecimal number.
    pub fn hexadecimal(&mut self, value: u64) -> Result<()> {
        let mut digits = [b'0'; DIGITS];
        let mut position = DIGITS;
        let mut rest = value;
        loop {
            position -= 1;
            let digit = (rest % 16) as u8;
            digits[position] = match digit {
                0..=9 => b'0' + digit,
                digit => b'a' + digit - 10,
            };
            rest /= 16;
            if rest == 0 {
                break;
            }
        }
        self.bytes_of(&digits[position..])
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
    pub fn register(&mut self, index: u8) -> Result<()> {
        self.text("x[")?;
        self.decimal(u64::from(index))?;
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

    fn bytes_of(&mut self, bytes: &[u8]) -> Result<()> {
        let end = self.written + bytes.len();
        if end > self.bytes.len() {
            bail!(StorageFull, "the object buffer is too small")
        }
        self.bytes[self.written..end].copy_from_slice(bytes);
        self.written = end;
        Ok(())
    }
}
