//! The buffer emitted text is written into.
//!
//! A compilation answers a length rather than an image, so everything the
//! generator writes goes through one fail-closed writer over the caller's
//! slice. Nothing here allocates, not even to spell a number.

use ::polytime_core::Result;
use ::wasm_direct_core::{error::bail, primitive::Primitive};

use crate::consts::{DECIMAL_RADIX, DIGITS};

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
    #[inline]
    pub fn text(&mut self, text: &str) -> Result<()> {
        self.raw(text.as_bytes())
    }

    /// Appends one unsigned decimal number.
    pub fn decimal(&mut self, value: u64) -> Result<()> {
        let mut digits = [b'0'; DIGITS];
        let mut position = DIGITS;
        let mut rest = value;
        loop {
            position -= 1;
            // SAFETY: a remainder modulo `DECIMAL_RADIX` is below the
            // radix, and the radix is ten, so the digit is one of `0..10`
            // and every one of them is a `u8`.
            let digit = unsafe {
                u8::from_usize_unchecked(
                    (rest % DECIMAL_RADIX).to_usize_unchecked(),
                )
            };
            digits[position] = b'0' + digit;
            rest /= DECIMAL_RADIX;
            if rest == 0 {
                break;
            }
        }
        self.raw(&digits[position..])
    }

    /// Appends one signed decimal number.
    #[inline]
    pub fn signed(&mut self, value: i64) -> Result<()> {
        if value < 0 {
            self.text("-")?;
        }
        self.decimal(value.unsigned_abs())
    }

    /// Appends one guest register, as the virtual register it became.
    #[inline]
    pub fn register(&mut self, index: u8) -> Result<()> {
        self.text("%r")?;
        self.decimal(u64::from(index))
    }

    /// Appends one predicate register.
    #[inline]
    pub fn predicate(&mut self, index: u32) -> Result<()> {
        self.text("%p")?;
        self.decimal(u64::from(index))
    }

    /// Appends one label of the open body.
    #[inline]
    pub fn label(&mut self, step: u32) -> Result<()> {
        self.text("$L")?;
        self.decimal(u64::from(step))
    }

    /// Appends one level of indentation, one tab's worth of spaces at a time.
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

    fn raw(&mut self, bytes: &[u8]) -> Result<()> {
        let end = self.written + bytes.len();
        if end > self.bytes.len() {
            bail!(StorageFull, "the object buffer is too small")
        }
        self.bytes[self.written..end].copy_from_slice(bytes);
        self.written = end;
        Ok(())
    }
}
