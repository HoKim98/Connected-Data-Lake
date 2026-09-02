//! The buffer emitted text is written into.
//!
//! A compilation answers a length rather than an image, so everything the
//! generator writes goes through one fail-closed writer over the caller's
//! slice. Nothing here allocates, not even to spell a number.

use ::polytime_core::Result;
use ::wasm_direct_core::{error::bail, primitive::Primitive};

use crate::consts::{ASCII_DIGIT_ZERO, DECIMAL_RADIX, DIGITS};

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
            let Some(next) = position.checked_sub(1) else {
                bail!(StorageFull, "a number is wider than its spelling")
            };
            position = next;
            let Some(digit) =
                u8::try_from_usize((rest % DECIMAL_RADIX).to_usize_or_max())
            else {
                bail!(InvalidInput, "a decimal digit is not a digit")
            };
            let (Some(slot), Some(spelled)) = (
                digits.get_mut(position),
                ASCII_DIGIT_ZERO.checked_add(digit),
            ) else {
                bail!(InvalidInput, "a decimal digit has no spelling")
            };
            *slot = spelled;
            rest /= DECIMAL_RADIX;
            if rest == 0 {
                break;
            }
        }
        let Some(spelled) = digits.get(position..) else {
            bail!(StorageFull, "a number is wider than its spelling")
        };
        self.raw(spelled)
    }

    /// Appends one signed decimal number.
    #[inline]
    pub fn signed(&mut self, value: i64) -> Result<()> {
        if value < 0 {
            self.text("-")?;
        }
        self.decimal(value.unsigned_abs())
    }

    /// Appends one sixty-four-bit register.
    #[inline]
    pub fn wide(&mut self, index: u8) -> Result<()> {
        self.text("x")?;
        self.decimal(u64::from(index))
    }

    /// Appends one thirty-two-bit view of a register.
    #[inline]
    pub fn narrow(&mut self, index: u8) -> Result<()> {
        self.text("w")?;
        self.decimal(u64::from(index))
    }

    /// Appends one landing of the open body.
    #[inline]
    pub fn label(&mut self, prefix: &str, step: u32) -> Result<()> {
        self.text(".L")?;
        self.text(prefix)?;
        self.text("_")?;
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
        let Some(end) = self.written.checked_add(bytes.len()) else {
            bail!(StorageFull, "the object buffer is too small")
        };
        let Some(room) = self.bytes.get_mut(self.written..end) else {
            bail!(StorageFull, "the object buffer is too small")
        };
        room.copy_from_slice(bytes);
        self.written = end;
        Ok(())
    }
}
