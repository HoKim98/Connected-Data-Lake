//! The buffer emitted text is written into.
//!
//! A compilation answers a length, so everything the
//! generator writes goes through one fail-closed writer over the caller's
//! slice. Nothing here allocates, not even to spell a number.

use ::polyasm_format::register::Register;
use ::polytime_core::Result;
use ::wasm_direct_core::{error::bail, primitive::Primitive};

use crate::{
    consts::{ASCII_DIGIT_ZERO, DECIMAL_RADIX, DIGITS, HEXADECIMAL},
    float::Width,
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

    #[inline]
    pub(crate) fn remaining(&mut self) -> &mut [u8] {
        &mut self.bytes[self.written..]
    }

    #[inline]
    pub(crate) fn advance(&mut self, bytes: usize) -> Result<()> {
        let end = self.written.checked_add(bytes).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                StorageFull,
                "the PTX length overflowed"
            )
        })?;
        self.bytes.get(self.written..end).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                StorageFull,
                "the PTX buffer is full"
            )
        })?;
        self.written = end;
        Ok(())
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

    /// Appends one fixed-width hexadecimal number, leading zeroes and all.
    ///
    /// What a PTX floating literal is: `0f` and `0d` are followed by the
    /// exact bit pattern at the full width of the type, so a shorter
    /// spelling is a syntax error rather than a smaller number. `digits` is
    /// therefore a width and never a minimum, and a value wider than it is
    /// refused rather than truncated into a different constant.
    pub fn hexadecimal(&mut self, value: u64, digits: usize) -> Result<()> {
        let mut spelled = [b'0'; DIGITS];
        let Some(room) = spelled.get_mut(..digits) else {
            bail!(StorageFull, "a bit pattern is wider than its spelling")
        };
        let mut rest = value;
        let mut place = digits;
        while let Some(next) = place.checked_sub(1) {
            place = next;
            let Some(nibble) =
                u8::try_from_usize((rest % HEXADECIMAL).to_usize_or_max())
            else {
                bail!(InvalidInput, "a hexadecimal digit is not a digit")
            };
            let (Some(slot), Some(spelling)) = (
                room.get_mut(place),
                b"0123456789ABCDEF".get(usize::from(nibble)),
            ) else {
                bail!(InvalidInput, "a hexadecimal digit has no spelling")
            };
            *slot = *spelling;
            rest /= HEXADECIMAL;
        }
        if rest != 0 {
            bail!(
                InvalidInput,
                "a bit pattern does not fit the {digits} digits its type is \
                 spelled in"
            )
        }
        self.raw(room)
    }

    /// Appends one guest register of a floating-point file.
    ///
    /// Which file is the width's answer, because PTX has no register that is
    /// both: `%f3` and `%fd3` are two declarations and an instruction takes
    /// the one its type suffix names.
    #[inline]
    pub fn float(&mut self, width: Width, index: Register) -> Result<()> {
        self.text(width.prefix())?;
        self.decimal(u64::from(index.number()))
    }

    /// Appends one guest register, as the virtual register it becomes.
    #[inline]
    pub fn register(&mut self, index: Register) -> Result<()> {
        self.text("%r")?;
        self.decimal(u64::from(index.number()))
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
