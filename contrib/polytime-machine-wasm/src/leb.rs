//! The one number format the WebAssembly binary carries, written into a
//! caller's bytes.
//!
//! Every count, index, offset and immediate in a module is a LEB128, so this
//! is the whole of the crate's number writing and nothing else spells one. It
//! is its own file because it depends on nothing here: a cursor, a slice, and
//! the format's own rules.
//!
//! # Why a padded form exists
//!
//! Two numbers are written before they are known. A transfer names a landing
//! that has not been directed yet, and a section names a length that is only
//! settled once everything inside it is written. Both are answered the
//! same way: the field is written at its full width with the continuation bit
//! set on every byte but the last, and the value is written over it later
//! without moving a single byte after it. WebAssembly permits a LEB128 padded
//! up to the width of its type, which is what makes that legal and no
//! trick.
//!
//! Every function here takes the bytes and a cursor and answers the cursor
//! after it, so nothing allocates and a caller may write into an array it owns.

use ::polytime_core::Result;
use ::wasm_direct_core::error::bail;

use crate::consts::{
    LEB_GROUP_BITS, LEB_GROUP_MASK, LEB_MORE_BIT, LEB_SIGN_BIT,
    PADDED_LEB_BYTES,
};

/// Writes one byte and answers the cursor after it.
pub fn byte(into: &mut [u8], at: usize, value: u8) -> Result<usize> {
    let Some(cell) = into.get_mut(at) else {
        bail!(OutOfMemory, "a module ran past the bytes it is lent")
    };
    *cell = value;
    Ok(at + 1)
}

/// Writes a run of bytes and answers the cursor after it.
pub fn bytes(into: &mut [u8], at: usize, values: &[u8]) -> Result<usize> {
    let Some(cells) = into.get_mut(at..at + values.len()) else {
        bail!(OutOfMemory, "a module ran past the bytes it is lent")
    };
    cells.copy_from_slice(values);
    Ok(at + values.len())
}

/// Writes one unsigned number at its full patchable width.
///
/// [`PADDED_LEB_BYTES`] bytes always, so [`patch`] may write another value
/// over it later. Answers the cursor after the field.
pub fn padded(into: &mut [u8], at: usize, value: u32) -> Result<usize> {
    let Some(cells) = into.get_mut(at..at + PADDED_LEB_BYTES) else {
        bail!(OutOfMemory, "a module ran past the bytes it is lent")
    };
    write_padded(cells, value);
    Ok(at + PADDED_LEB_BYTES)
}

/// Writes one unsigned number over a field [`padded`] already wrote.
pub fn patch(into: &mut [u8], at: usize, value: u32) -> Result<()> {
    let Some(cells) = into.get_mut(at..at + PADDED_LEB_BYTES) else {
        bail!(OutOfMemory, "a patch names bytes outside the module")
    };
    write_padded(cells, value);
    Ok(())
}

/// Writes one signed number in as few bytes as it takes.
pub fn signed(into: &mut [u8], at: usize, value: i64) -> Result<usize> {
    let mut value = value;
    let mut at = at;
    loop {
        let low = lowest_group(value.cast_unsigned());
        value >>= LEB_GROUP_BITS;
        let done = (value == 0 && low & LEB_SIGN_BIT == 0)
            || (value == -1 && low & LEB_SIGN_BIT != 0);
        at = byte(into, at, if done { low } else { low | LEB_MORE_BIT })?;
        if done {
            return Ok(at);
        }
    }
}

/// Writes one unsigned number in as few bytes as it takes.
pub fn unsigned(into: &mut [u8], at: usize, value: u64) -> Result<usize> {
    let mut value = value;
    let mut at = at;
    loop {
        let low = lowest_group(value);
        value >>= LEB_GROUP_BITS;
        at = byte(into, at, if value == 0 { low } else { low | LEB_MORE_BIT })?;
        if value == 0 {
            return Ok(at);
        }
    }
}

/// Answers how many bytes one unsigned number takes in its shortest form.
pub const fn width(value: u64) -> usize {
    let mut value = value >> LEB_GROUP_BITS;
    let mut bytes = 1;
    while value != 0 {
        value >>= LEB_GROUP_BITS;
        bytes += 1;
    }
    bytes
}

/// Fills one full-width field with a value.
fn write_padded(cells: &mut [u8], value: u32) {
    let mut value = value;
    for index in 0..PADDED_LEB_BYTES {
        let last = index + 1 == PADDED_LEB_BYTES;
        let low = lowest_group(u64::from(value));
        let Some(cell) = cells.get_mut(index) else {
            return;
        };
        *cell = if last { low } else { low | LEB_MORE_BIT };
        value >>= LEB_GROUP_BITS;
    }
}

/// Answers the lowest seven bits of a value, as the byte LEB128 writes.
///
/// Masking before the narrowing is what makes the narrowing lossless, so this
/// says "the low group" where a cast would only say "truncate".
#[inline]
const fn lowest_group(value: u64) -> u8 {
    let [first, ..] = (value & LEB_GROUP_MASK).to_le_bytes();
    first
}
