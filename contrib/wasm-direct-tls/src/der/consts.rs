/// The bits of one byte of the count of a long-form element.
pub(super) const BYTE_BITS: u32 = 8;

/// The bit of the first count byte marking the long form, whose low bits name
/// the bytes of the count.
pub(super) const LONG: u8 = 0x80;

/// The count bytes of a long-form element, at most: four bytes reach every
/// element of a 32-bit address space.
pub(super) const SIZE_BYTES: usize = 4;
