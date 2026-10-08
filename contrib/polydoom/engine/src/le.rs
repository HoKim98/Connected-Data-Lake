//! Little-endian reads from the byte data of a WAD (lump directory, patches,
//! texture tables, ...).
//!
//! Each function reads at a byte offset from anything that is a byte slice
//! (`&[u8]`, a `Vec`, an `Rc<[u8]>`, ...) and panics if the data is too short,
//! like indexing does.

pub fn le_i16(bytes: impl AsRef<[u8]>, at: usize) -> i16 {
    let bytes = bytes.as_ref();
    i16::from_le_bytes([bytes[at], bytes[at + 1]])
}

pub fn le_u16(bytes: impl AsRef<[u8]>, at: usize) -> u16 {
    let bytes = bytes.as_ref();
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

pub fn le_i32(bytes: impl AsRef<[u8]>, at: usize) -> i32 {
    let bytes = bytes.as_ref();
    i32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

pub fn le_u32(bytes: impl AsRef<[u8]>, at: usize) -> u32 {
    let bytes = bytes.as_ref();
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}
