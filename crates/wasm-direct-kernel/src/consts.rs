//! The I/O port of the first serial line.

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) const COM1_PORT: u16 = 0x3f8; // COM1
