//! Every constant this crate defines.

/// Constants of the block backend.
pub(crate) mod backend {
    /// Logical block size of a new file image.
    pub(crate) const FILE_BLOCK_SIZE: u32 = 4096;

    /// Size of a new file image: 16 MiB.
    pub(crate) const FILE_CAPACITY: u64 = 16 * 1024 * 1024;
}

/// Constants of one served connection.
pub(crate) mod connection {
    /// Size of one huge page a guest arena aligns to: 2 MiB.
    #[cfg(target_os = "linux")]
    pub(crate) const HUGE: u32 = 2 * 1024 * 1024;
}
