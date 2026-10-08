//! Every constant this crate defines.

/// Constants of the block backend.
pub(crate) mod backend {
    /// `BLKGETSIZE64` of Linux UAPI `linux/fs.h`: the device size in bytes.
    pub(crate) const BLKGETSIZE64: libc::c_ulong = 0x8008_1272;

    /// `BLKSSZGET` of Linux UAPI `linux/fs.h`: the logical block size.
    pub(crate) const BLKSSZGET: libc::c_ulong = 0x1268;

    /// Logical block size of a new file image.
    pub(crate) const FILE_BLOCK_SIZE: u32 = 4096;

    /// Size of a new file image: 16 MiB.
    pub(crate) const FILE_CAPACITY: u64 = 16 * 1024 * 1024;

    /// `NVME_IOCTL_ID` of Linux UAPI `linux/nvme_ioctl.h`.
    pub(crate) const NVME_IOCTL_ID: libc::c_ulong = 0x4e40;

    /// `NVME_IOCTL_IO_CMD` of Linux UAPI `linux/nvme_ioctl.h`.
    pub(crate) const NVME_IOCTL_IO_CMD: libc::c_ulong = 0xc048_4e43;
}
