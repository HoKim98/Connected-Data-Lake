//! Every constant this crate defines.

/// Constants of [`crate::compute`].
pub(crate) mod compute {
    pub const CSI: u8 = 4;
    pub const SIGBPF_PROGRAM_TYPE: u8 = 0xc0;
    pub const SIGBPF_MEMORY_PROGRAM_TYPE: u8 = 0xc1;
    pub const SIGBPF_FRAME_PROGRAM_TYPE: u8 = 0xc2;
}

/// Constants of [`crate::slm`].
pub(crate) mod slm {
    use crate::wire::Status;

    pub const CSI: u8 = 3;
    pub const COPY_BYTES: u64 = 1024 * 1024;
    pub const COPY_RANGES: usize = 128;
    pub(crate) const ADDRESS: Status = Status(0x080);
    pub(crate) const COPY_LIMIT: Status = Status(0x183);
    pub(crate) const FAST_COPY: Status = Status(0x186);
    pub(crate) const OVERLAP: Status = Status(0x187);
    pub(crate) const UNREACHABLE: Status = Status(0x188);
    pub(crate) const FORMAT: Status = Status(0x10a);
}

/// Constants of [`crate::subring`].
#[cfg(feature = "subring-api")]
pub(crate) mod subring {
    pub(crate) const HEADER: usize = 64;
    pub(crate) const CANCEL: u64 = 1 << 63;
    /// Linux UAPI: report whether a SEND_ZC notification released copied
    /// data.
    pub(crate) const REPORT_USAGE: u16 = 1 << 3;
    pub(crate) const USAGE_COPIED: u32 = 1 << 31;
}
