//! Every constant this crate defines.

/// Constants of the block backend.
pub(crate) mod backend {
    /// Logical block size of a new file image.
    pub(crate) const FILE_BLOCK_SIZE: u32 = 4096;

    /// Size of a new file image: 16 MiB.
    pub(crate) const FILE_CAPACITY: u64 = 16 * 1024 * 1024;

    pub(crate) const O_CLOEXEC: i32 = cfg_select! {
        target_os = "macos" => 0x100_0000,
        _ => 0x8_0000,
    };
    #[cfg(target_os = "linux")]
    pub(crate) const O_DIRECT: i32 = cfg_select! {
        target_arch = "aarch64" => 0x1_0000,
        _ => 0x4000,
    };
    pub(crate) const O_EXCL: i32 = cfg_select! {
        target_os = "macos" => 2048,
        _ => 128,
    };
    pub(crate) const O_NOFOLLOW: i32 = cfg_select! {
        target_os = "macos" => 256,
        all(target_arch = "aarch64", target_os = "linux") => 0x8000,
        _ => 0x2_0000,
    };

    const _: () = const {
        assert!(O_CLOEXEC == ::libc::O_CLOEXEC);
        assert!(O_EXCL == ::libc::O_EXCL);
        assert!(O_NOFOLLOW == ::libc::O_NOFOLLOW);
    };

    #[cfg(target_os = "linux")]
    const _: () = const {
        assert!(O_DIRECT == ::libc::O_DIRECT);
    };
}

/// Constants of one served connection.
pub(crate) mod connection {
    /// Size of one huge page a guest arena aligns to: 2 MiB.
    #[cfg(target_os = "linux")]
    pub(crate) const HUGE: u32 = 2 * 1024 * 1024;

    #[cfg(target_os = "linux")]
    pub(crate) const MADV_COLLAPSE: i32 = 25;
    #[cfg(target_os = "linux")]
    pub(crate) const MADV_HUGEPAGE: i32 = 14;
    #[cfg(target_os = "linux")]
    pub(crate) const MADV_POPULATE_WRITE: i32 = 23;
    pub(crate) const SOL_SOCKET: i32 = cfg_select! {
        target_os = "macos" => 0xffff,
        _ => 1,
    };
    #[cfg(target_os = "linux")]
    pub(crate) const SO_INCOMING_CPU: i32 = 49;
    #[cfg(target_os = "linux")]
    pub(crate) const SO_MAX_PACING_RATE: i32 = 47;
    pub(crate) const SO_RCVBUF: i32 = cfg_select! {
        target_os = "macos" => 4098,
        _ => 8,
    };
    #[cfg(target_os = "linux")]
    pub(crate) const SO_SNDBUF: i32 = 7;

    const _: () = const {
        assert!(SOL_SOCKET == ::libc::SOL_SOCKET);
        assert!(SO_RCVBUF == ::libc::SO_RCVBUF);
    };

    #[cfg(target_os = "linux")]
    const _: () = const {
        assert!(MADV_COLLAPSE == ::libc::MADV_COLLAPSE);
        assert!(MADV_HUGEPAGE == ::libc::MADV_HUGEPAGE);
        assert!(MADV_POPULATE_WRITE == ::libc::MADV_POPULATE_WRITE);
        assert!(SO_INCOMING_CPU == ::libc::SO_INCOMING_CPU);
        assert!(SO_MAX_PACING_RATE == ::libc::SO_MAX_PACING_RATE);
        assert!(SO_SNDBUF == ::libc::SO_SNDBUF);
    };
}
