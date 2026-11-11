//! Every constant this crate defines.

#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const _SC_PAGESIZE: i32 = cfg_select! {
    target_os = "macos" => 29,
    _ => 30,
};
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const AF_UNSPEC: i32 = 0;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const E2BIG: i32 = 7;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const EACCES: i32 = 13;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const EBUSY: i32 = 16;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const ECANCELED: i32 = cfg_select! {
    target_os = "macos" => 89,
    _ => 125,
};
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const EEXIST: i32 = 17;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const EINVAL: i32 = 22;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const EIO: i32 = 5;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const ENOBUFS: i32 = cfg_select! {
    target_os = "macos" => 55,
    _ => 105,
};
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const ENODEV: i32 = 19;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const ENOENT: i32 = 2;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const ENOMEM: i32 = 12;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const ENOSPC: i32 = 28;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const EOVERFLOW: i32 = cfg_select! {
    target_os = "macos" => 84,
    _ => 75,
};
#[cfg(all(
    any(feature = "kernel", feature = "subring"),
    not(target_os = "macos")
))]
pub(crate) const F_ADD_SEALS: i32 = 1033;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const F_GETFL: i32 = 3;
#[cfg(all(
    any(feature = "kernel", feature = "subring"),
    not(target_os = "macos")
))]
pub(crate) const F_SEAL_GROW: i32 = 4;
#[cfg(all(
    any(feature = "kernel", feature = "subring"),
    not(target_os = "macos")
))]
pub(crate) const F_SEAL_SEAL: i32 = 1;
#[cfg(all(
    any(feature = "kernel", feature = "subring"),
    not(target_os = "macos")
))]
pub(crate) const F_SEAL_SHRINK: i32 = 2;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const F_SETFL: i32 = 4;
#[cfg(all(
    any(feature = "kernel", feature = "subring"),
    not(target_os = "macos")
))]
pub(crate) const FUTEX_WAIT: i32 = 0;
#[cfg(all(
    any(feature = "kernel", feature = "subring"),
    not(target_os = "macos")
))]
pub(crate) const FUTEX_WAKE: i32 = 1;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const IPPROTO_TCP: i32 = 6;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const LOCK_EX: i32 = 2;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const LOCK_NB: i32 = 4;
#[cfg(all(
    any(feature = "kernel", feature = "subring"),
    not(target_os = "macos")
))]
pub(crate) const MADV_DONTFORK: i32 = 10;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const MAP_ANONYMOUS: i32 = cfg_select! {
    target_os = "macos" => 0x1000,
    _ => 32,
};
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const MAP_FAILED: *mut ::libc::c_void =
    ::core::ptr::without_provenance_mut(usize::MAX);
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const MAP_FIXED: i32 = 16;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const MAP_PRIVATE: i32 = 2;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const MAP_SHARED: i32 = 1;
#[cfg(all(
    any(feature = "kernel", feature = "subring"),
    not(target_os = "macos")
))]
pub(crate) const MFD_ALLOW_SEALING: u32 = 2;
#[cfg(all(
    any(feature = "kernel", feature = "subring"),
    not(target_os = "macos")
))]
pub(crate) const MFD_CLOEXEC: u32 = 1;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const MSG_NOSIGNAL: i32 = cfg_select! {
    target_os = "macos" => 0x8_0000,
    _ => 0x4000,
};
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const MSG_WAITALL: i32 = cfg_select! {
    target_os = "macos" => 64,
    _ => 256,
};
/// The Linux NVMe driver request that answers the namespace id of a
/// namespace device (`_IO('N', 0x40)`).
#[cfg(all(feature = "kernel", target_os = "linux"))]
pub(crate) const NVME_IOCTL_ID: ::libc::c_ulong = 0x4e40;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const O_ACCMODE: i32 = 3;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const O_APPEND: i32 = cfg_select! {
    target_os = "macos" => 8,
    _ => 1024,
};
#[cfg(all(
    any(feature = "kernel", feature = "subring"),
    not(target_os = "macos")
))]
pub(crate) const O_DIRECT: i32 = cfg_select! {
    target_arch = "aarch64" => 0x1_0000,
    _ => 0x4000,
};
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const O_NONBLOCK: i32 = cfg_select! {
    target_os = "macos" => 4,
    _ => 2048,
};
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const O_RDONLY: i32 = 0;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const POLLERR: i16 = 8;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const POLLIN: i16 = 1;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const POLLNVAL: i16 = 32;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const PROT_NONE: i32 = 0;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const PROT_READ: i32 = 1;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const PROT_WRITE: i32 = 2;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const SHUT_RD: i32 = 0;
#[cfg(all(
    any(feature = "kernel", feature = "subring"),
    not(target_os = "macos")
))]
pub(crate) const SO_PROTOCOL: i32 = 38;
#[cfg(any(feature = "kernel", feature = "subring"))]
pub(crate) const SOL_SOCKET: i32 = cfg_select! {
    target_os = "macos" => 0xffff,
    _ => 1,
};
#[cfg(all(
    any(feature = "kernel", feature = "subring"),
    not(target_os = "macos")
))]
pub(crate) const SYS_BPF: ::libc::c_long = cfg_select! {
    any(target_arch = "aarch64", target_arch = "riscv64") => 280,
    _ => 321,
};
#[cfg(all(
    any(feature = "kernel", feature = "subring"),
    not(target_os = "macos")
))]
pub(crate) const SYS_FUTEX: ::libc::c_long = cfg_select! {
    any(target_arch = "aarch64", target_arch = "riscv64") => 98,
    _ => 202,
};
#[cfg(all(
    any(feature = "kernel", feature = "subring"),
    not(target_os = "macos")
))]
pub(crate) const SYS_IO_URING_REGISTER: ::libc::c_long = 427;

#[cfg(all(
    any(feature = "kernel", feature = "subring"),
    not(target_os = "macos")
))]
const _: () = const {
    assert!(F_ADD_SEALS == ::libc::F_ADD_SEALS);
    assert!(F_SEAL_GROW == ::libc::F_SEAL_GROW);
    assert!(F_SEAL_SEAL == ::libc::F_SEAL_SEAL);
    assert!(F_SEAL_SHRINK == ::libc::F_SEAL_SHRINK);
    assert!(FUTEX_WAIT == ::libc::FUTEX_WAIT);
    assert!(FUTEX_WAKE == ::libc::FUTEX_WAKE);
    assert!(MADV_DONTFORK == ::libc::MADV_DONTFORK);
    assert!(MFD_ALLOW_SEALING == ::libc::MFD_ALLOW_SEALING);
    assert!(MFD_CLOEXEC == ::libc::MFD_CLOEXEC);
    assert!(O_DIRECT == ::libc::O_DIRECT);
    assert!(SO_PROTOCOL == ::libc::SO_PROTOCOL);
    assert!(SYS_BPF == ::libc::SYS_bpf);
    assert!(SYS_FUTEX == ::libc::SYS_futex);
    assert!(SYS_IO_URING_REGISTER == ::libc::SYS_io_uring_register);
};

#[cfg(any(feature = "kernel", feature = "subring"))]
const _: () = const {
    assert!(_SC_PAGESIZE == ::libc::_SC_PAGESIZE);
    assert!(AF_UNSPEC == ::libc::AF_UNSPEC);
    assert!(E2BIG == ::libc::E2BIG);
    assert!(EACCES == ::libc::EACCES);
    assert!(EBUSY == ::libc::EBUSY);
    assert!(ECANCELED == ::libc::ECANCELED);
    assert!(EEXIST == ::libc::EEXIST);
    assert!(EINVAL == ::libc::EINVAL);
    assert!(EIO == ::libc::EIO);
    assert!(ENOBUFS == ::libc::ENOBUFS);
    assert!(ENODEV == ::libc::ENODEV);
    assert!(ENOENT == ::libc::ENOENT);
    assert!(ENOMEM == ::libc::ENOMEM);
    assert!(ENOSPC == ::libc::ENOSPC);
    assert!(EOVERFLOW == ::libc::EOVERFLOW);
    assert!(F_GETFL == ::libc::F_GETFL);
    assert!(F_SETFL == ::libc::F_SETFL);
    assert!(IPPROTO_TCP == ::libc::IPPROTO_TCP);
    assert!(LOCK_EX == ::libc::LOCK_EX);
    assert!(LOCK_NB == ::libc::LOCK_NB);
    assert!(MAP_ANONYMOUS == ::libc::MAP_ANONYMOUS);
    assert!(
        unsafe {
            ::core::mem::transmute::<*mut ::libc::c_void, usize>(MAP_FAILED)
        } == unsafe {
            ::core::mem::transmute::<*mut ::libc::c_void, usize>(
                ::libc::MAP_FAILED,
            )
        }
    );
    assert!(MAP_FIXED == ::libc::MAP_FIXED);
    assert!(MAP_PRIVATE == ::libc::MAP_PRIVATE);
    assert!(MAP_SHARED == ::libc::MAP_SHARED);
    assert!(MSG_NOSIGNAL == ::libc::MSG_NOSIGNAL);
    assert!(MSG_WAITALL == ::libc::MSG_WAITALL);
    assert!(O_ACCMODE == ::libc::O_ACCMODE);
    assert!(O_APPEND == ::libc::O_APPEND);
    assert!(O_NONBLOCK == ::libc::O_NONBLOCK);
    assert!(O_RDONLY == ::libc::O_RDONLY);
    assert!(POLLERR == ::libc::POLLERR);
    assert!(POLLIN == ::libc::POLLIN);
    assert!(POLLNVAL == ::libc::POLLNVAL);
    assert!(PROT_NONE == ::libc::PROT_NONE);
    assert!(PROT_READ == ::libc::PROT_READ);
    assert!(PROT_WRITE == ::libc::PROT_WRITE);
    assert!(SHUT_RD == ::libc::SHUT_RD);
    assert!(SOL_SOCKET == ::libc::SOL_SOCKET);
};

/// Constants of [`crate::compute`].
pub(crate) mod compute {
    pub const CSI: u8 = 4;
    pub const SIGBPF_PROGRAM_TYPE: u8 = 0xc0;
    pub const SIGBPF_MEMORY_PROGRAM_TYPE: u8 = 0xc1;
    pub const SIGBPF_FRAME_PROGRAM_TYPE: u8 = 0xc2;
}

/// Constants of [`crate::kernel`].
#[cfg(all(feature = "kernel", target_os = "linux"))]
pub(crate) mod kernel {
    pub(crate) const MEMORY_ROW_BYTES: usize = 48;

    pub(crate) mod frame {
        pub const STREAM: u32 = 1 << 31;
        pub(crate) const STREAM_HEADER_WORDS: usize = 16;
        pub(crate) const STREAM_REQUEST: usize = 2;
        pub(crate) const STREAM_DONE: usize = 8;
        pub(crate) const STREAM_STATUS: usize = 9;
        pub(crate) const STREAM_CHANGED: usize = 10;
        pub(crate) const STREAM_OUTPUT: usize = 12;
    }

    pub(crate) mod offload {
        pub(crate) const ADMIN: ::libc::c_ulong =
            (3 << 30) | (80 << 16) | 0x4e47;
        pub(crate) const IO: ::libc::c_ulong = (3 << 30) | (80 << 16) | 0x4e48;
    }

    pub(crate) mod shared {
        pub(crate) const HEADER: usize = 8;
        pub(crate) const MAGIC: u64 = 0x5349_4746_504f_4f4c;
        pub(crate) const HOST_QUEUES: u64 = 0x5349_4746_484f_5354;
    }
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

    #[cfg(all(feature = "subring", target_os = "linux"))]
    pub(crate) mod tcp {
        use io_uring::types;

        pub(crate) const REGISTER_IFQ: u32 = 32;
        pub(crate) const REGISTER_CTRL: u32 = 36;
        pub(crate) const OFFSET_MASK: u64 =
            (1u64 << types::IORING_ZCRX_AREA_SHIFT) - 1;
    }
}
