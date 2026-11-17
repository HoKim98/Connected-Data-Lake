//! Bounds for builtin system metadata, and the C library values the
//! allocator, CPU, eDMA, error, memory map, PCI, print, signal and stack
//! calls pass.

pub(crate) const AF_INET: i32 = 2;
pub(crate) const AF_UNIX: i32 = 1;
#[cfg(not(target_os = "macos"))]
pub(crate) const AT_EMPTY_PATH: i32 = 0x1000;
pub(crate) const AT_FDCWD: i32 = cfg_select! {
    target_os = "macos" => -2,
    _ => -100,
};
#[cfg(all(feature = "edma-io-uring", target_os = "linux"))]
pub(crate) const AT_REMOVEDIR: i32 = 512;
#[cfg(not(target_os = "macos"))]
pub(crate) const AT_STATX_SYNC_AS_STAT: i32 = 0;
pub(crate) const AT_SYMLINK_NOFOLLOW: i32 = cfg_select! {
    target_os = "macos" => 32,
    _ => 256,
};
#[cfg(all(feature = "edma-kqueue", target_os = "macos"))]
pub(crate) const CLOCK_MONOTONIC: u32 = 6;
pub(crate) const CLOCK_REALTIME: cfg_select! {
    target_os = "macos" => u32,
    _ => i32,
} = 0;
#[cfg(not(target_os = "macos"))]
pub(crate) const CPU_SETSIZE: i32 = 1024;
#[cfg(all(feature = "sys", not(feature = "std"), target_os = "linux"))]
pub(crate) const EACCES: i32 = 13;
pub(crate) const EAGAIN: i32 = cfg_select! {
    target_os = "macos" => 35,
    _ => 11,
};
pub(crate) const EALREADY: i32 = cfg_select! {
    target_os = "macos" => 37,
    _ => 114,
};
pub(crate) const EBADF: i32 = 9;
#[cfg(all(feature = "edma-io-uring", target_os = "linux"))]
pub(crate) const ECANCELED: i32 = 125;
#[cfg(all(feature = "edma-io-uring", target_os = "linux"))]
pub(crate) const EEXIST: i32 = 17;
pub(crate) const EINPROGRESS: i32 = cfg_select! {
    target_os = "macos" => 36,
    _ => 115,
};
#[cfg(all(feature = "sys", not(feature = "std"), target_os = "linux"))]
pub(crate) const EINVAL: i32 = 22;
pub(crate) const EISCONN: i32 = cfg_select! {
    target_os = "macos" => 56,
    _ => 106,
};
#[cfg(all(feature = "sys", not(feature = "std"), target_os = "linux"))]
pub(crate) const EOPNOTSUPP: i32 = 95;
pub(crate) const EPERM: i32 = 1;
#[cfg(all(feature = "edma-io-uring", target_os = "linux"))]
pub(crate) const ETIME: i32 = 62;
#[cfg(all(feature = "edma-kqueue", target_os = "macos"))]
pub(crate) const EVFILT_READ: i16 = -1;
#[cfg(all(feature = "edma-kqueue", target_os = "macos"))]
pub(crate) const EVFILT_TIMER: i16 = -7;
#[cfg(all(feature = "edma-kqueue", target_os = "macos"))]
pub(crate) const EVFILT_WRITE: i16 = -2;
#[cfg(all(feature = "edma-kqueue", target_os = "macos"))]
pub(crate) const EV_ADD: u16 = 0x1;
#[cfg(all(feature = "edma-kqueue", target_os = "macos"))]
pub(crate) const EV_DELETE: u16 = 0x2;
#[cfg(all(feature = "edma-kqueue", target_os = "macos"))]
pub(crate) const EV_ONESHOT: u16 = 0x10;
#[cfg(not(target_os = "macos"))]
pub(crate) const F_GETPIPE_SZ: i32 = 1032;
#[cfg(target_os = "macos")]
pub(crate) const F_NOCACHE: i32 = 48;
pub(crate) const F_SETFD: i32 = 2;
pub(crate) const F_SETFL: i32 = 4;
#[cfg(not(target_os = "macos"))]
pub(crate) const F_SETPIPE_SZ: i32 = 1031;
pub(crate) const FD_CLOEXEC: i32 = 1;
pub(crate) const IPPROTO_IP: i32 = 0;
pub(crate) const IPPROTO_TCP: i32 = 6;
pub(crate) const LOCK_EX: i32 = 2;
pub(crate) const LOCK_NB: i32 = 4;
#[cfg(windows)]
pub(crate) const LOCK_SH: i32 = 1;
pub(crate) const LOCK_UN: i32 = 8;
#[cfg(target_os = "macos")]
pub(crate) const MADV_WILLNEED: i32 = 3;
pub(crate) const MAP_ANONYMOUS: i32 = cfg_select! {
    target_os = "macos" => 0x1000,
    _ => 32,
};
pub(crate) const MAP_FAILED: *mut ::core::ffi::c_void =
    ::core::ptr::without_provenance_mut(usize::MAX);
pub(crate) const MAP_FIXED: i32 = 16;
#[cfg(not(target_os = "macos"))]
pub(crate) const MAP_FIXED_NOREPLACE: i32 = 0x10_0000;
#[cfg(not(target_os = "macos"))]
pub(crate) const MAP_HUGE_1GB: i32 = 0x7800_0000;
#[cfg(not(target_os = "macos"))]
pub(crate) const MAP_HUGE_1MB: i32 = 0x5000_0000;
#[cfg(not(target_os = "macos"))]
pub(crate) const MAP_HUGE_2GB: i32 = 0x7c00_0000;
#[cfg(not(target_os = "macos"))]
pub(crate) const MAP_HUGE_2MB: i32 = 0x5400_0000;
#[cfg(not(target_os = "macos"))]
pub(crate) const MAP_HUGE_8MB: i32 = 0x5c00_0000;
#[cfg(not(target_os = "macos"))]
pub(crate) const MAP_HUGE_16GB: i32 = -2_013_265_920;
#[cfg(not(target_os = "macos"))]
pub(crate) const MAP_HUGE_16MB: i32 = 0x6000_0000;
#[cfg(not(target_os = "macos"))]
pub(crate) const MAP_HUGE_32MB: i32 = 0x6400_0000;
#[cfg(not(target_os = "macos"))]
pub(crate) const MAP_HUGE_64KB: i32 = 0x4000_0000;
#[cfg(not(target_os = "macos"))]
pub(crate) const MAP_HUGE_256MB: i32 = 0x7000_0000;
#[cfg(not(target_os = "macos"))]
pub(crate) const MAP_HUGE_512KB: i32 = 0x4c00_0000;
#[cfg(not(target_os = "macos"))]
pub(crate) const MAP_HUGE_512MB: i32 = 0x7400_0000;
#[cfg(not(target_os = "macos"))]
pub(crate) const MAP_HUGETLB: i32 = 0x4_0000;
#[cfg(not(target_os = "macos"))]
pub(crate) const MAP_LOCKED: i32 = 0x2000;
#[cfg(not(target_os = "macos"))]
pub(crate) const MAP_POPULATE: i32 = 0x8000;
pub(crate) const MAP_PRIVATE: i32 = 2;
pub(crate) const MAP_SHARED: i32 = 1;
pub(crate) const MSG_DONTWAIT: i32 = cfg_select! {
    target_os = "macos" => 128,
    _ => 64,
};
pub(crate) const MSG_NOSIGNAL: i32 = cfg_select! {
    target_os = "macos" => 0x8_0000,
    _ => 0x4000,
};
#[cfg(all(feature = "edma-kqueue", target_os = "macos"))]
pub(crate) const NOTE_NSECONDS: u32 = 0x4;
#[cfg(any(target_os = "macos", windows))]
pub(crate) const O_ACCMODE: i32 = 3;
pub(crate) const O_APPEND: i32 = cfg_select! {
    target_os = "macos" => 8,
    _ => 1024,
};
pub(crate) const O_CLOEXEC: i32 = cfg_select! {
    target_os = "macos" => 0x100_0000,
    _ => 0x8_0000,
};
pub(crate) const O_CREAT: i32 = cfg_select! {
    target_os = "macos" => 512,
    _ => 64,
};
pub(crate) const O_DIRECTORY: i32 = cfg_select! {
    target_os = "macos" => 0x10_0000,
    all(target_arch = "aarch64", target_os = "linux") => 0x4000,
    _ => 0x1_0000,
};
pub(crate) const O_EXCL: i32 = cfg_select! {
    target_os = "macos" => 2048,
    _ => 128,
};
#[cfg(not(target_os = "macos"))]
pub(crate) const O_NOATIME: i32 = 0x4_0000;
pub(crate) const O_NONBLOCK: i32 = cfg_select! {
    target_os = "macos" => 4,
    _ => 2048,
};
pub(crate) const O_RDONLY: i32 = 0;
#[cfg(windows)]
pub(crate) const O_RDWR: i32 = 2;
pub(crate) const O_SYNC: i32 = cfg_select! {
    target_os = "macos" => 128,
    _ => 1_052_672,
};
pub(crate) const O_TRUNC: i32 = cfg_select! {
    target_os = "macos" => 1024,
    _ => 512,
};
#[cfg(windows)]
pub(crate) const O_WRONLY: i32 = 1;
/// Bytes a Darwin pipe holds (`PIPE_SIZE`).
#[cfg(target_os = "macos")]
pub(crate) const PIPE_SIZE: i32 = 16_384;
#[cfg(not(target_os = "macos"))]
pub(crate) const PIPE_SIZE_TEXT_BYTES: usize = 64;
pub(crate) const POLLIN: i16 = 1;
pub(crate) const POLLOUT: i16 = 4;
pub(crate) const PROT_NONE: i32 = 0;
pub(crate) const PROT_READ: i32 = 1;
pub(crate) const PROT_WRITE: i32 = 2;
pub(crate) const RLIM_INFINITY: u64 = cfg_select! {
    target_os = "macos" => 0x7fff_ffff_ffff_ffff,
    _ => 0xffff_ffff_ffff_ffff,
};
pub(crate) const RLIMIT_STACK: cfg_select! {
    target_os = "macos" => i32,
    _ => u32,
} = 3;
pub(crate) const S_IFDIR: cfg_select! {
    target_os = "macos" => u16,
    _ => u32,
} = 0x4000;
pub(crate) const S_IFMT: cfg_select! {
    target_os = "macos" => u16,
    _ => u32,
} = 0xf000;
#[cfg(target_os = "linux")]
pub(crate) const SFD_CLOEXEC: i32 = 0x8_0000;
#[cfg(target_os = "linux")]
pub(crate) const SFD_NONBLOCK: i32 = 2048;
#[cfg(unix)]
pub(crate) const SHUT_RDWR: i32 = 2;
#[cfg(target_os = "linux")]
pub(crate) const SIG_BLOCK: i32 = 0;
#[cfg(target_os = "linux")]
pub(crate) const SIG_UNBLOCK: i32 = 1;
#[cfg(target_os = "linux")]
pub(crate) const SIGINT: i32 = 2;
#[cfg(target_os = "linux")]
pub(crate) const SIGQUIT: i32 = 3;
#[cfg(target_os = "linux")]
pub(crate) const SIGTERM: i32 = 15;
pub(crate) const SO_KEEPALIVE: i32 = cfg_select! {
    target_os = "macos" => 8,
    _ => 9,
};
pub(crate) const SO_RCVBUF: i32 = cfg_select! {
    target_os = "macos" => 4098,
    _ => 8,
};
pub(crate) const SO_REUSEADDR: i32 = cfg_select! {
    target_os = "macos" => 4,
    _ => 2,
};
pub(crate) const SO_REUSEPORT: i32 = cfg_select! {
    target_os = "macos" => 512,
    _ => 15,
};
pub(crate) const SO_SNDBUF: i32 = cfg_select! {
    target_os = "macos" => 4097,
    _ => 7,
};
#[cfg(not(target_os = "macos"))]
pub(crate) const SOCK_CLOEXEC: i32 = 0x8_0000;
pub(crate) const SOCK_DGRAM: i32 = 2;
#[cfg(not(target_os = "macos"))]
pub(crate) const SOCK_NONBLOCK: i32 = 2048;
pub(crate) const SOCK_STREAM: i32 = 1;
pub(crate) const SOL_SOCKET: i32 = cfg_select! {
    target_os = "macos" => 0xffff,
    _ => 1,
};
#[cfg(not(target_os = "macos"))]
pub(crate) const SOL_TCP: i32 = 6;
#[cfg(not(target_os = "macos"))]
pub(crate) const SPLICE_F_MORE: u32 = 4;
#[cfg(not(target_os = "macos"))]
pub(crate) const SPLICE_F_MOVE: u32 = 1;
#[cfg(not(target_os = "macos"))]
pub(crate) const SPLICE_F_NONBLOCK: u32 = 2;
#[cfg(not(target_os = "macos"))]
pub(crate) const STATX_BASIC_STATS: u32 = 2047;
#[cfg(not(target_os = "macos"))]
pub(crate) const STATX_BTIME: u32 = 2048;
pub(crate) const STDERR_FILENO: i32 = 2;
pub(crate) const STDIN_FILENO: i32 = 0;
pub(crate) const STDOUT_FILENO: i32 = 1;
#[cfg(all(
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64",
    ),
    target_os = "linux",
    target_pointer_width = "64",
))]
pub(crate) const SYS_MMAP: ::core::ffi::c_long = cfg_select! {
    target_arch = "x86_64" => 9,
    any(target_arch = "aarch64", target_arch = "riscv64") => 222,
};
#[cfg(all(
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64",
    ),
    target_os = "linux",
    target_pointer_width = "64",
))]
pub(crate) const SYS_MUNMAP: ::core::ffi::c_long = cfg_select! {
    target_arch = "x86_64" => 11,
    any(target_arch = "aarch64", target_arch = "riscv64") => 215,
};
#[cfg(not(target_os = "macos"))]
pub(crate) const SYS_OPENAT2: ::core::ffi::c_long = 437;
#[cfg(not(target_os = "macos"))]
pub(crate) const TCP_CORK: i32 = 3;
pub(crate) const TCP_FASTOPEN: i32 = cfg_select! {
    target_os = "macos" => 261,
    _ => 23,
};
#[cfg(not(target_os = "macos"))]
pub(crate) const TCP_FASTOPEN_CONNECT: i32 = 30;
#[cfg(target_os = "macos")]
pub(crate) const TCP_KEEPALIVE: i32 = 16;
pub(crate) const TCP_KEEPCNT: i32 = cfg_select! {
    target_os = "macos" => 258,
    _ => 6,
};
#[cfg(not(target_os = "macos"))]
pub(crate) const TCP_KEEPIDLE: i32 = 4;
pub(crate) const TCP_KEEPINTVL: i32 = cfg_select! {
    target_os = "macos" => 257,
    _ => 5,
};
pub(crate) const TCP_NODELAY: i32 = 1;
#[cfg(not(target_os = "macos"))]
pub(crate) const TCP_QUICKACK: i32 = 12;
#[cfg(not(target_os = "macos"))]
pub(crate) const TCP_USER_TIMEOUT: i32 = 18;

#[cfg(all(feature = "sys", unix))]
const _: () = const {
    assert!(AF_INET == ::libc::AF_INET);
    assert!(AF_UNIX == ::libc::AF_UNIX);
    assert!(AT_FDCWD == ::libc::AT_FDCWD);
    assert!(AT_SYMLINK_NOFOLLOW == ::libc::AT_SYMLINK_NOFOLLOW);
    assert!(CLOCK_REALTIME == ::libc::CLOCK_REALTIME);
    assert!(EAGAIN == ::libc::EAGAIN);
    assert!(EAGAIN == ::libc::EWOULDBLOCK);
    assert!(EALREADY == ::libc::EALREADY);
    assert!(EBADF == ::libc::EBADF);
    assert!(EINPROGRESS == ::libc::EINPROGRESS);
    assert!(EISCONN == ::libc::EISCONN);
    assert!(EPERM == ::libc::EPERM);
    assert!(F_SETFD == ::libc::F_SETFD);
    assert!(F_SETFL == ::libc::F_SETFL);
    assert!(FD_CLOEXEC == ::libc::FD_CLOEXEC);
    assert!(IPPROTO_IP == ::libc::IPPROTO_IP);
    assert!(IPPROTO_TCP == ::libc::IPPROTO_TCP);
    assert!(LOCK_EX == ::libc::LOCK_EX);
    assert!(LOCK_NB == ::libc::LOCK_NB);
    assert!(LOCK_UN == ::libc::LOCK_UN);
    assert!(MAP_ANONYMOUS == ::libc::MAP_ANONYMOUS);
    assert!(
        unsafe {
            ::core::mem::transmute::<*mut ::core::ffi::c_void, usize>(
                MAP_FAILED,
            )
        } == unsafe {
            ::core::mem::transmute::<*mut ::core::ffi::c_void, usize>(
                ::libc::MAP_FAILED,
            )
        }
    );
    assert!(MAP_FIXED == ::libc::MAP_FIXED);
    assert!(MAP_PRIVATE == ::libc::MAP_PRIVATE);
    assert!(MAP_SHARED == ::libc::MAP_SHARED);
    assert!(MSG_DONTWAIT == ::libc::MSG_DONTWAIT);
    assert!(MSG_NOSIGNAL == ::libc::MSG_NOSIGNAL);
    assert!(O_APPEND == ::libc::O_APPEND);
    assert!(O_CLOEXEC == ::libc::O_CLOEXEC);
    assert!(O_CREAT == ::libc::O_CREAT);
    assert!(O_DIRECTORY == ::libc::O_DIRECTORY);
    assert!(O_EXCL == ::libc::O_EXCL);
    assert!(O_NONBLOCK == ::libc::O_NONBLOCK);
    assert!(O_RDONLY == ::libc::O_RDONLY);
    assert!(O_SYNC == ::libc::O_SYNC);
    assert!(O_TRUNC == ::libc::O_TRUNC);
    assert!(POLLIN == ::libc::POLLIN);
    assert!(POLLOUT == ::libc::POLLOUT);
    assert!(PROT_NONE == ::libc::PROT_NONE);
    assert!(PROT_READ == ::libc::PROT_READ);
    assert!(PROT_WRITE == ::libc::PROT_WRITE);
    assert!(RLIM_INFINITY == ::libc::RLIM_INFINITY);
    assert!(RLIMIT_STACK == ::libc::RLIMIT_STACK);
    assert!(S_IFDIR == ::libc::S_IFDIR);
    assert!(S_IFMT == ::libc::S_IFMT);
    assert!(SHUT_RDWR == ::libc::SHUT_RDWR);
    assert!(SO_KEEPALIVE == ::libc::SO_KEEPALIVE);
    assert!(SO_RCVBUF == ::libc::SO_RCVBUF);
    assert!(SO_REUSEADDR == ::libc::SO_REUSEADDR);
    assert!(SO_REUSEPORT == ::libc::SO_REUSEPORT);
    assert!(SO_SNDBUF == ::libc::SO_SNDBUF);
    assert!(SOCK_DGRAM == ::libc::SOCK_DGRAM);
    assert!(SOCK_STREAM == ::libc::SOCK_STREAM);
    assert!(SOL_SOCKET == ::libc::SOL_SOCKET);
    assert!(STDERR_FILENO == ::libc::STDERR_FILENO);
    assert!(STDIN_FILENO == ::libc::STDIN_FILENO);
    assert!(STDOUT_FILENO == ::libc::STDOUT_FILENO);
    assert!(TCP_FASTOPEN == ::libc::TCP_FASTOPEN);
    assert!(TCP_KEEPCNT == ::libc::TCP_KEEPCNT);
    assert!(TCP_KEEPINTVL == ::libc::TCP_KEEPINTVL);
    assert!(TCP_NODELAY == ::libc::TCP_NODELAY);
};

#[cfg(all(
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64",
    ),
    feature = "sys",
    target_os = "linux",
    target_pointer_width = "64",
))]
const _: () = const {
    assert!(SYS_MMAP == ::libc::SYS_mmap);
    assert!(SYS_MUNMAP == ::libc::SYS_munmap);
};

#[cfg(all(feature = "edma-io-uring", feature = "sys", target_os = "linux"))]
const _: () = const {
    assert!(AT_REMOVEDIR == ::libc::AT_REMOVEDIR);
    assert!(ECANCELED == ::libc::ECANCELED);
    assert!(EEXIST == ::libc::EEXIST);
    assert!(ETIME == ::libc::ETIME);
};

#[cfg(all(feature = "sys", not(feature = "std"), target_os = "linux"))]
const _: () = const {
    assert!(EACCES == ::libc::EACCES);
    assert!(EINVAL == ::libc::EINVAL);
    assert!(EOPNOTSUPP == ::libc::EOPNOTSUPP);
};

#[cfg(all(feature = "sys", not(target_os = "macos"), unix))]
const _: () = const {
    assert!(AT_EMPTY_PATH == ::libc::AT_EMPTY_PATH);
    assert!(AT_STATX_SYNC_AS_STAT == ::libc::AT_STATX_SYNC_AS_STAT);
    assert!(CPU_SETSIZE == ::libc::CPU_SETSIZE);
    assert!(F_GETPIPE_SZ == ::libc::F_GETPIPE_SZ);
    assert!(F_SETPIPE_SZ == ::libc::F_SETPIPE_SZ);
    assert!(MAP_FIXED_NOREPLACE == ::libc::MAP_FIXED_NOREPLACE);
    assert!(MAP_HUGE_1GB == ::libc::MAP_HUGE_1GB);
    assert!(MAP_HUGE_1MB == ::libc::MAP_HUGE_1MB);
    assert!(MAP_HUGE_2GB == ::libc::MAP_HUGE_2GB);
    assert!(MAP_HUGE_2MB == ::libc::MAP_HUGE_2MB);
    assert!(MAP_HUGE_8MB == ::libc::MAP_HUGE_8MB);
    assert!(MAP_HUGE_16GB == ::libc::MAP_HUGE_16GB);
    assert!(MAP_HUGE_16MB == ::libc::MAP_HUGE_16MB);
    assert!(MAP_HUGE_32MB == ::libc::MAP_HUGE_32MB);
    assert!(MAP_HUGE_64KB == ::libc::MAP_HUGE_64KB);
    assert!(MAP_HUGE_256MB == ::libc::MAP_HUGE_256MB);
    assert!(MAP_HUGE_512KB == ::libc::MAP_HUGE_512KB);
    assert!(MAP_HUGE_512MB == ::libc::MAP_HUGE_512MB);
    assert!(MAP_HUGETLB == ::libc::MAP_HUGETLB);
    assert!(MAP_LOCKED == ::libc::MAP_LOCKED);
    assert!(MAP_POPULATE == ::libc::MAP_POPULATE);
    assert!(O_NOATIME == ::libc::O_NOATIME);
    assert!(SOCK_CLOEXEC == ::libc::SOCK_CLOEXEC);
    assert!(SOCK_NONBLOCK == ::libc::SOCK_NONBLOCK);
    assert!(SOL_TCP == ::libc::SOL_TCP);
    assert!(SPLICE_F_MORE == ::libc::SPLICE_F_MORE);
    assert!(SPLICE_F_MOVE == ::libc::SPLICE_F_MOVE);
    assert!(SPLICE_F_NONBLOCK == ::libc::SPLICE_F_NONBLOCK);
    assert!(STATX_BASIC_STATS == ::libc::STATX_BASIC_STATS);
    assert!(STATX_BTIME == ::libc::STATX_BTIME);
    assert!(SYS_OPENAT2 == ::libc::SYS_openat2);
    assert!(TCP_CORK == ::libc::TCP_CORK);
    assert!(TCP_FASTOPEN_CONNECT == ::libc::TCP_FASTOPEN_CONNECT);
    assert!(TCP_KEEPIDLE == ::libc::TCP_KEEPIDLE);
    assert!(TCP_QUICKACK == ::libc::TCP_QUICKACK);
    assert!(TCP_USER_TIMEOUT == ::libc::TCP_USER_TIMEOUT);
};

#[cfg(all(feature = "sys", target_os = "linux"))]
const _: () = const {
    assert!(SFD_CLOEXEC == ::libc::SFD_CLOEXEC);
    assert!(SFD_NONBLOCK == ::libc::SFD_NONBLOCK);
    assert!(SIG_BLOCK == ::libc::SIG_BLOCK);
    assert!(SIG_UNBLOCK == ::libc::SIG_UNBLOCK);
    assert!(SIGINT == ::libc::SIGINT);
    assert!(SIGQUIT == ::libc::SIGQUIT);
    assert!(SIGTERM == ::libc::SIGTERM);
};

#[cfg(all(feature = "edma-kqueue", feature = "sys", target_os = "macos"))]
const _: () = const {
    assert!(CLOCK_MONOTONIC == ::libc::CLOCK_MONOTONIC);
    assert!(EVFILT_READ == ::libc::EVFILT_READ);
    assert!(EVFILT_TIMER == ::libc::EVFILT_TIMER);
    assert!(EVFILT_WRITE == ::libc::EVFILT_WRITE);
    assert!(EV_ADD == ::libc::EV_ADD);
    assert!(EV_DELETE == ::libc::EV_DELETE);
    assert!(EV_ONESHOT == ::libc::EV_ONESHOT);
    assert!(NOTE_NSECONDS == ::libc::NOTE_NSECONDS);
};

#[cfg(all(feature = "sys", target_os = "macos"))]
const _: () = const {
    assert!(F_NOCACHE == ::libc::F_NOCACHE);
    assert!(MADV_WILLNEED == ::libc::MADV_WILLNEED);
    assert!(O_ACCMODE == ::libc::O_ACCMODE);
    assert!(TCP_KEEPALIVE == ::libc::TCP_KEEPALIVE);
};

#[cfg(feature = "alloc")]
pub(crate) mod alloc {
    use crate::{alloc::Metadata, atomic::AccessMode};

    /// The default access discipline: plain, single-threaded access.
    pub(crate) const DEFAULT_MODE: AccessMode = AccessMode::LocalThread;
    pub(crate) const METADATA_SIZE: usize = size_of::<Metadata>();

    #[cfg(all(
        any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64",
        ),
        target_os = "linux",
        target_pointer_width = "64",
    ))]
    pub(crate) mod linux {
        pub(crate) const CLASS_SIZES: [usize; 12] = [
            32, 64, 128, 256, 512, 1_024, 2_048, 4_096, 8_192, 16_384, 32_768,
            65_536,
        ];
        pub(crate) const LARGE_CLASS: usize = usize::MAX;
        pub(crate) const POOL_BYTES: usize = 65_536;
    }
}

#[cfg(all(
    feature = "sys",
    not(target_os = "none"),
    not(target_os = "unknown"),
))]
pub(crate) mod cpu {
    #[cfg(any(target_os = "macos", windows))]
    use crate::cpu::RawCpuSet;
    use crate::primitive::ShortPrimitive;

    pub(crate) const MAX_CPUS: usize = cfg_select! {
        any(target_os = "macos", windows) => RawCpuSet::BITS.to_usize(),
        _ => crate::consts::CPU_SETSIZE.to_usize(),
    };
}

#[cfg(any(
    all(feature = "edma-blocking", unix),
    all(feature = "edma-windows", windows),
))]
pub(crate) mod edma {
    pub(crate) const RANDOM_CHUNK_SIZE: usize = 256;
}

#[cfg(feature = "epipe")]
pub(crate) mod epipe {
    #[cfg(all(feature = "epipe-runtime", feature = "epipe-sha256sum"))]
    use ring::digest::SHA256_OUTPUT_LEN;

    use crate::{
        atomic::AccessMode,
        epipe::{ElementSink, ElementSrc},
    };

    /// ePipe buffer pools live in (potentially CXL-shared) memory addressed by
    /// more than one process, so their slab counters use the acquire/release
    /// atomic discipline. This is the ePipe "CXL dependency" area that opts
    /// into atomics; everything else defaults to [`AccessMode::LocalThread`].
    /// The default access discipline for `ePipe` buffer pools: acquire/release
    /// atomics, so a pool published into shared memory can be driven from more
    /// than one address space.
    pub(crate) const DEFAULT_MODE: AccessMode = AccessMode::AtomicAcqRel;
    pub(crate) const ELEMENT_RATIO_SINK: usize =
        size_of::<ElementSink<usize>>() / size_of::<usize>();
    const _: () = debug_assert!(ELEMENT_RATIO_SINK == 2);
    pub(crate) const ELEMENT_RATIO_SRC: usize =
        size_of::<ElementSrc<usize>>() / size_of::<usize>();
    const _: () = debug_assert!(ELEMENT_RATIO_SRC == 1);
    #[cfg(all(feature = "epipe-runtime", feature = "epipe-sha256sum"))]
    pub(crate) const HEX_CAPACITY: usize = 2 * SHA256_OUTPUT_LEN;
    /// The number of buffers in each anonymous `ePipe` node buffer pool.
    pub(crate) const QUEUE_SIZE: usize = 32;
}

pub(crate) mod fs {
    pub const DIR_MODE: u32 = 0o0750;
    pub const FILE_MODE: u32 = 0o0640;
}

/// The Linux bits of the flag word a [`crate::fs::FileOptions`] carries,
/// which the Darwin eDMA reads.
#[cfg(target_os = "macos")]
pub(crate) mod linux {
    pub(crate) const O_APPEND: i32 = 1024;
    pub(crate) const O_CREAT: i32 = 64;
    pub(crate) const O_EXCL: i32 = 128;
    pub(crate) const O_TRUNC: i32 = 512;
}

pub(crate) mod math {
    /// Shared identities, axes and portable tile configuration.
    pub mod consts {
        /// The first axis, offset, or empty element count.
        pub const ZERO: usize = 0;
        /// Scalar cardinality and unit stride.
        pub const ONE: usize = 1;
        /// Matrix rank and contraction axis count.
        pub const MATRIX_RANK: usize = 2;
        /// Cube rank.
        pub const CUBE_RANK: usize = 3;
        pub const HYPERCUBE_RANK: usize = 4;
        pub const HYPERCUBE_REVERSE: [usize; HYPERCUBE_RANK] = [3, 2, 1, 0];
        /// A dimension or rank supplied at runtime.
        pub const DYNAMIC: Option<usize> = None;
        /// A conservative default tile edge; callers may specialize it.
        pub const TILE_EDGE: usize = 4;
        /// The tokens one block of the attention on PolyASM scores at once.
        pub const ATTENTION_TOKENS: usize = 32;
        /// The tokens of a part block whose scores the attention on PolyASM
        /// takes over a fixed count.
        pub const ATTENTION_PART: usize = 8;
        /// The pairs of one fixed-count step of a short zip on PolyASM.
        pub const ZIP_LANES: usize = 8;

        /// Benchmark matrix/cube edge and linear buffer size.
        pub const BENCH_EDGE: usize = 8;
        pub const BENCH_LEN: usize = BENCH_EDGE * BENCH_EDGE;
        pub const BENCH_CUBE_LEN: usize = BENCH_LEN * BENCH_EDGE;
        pub const BENCH_HYPERCUBE_LEN: usize = BENCH_CUBE_LEN * BENCH_EDGE;
        pub const BENCH_ITERATIONS: usize = 1_000;
        pub const BENCH_OPERATIONS: usize = 5;
        /// Maximum simulated clocks before an RTL benchmark reports
        /// nontermination.
        pub const BENCH_RTL_CYCLES: u64 = 10_000_000;
        pub const BENCH_LEFT: u32 = 2;
        pub const BENCH_RIGHT: u32 = 3;
        pub const U32_ZERO: u32 = 0;
        pub const BENCH_MEMORY_BYTES: usize = 1024 * 1024;
        pub const BENCH_STACK_BYTES: usize = BENCH_MEMORY_BYTES / 2;
        pub const BENCH_STACK_BASE: usize =
            BENCH_MEMORY_BYTES - BENCH_STACK_BYTES;

        /// Floating-point identities used by the neural-network examples.
        pub const F32_ZERO: f32 = 0.0;
        pub const F32_ONE: f32 = 1.0;
        pub const F64_ZERO: f64 = 0.0;
        pub const F64_ONE: f64 = 1.0;
        pub const F64_HALF: f64 = 0.5;
        pub const F64_TWO: f64 = 2.0;
        pub const ELEMENTARY_EXP_TERMS: usize = 18;
        pub const ELEMENTARY_LOG_TERMS: usize = 18;
        pub const ELEMENTARY_TRIG_TERMS: usize = 10;
        pub const ELEMENTARY_SQRT_STEPS: usize = 8;
        pub const ELEMENTARY_EXP_UPPER: f64 = 90.0;
        pub const ELEMENTARY_EXP_LOWER: f64 = -105.0;
        pub const ELEMENTARY_LN_2: f64 = core::f64::consts::LN_2;
        pub const ELEMENTARY_LOG2_E: f64 = core::f64::consts::LOG2_E;
        pub const ELEMENTARY_HALF_PI: f64 = core::f64::consts::FRAC_PI_2;
        pub const ELEMENTARY_QUARTER_PI: f64 = core::f64::consts::FRAC_PI_4;
        pub const ELEMENTARY_SQRT_2: f64 = core::f64::consts::SQRT_2;
        pub const ELEMENTARY_F32_BIAS: i32 = 127;
        pub const ELEMENTARY_F64_BIAS: i32 = 1023;
        pub const ELEMENTARY_F64_SHIFT: u32 = 52;
        pub const ELEMENTARY_F32_FRACTION: u32 = 0x007f_ffff;
        pub const ELEMENTARY_F32_HIDDEN: u32 = 0x0080_0000;
        pub const ELEMENTARY_SUBNORMAL_SCALE: f32 = 16_777_216.0;
        pub const ELEMENTARY_SUBNORMAL_SHIFT: i32 = 24;
        pub const ELEMENTARY_SQRT_SEED: u64 = 0x1ff8_0000_0000_0000;
        pub const ELEMENTARY_WORD_BITS: usize = 32;
        pub const ELEMENTARY_REDUCTION_BITS: usize = 256;
        pub const ELEMENTARY_FRACTION_BITS: usize = 80;
        pub const ELEMENTARY_QUADRANT_MASK: usize = 3;
        /// floor((2 / pi) * 2^256), least-significant word first.
        pub const ELEMENTARY_TWO_OVER_PI: [u32; 8] = [
            0xdebb_c561,
            0xfe51_63ab,
            0x3c43_9041,
            0xdb62_9599,
            0xf534_ddc0,
            0xfc27_57d1,
            0x4e44_1529,
            0xa2f9_836e,
        ];
        /// Small residual SwiGLU classifier dimensions and fixture scale.
        pub const NN_WIDTH: usize = 16;
        pub const NN_HIDDEN: usize = 32;
        pub const NN_CLASSES: usize = 4;
        pub const NN_SCALE: f32 = 0.03125;
        pub const NN_TOLERANCE: f32 = 0.00001;
        /// Numerical-gradient step and comparison tolerance for learning
        /// fixtures.
        pub const NN_GRADIENT_STEP: f32 = 0.001;
        pub const NN_GRADIENT_TOLERANCE: f32 = 0.001;
        pub const NN_LEARNING_RATE: f32 = 0.1;

        /// Checkpoint scalar encodings (all byte streams are explicitly
        /// little-endian).
        pub const WEIGHT_F32_BYTES: usize = 4;
        pub const WEIGHT_F16_BYTES: usize = 2;
        pub const BF16_SHIFT: u32 = 16;
        pub const F16_SIGN_MASK: u16 = 0x8000;
        pub const F16_EXPONENT_MASK: u16 = 0x7c00;
        pub const F16_FRACTION_MASK: u16 = 0x03ff;
        pub const F16_FRACTION_SHIFT: u32 = 13;
        pub const F16_EXPONENT_BIAS_DELTA: u32 = 112;
        pub const F16_EXPONENT_SHIFT: u32 = 10;
        pub const F32_EXPONENT_SHIFT: u32 = 23;
        pub const F32_INFINITY_BITS: u32 = 0x7f800000;
        pub const F16_SUBNORMAL_SCALE: f32 = 0.000000059604644775390625;
        /// Axis permutation converting output-major checkpoint matrices to
        /// input-major.
        pub const MATRIX_TRANSPOSE: [usize; MATRIX_RANK] = [ONE, ZERO];

        /// GGML scalar quantization block layout.
        pub const QUANT_BLOCK_ELEMENTS: usize = 32;
        pub const QUANT_HALF_BLOCK: usize = 16;
        pub const Q4_BLOCK_BYTES: usize = WEIGHT_F16_BYTES + QUANT_HALF_BLOCK;
        pub const Q8_BLOCK_BYTES: usize =
            WEIGHT_F16_BYTES + QUANT_BLOCK_ELEMENTS;
        pub const QUANT_NIBBLE_MASK: u8 = 15;
        pub const QUANT_NIBBLE_SHIFT: usize = 4;
        pub const QUANT_Q4_ZERO: i16 = 8;
        /// Binary32 fields the scaling and rounding helpers read directly.
        pub const F32_SIGN_MASK: u32 = 0x8000_0000;
        pub const F32_EXPONENT_FIELD: u32 = 0xff;
        /// The exponent every binary32 normal value stands at or above.
        pub const F32_MIN_NORMAL_EXPONENT: i32 = -126;
        /// The exponent every finite binary32 value stands at or below.
        pub const F32_MAX_EXPONENT: i32 = 127;
        /// The exponent one subnormal staging step of binary32 scaling takes.
        pub const F32_SUBNORMAL_STAGE: i32 = 24;

        /// The coefficient the YaRN attention factor takes on the logarithm of
        /// the interpolation factor, and the offset it adds to that product.
        pub const YARN_MSCALE: f32 = 0.1;
        pub const YARN_MSCALE_OFFSET: f32 = 1.0;
        /// The separation the YaRN ramp takes when its two correction bounds
        /// meet, which is what keeps the ramp's denominator away from zero.
        pub const YARN_RAMP_SINGULARITY: f32 = 0.001;

        /// Values one packed micro-scaled byte carries: its low nibble is the
        /// value at the even index and its high nibble the value at the odd
        /// index.
        pub const MXFP4_PAIR: usize = 2;

        /// One micro-scaled four-bit float block: an eight-bit power-of-two
        /// exponent followed by thirty-two packed four-bit floats.
        pub const MXFP4_BLOCK_BYTES: usize = 1 + QUANT_HALF_BLOCK;
        /// The exponent bias the micro-scale byte carries.
        pub const MXFP4_EXPONENT_BIAS: i32 = 127;
        /// The sign bit of a four-bit float code.
        pub const MXFP4_SIGN_MASK: u8 = 8;
        /// The magnitude bits of a four-bit float code.
        pub const MXFP4_MAGNITUDE_MASK: u8 = 7;
        /// The eight magnitudes a four-bit float with two exponent bits and one
        /// mantissa bit reaches, indexed by its magnitude bits.
        pub const MXFP4_LEVELS: [f32; 8] =
            [0.0, 0.5, 1.0, 1.5, 2.0, 3.0, 4.0, 6.0];

        /// Distinct inputs used to validate compiled benchmark kernels.
        pub const BENCH_SEEDS: [u32; 2] = [BENCH_LEFT, BENCH_RIGHT];
        /// Distinct success status for guest-side full-width benchmark
        /// validation.
        pub const BENCH_VERIFIED: u32 = 42;
    }

    pub(crate) mod kernel {
        /// Words one operand record spans.
        pub const OPERAND_WORDS: usize = 16;
        /// Axes one operand names at most.
        pub const RANK: usize = 6;
        /// Operand records one descriptor carries at most.
        pub const OPERANDS: usize = 8;
        /// Attribute words one descriptor carries at most.
        pub const ATTRIBUTES: usize = 16;
        /// The sixteen values an E2M1 code names, sign bit last.
        pub(crate) const E2M1: [f32; 16] = [
            0.0, 0.5, 1.0, 1.5, 2.0, 3.0, 4.0, 6.0, -0.0, -0.5, -1.0, -1.5,
            -2.0, -3.0, -4.0, -6.0,
        ];
        /// How many output columns and how many depth steps one tile of the
        /// plain matrix road holds.
        pub(crate) const TILE: usize = 64;
        /// How many value columns one pass of `Attend` accumulates.
        pub(crate) const COLUMNS: usize = 256;
        /// How many binary32 values one direct road holds on its stack.
        pub(crate) const HELD: usize = 4096;

        /// The activations of `Gated`.
        pub mod activation {
            pub const SILU: u64 = 0;
            pub const GELU_ERF: u64 = 1;
            pub const GELU_TANH: u64 = 2;
            pub const SIGMOID: u64 = 3;
            pub const RELU: u64 = 4;
            pub const IDENTITY: u64 = 5;
        }

        /// The op codes of `MapBinary`.
        pub mod binary {
            pub const ADD: u64 = 0;
            pub const SUB: u64 = 1;
            pub const MUL: u64 = 2;
            pub const DIV: u64 = 3;
            pub const MAX: u64 = 4;
            pub const MIN: u64 = 5;
            pub const POW: u64 = 6;
            pub const REMAINDER: u64 = 7;
            pub const FLOOR_DIVIDE: u64 = 8;
            pub const ATAN2: u64 = 9;
            pub const EQ: u64 = 10;
            pub const NE: u64 = 11;
            pub const LT: u64 = 12;
            pub const LE: u64 = 13;
            pub const GT: u64 = 14;
            pub const GE: u64 = 15;
            pub const AND: u64 = 16;
            pub const OR: u64 = 17;
            pub const XOR: u64 = 18;
            pub const SHIFT_LEFT: u64 = 19;
            pub const SHIFT_RIGHT: u64 = 20;
        }

        /// The wire code of every element encoding.
        pub mod code {
            pub const F32: u64 = 1;
            pub const F64: u64 = 2;
            pub const BF16: u64 = 3;
            pub const F16: u64 = 4;
            pub const F8E4M3: u64 = 5;
            pub const F8E5M2: u64 = 6;
            pub const I8: u64 = 7;
            pub const U8: u64 = 8;
            pub const I16: u64 = 9;
            pub const I32: u64 = 10;
            pub const I64: u64 = 11;
            pub const BOOL8: u64 = 12;
            pub const E2M1: u64 = 13;
            pub const E8M0: u64 = 14;
            pub const I4: u64 = 15;
            pub const U4: u64 = 16;
            pub const Q4_0: u64 = 17;
            pub const Q8_0: u64 = 18;
        }

        /// The combine modes of `Scatter`.
        pub mod combine {
            pub const ASSIGN: u64 = 0;
            pub const ADD: u64 = 1;
            pub const MAX: u64 = 2;
        }

        /// The folds of `Reduce`.
        pub mod fold {
            pub const SUM: u64 = 0;
            pub const MEAN: u64 = 1;
            pub const MAX: u64 = 2;
            pub const MIN: u64 = 3;
            pub const PROD: u64 = 4;
            pub const SUM_SQUARES: u64 = 5;
            pub const ANY: u64 = 6;
            pub const ALL: u64 = 7;
            pub const ARG_MAX: u64 = 8;
            pub const ARG_MIN: u64 = 9;
            pub const LOG_SUM_EXP: u64 = 10;
        }

        /// The forms of `Fill`.
        pub mod form {
            pub const CONSTANT: u64 = 0;
            pub const SEQUENCE: u64 = 1;
        }

        /// The forms of `Gather` and `Scatter`: a take along one axis, or one
        /// index per element.
        pub mod indexing {
            pub const TAKE: u64 = 0;
            pub const ELEMENTWISE: u64 = 1;
        }

        /// The normalisations of `Normalize`.
        pub mod norm {
            pub const RMS: u64 = 0;
            pub const LAYER: u64 = 1;
            pub const GROUP: u64 = 2;
        }

        /// The policies of `Gather` for an index outside the table.
        pub mod outside {
            pub const ZERO: u64 = 0;
            pub const CLAMP: u64 = 1;
            pub const FAULT: u64 = 2;
        }

        /// The pair layouts of `Rotate`.
        pub mod pairs {
            pub const SPLIT_HALF: u64 = 0;
            pub const INTERLEAVED: u64 = 1;
        }

        /// The windows of `Pool`.
        pub mod pooling {
            pub const MAX: u64 = 0;
            pub const AVERAGE: u64 = 1;
            pub const AVERAGE_COUNT_PAD: u64 = 2;
        }

        /// What a row does with one operand.
        pub mod role {
            pub const ABSENT: u64 = 0;
            pub const READ: u64 = 1;
            pub const WRITE: u64 = 2;
            pub const READ_WRITE: u64 = 3;
        }

        /// The wire tag of every operator row.
        pub mod row {
            pub const GEMM: u16 = 5184;
            pub const GEMM_GROUPED: u16 = 5185;
            pub const CONVOLVE: u16 = 5186;
            pub const POOL: u16 = 5187;
            pub const MAP_UNARY: u16 = 5188;
            pub const MAP_BINARY: u16 = 5189;
            pub const SELECT: u16 = 5190;
            pub const GATED: u16 = 5191;
            pub const NORMALIZE: u16 = 5192;
            pub const SOFTMAX: u16 = 5193;
            pub const REDUCE: u16 = 5194;
            pub const TOP_K: u16 = 5195;
            pub const SCAN: u16 = 5196;
            pub const ROTATE: u16 = 5197;
            pub const GATHER: u16 = 5198;
            pub const SCATTER: u16 = 5199;
            pub const CONVERT: u16 = 5200;
            pub const FILL: u16 = 5201;
            pub const ATTEND: u16 = 5202;
            pub const MAP_TERNARY: u16 = 5203;
            pub const QUANTIZE: u16 = 5204;
            pub const COMPACT: u16 = 5205;
        }

        /// The running folds of `Scan`.
        pub mod running {
            pub const SUM: u64 = 0;
            pub const PROD: u64 = 1;
            pub const MAX: u64 = 2;
            pub const MIN: u64 = 3;
            pub const RECURRENCE: u64 = 4;
        }

        /// How `Quantize` forms the scale of each block it computes.
        pub mod scaling {
            /// `max|x| / qmax`.
            pub const ABSMAX: u64 = 0;
            /// `(max(0, x) − min(0, x)) / (qmax − qmin)`, with a zero point.
            pub const RANGE: u64 = 1;
            /// The OCP MX shared exponent `2^(⌊log2 max|x|⌋ − ⌊log2 qmax⌋)`.
            pub const EXPONENT: u64 = 2;
        }

        /// What `Compact` writes for each selected element.
        pub mod selecting {
            /// The element's value (`masked_select`).
            pub const VALUES: u64 = 0;
            /// The element's coordinates, one row each (`nonzero`).
            pub const COORDINATES: u64 = 1;
            /// The element's row-major position.
            pub const POSITIONS: u64 = 2;
        }

        /// The status words an entry answers.
        pub mod status {
            /// The operator completed.
            pub const DONE: u64 = 0;
            /// The descriptor names a layout no row reads.
            pub const MALFORMED: u64 = 1;
            /// The descriptor names an encoding or an operation this body
            /// answers nothing for.
            pub const UNANSWERED: u64 = 2;
            /// The operand extents disagree.
            pub const SHAPE: u64 = 3;
            /// An index operand names an element outside its table.
            pub const INDEX: u64 = 4;
            /// An operand run leaves the memory the host lends.
            pub const BOUNDS: u64 = 5;
        }

        /// The op codes of `MapTernary` over `(a, b, c)` and the scalar `v`.
        pub mod ternary {
            /// `a·b + c`, rounded once.
            pub const FMA: u64 = 0;
            /// `addcmul`: `c + (v·a)·b`.
            pub const MUL_ADD: u64 = 1;
            /// `addcdiv`: `c + (v·a)/b`.
            pub const MUL_DIV: u64 = 2;
            /// `lerp(a, b, c)`: from `a` toward `b` by the weight `c`.
            pub const LERP: u64 = 3;
            /// `clamp(a, min = b, max = c)`.
            pub const CLAMP: u64 = 4;
        }

        /// The op codes of `MapUnary`.
        pub mod unary {
            pub const IDENTITY: u64 = 0;
            pub const NEG: u64 = 1;
            pub const ABS: u64 = 2;
            pub const EXP: u64 = 3;
            pub const EXP2: u64 = 4;
            pub const EXPM1: u64 = 5;
            pub const LOG: u64 = 6;
            pub const LOG2: u64 = 7;
            pub const LOG1P: u64 = 8;
            pub const SQRT: u64 = 9;
            pub const RSQRT: u64 = 10;
            pub const RECIPROCAL: u64 = 11;
            pub const SIGMOID: u64 = 12;
            pub const SILU: u64 = 13;
            pub const TANH: u64 = 14;
            pub const ERF: u64 = 15;
            pub const GELU_ERF: u64 = 16;
            pub const GELU_TANH: u64 = 17;
            pub const RELU: u64 = 18;
            pub const LEAKY_RELU: u64 = 19;
            pub const ELU: u64 = 20;
            pub const SOFTPLUS: u64 = 21;
            pub const HARD_SIGMOID: u64 = 22;
            pub const HARD_SWISH: u64 = 23;
            pub const MISH: u64 = 24;
            pub const SIN: u64 = 25;
            pub const COS: u64 = 26;
            pub const FLOOR: u64 = 27;
            pub const CEIL: u64 = 28;
            pub const ROUND: u64 = 29;
            pub const ROUND_EVEN: u64 = 30;
            pub const TRUNC: u64 = 31;
            pub const POW_SCALAR: u64 = 32;
            pub const CLAMP: u64 = 33;
            pub const AFFINE: u64 = 34;
            pub const NOT: u64 = 35;
            pub const SIGN: u64 = 36;
            pub const SQUARE: u64 = 37;
        }
    }
}

pub(crate) mod page {
    pub const PAGE_EXP: usize = cfg_select! {
        target_family = "wasm" => 16, // 65536
        any(target_arch = "x86", target_arch = "x86_64") => 12, // 4096
        _ => match option_env!("PAGE_EXP") {
            None | Some("12") => 12, // 4096
            _ => panic!("unsupported page size"),
        },
    };

    pub const PAGE_MASK: usize = PAGE_SIZE - 1;
    pub const PAGE_SIZE: usize = 1 << PAGE_EXP; // 4096; 4Ki
}

pub(crate) mod print {
    use crate::{
        consts,
        fd::{AsRawFd, RawFd},
        print::Printer,
    };

    #[doc(hidden)]
    pub const STDIN: Printer<RawFd> = Printer(consts::STDIN_FILENO.as_raw_fd());
    #[doc(hidden)]
    pub const STDOUT: Printer<RawFd> =
        Printer(consts::STDOUT_FILENO.as_raw_fd());
    #[doc(hidden)]
    pub const STDERR: Printer<RawFd> =
        Printer(consts::STDERR_FILENO.as_raw_fd());
}

pub(crate) mod stack {
    pub const STACK_ALIGN_EXP: usize = cfg_select! {
        target_family = "wasm" => 4, // 16
        any(target_arch = "aarch64", target_arch = "x86_64") => 4, // 16
        target_arch = "x86" => 2, // 4
        _ => match option_env!("STACK_ALIGN_EXP") {
            None | Some("4") => 4, // 16
            _ => panic!("unsupported stack alignment"),
        },
    };

    pub const STACK_ALIGN_MASK: usize = STACK_ALIGN - 1;
    pub const STACK_ALIGN: usize = 1 << STACK_ALIGN_EXP; // 16
}

#[cfg(feature = "epipe")]
pub(crate) mod subring {
    pub(crate) const FORMAT: u64 = 0x3151_4244_5242_5553;
    pub(crate) const ALIGN: usize = 64;
    pub const PADDING: u64 = 6;

    pub(crate) mod lease {
        pub(crate) const FORMAT: u64 = 0x3145_5341_454c_4253;
        pub(crate) const PREFIX: usize = 64;
    }
}

#[cfg(all(
    feature = "mmap",
    feature = "pci",
    feature = "sys",
    target_os = "linux",
))]
pub(crate) mod sys {
    use crate::edma::blocking;

    pub(crate) const VFIO_TYPE: u32 = u32::from(b';');
    pub(crate) const VFIO_BASE: u32 = 100;

    pub(crate) const VFIO_API_VERSION: i32 = 0;
    pub(crate) const VFIO_TYPE1_IOMMU: i32 = 1;

    #[expect(
        clippy::identity_op,
        reason = "the zero is the ordinal the specification names, so \
                  folding it away hides which request this is"
    )]
    pub(crate) const VFIO_GET_API_VERSION: blocking::ioctl::Ioctl =
        ::libc::_IO(VFIO_TYPE, VFIO_BASE + 0);
    pub(crate) const VFIO_CHECK_EXTENSION: blocking::ioctl::Ioctl =
        ::libc::_IO(VFIO_TYPE, VFIO_BASE + 1);
    pub(crate) const VFIO_SET_IOMMU: blocking::ioctl::Ioctl =
        ::libc::_IO(VFIO_TYPE, VFIO_BASE + 2);
    pub(crate) const VFIO_GROUP_GET_STATUS: blocking::ioctl::Ioctl =
        ::libc::_IO(VFIO_TYPE, VFIO_BASE + 3);
    pub(crate) const VFIO_GROUP_SET_CONTAINER: blocking::ioctl::Ioctl =
        ::libc::_IO(VFIO_TYPE, VFIO_BASE + 4);
    // const VFIO_GROUP_UNSET_CONTAINER: blocking::ioctl::Ioctl =
    //     ::libc::_IO(VFIO_TYPE, VFIO_BASE + 5);
    pub(crate) const VFIO_GROUP_GET_DEVICE_FD: blocking::ioctl::Ioctl =
        ::libc::_IO(VFIO_TYPE, VFIO_BASE + 6);
    pub(crate) const VFIO_DEVICE_GET_REGION_INFO: blocking::ioctl::Ioctl =
        ::libc::_IO(VFIO_TYPE, VFIO_BASE + 8);
    // const VFIO_DEVICE_RESET: blocking::ioctl::Ioctl =
    //     ::libc::_IO(VFIO_TYPE, VFIO_BASE + 11);
    // const VFIO_IOMMU_GET_INFO: blocking::ioctl::Ioctl =
    // ::libc::_IO(VFIO_TYPE, VFIO_BASE + 12);
    pub(crate) const VFIO_IOMMU_MAP_DMA: blocking::ioctl::Ioctl =
        ::libc::_IO(VFIO_TYPE, VFIO_BASE + 13);
}

#[cfg(all(
    feature = "builtins-pipe",
    feature = "runtime",
    feature = "std",
    not(target_os = "none"),
    not(target_os = "unknown"),
))]
pub(crate) mod thread {
    pub(crate) const MSG_BUF_SIZE: i32 = 64;
}
