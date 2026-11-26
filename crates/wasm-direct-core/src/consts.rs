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
pub(crate) const O_NOFOLLOW: i32 = cfg_select! {
    target_os = "macos" => 0x100,
    all(target_arch = "aarch64", target_os = "linux") => 0x8000,
    _ => 0x2_0000,
};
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
    target_env = "musl" => i32,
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
    assert!(O_NOFOLLOW == ::libc::O_NOFOLLOW);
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
