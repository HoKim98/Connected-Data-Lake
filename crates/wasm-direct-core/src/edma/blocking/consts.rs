//! Bounds for builtin system metadata, and the C library values the eDMA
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
pub(crate) const CLOCK_REALTIME: cfg_select! {
    target_os = "macos" => u32,
    _ => i32,
} = 0;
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
pub(crate) const EISCONN: i32 = cfg_select! {
    target_os = "macos" => 56,
    _ => 106,
};
pub(crate) const EPERM: i32 = 1;
#[cfg(all(feature = "edma-io-uring", target_os = "linux"))]
pub(crate) const ETIME: i32 = 62;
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
pub(crate) const MSG_DONTWAIT: i32 = cfg_select! {
    target_os = "macos" => 128,
    _ => 64,
};
pub(crate) const MSG_NOSIGNAL: i32 = cfg_select! {
    target_os = "macos" => 0x8_0000,
    _ => 0x4000,
};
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
pub(crate) const O_TRUNC: i32 = cfg_select! {
    target_os = "macos" => 1024,
    _ => 512,
};
/// Bytes a Darwin pipe holds (`PIPE_SIZE`).
#[cfg(target_os = "macos")]
pub(super) const PIPE_SIZE: i32 = 16_384;
#[cfg(not(target_os = "macos"))]
pub(super) const PIPE_SIZE_TEXT_BYTES: usize = 64;
pub(crate) const POLLIN: i16 = 1;
pub(crate) const POLLOUT: i16 = 4;
pub(crate) const PROT_NONE: i32 = 0;
pub(crate) const S_IFDIR: cfg_select! {
    target_os = "macos" => u16,
    _ => u32,
} = 0x4000;
pub(crate) const S_IFMT: cfg_select! {
    target_os = "macos" => u16,
    _ => u32,
} = 0xf000;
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
    assert!(MSG_DONTWAIT == ::libc::MSG_DONTWAIT);
    assert!(MSG_NOSIGNAL == ::libc::MSG_NOSIGNAL);
    assert!(O_APPEND == ::libc::O_APPEND);
    assert!(O_CLOEXEC == ::libc::O_CLOEXEC);
    assert!(O_CREAT == ::libc::O_CREAT);
    assert!(O_DIRECTORY == ::libc::O_DIRECTORY);
    assert!(O_EXCL == ::libc::O_EXCL);
    assert!(O_NONBLOCK == ::libc::O_NONBLOCK);
    assert!(O_RDONLY == ::libc::O_RDONLY);
    assert!(O_TRUNC == ::libc::O_TRUNC);
    assert!(POLLIN == ::libc::POLLIN);
    assert!(POLLOUT == ::libc::POLLOUT);
    assert!(PROT_NONE == ::libc::PROT_NONE);
    assert!(S_IFDIR == ::libc::S_IFDIR);
    assert!(S_IFMT == ::libc::S_IFMT);
    assert!(SO_KEEPALIVE == ::libc::SO_KEEPALIVE);
    assert!(SO_RCVBUF == ::libc::SO_RCVBUF);
    assert!(SO_REUSEADDR == ::libc::SO_REUSEADDR);
    assert!(SO_REUSEPORT == ::libc::SO_REUSEPORT);
    assert!(SO_SNDBUF == ::libc::SO_SNDBUF);
    assert!(SOCK_DGRAM == ::libc::SOCK_DGRAM);
    assert!(SOCK_STREAM == ::libc::SOCK_STREAM);
    assert!(SOL_SOCKET == ::libc::SOL_SOCKET);
    assert!(TCP_FASTOPEN == ::libc::TCP_FASTOPEN);
    assert!(TCP_KEEPCNT == ::libc::TCP_KEEPCNT);
    assert!(TCP_KEEPINTVL == ::libc::TCP_KEEPINTVL);
    assert!(TCP_NODELAY == ::libc::TCP_NODELAY);
};

#[cfg(all(feature = "edma-io-uring", feature = "sys", target_os = "linux"))]
const _: () = const {
    assert!(AT_REMOVEDIR == ::libc::AT_REMOVEDIR);
    assert!(ECANCELED == ::libc::ECANCELED);
    assert!(EEXIST == ::libc::EEXIST);
    assert!(ETIME == ::libc::ETIME);
};

#[cfg(all(feature = "sys", not(target_os = "macos")))]
const _: () = const {
    assert!(AT_EMPTY_PATH == ::libc::AT_EMPTY_PATH);
    assert!(AT_STATX_SYNC_AS_STAT == ::libc::AT_STATX_SYNC_AS_STAT);
    assert!(F_GETPIPE_SZ == ::libc::F_GETPIPE_SZ);
    assert!(F_SETPIPE_SZ == ::libc::F_SETPIPE_SZ);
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

#[cfg(all(feature = "sys", target_os = "macos"))]
const _: () = const {
    assert!(F_NOCACHE == ::libc::F_NOCACHE);
    assert!(TCP_KEEPALIVE == ::libc::TCP_KEEPALIVE);
};
