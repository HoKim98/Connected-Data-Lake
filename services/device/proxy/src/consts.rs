//! Every constant this crate defines.

pub(crate) const AF_INET: i32 = 2;
pub(crate) const AF_INET6: i32 = cfg_select! {
    target_os = "macos" => 30,
    _ => 10,
};
pub(crate) const CLOCK_MONOTONIC: cfg_select! {
    target_os = "macos" => u32,
    _ => i32,
} = cfg_select! {
    target_os = "macos" => 6,
    _ => 1,
};
pub(crate) const CLOCK_THREAD_CPUTIME_ID: cfg_select! {
    target_os = "macos" => u32,
    _ => i32,
} = cfg_select! {
    target_os = "macos" => 16,
    _ => 3,
};
pub(crate) const EACCES: i32 = 13;
pub(crate) const EBUSY: i32 = 16;
pub(crate) const EEXIST: i32 = 17;
pub(crate) const EIO: i32 = 5;
#[cfg(not(target_os = "macos"))]
pub(crate) const SO_COOKIE: i32 = 57;
pub(crate) const SOL_SOCKET: i32 = cfg_select! {
    target_os = "macos" => 0xffff,
    _ => 1,
};

const _: () = const {
    assert!(AF_INET == ::libc::AF_INET);
    assert!(AF_INET6 == ::libc::AF_INET6);
    assert!(CLOCK_MONOTONIC == ::libc::CLOCK_MONOTONIC);
    assert!(CLOCK_THREAD_CPUTIME_ID == ::libc::CLOCK_THREAD_CPUTIME_ID);
    assert!(EACCES == ::libc::EACCES);
    assert!(EBUSY == ::libc::EBUSY);
    assert!(EEXIST == ::libc::EEXIST);
    assert!(EIO == ::libc::EIO);
    assert!(SOL_SOCKET == ::libc::SOL_SOCKET);
};

#[cfg(not(target_os = "macos"))]
const _: () = const {
    assert!(SO_COOKIE == ::libc::SO_COOKIE);
};
