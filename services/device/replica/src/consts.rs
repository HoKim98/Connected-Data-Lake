//! Every constant this crate defines.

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
pub(crate) const E2BIG: i32 = 7;
pub(crate) const EACCES: i32 = 13;
pub(crate) const EBUSY: i32 = 16;
pub(crate) const EEXIST: i32 = 17;
pub(crate) const EFAULT: i32 = 14;
pub(crate) const EINVAL: i32 = 22;
pub(crate) const EIO: i32 = 5;
/// The value of an environment flag that turns its mode on.
pub(crate) const ENABLED: &str = "1";
pub(crate) const ENOSPC: i32 = 28;
pub(crate) const ENOTSUP: i32 = cfg_select! {
    target_os = "macos" => 45,
    _ => 95,
};
pub(crate) const F_DUPFD_CLOEXEC: i32 = cfg_select! {
    target_os = "macos" => 67,
    _ => 1030,
};
pub(crate) const LOCK_EX: i32 = 2;
pub(crate) const MAP_ANONYMOUS: i32 = cfg_select! {
    target_os = "macos" => 0x1000,
    _ => 32,
};
pub(crate) const MAP_FAILED: *mut ::libc::c_void =
    ::core::ptr::without_provenance_mut(usize::MAX);
pub(crate) const MAP_SHARED: i32 = 1;
pub(crate) const NETWORK: u32 = 10_000;
#[cfg(not(target_os = "macos"))]
pub(crate) const O_DIRECT: i32 = cfg_select! {
    target_arch = "aarch64" => 0x1_0000,
    _ => 0x4000,
};
pub(crate) const O_NOFOLLOW: i32 = cfg_select! {
    target_os = "macos" => 256,
    all(target_arch = "aarch64", target_os = "linux") => 0x8000,
    _ => 0x2_0000,
};
pub(crate) const PROT_READ: i32 = 1;
pub(crate) const PROT_WRITE: i32 = 2;
pub(crate) const REGION: usize = 64 << 20;

const _: () = const {
    assert!(CLOCK_MONOTONIC == ::libc::CLOCK_MONOTONIC);
    assert!(CLOCK_THREAD_CPUTIME_ID == ::libc::CLOCK_THREAD_CPUTIME_ID);
    assert!(E2BIG == ::libc::E2BIG);
    assert!(EACCES == ::libc::EACCES);
    assert!(EBUSY == ::libc::EBUSY);
    assert!(EEXIST == ::libc::EEXIST);
    assert!(EFAULT == ::libc::EFAULT);
    assert!(EINVAL == ::libc::EINVAL);
    assert!(EIO == ::libc::EIO);
    assert!(ENOSPC == ::libc::ENOSPC);
    assert!(ENOTSUP == ::libc::ENOTSUP);
    assert!(F_DUPFD_CLOEXEC == ::libc::F_DUPFD_CLOEXEC);
    assert!(LOCK_EX == ::libc::LOCK_EX);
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
    assert!(MAP_SHARED == ::libc::MAP_SHARED);
    assert!(O_NOFOLLOW == ::libc::O_NOFOLLOW);
    assert!(PROT_READ == ::libc::PROT_READ);
    assert!(PROT_WRITE == ::libc::PROT_WRITE);
};

#[cfg(not(target_os = "macos"))]
const _: () = const {
    assert!(O_DIRECT == ::libc::O_DIRECT);
};

pub(crate) mod flow {
    pub const LANES: usize = 8;
    pub const CHUNK: u64 = 1 << 20;
}
