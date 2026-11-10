//! The C library values the memory map, PCI, signal and stack calls pass.

pub(crate) const LOCK_EX: i32 = 2;
pub(crate) const LOCK_NB: i32 = 4;
pub(crate) const LOCK_UN: i32 = 8;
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
pub(crate) const O_SYNC: i32 = cfg_select! {
    target_os = "macos" => 128,
    _ => 1_052_672,
};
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
#[cfg(target_os = "linux")]
pub(crate) const SFD_CLOEXEC: i32 = 0x8_0000;
#[cfg(target_os = "linux")]
pub(crate) const SFD_NONBLOCK: i32 = 2048;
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

#[cfg(feature = "sys")]
const _: () = const {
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
    assert!(O_SYNC == ::libc::O_SYNC);
    assert!(PROT_READ == ::libc::PROT_READ);
    assert!(PROT_WRITE == ::libc::PROT_WRITE);
    assert!(RLIM_INFINITY == ::libc::RLIM_INFINITY);
    assert!(RLIMIT_STACK == ::libc::RLIMIT_STACK);
};

#[cfg(all(feature = "sys", not(target_os = "macos")))]
const _: () = const {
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
