use crate::{
    fd::{self, AsRawFd},
    result::Result,
};

/// Darwin takes an `ioctl` request as an `unsigned long`.
pub type Ioctl = cfg_select! {
    target_os = "macos" => ::libc::c_ulong,
    _ => ::libc::Ioctl,
};

mod sealed {
    use crate::fd::RawFd;

    use super::Ioctl;

    trait IoctlArg {}

    impl IoctlArg for i8 {}
    impl IoctlArg for i16 {}
    impl IoctlArg for i32 {}
    impl IoctlArg for i64 {}
    impl IoctlArg for isize {}

    impl IoctlArg for u8 {}
    impl IoctlArg for u16 {}
    impl IoctlArg for u32 {}
    impl IoctlArg for u64 {}
    impl IoctlArg for usize {}

    impl<T> IoctlArg for &T {}
    impl<T> IoctlArg for &mut T {}

    impl<T> IoctlArg for *const T {}
    impl<T> IoctlArg for *mut T {}

    #[doc(hidden)]
    pub unsafe trait IoctlArgs {
        unsafe fn call(self, fd: RawFd, request: Ioctl) -> i32;
    }

    unsafe impl IoctlArgs for () {
        #[inline]
        unsafe fn call(self, fd: RawFd, request: Ioctl) -> i32 {
            unsafe { ::libc::ioctl(fd, request) }
        }
    }

    unsafe impl<T> IoctlArgs for T
    where
        T: IoctlArg,
    {
        #[inline]
        unsafe fn call(self, fd: RawFd, request: Ioctl) -> i32 {
            unsafe { ::libc::ioctl(fd, request, self) }
        }
    }

    unsafe impl<T1> IoctlArgs for (T1,)
    where
        T1: IoctlArg,
    {
        #[inline]
        unsafe fn call(self, fd: RawFd, request: Ioctl) -> i32 {
            let (arg1,) = self;
            unsafe { ::libc::ioctl(fd, request, arg1) }
        }
    }

    unsafe impl<T1, T2> IoctlArgs for (T1, T2)
    where
        T1: IoctlArg,
        T2: IoctlArg,
    {
        #[inline]
        unsafe fn call(self, fd: RawFd, request: Ioctl) -> i32 {
            let (arg1, arg2) = self;
            unsafe { ::libc::ioctl(fd, request, arg1, arg2) }
        }
    }
}

/// # Safety
///
/// - The `request` should be valid.
/// - The `args` should be valid.
#[inline]
pub unsafe fn ioctl(
    fd: fd::RawFd,
    request: Ioctl,
    args: impl self::sealed::IoctlArgs + Copy + Unpin,
) -> Result<i32> {
    let handle = move || unsafe { ioctl_unchecked(fd, request, args) };
    super::asyncify::AsyncifyBuilder::default()
        .repeat(handle)
        .block_once()
}

/// # Safety
///
/// - The `request` should be valid.
/// - The `args` should be valid.
#[inline]
pub unsafe fn ioctl_ok(
    fd: fd::RawFd,
    request: Ioctl,
    args: impl self::sealed::IoctlArgs + Copy + Unpin,
) -> Result<()> {
    let handle = move || unsafe { ioctl_unchecked(fd, request, args) };
    super::asyncify::AsyncifyBuilder::default()
        .repeat(handle)
        .return_ok()
        .block_once()
}

/// # Safety
///
/// - The `request` should be valid.
/// - The `args` should be valid.
#[inline]
pub unsafe fn ioctl_unchecked(
    fd: fd::RawFd,
    request: Ioctl,
    args: impl self::sealed::IoctlArgs + Unpin,
) -> i32 {
    unsafe { args.call(fd.as_raw_fd(), request) }
}
