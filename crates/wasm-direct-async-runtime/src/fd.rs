use std::io;

pub const STDIN_FILENO: RawFd = RawFd(::libc::STDIN_FILENO);
pub const STDOUT_FILENO: RawFd = RawFd(::libc::STDOUT_FILENO);
pub const STDERR_FILENO: RawFd = RawFd(::libc::STDERR_FILENO);

#[const_trait]
pub trait AsAnyFd {
    fn as_any_fd(&self) -> AnyFd;

    fn is_owned(&self) -> bool;
}

impl AsAnyFd for ::std::fs::File {
    #[inline]
    fn as_any_fd(&self) -> AnyFd {
        AnyFd::Raw(AsRawFd::as_raw_fd(self))
    }

    #[inline]
    fn is_owned(&self) -> bool {
        true
    }
}

impl const AsAnyFd for ::std::os::fd::RawFd {
    #[inline]
    fn as_any_fd(&self) -> AnyFd {
        AnyFd::Raw(RawFd(*self))
    }

    #[inline]
    fn is_owned(&self) -> bool {
        false
    }
}

#[const_trait]
pub trait AsRawFd {
    fn as_raw_fd(&self) -> RawFd;
}

impl AsRawFd for ::std::fs::File
where
    Self: AsAnyFd,
{
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        RawFd(::std::os::fd::AsRawFd::as_raw_fd(self))
    }
}

#[const_trait]
pub trait FromRawFd {
    /// # Safety
    ///
    /// The `fd` should be valid and open.
    ///
    unsafe fn from_raw_fd(fd: RawFd) -> Self
    where
        Self: Sized;
}

#[const_trait]
pub trait IntoAnyFd
where
    Self: AsAnyFd,
{
    fn into_any_fd(self) -> AnyFd;
}

impl const IntoAnyFd for ::std::os::fd::RawFd {
    #[inline]
    fn into_any_fd(self) -> AnyFd {
        AnyFd::Raw(RawFd(self))
    }
}

#[const_trait]
pub trait IntoRawFd
where
    Self: AsRawFd + FromRawFd,
{
    fn into_raw_fd(self) -> RawFd;
}

#[derive(Debug)]
#[repr(transparent)]
pub struct OwnedFd(::std::os::fd::OwnedFd);

impl ::std::os::fd::AsRawFd for OwnedFd {
    #[inline]
    fn as_raw_fd(&self) -> ::std::os::fd::RawFd {
        self.0.as_raw_fd()
    }
}

impl ::std::os::fd::FromRawFd for OwnedFd {
    #[inline]
    unsafe fn from_raw_fd(fd: ::std::os::fd::RawFd) -> Self {
        unsafe { Self(::std::os::fd::FromRawFd::from_raw_fd(fd)) }
    }
}

impl ::std::os::fd::IntoRawFd for OwnedFd {
    #[inline]
    fn into_raw_fd(self) -> ::std::os::fd::RawFd {
        self.0.into_raw_fd()
    }
}

impl AsAnyFd for OwnedFd {
    #[inline]
    fn as_any_fd(&self) -> AnyFd {
        AnyFd::Raw(self.as_raw_fd())
    }

    #[inline]
    fn is_owned(&self) -> bool {
        true
    }
}

impl AsRawFd for OwnedFd {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        RawFd(::std::os::fd::AsRawFd::as_raw_fd(self))
    }
}

impl FromRawFd for OwnedFd {
    #[inline]
    unsafe fn from_raw_fd(fd: RawFd) -> Self {
        unsafe { Self(::std::os::fd::FromRawFd::from_raw_fd(fd.0)) }
    }
}

impl IntoAnyFd for OwnedFd {
    #[inline]
    fn into_any_fd(self) -> AnyFd {
        AnyFd::Raw(self.into_raw_fd())
    }
}

impl IntoRawFd for OwnedFd {
    #[inline]
    fn into_raw_fd(self) -> RawFd {
        RawFd(::std::os::fd::IntoRawFd::into_raw_fd(self))
    }
}

#[derive(Copy, Clone, Debug)]
#[repr(transparent)]
pub struct RawFd(::std::os::fd::RawFd);

impl ::std::os::fd::AsRawFd for RawFd {
    #[inline]
    fn as_raw_fd(&self) -> ::std::os::fd::RawFd {
        self.0
    }
}

impl ::std::os::fd::FromRawFd for RawFd {
    #[inline]
    unsafe fn from_raw_fd(fd: ::std::os::fd::RawFd) -> Self {
        Self(fd)
    }
}

impl ::std::os::fd::IntoRawFd for RawFd {
    #[inline]
    fn into_raw_fd(self) -> ::std::os::fd::RawFd {
        self.0
    }
}

impl const AsAnyFd for RawFd {
    #[inline]
    fn as_any_fd(&self) -> AnyFd {
        AnyFd::Raw(*self)
    }

    #[inline]
    fn is_owned(&self) -> bool {
        false
    }
}

impl const AsRawFd for RawFd {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        *self
    }
}

impl const FromRawFd for RawFd {
    #[inline]
    unsafe fn from_raw_fd(fd: RawFd) -> Self {
        fd
    }
}

impl const IntoAnyFd for RawFd {
    #[inline]
    fn into_any_fd(self) -> AnyFd {
        AnyFd::Raw(self)
    }
}

impl const IntoRawFd for RawFd {
    #[inline]
    fn into_raw_fd(self) -> RawFd {
        self
    }
}

impl RawFd {
    /// Return an closed fd.
    ///
    #[inline]
    pub const fn null() -> Self {
        Self(-1)
    }
}

#[derive(Copy, Clone, Debug)]
pub enum AnyFd {
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    IoUring(::io_uring::types::Fixed),
    Raw(RawFd),
}

impl ::std::os::fd::FromRawFd for AnyFd {
    #[inline]
    unsafe fn from_raw_fd(fd: ::std::os::fd::RawFd) -> Self {
        Self::Raw(RawFd(fd))
    }
}

impl const AsAnyFd for AnyFd {
    #[inline]
    fn as_any_fd(&self) -> AnyFd {
        *self
    }

    #[inline]
    fn is_owned(&self) -> bool {
        false
    }
}

impl const IntoAnyFd for AnyFd {
    #[inline]
    fn into_any_fd(self) -> AnyFd {
        self
    }
}

impl AnyFd {
    /// Return an closed fd.
    ///
    #[inline]
    pub const fn null() -> Self {
        Self::Raw(RawFd::null())
    }

    #[inline]
    pub fn as_raw_fd(&self) -> io::Result<::std::os::fd::RawFd> {
        self.try_as_raw_fd().ok_or_else(|| {
            let kind = io::ErrorKind::InvalidInput;
            let error = "Not a file descriptor";
            io::Error::new(kind, error)
        })
    }

    #[inline]
    pub(crate) fn try_as_raw_fd(&self) -> Option<::std::os::fd::RawFd> {
        match self {
            AnyFd::Raw(fd) => Some(fd.0),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            AnyFd::IoUring(_) => None,
        }
    }
}

#[derive(Debug)]
pub enum OwnedAnyFd {
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    IoUring(::io_uring::types::Fixed),
    Raw(OwnedFd),
}

impl ::std::os::fd::FromRawFd for OwnedAnyFd {
    #[inline]
    unsafe fn from_raw_fd(fd: ::std::os::fd::RawFd) -> Self {
        unsafe { Self::Raw(::std::os::fd::FromRawFd::from_raw_fd(fd)) }
    }
}

impl AsAnyFd for OwnedAnyFd {
    #[inline]
    fn as_any_fd(&self) -> AnyFd {
        match self {
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::IoUring(fd) => AnyFd::IoUring(*fd),
            Self::Raw(fd) => AnyFd::Raw(fd.as_raw_fd()),
        }
    }

    #[inline]
    fn is_owned(&self) -> bool {
        true
    }
}

impl FromRawFd for OwnedAnyFd {
    #[inline]
    unsafe fn from_raw_fd(fd: RawFd) -> Self {
        unsafe { Self::Raw(FromRawFd::from_raw_fd(fd)) }
    }
}

impl IntoAnyFd for OwnedAnyFd {
    #[inline]
    fn into_any_fd(self) -> AnyFd {
        match self {
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::IoUring(fd) => AnyFd::IoUring(fd),
            Self::Raw(fd) => AnyFd::Raw(fd.into_raw_fd()),
        }
    }
}
