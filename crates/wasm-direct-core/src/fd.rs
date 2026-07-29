use core::fmt;

use crate::{
    error::error,
    primitive::{SignedPrimitive, UnsignedPrimitive},
    result::Result,
};

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

/// Validates the given [`RawFd`].
#[allow(dead_code)]
pub(crate) fn validate(fd: RawFd) -> Result<RawFd> {
    unsafe { Ok(Fd::from_raw_fd(fd)?.into_raw_fd()) }
}

pub const trait AsRawFd {
    /// Constructs a [`RawFd`] from the given raw file descriptor. [`Drop`] is
    /// not invoked.
    ///
    /// # Panics
    ///
    /// Panics if the raw file descriptor has an invalid value.
    fn as_raw_fd(&self) -> RawFd;

    /// Returns `true` if the [`RawFd`] was broken.
    fn is_broken(&self) -> bool {
        self.as_raw_fd() == RawFd::MINUS_ONE
    }
}

const impl<T> AsRawFd for &T
where
    T: [const] AsRawFd,
{
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        T::as_raw_fd(*self)
    }
}

pub const trait FromRawFd {
    /// Constructs a new instance of `Self` from the given raw file descriptor.
    ///
    /// # Safety
    ///
    /// The `fd` should be valid and open.
    ///
    /// # Panics
    ///
    /// Panics if the raw file descriptor has an invalid value.
    unsafe fn from_raw_fd(fd: RawFd) -> Result<Self>
    where
        Self: Sized;
}

pub const trait IntoRawFd {
    /// Constructs a [`RawFd`] from the given raw file descriptor. [`Drop`] is
    /// invoked.
    ///
    /// # Panics
    ///
    /// Panics if the raw file descriptor has an invalid value.
    fn into_raw_fd(self) -> RawFd;
}

pub type RawFd = i32;

const impl AsRawFd for RawFd {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        *self
    }
}

const impl FromRawFd for RawFd {
    #[inline]
    unsafe fn from_raw_fd(fd: RawFd) -> Result<Self> {
        Ok(fd)
    }
}

const impl IntoRawFd for RawFd {
    #[inline]
    fn into_raw_fd(self) -> RawFd {
        self
    }
}

const impl AsRawFd for u32 {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        self.to_signed()
    }
}

const impl FromRawFd for u32 {
    #[inline]
    unsafe fn from_raw_fd(fd: RawFd) -> Result<Self> {
        Ok(fd.to_unsigned())
    }
}

const impl IntoRawFd for u32 {
    #[inline]
    fn into_raw_fd(self) -> RawFd {
        self.to_signed()
    }
}

#[derive(Copy, Debug, KnownLayout, Immutable, FromBytes, IntoBytes)]
#[derive_const(Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Fd(RawFd);

const impl AsRawFd for Fd {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        self.0
    }
}

impl FromRawFd for Fd {
    #[inline]
    unsafe fn from_raw_fd(fd: RawFd) -> Result<Self> {
        if fd != -1 {
            Ok(Self(fd))
        } else {
            Err(error!(InvalidInput, "invalid fd"))
        }
    }
}

const impl IntoRawFd for Fd {
    #[inline]
    fn into_raw_fd(self) -> RawFd {
        self.0
    }
}

impl fmt::Display for Fd {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg(feature = "builtins-pipe")]
mod owned {
    use core::{fmt, mem};

    use super::*;

    #[derive(Debug)]
    #[repr(transparent)]
    pub struct OwnedFd(Fd);

    const impl AsRawFd for OwnedFd {
        #[inline]
        fn as_raw_fd(&self) -> RawFd {
            self.0.as_raw_fd()
        }
    }

    impl FromRawFd for OwnedFd {
        #[inline]
        unsafe fn from_raw_fd(fd: RawFd) -> Result<Self> {
            unsafe { Ok(Self(FromRawFd::from_raw_fd(fd)?)) }
        }
    }

    const impl IntoRawFd for OwnedFd {
        #[inline]
        fn into_raw_fd(self) -> RawFd {
            mem::ManuallyDrop::new(self).0.into_raw_fd()
        }
    }

    impl fmt::Display for OwnedFd {
        #[inline]
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.0.fmt(f)
        }
    }

    impl OwnedFd {
        /// Closes the file descriptor.
        #[inline]
        pub async fn close(self) -> Result<()> {
            let fd = self.into_raw_fd();
            crate::builtins::pipe::close(fd).await
        }
    }

    impl Drop for OwnedFd {
        fn drop(&mut self) {
            cfg_select! {
                all(feature = "edma-blocking", unix) => {
                    let fd = self.as_raw_fd();
                    crate::future::block_on(async move {
                        // ignore errors
                        let _ = crate::edma::blocking::pipe::close(fd).await;
                    });
                },
                feature = "runtime" => {
                    let fd = self.as_raw_fd();
                    crate::runtime::spawn_local(async move {
                        // ignore errors
                        let _ = crate::builtins::pipe::close(fd).await;
                    });
                },
                _ => {
                    let fd = self.as_raw_fd();
                    crate::future::block_on(async move {
                        // ignore errors
                        let _ = crate::builtins::pipe::close(fd).await;
                    });
                },
                // _ => panic!("must call `OwnedFd::close`"),
            }
        }
    }

    #[derive(Debug)]
    #[repr(C)]
    pub struct CowFd {
        fd: Fd,
        is_owned: bool,
    }

    const impl From<Fd> for CowFd {
        #[inline]
        fn from(fd: Fd) -> Self {
            Self {
                fd,
                is_owned: false,
            }
        }
    }

    const impl From<OwnedFd> for CowFd {
        #[inline]
        fn from(fd: OwnedFd) -> Self {
            Self {
                fd: mem::ManuallyDrop::new(fd).0,
                is_owned: true,
            }
        }
    }

    const impl AsRawFd for CowFd {
        #[inline]
        fn as_raw_fd(&self) -> RawFd {
            self.fd.as_raw_fd()
        }
    }

    impl IntoRawFd for CowFd {
        #[inline]
        fn into_raw_fd(self) -> RawFd {
            self.fd.into_raw_fd()
        }
    }

    impl CowFd {
        /// Closes the file descriptor.
        #[inline]
        pub async fn close(self) -> Result<()> {
            if !self.is_owned {
                return Ok(());
            }

            let fd = self.into_raw_fd();
            crate::builtins::pipe::close(fd).await
        }
    }

    impl Drop for CowFd {
        fn drop(&mut self) {
            if !self.is_owned {
                return;
            }

            cfg_select! {
                all(
                    feature = "sys",
                    not(target_os = "none"),
                    not(target_os = "unknown"),
                ) => {
                    let fd = self.as_raw_fd();
                    let _ = unsafe { ::libc::close(fd) };
                },
                feature = "runtime" => {
                    crate::runtime::spawn_local(async move {
                        // ignore errors
                        ::core::mem::drop(crate::builtins::pipe::close(fd));
                    });
                },
                _ => panic!("must call `CowFd::close`"),
            }
        }
    }
}
#[cfg(feature = "builtins-pipe")]
pub use self::owned::{CowFd, OwnedFd};
