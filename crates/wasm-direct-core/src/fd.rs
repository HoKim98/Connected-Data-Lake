use core::fmt;

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

use crate::{
    error::error,
    primitive::{SignedPrimitive, UnsignedPrimitive},
    result::Result,
};

/// Validates the given [`RawFd`].
#[cfg_attr(
    not(all(
        any(
            all(feature = "edma-blocking", unix),
            all(feature = "edma-windows", windows),
        ),
        any(
            feature = "builtins-fs",
            feature = "builtins-pipe",
            feature = "builtins-socket",
        ),
    )),
    expect(
        dead_code,
        reason = "every call site sits in the host eDMA rings for \
files, pipes and sockets, so a build that leaves out `edma-blocking` and `edma-windows`, or \
leaves out all three of those builtins, compiles this guard for the \
descriptor types alone"
    )
)]
#[inline]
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

    /// Returns `true` if the [`RawFd`] is broken.
    #[inline]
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

/// One open file descriptor.
///
/// `#[repr(transparent)]` because callers reinterpret a `Return<OwnedFd>` as a
/// `Return<RawFd>`, and `OwnedFd` is transparent over this. Without it here
/// the chain has a link the type says nothing about, and the reinterpretation
/// rests on a layout that happens to match rather than one that is promised.
#[derive(Copy, Debug, KnownLayout, Immutable, FromBytes, IntoBytes)]
#[derive_const(Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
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
                        if let Err(error) =
                            crate::edma::blocking::pipe::close(fd).await
                        {
                            crate::tracing::warn!(
                                "failed to close a descriptor: {error}"
                            );
                        }
                    });
                }
                feature = "runtime" => {
                    let fd = self.as_raw_fd();
                    crate::runtime::spawn_local(async move {
                        if let Err(error) =
                            crate::builtins::pipe::close(fd).await
                        {
                            crate::tracing::warn!(
                                "failed to close a descriptor: {error}"
                            );
                        }
                    });
                }
                _ => {
                    let fd = self.as_raw_fd();
                    crate::future::block_on(async move {
                        if let Err(error) =
                            crate::builtins::pipe::close(fd).await
                        {
                            crate::tracing::warn!(
                                "failed to close a descriptor: {error}"
                            );
                        }
                    });
                } // _ => panic!("must call `OwnedFd::close`"),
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
            mem::ManuallyDrop::new(self).fd.into_raw_fd()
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
                all(feature = "sys", unix) => {
                    let fd = self.as_raw_fd();
                    if unsafe { ::libc::close(fd) } != 0 {
                        crate::tracing::warn!(
                            "failed to close the descriptor {fd}"
                        );
                    }
                }
                feature = "runtime" => {
                    let fd = self.as_raw_fd();
                    crate::runtime::spawn_local(async move {
                        if let Err(error) =
                            crate::builtins::pipe::close(fd).await
                        {
                            crate::tracing::warn!(
                                "failed to close a descriptor: {error}"
                            );
                        }
                    });
                }
                _ => panic!("must call `CowFd::close`"),
            }
        }
    }
}
#[cfg(feature = "builtins-pipe")]
pub use self::owned::{CowFd, OwnedFd};

#[cfg(all(
    feature = "builtins-pipe",
    feature = "runtime",
    not(feature = "sys"),
    test
))]
mod tests {
    use core::{
        ffi::c_void,
        future::Future,
        pin::Pin,
        sync::atomic::{AtomicI32, AtomicUsize, Ordering},
        task::{Context, Poll},
    };

    use crate::{
        builtins::pipe::{self, Pipe, PipeModule},
        default::TryDefault,
        edma::link::LinkGuard,
        error::error,
        pipe::Pipe2,
        result::Result,
        runtime::{LocalRuntime, WorkHandle, WorkId, WorkModule},
    };

    use super::{CowFd, Fd, FromRawFd, IntoRawFd, OwnedFd, RawFd};

    static CLOSE_COUNT: AtomicUsize = AtomicUsize::new(0);
    static LAST_CLOSED: AtomicI32 = AtomicI32::new(-1);

    #[derive(Default)]
    struct CloseOnlyPipe {
        guard: Option<LinkGuard<dyn PipeModule>>,
    }

    impl Future for CloseOnlyPipe {
        type Output = ();

        #[inline]
        fn poll(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Self::Output> {
            Poll::Pending
        }
    }

    impl WorkHandle for CloseOnlyPipe {}

    impl WorkModule for CloseOnlyPipe {
        #[inline]
        fn start(&mut self, id: WorkId) -> Result<()> {
            let guard = unsafe { pipe::__link_runtime(id, self)? };
            self.guard = Some(guard);
            Ok(())
        }
    }

    impl Pipe for CloseOnlyPipe {
        #[inline]
        async fn close(&self, fd: RawFd) -> Result<()> {
            LAST_CLOSED.store(fd, Ordering::SeqCst);
            CLOSE_COUNT.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        #[inline]
        async fn copy_piped(
            &self,
            _src: RawFd,
            _src_offset: i64,
            _dst: RawFd,
            _dst_offset: i64,
            _count: u64,
        ) -> Result<u64> {
            unsupported()
        }

        #[inline]
        async fn get_max_pipe_size(&self) -> Result<i32> {
            unsupported()
        }

        #[inline]
        async fn get_pipe_size(&self, _fd: RawFd) -> Result<i32> {
            unsupported()
        }

        #[inline]
        async fn pipe2_raw(&self, _size: i32) -> Result<Pipe2<RawFd, RawFd>> {
            unsupported()
        }

        #[inline]
        async unsafe fn pread_raw(
            &self,
            _src: RawFd,
            _src_offset: i64,
            _dst: *mut c_void,
            _count: u64,
            _nonblock: bool,
        ) -> Result<u64> {
            unsupported()
        }

        #[inline]
        async unsafe fn pwrite_raw(
            &self,
            _src: *const c_void,
            _dst: RawFd,
            _dst_offset: i64,
            _count: u64,
            _nonblock: bool,
        ) -> Result<u64> {
            unsupported()
        }

        #[inline]
        async unsafe fn read_raw(
            &self,
            _src: RawFd,
            _dst: *mut c_void,
            _count: u64,
            _nonblock: bool,
        ) -> Result<u64> {
            unsupported()
        }

        #[inline]
        async fn splice(
            &self,
            _src: RawFd,
            _src_offset: i64,
            _dst: RawFd,
            _dst_offset: i64,
            _count: u64,
            _nonblock: bool,
        ) -> Result<u64> {
            unsupported()
        }

        #[inline]
        async unsafe fn write_raw(
            &self,
            _src: *const c_void,
            _dst: RawFd,
            _count: u64,
            _nonblock: bool,
        ) -> Result<u64> {
            unsupported()
        }
    }

    fn unsupported<T>() -> Result<T> {
        Err(error!(Unsupported, "close-only test pipe"))
    }

    #[test]
    fn runtime_fd_ownership_closes_exactly_once() {
        CLOSE_COUNT.store(0, Ordering::SeqCst);
        LAST_CLOSED.store(-1, Ordering::SeqCst);

        let mut runtime = LocalRuntime::try_default().unwrap();
        runtime
            .spawn_local_module(CloseOnlyPipe::default())
            .unwrap();
        runtime.block_on(async {
            let owned = unsafe { OwnedFd::from_raw_fd(41).unwrap() };
            drop(CowFd::from(owned));
            crate::future::yield_now().await;
            crate::future::yield_now().await;
        });
        assert_eq!(CLOSE_COUNT.load(Ordering::SeqCst), 1);
        assert_eq!(LAST_CLOSED.load(Ordering::SeqCst), 41);

        runtime.block_on(async {
            let borrowed = unsafe { Fd::from_raw_fd(43).unwrap() };
            drop(CowFd::from(borrowed));
            crate::future::yield_now().await;
            crate::future::yield_now().await;
        });
        assert_eq!(CLOSE_COUNT.load(Ordering::SeqCst), 1);
        assert_eq!(LAST_CLOSED.load(Ordering::SeqCst), 41);

        runtime.block_on(async {
            let owned = unsafe { OwnedFd::from_raw_fd(47).unwrap() };
            CowFd::from(owned).close().await.unwrap();
            crate::future::yield_now().await;
            crate::future::yield_now().await;
        });
        assert_eq!(CLOSE_COUNT.load(Ordering::SeqCst), 2);
        assert_eq!(LAST_CLOSED.load(Ordering::SeqCst), 47);

        let transferred = runtime.block_on(async {
            let owned = unsafe { OwnedFd::from_raw_fd(53).unwrap() };
            let transferred = CowFd::from(owned).into_raw_fd();
            crate::future::yield_now().await;
            crate::future::yield_now().await;
            transferred
        });
        assert_eq!(transferred, 53);
        assert_eq!(CLOSE_COUNT.load(Ordering::SeqCst), 2);
        assert_eq!(LAST_CLOSED.load(Ordering::SeqCst), 47);
    }
}
