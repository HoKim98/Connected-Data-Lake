use zerocopy::{Immutable, KnownLayout};

#[cfg(feature = "sys")]
use crate::{consts, fd};

/// Whether a [`SignalFd`] is alive.
#[cfg(feature = "sys")]
static INITED: ::portable_atomic::AtomicBool =
    ::portable_atomic::AtomicBool::new(false);

/// A signal information.
#[derive(Copy, Debug, KnownLayout, Immutable)]
#[derive_const(Clone)]
#[repr(C)]
pub struct Siginfo {}

#[cfg(feature = "sys")]
const impl From<&::libc::signalfd_siginfo> for Siginfo {
    #[inline]
    fn from(_info: &::libc::signalfd_siginfo) -> Self {
        Self {}
    }
}

/// A signal file descriptor.
#[cfg(feature = "sys")]
#[derive(Debug)]
pub struct SignalFd<Fd = fd::RawFd> {
    fd: Fd,
    mask: ::libc::sigset_t,
}

#[cfg(feature = "sys")]
const impl<Fd> Clone for SignalFd<Fd>
where
    Fd: [const] Clone,
{
    #[inline]
    fn clone(&self) -> Self {
        Self {
            fd: self.fd.clone(),
            mask: self.mask,
        }
    }
}

#[cfg(feature = "sys")]
const impl<Fd> fd::AsRawFd for SignalFd<Fd>
where
    Fd: [const] fd::AsRawFd,
{
    #[inline]
    fn as_raw_fd(&self) -> fd::RawFd {
        self.fd.as_raw_fd()
    }
}

#[cfg(feature = "std")]
impl SignalFd {
    /// Creates a new [`SignalFd`].
    ///
    /// The signalfd should be registered only once.
    pub fn new() -> crate::result::Result<Self> {
        use core::{mem, ptr, sync::atomic::Ordering};

        use crate::error::{Error, bail};

        // Panic if another fd exists.
        if INITED.swap(true, Ordering::SeqCst) {
            bail!(AlreadyExists, "Another signalfd exists")
        }

        // Create a new mask
        // SAFETY: Valid sigset
        let mask = unsafe {
            let mut mask = mem::MaybeUninit::zeroed();
            if ::libc::sigemptyset(mask.as_mut_ptr()) != 0 {
                let error = Error::last_os_error();
                return Err(error);
            }

            // Register signums
            let mut add_signum = |signum| {
                let ret = ::libc::sigaddset(mask.as_mut_ptr(), signum);
                if ret != 0 {
                    let error = Error::last_os_error();
                    Err(error)
                } else {
                    Ok(())
                }
            };
            add_signum(consts::SIGINT)?;
            add_signum(consts::SIGQUIT)?;
            add_signum(consts::SIGTERM)?;
            mask.assume_init()
        };

        // Create a new signalfd
        // SAFETY: It's a unique SIGINT handler.
        let fd = unsafe {
            // Catch signals in blocking mode
            {
                let how = consts::SIG_BLOCK;
                let set = &mask;
                let oldset = ptr::null_mut();
                if ::libc::sigprocmask(how, set, oldset) != 0 {
                    let error = Error::last_os_error();
                    return Err(error);
                }
            }

            let fd = -1;
            let mask = &mask;
            let flags = consts::SFD_CLOEXEC | consts::SFD_NONBLOCK;
            let fd = ::libc::signalfd(fd, mask, flags);
            if fd == -1 {
                bail!(InvalidData, "Failed to create a signalfd")
            }
            fd
        };

        Ok(Self { fd, mask })
    }
}

#[cfg(all(feature = "builtins-pipe", feature = "sys"))]
impl<Fd> SignalFd<Fd>
where
    Fd: fd::AsRawFd,
{
    /// Closes the signal file descriptor.
    #[inline]
    pub async fn close(self) -> crate::result::Result<()> {
        // Release
        let mut this = ::core::mem::ManuallyDrop::new(self);
        release(&mut this.mask);

        // Close
        let fd = this.fd.as_raw_fd();
        crate::builtins::pipe::close(fd).await
    }

    /// Catch a new process signal.
    #[inline]
    pub async fn next(&self) -> crate::result::Result<Siginfo> {
        use crate::primitive::U64Primitive;

        // Forget the data
        let mut data =
            ::core::mem::MaybeUninit::<::libc::signalfd_siginfo>::uninit();

        // Send a signal
        let src = self.fd.as_raw_fd();
        let dst = data.as_mut_ptr().cast::<::core::ffi::c_void>();
        let count = size_of::<::libc::signalfd_siginfo>().to_u64();
        let nonblock = false;
        unsafe {
            crate::builtins::pipe::read_raw(src, dst, count, nonblock).await?
        };

        // Return
        // SAFETY: The data is received.
        Ok(unsafe { data.assume_init_ref().into() })
    }
}

#[cfg(feature = "sys")]
impl<Fd> Drop for SignalFd<Fd> {
    #[inline]
    fn drop(&mut self) {
        release(&mut self.mask)
    }
}

#[cfg(feature = "sys")]
fn release(mask: &mut ::libc::sigset_t) {
    use core::{ptr, sync::atomic::Ordering};

    // Unblock
    // SAFETY: It's still a unique SIGINT handler.
    unsafe {
        let how = consts::SIG_UNBLOCK;
        let set = (&raw mut *mask).cast_const();
        let oldset = ptr::null_mut();
        ::libc::sigprocmask(how, set, oldset); // ignore errors
    }

    // Release the lock
    INITED.store(false, Ordering::SeqCst)
}
