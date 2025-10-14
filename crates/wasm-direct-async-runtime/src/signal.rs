use std::{
    fmt,
    io::{self, Write},
    marker::PhantomData,
    mem,
    os::fd::{AsRawFd, FromRawFd},
    ptr,
    sync::atomic,
    task::Waker,
};

use futures::{future::FusedFuture, stream::FusedStream};

use crate::{
    fd::{self, AsAnyFd},
    ops, pipe,
};

const SIGNALFD_CAPACITY: u16 = 256;

static ININED: atomic::AtomicBool = atomic::AtomicBool::new(false);

/// # Safety
///
/// When sending the [ControlSignal], the inner boxed data should not be freed.
/// After receiving the [ControlSignal], the boxed data should be consumed.
///
#[derive(Copy, Clone, Debug)]
pub enum ControlSignal {}

/// # Safety
///
/// When sending the [WorkerSignal], the inner boxed data should not be freed.
/// After receiving the [WorkerSignal], the boxed data should be consumed.
///
#[derive(Debug)]
pub enum WorkerSignal {
    Schedule(Waker),
    Terminate,
}

pub struct SignalTx<T> {
    fd: fd::RawFd,
    msg: PhantomData<T>,
}

impl<T> Copy for SignalTx<T> {}

impl<T> Clone for SignalTx<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> fmt::Debug for SignalTx<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignalTx").field("fd", &self.fd).finish()
    }
}

impl<T> fd::AsAnyFd for SignalTx<T> {
    #[inline]
    fn as_any_fd(&self) -> fd::AnyFd {
        fd::AsAnyFd::as_any_fd(&self.fd)
    }

    #[inline]
    fn is_owned(&self) -> bool {
        fd::AsAnyFd::is_owned(&self.fd)
    }
}

impl<T> fd::AsRawFd for SignalTx<T> {
    #[inline]
    fn as_raw_fd(&self) -> fd::RawFd {
        fd::AsRawFd::as_raw_fd(&self.fd)
    }
}

impl<T> SignalTx<T> {
    const fn new(fd: fd::RawFd) -> Self {
        Self {
            fd,
            msg: PhantomData,
        }
    }

    pub(crate) fn send(&self, signal: T) {
        // SAFETY: The serialized signal is consumed in the same process.
        // And the inner boxed data (e.g. Waker) is not freed.
        let ptr = (&signal as *const T).cast();
        let len = mem::size_of::<T>();
        let buf = unsafe { ::core::slice::from_raw_parts(ptr, len) };

        // Forget the data
        mem::forget(signal);

        // SAFETY: The writer should be open until the reader lives.
        let mut tx =
            unsafe { mem::ManuallyDrop::new(io::PipeWriter::from_raw_fd(self.fd.as_raw_fd())) };

        // Send a signal
        tx.write_all(buf).expect("Failed to send signal");
    }

    /// Destroy the inner [fd::RawFd].
    ///
    /// # Safety
    ///
    /// This method should only be called by below:
    /// - [crate::pool::Pool::drop] ([ControlSignal])
    ///
    pub(crate) unsafe fn destroy(&self) {
        let _ = unsafe { <fd::OwnedFd as fd::FromRawFd>::from_raw_fd(self.fd) };
    }
}

pub struct SignalRx<T> {
    fd: fd::OwnedFd,
    msg: PhantomData<T>,
}

impl<T> fmt::Debug for SignalRx<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignalTx").field("fd", &self.fd).finish()
    }
}

impl<T> SignalRx<T> {
    const fn new(fd: fd::OwnedFd) -> Self {
        Self {
            fd,
            msg: PhantomData,
        }
    }
}

impl<T> fd::AsAnyFd for SignalRx<T> {
    #[inline]
    fn as_any_fd(&self) -> fd::AnyFd {
        fd::AsAnyFd::as_any_fd(&self.fd)
    }

    #[inline]
    fn is_owned(&self) -> bool {
        fd::AsAnyFd::is_owned(&self.fd)
    }
}

impl<T> fd::AsRawFd for SignalRx<T> {
    #[inline]
    fn as_raw_fd(&self) -> fd::RawFd {
        fd::AsRawFd::as_raw_fd(&self.fd)
    }
}

pub(crate) fn pipe2<T>() -> (SignalTx<T>, SignalRx<T>) {
    let (pipe::Tx(tx), pipe::Rx(rx)) = crate::pipe::pipe2(pipe::DEFAULT_PIPE_SIZE);

    // SAFETY: The fd is newly created from above.
    let rx = SignalRx::new(unsafe { fd::FromRawFd::from_raw_fd(rx) });
    let tx = SignalTx::new(tx);

    (tx, rx)
}

#[derive(Copy, Clone)]
#[repr(transparent)]
pub struct Siginfo(::libc::signalfd_siginfo);

impl fmt::Debug for Siginfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Siginfo").finish()
    }
}

impl ::core::ops::Deref for Siginfo {
    type Target = ::libc::signalfd_siginfo;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

pub struct SignalFd {
    fd: fd::OwnedFd,
    mask: ::libc::sigset_t,
}

impl fd::AsAnyFd for SignalFd {
    #[inline]
    fn as_any_fd(&self) -> fd::AnyFd {
        fd::AsAnyFd::as_any_fd(&self.fd)
    }

    #[inline]
    fn is_owned(&self) -> bool {
        fd::AsAnyFd::is_owned(&self.fd)
    }
}

impl fd::AsRawFd for SignalFd {
    #[inline]
    fn as_raw_fd(&self) -> fd::RawFd {
        fd::AsRawFd::as_raw_fd(&self.fd)
    }
}

impl SignalFd {
    /// # Safety
    ///
    /// The signalfd should be registered only once.
    ///
    /// # Panics
    ///
    /// Panic if another [SignalFd] exists.
    ///
    pub unsafe fn new() -> Self {
        // Panic if another fd exists.
        if ININED.swap(true, atomic::Ordering::SeqCst) {
            panic!("Another signalfd exists")
        }

        // Create a new mask
        // SAFETY: Valid sigset
        let mask = unsafe {
            let mut mask = mem::MaybeUninit::zeroed();
            if ::libc::sigemptyset(mask.as_mut_ptr()) != 0 {
                let error = io::Error::last_os_error();
                panic!("{error}")
            }

            // Register signums
            let mut add_signum = |signum| {
                let ret = ::libc::sigaddset(mask.as_mut_ptr(), signum);
                if ret != 0 {
                    let error = io::Error::last_os_error();
                    panic!("{error}")
                }
            };
            add_signum(::libc::SIGINT);
            add_signum(::libc::SIGQUIT);
            add_signum(::libc::SIGTERM);
            mask.assume_init()
        };

        // Create a new signalfd
        // SAFETY: It's an unique SIGINT handler.
        let fd = unsafe {
            // Catch signals in blocking mode
            {
                let how = ::libc::SIG_BLOCK;
                let set = &mask;
                let oldset = ptr::null_mut();
                if ::libc::sigprocmask(how, set, oldset) != 0 {
                    let error = io::Error::last_os_error();
                    panic!("{error}")
                }
            }

            let fd = -1;
            let mask = &mask;
            let flags = ::libc::SFD_CLOEXEC | ::libc::SFD_NONBLOCK;
            let fd = ::libc::signalfd(fd, mask, flags);
            if fd == -1 {
                panic!("Failed to create a signalfd")
            }

            // SAFETY: The socket is open.
            fd::OwnedFd::from_raw_fd(fd)
        };

        Self { fd, mask }
    }

    /// Start catching process signals.
    ///
    #[inline]
    pub fn to_stream(&self) -> impl FusedStream<Item = io::Result<Siginfo>> + Send {
        let capacity = SIGNALFD_CAPACITY;
        let rx = self.fd.as_any_fd();
        pipe::recv_multishot(capacity, rx)
    }

    /// Catch a new process signal.
    ///
    #[inline]
    pub fn next(&self) -> impl FusedFuture<Output = io::Result<Siginfo>> + Send {
        let rx = fd::AsAnyFd::as_any_fd(self);
        ops::recv_process_signal(rx)
    }
}

impl Drop for SignalFd {
    fn drop(&mut self) {
        // Unblock
        // SAFETY: It's still an unique SIGINT handler.
        unsafe {
            let how = ::libc::SIG_UNBLOCK;
            let set = (&mut self.mask as *mut ::libc::sigset_t).cast_const();
            let oldset = ptr::null_mut();
            if ::libc::sigprocmask(how, set, oldset) != 0 {
                let error = io::Error::last_os_error();
                panic!("{error}")
            }
        }

        // Release the lock
        ININED.store(false, atomic::Ordering::SeqCst)
    }
}
