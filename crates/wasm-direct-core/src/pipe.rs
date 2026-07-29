use core::marker::{Destruct, PhantomData};

use zerocopy::{Immutable, KnownLayout};

use crate::{fd, result::Result};

type DefaultFd = cfg_select! {
    feature = "builtins-pipe" => fd::OwnedFd,
    _ => fd::RawFd,
};

/// A typed pipe pair.
pub type TypedPipe2<T, Fd = DefaultFd> = Pipe2<TypedRx<T, Fd>, TypedTx<T, Fd>>;

/// A naive pipe pair.
#[derive(Copy, Debug, KnownLayout, Immutable)]
#[derive_const(Clone, PartialEq, Eq)]
#[repr(C)]
pub struct Pipe2<Rx, Tx> {
    pub rx: Rx,
    pub tx: Tx,
}

/// A typed pipe sender.
#[derive(Debug)]
pub struct TypedTx<T, Fd = DefaultFd> {
    fd: Fd,
    msg: PhantomData<T>,
}

impl<T, Fd> Copy for TypedTx<T, Fd> where Fd: Copy {}

const impl<T, Fd> Clone for TypedTx<T, Fd>
where
    Fd: [const] Clone,
{
    #[inline]
    fn clone(&self) -> Self {
        Self {
            fd: self.fd.clone(),
            msg: PhantomData,
        }
    }
}

const impl<T, Fd> fd::AsRawFd for TypedTx<T, Fd>
where
    Fd: [const] fd::AsRawFd,
{
    #[inline]
    fn as_raw_fd(&self) -> fd::RawFd {
        self.fd.as_raw_fd()
    }
}

const impl<T, Fd> fd::FromRawFd for TypedTx<T, Fd>
where
    Fd: [const] fd::FromRawFd + [const] Destruct,
{
    #[inline]
    unsafe fn from_raw_fd(fd: fd::RawFd) -> Result<Self> {
        Ok(Self {
            fd: unsafe { fd::FromRawFd::from_raw_fd(fd)? },
            msg: PhantomData,
        })
    }
}

const impl<T, Fd> fd::IntoRawFd for TypedTx<T, Fd>
where
    Fd: [const] fd::IntoRawFd + [const] Destruct,
{
    #[inline]
    fn into_raw_fd(self) -> fd::RawFd {
        self.fd.into_raw_fd()
    }
}

impl<T, Fd> TypedTx<T, Fd> {
    /// Creates a new [`TypedTx`] where the deconstructor of fd does not work.
    #[inline]
    pub const fn detach(&self) -> TypedTx<T, fd::RawFd>
    where
        Fd: [const] fd::AsRawFd,
    {
        TypedTx {
            fd: self.fd.as_raw_fd(),
            msg: PhantomData,
        }
    }
}

#[cfg(feature = "builtins-pipe")]
impl<T, Fd> TypedTx<T, Fd>
where
    Fd: fd::AsRawFd,
{
    /// Sends a message.
    pub async fn send(&self, data: T) -> Result<()>
    where
        T: Send + Unpin,
    {
        use crate::primitive::U64Primitive;

        // Forget the data
        let mut data = ::core::mem::ManuallyDrop::new(data);

        // Send a signal
        let src = (&raw const *data).cast::<::core::ffi::c_void>();
        let dst = self.fd.as_raw_fd();
        let count = size_of::<T>().to_u64();
        let nonblock = false;
        match unsafe {
            crate::builtins::pipe::write_raw(src, dst, count, nonblock).await
        } {
            Ok(_) => Ok(()),
            Err(error) => {
                // Drop
                unsafe { ::core::mem::ManuallyDrop::drop(&mut data) };
                Err(error)
            }
        }
    }
}

#[cfg(feature = "builtins-pipe")]
impl<T, Fd> TypedTx<T, Fd>
where
    Fd: fd::IntoRawFd,
{
    /// Closes the pipe.
    #[inline]
    pub async fn close(self) -> crate::result::Result<()>
    where
        T: Send + Unpin,
    {
        let fd = self.fd.into_raw_fd();
        crate::builtins::pipe::close(fd).await
    }
}

/// A typed pipe receiver.
#[derive(Debug)]
pub struct TypedRx<T, Fd = DefaultFd> {
    fd: Fd,
    msg: PhantomData<T>,
}

impl<T, Fd> Copy for TypedRx<T, Fd> where Fd: Copy {}

const impl<T, Fd> Clone for TypedRx<T, Fd>
where
    Fd: [const] Clone,
{
    #[inline]
    fn clone(&self) -> Self {
        Self {
            fd: self.fd.clone(),
            msg: PhantomData,
        }
    }
}

const impl<T, Fd> fd::AsRawFd for TypedRx<T, Fd>
where
    Fd: [const] fd::AsRawFd,
{
    #[inline]
    fn as_raw_fd(&self) -> fd::RawFd {
        self.fd.as_raw_fd()
    }
}

const impl<T, Fd> fd::FromRawFd for TypedRx<T, Fd>
where
    Fd: [const] fd::FromRawFd + [const] Destruct,
{
    #[inline]
    unsafe fn from_raw_fd(fd: fd::RawFd) -> Result<Self> {
        Ok(Self {
            fd: unsafe { fd::FromRawFd::from_raw_fd(fd)? },
            msg: PhantomData,
        })
    }
}

const impl<T, Fd> fd::IntoRawFd for TypedRx<T, Fd>
where
    Fd: [const] fd::IntoRawFd + [const] Destruct,
{
    #[inline]
    fn into_raw_fd(self) -> fd::RawFd {
        self.fd.into_raw_fd()
    }
}

impl<T, Fd> TypedRx<T, Fd> {
    /// Creates a new [`TypedRx`] where the deconstructor of fd does not work.
    #[inline]
    pub const fn detach(&self) -> TypedRx<T, fd::RawFd>
    where
        Fd: [const] fd::AsRawFd,
    {
        TypedRx {
            fd: self.fd.as_raw_fd(),
            msg: PhantomData,
        }
    }
}

#[cfg(feature = "builtins-pipe")]
impl<T, Fd> TypedRx<T, Fd>
where
    Fd: fd::AsRawFd,
{
    /// Receives a message.
    pub async fn next(&self) -> Result<T>
    where
        T: Send + Unpin,
    {
        use crate::primitive::U64Primitive;

        // Forget the data
        let mut data = ::core::mem::MaybeUninit::<T>::uninit();

        // Send a signal
        let src = self.fd.as_raw_fd();
        let dst = data.as_mut_ptr().cast::<::core::ffi::c_void>();
        let count = size_of::<T>().to_u64();
        let nonblock = false;
        let read = unsafe {
            crate::builtins::pipe::read_raw(src, dst, count, nonblock).await?
        };

        // Return
        if read == count {
            // SAFETY: The data was received.
            Ok(unsafe { data.assume_init() })
        } else if read == 0 {
            Err(crate::error::error!(ConnectionReset))
        } else {
            Err(crate::error::error!(BrokenPipe))
        }
    }
}

#[cfg(feature = "builtins-pipe")]
impl<T, Fd> TypedRx<T, Fd>
where
    Fd: fd::IntoRawFd,
{
    /// Closes the pipe.
    #[inline]
    pub async fn close(self) -> crate::result::Result<()>
    where
        T: Send + Unpin,
    {
        let fd = self.fd.into_raw_fd();
        crate::builtins::pipe::close(fd).await
    }
}
