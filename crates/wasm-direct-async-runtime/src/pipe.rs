use std::{
    fs,
    io::{self, Write},
    marker::PhantomData,
    mem,
    os::fd::{AsRawFd, FromRawFd},
};

use futures::{TryFutureExt, TryStreamExt, future::FusedFuture, stream::FusedStream};

use crate::{
    boxed::DynBox,
    fd::{self, AsAnyFd},
    ops,
};

/// The linux's default pipe size.
///
#[cfg(target_os = "linux")]
pub(crate) const DEFAULT_PIPE_SIZE: u32 = 1 << 16;

/// Return the system's max pipe size.
///
/// This function **does not** cache the output.
/// You may store the value to reuse it.
///
#[cfg(unix)]
pub(crate) fn get_max_pipe_size() -> u32 {
    let path = "/proc/sys/fs/pipe-max-size";
    let size = fs::read_to_string(path).expect("Failed to get max pipe size");
    size.trim().parse().expect("Failed to parse max pipe size")
}

/// A sender fd.
///
/// It **does not** drop the value.
/// You should call `close` to drop the fd.
///
pub struct Tx(pub(crate) fd::RawFd);

impl fd::AsAnyFd for Tx {
    #[inline]
    fn as_any_fd(&self) -> fd::AnyFd {
        fd::AnyFd::Raw(self.0)
    }

    #[inline]
    fn is_owned(&self) -> bool {
        false
    }
}

impl fd::AsRawFd for Tx {
    #[inline]
    fn as_raw_fd(&self) -> fd::RawFd {
        self.0
    }
}

impl fd::IntoAnyFd for Tx {
    #[inline]
    fn into_any_fd(self) -> fd::AnyFd {
        fd::AnyFd::Raw(self.0)
    }
}

impl Tx {
    #[inline]
    pub const fn capacity(&self) -> u32 {
        DEFAULT_PIPE_SIZE
    }

    #[inline]
    pub fn send(&self, data: &[u8]) -> impl FusedFuture<Output = io::Result<u64>> + Send {
        let src = data;
        let dst = self.as_any_fd();
        let dst_offset = -1;
        #[cfg(target_pointer_width = "64")]
        let len = data.len() as _;
        ops::write(src, dst, dst_offset, len)
    }
}

/// A receiver fd.
///
/// It **does not** drop the value.
/// You should call `close` to drop the fd.
///
pub struct Rx(pub(crate) fd::RawFd);

impl fd::AsAnyFd for Rx {
    #[inline]
    fn as_any_fd(&self) -> fd::AnyFd {
        fd::AnyFd::Raw(self.0)
    }

    #[inline]
    fn is_owned(&self) -> bool {
        false
    }
}

impl fd::AsRawFd for Rx {
    #[inline]
    fn as_raw_fd(&self) -> fd::RawFd {
        self.0
    }
}

impl fd::IntoAnyFd for Rx {
    #[inline]
    fn into_any_fd(self) -> fd::AnyFd {
        fd::AnyFd::Raw(self.0)
    }
}

impl Rx {
    #[inline]
    pub const fn capacity(&self) -> u32 {
        DEFAULT_PIPE_SIZE
    }

    #[inline]
    pub fn next(&self, buf: &mut Vec<u8>) -> impl FusedFuture<Output = io::Result<u64>> + Send {
        let src = self.as_any_fd();
        let src_offset = -1;
        let dst = buf;
        let len = self.capacity() as _;
        ops::read(src, src_offset, dst, len)
    }
}

/// Create a new unix pipe pair with given pipe size and flags.
///
/// The output pipe pair **does not** drop the value.
/// You should call `close` to drop the fds.
///
pub(crate) fn pipe2_with_flags(size: u32, flags: i32) -> (Tx, Rx) {
    let mut fds = [-1; 2]; // [rx, tx]
    let flags = flags | ::libc::O_CLOEXEC;

    let ret = unsafe { ::libc::pipe2(fds.as_mut_ptr(), flags) };
    if ret != 0 {
        let error = io::Error::last_os_error();
        panic!("Failed to create a pipe: {error}");
    }

    let size = size.next_power_of_two();
    if size != DEFAULT_PIPE_SIZE {
        let ret = unsafe { ::libc::fcntl(fds[0], ::libc::F_SETPIPE_SZ, size) };
        if ret < 0 {
            let error = io::Error::last_os_error();
            if !matches!(error.kind(), io::ErrorKind::PermissionDenied) {
                panic!("Failed to resize a pipe: {error}")
            }
        }
    }

    let [rx, tx] = fds;
    let tx = unsafe { Tx(FromRawFd::from_raw_fd(tx)) };
    let rx = unsafe { Rx(FromRawFd::from_raw_fd(rx)) };
    (tx, rx)
}

/// Create a new unix pipe pair with given pipe size and `nonblock` flag.
///
#[inline]
pub(crate) fn pipe2_with_nonblock(size: u32, nonblock: bool) -> (Tx, Rx) {
    let flags = if nonblock { ::libc::O_NONBLOCK } else { 0 };
    pipe2_with_flags(size, flags)
}

/// Create a new unix pipe pair with given pipe size.
///
#[inline]
pub fn pipe2(size: Option<u32>) -> (Tx, Rx) {
    let size = size.unwrap_or(DEFAULT_PIPE_SIZE);
    let flags = ::libc::O_NONBLOCK;
    pipe2_with_flags(size, flags)
}

#[derive(Debug)]
pub struct TypedTx<T, Fd = fd::OwnedFd> {
    fd: Fd,
    msg: PhantomData<T>,
}

impl<T, Fd> Copy for TypedTx<T, Fd> where Fd: Copy {}

impl<T, Fd> Clone for TypedTx<T, Fd>
where
    Fd: Clone,
{
    #[inline]
    fn clone(&self) -> Self {
        Self {
            fd: self.fd.clone(),
            msg: PhantomData,
        }
    }
}

impl<T, Fd> const fd::AsAnyFd for TypedTx<T, Fd>
where
    Fd: [const] fd::AsAnyFd,
{
    #[inline]
    fn as_any_fd(&self) -> fd::AnyFd {
        self.fd.as_any_fd()
    }

    #[inline]
    fn is_owned(&self) -> bool {
        self.fd.is_owned()
    }
}

impl<T, Fd> fd::IntoAnyFd for TypedTx<T, Fd>
where
    Fd: fd::IntoAnyFd,
{
    #[inline]
    fn into_any_fd(self) -> fd::AnyFd {
        self.fd.into_any_fd()
    }
}

impl<T> TypedTx<T> {
    /// # Safety
    ///
    /// This method should be called in the [typed_pipe2].
    ///
    fn new(fd: Tx) -> Self {
        Self {
            // SAFETY: The constructor should be `typed_pipe2`.
            fd: unsafe { <fd::OwnedFd as fd::FromRawFd>::from_raw_fd(fd.0) },
            msg: PhantomData,
        }
    }
}

impl<T, Fd> TypedTx<T, Fd>
where
    Fd: fd::AsAnyFd,
{
    #[inline]
    pub fn detach(&self) -> TypedTx<T, fd::AnyFd> {
        TypedTx {
            fd: self.fd.as_any_fd(),
            msg: PhantomData,
        }
    }

    pub fn send(&self, data: T) -> impl FusedFuture<Output = io::Result<()>> + Send
    where
        T: Send + Unpin,
    {
        // SAFETY: The serialized signal is consumed in the same process.
        // And the inner boxed data is not freed.
        let data = unsafe { DynBox::new(data) };

        // Send a signal
        let tx = self.fd.as_any_fd();
        ops::send_user_signal(tx, data)
    }
}

impl<T, Fd> TypedTx<T, Fd>
where
    Fd: AsRawFd,
{
    pub fn send_blocking(&self, data: T) -> io::Result<()>
    where
        T: Send + Unpin,
    {
        // SAFETY: The serialized signal is consumed in the same process.
        // And the inner boxed data is not freed.
        let data = unsafe { DynBox::new(data) };

        let ptr = (&data as *const DynBox) as *const u8;
        let len = mem::size_of::<DynBox>();
        let buf = unsafe { ::core::slice::from_raw_parts(ptr, len) };

        // SAFETY: The writer should be open until the reader lives.
        let mut tx =
            unsafe { mem::ManuallyDrop::new(io::PipeWriter::from_raw_fd(self.fd.as_raw_fd())) };

        // Send a signal
        tx.write_all(buf)
    }
}

#[derive(Debug)]
pub struct TypedRx<T, Fd = fd::OwnedFd> {
    fd: Fd,
    msg: PhantomData<T>,
}

impl<T, Fd> Copy for TypedRx<T, Fd> where Fd: Copy {}

impl<T, Fd> Clone for TypedRx<T, Fd>
where
    Fd: Clone,
{
    #[inline]
    fn clone(&self) -> Self {
        Self {
            fd: self.fd.clone(),
            msg: PhantomData,
        }
    }
}

impl<T, Fd> const fd::AsAnyFd for TypedRx<T, Fd>
where
    Fd: [const] fd::AsAnyFd,
{
    #[inline]
    fn as_any_fd(&self) -> fd::AnyFd {
        self.fd.as_any_fd()
    }

    #[inline]
    fn is_owned(&self) -> bool {
        self.fd.is_owned()
    }
}

impl<T, Fd> fd::IntoAnyFd for TypedRx<T, Fd>
where
    Fd: fd::IntoAnyFd,
{
    #[inline]
    fn into_any_fd(self) -> fd::AnyFd {
        self.fd.into_any_fd()
    }
}

impl<T> TypedRx<T> {
    /// # Safety
    ///
    /// This method should be called in the [typed_pipe2].
    ///
    fn new(fd: Rx) -> Self {
        Self {
            // SAFETY: The constructor should be `typed_pipe2`.
            fd: unsafe { fd::FromRawFd::from_raw_fd(fd.0) },
            msg: PhantomData,
        }
    }
}

impl<T, Fd> TypedRx<T, Fd>
where
    Fd: fd::AsAnyFd,
{
    #[inline]
    pub fn detach(&self) -> TypedRx<T, fd::AnyFd> {
        TypedRx {
            fd: self.fd.as_any_fd(),
            msg: PhantomData,
        }
    }

    #[inline]
    pub fn to_stream(&self, capacity: u16) -> impl FusedStream<Item = io::Result<T>> + Send
    where
        T: Send + Unpin + 'static,
    {
        // Validate the capacity
        debug_assert!(capacity > 1, "The buffer capacity should be greater than 1");

        let rx = self.fd.as_any_fd();
        recv_multishot(capacity, rx)
    }

    pub fn next(&self) -> impl FusedFuture<Output = io::Result<T>> + Send
    where
        T: Send + Unpin,
    {
        let rx = self.fd.as_any_fd();
        let future = ops::recv_user_signal(rx);
        future.map_ok(|data| {
            // SAFETY: The output type is checked at the compile time.
            unsafe { data.into_inner() }
        })
    }
}

pub(crate) fn recv_multishot<T>(
    capacity: u16,
    rx: fd::AnyFd,
) -> impl FusedStream<Item = io::Result<T>> + Send
where
    T: Send + 'static,
{
    let stream = ops::recv_user_signal_multishot(capacity, rx);
    stream.map_ok(|data| {
        // SAFETY: The output type is checked at the compile time.
        unsafe { data.into_inner() }
    })
}

pub fn typed_pipe2<T>(size: Option<u32>) -> (TypedTx<T>, TypedRx<T>) {
    let size = size.map(|size| {
        // Validate the unit data size
        let unit_size = size_of::<T>();
        debug_assert_ne!(unit_size, 0, "Cannot send zero-sized data");

        size.saturating_mul(unit_size as _)
    });
    let (tx, rx) = pipe2(size);
    (TypedTx::new(tx), TypedRx::new(rx))
}
