use core::{
    ffi::{c_char, c_void},
    mem, ptr,
};

use crate::{
    buf,
    error::bail,
    fd, net,
    path::Path,
    primitive::{Primitive, U64Primitive},
    result::Result,
};

#[::wasm_direct_bindgen::attribute_interface_internal]
pub trait Socket {
    #[inline]
    async fn accept(&self, fd: fd::RawFd) -> Result<fd::OwnedFd> {
        // Call
        let fd = self.accept_raw(fd).await?;

        // SAFETY: The fd is open.
        unsafe { fd::FromRawFd::from_raw_fd(fd) }
    }

    async fn accept_raw(&self, fd: fd::RawFd) -> Result<fd::RawFd>;

    #[inline]
    async fn bind_tcp(
        &self,
        addr: ::core::net::SocketAddr,
    ) -> Result<fd::OwnedFd> {
        // Call
        let addr = crate::net::SocketAddr::from(addr).into();
        let fd = self.bind_tcp_raw(addr).await?;

        // SAFETY: The fd is open.
        unsafe { fd::FromRawFd::from_raw_fd(fd) }
    }

    async fn bind_tcp_raw(&self, addr: net::RawSocketAddr)
    -> Result<fd::RawFd>;

    #[inline]
    async fn bind_udp(
        &self,
        addr: ::core::net::SocketAddr,
    ) -> Result<fd::OwnedFd> {
        // Call
        let addr = crate::net::SocketAddr::from(addr).into();
        let fd = self.bind_udp_raw(addr).await?;

        // SAFETY: The fd is open.
        unsafe { fd::FromRawFd::from_raw_fd(fd) }
    }

    async fn bind_udp_raw(&self, addr: net::RawSocketAddr)
    -> Result<fd::RawFd>;

    #[inline]
    async fn bind_unix(&self, path: &Path) -> Result<fd::OwnedFd> {
        // CString
        let path_ptr = path.as_ptr();
        let path_len = path.len_with_nul().to_u64();

        // Call
        let fd = unsafe { self.bind_unix_raw(path_ptr, path_len).await? };

        // SAFETY: The fd is open.
        unsafe { fd::FromRawFd::from_raw_fd(fd) }
    }

    /// # Safety
    ///
    /// The pointer's position, alignment, and size must be valid. Otherwise, it
    /// will be trapped in an isolated environment. In a non-isolated
    /// environment, unexpected behavior will occur.
    async unsafe fn bind_unix_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
    ) -> Result<fd::RawFd>;

    #[inline]
    async fn connect_tcp(
        &self,
        addr: ::core::net::SocketAddr,
    ) -> Result<fd::OwnedFd> {
        // Call
        let addr = crate::net::SocketAddr::from(addr).into();
        let fd = self.connect_tcp_raw(addr).await?;

        // SAFETY: The fd is open.
        unsafe { fd::FromRawFd::from_raw_fd(fd) }
    }

    async fn connect_tcp_raw(
        &self,
        addr: net::RawSocketAddr,
    ) -> Result<fd::RawFd>;

    #[inline]
    async fn connect_udp(
        &self,
        addr: ::core::net::SocketAddr,
    ) -> Result<fd::OwnedFd> {
        // Call
        let addr = crate::net::SocketAddr::from(addr).into();
        let fd = self.connect_udp_raw(addr).await?;

        // SAFETY: The fd is open.
        unsafe { fd::FromRawFd::from_raw_fd(fd) }
    }

    async fn connect_udp_raw(
        &self,
        addr: net::RawSocketAddr,
    ) -> Result<fd::RawFd>;

    #[inline]
    async fn connect_unix(&self, path: &Path) -> Result<fd::OwnedFd> {
        // CString
        let path_ptr = path.as_ptr();
        let path_len = path.len_with_nul().to_u64();

        // Call
        let fd = unsafe { self.connect_unix_raw(path_ptr, path_len).await? };

        // SAFETY: The fd is open.
        unsafe { fd::FromRawFd::from_raw_fd(fd) }
    }

    /// # Safety
    ///
    /// The pointer's position, alignment, and size must be valid. Otherwise, it
    /// will be trapped in an isolated environment. In a non-isolated
    /// environment, unexpected behavior will occur.
    async unsafe fn connect_unix_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
    ) -> Result<fd::RawFd>;

    async fn listen(&self, fd: fd::RawFd, backlog: i32) -> Result<()>;

    #[cfg(feature = "alloc")]
    async fn recv<T: buf::BufDyn>(
        &self,
        src: fd::RawFd,
        dst: &mut T,
        count: u64,
        nonblock: bool,
    ) -> Result<u64> {
        // Reserve
        dst.try_reserve(count.to_usize_or_max())?;

        // Call
        let len = dst.len().to_u64();
        let dst_ptr = unsafe {
            let base = dst.as_mut_ptr();
            base.byte_add(len.to_usize_or_max()).cast::<c_void>()
        };
        let read =
            unsafe { self.recv_raw(src, dst_ptr, count, nonblock).await? };

        // Truncate
        // SAFETY: The data is filled.
        unsafe {
            let new_len = len.saturating_add(read);
            dst.set_len(new_len.to_usize_or_max())
        }

        // Complete
        Ok(read)
    }

    async fn recv_buf_exact(
        &self,
        src: fd::RawFd,
        dst: &mut [u8],
    ) -> Result<()> {
        // Call
        let dst_ptr = dst.as_mut_ptr().cast::<c_void>();
        let count = dst.len().to_u64();
        let nonblock = false;
        let read =
            unsafe { self.recv_raw(src, dst_ptr, count, nonblock).await? };

        // Truncate
        if read != count {
            bail!(
                UnexpectedEof,
                "recv mismatch: expected {count} bytes, but received {read} bytes"
            )
        }

        // Complete
        Ok(())
    }

    #[cfg(feature = "alloc")]
    async fn recv_exact<T: buf::BufDyn>(
        &self,
        src: fd::RawFd,
        dst: &mut T,
    ) -> Result<()> {
        // Reserve
        dst.clear();

        // Call
        let dst_ptr = dst.as_mut_ptr().cast::<c_void>();
        let count = dst.capacity().to_u64();
        let nonblock = false;
        let read =
            unsafe { self.recv_raw(src, dst_ptr, count, nonblock).await? };

        // Truncate
        if read != count {
            bail!(
                UnexpectedEof,
                "recv mismatch: expected {count} bytes, but received {read} bytes"
            )
        }
        // SAFETY: The data is filled.
        unsafe {
            let new_len = read;
            dst.set_len(new_len.to_usize_or_max())
        }

        // Complete
        Ok(())
    }

    async fn recv_typed<T: Copy>(&self, src: fd::RawFd) -> Result<T> {
        // Reserve
        let mut dst = mem::MaybeUninit::<T>::uninit();

        // Call
        let dst_ptr = dst.as_mut_ptr().cast::<c_void>();
        let count = size_of::<T>().to_u64();
        let nonblock = false;
        let read =
            unsafe { self.recv_raw(src, dst_ptr, count, nonblock).await? };

        // Truncate
        if read != count {
            bail!(
                UnexpectedEof,
                "recv mismatch: expected {count} bytes, but received {read} bytes"
            )
        }

        // Complete
        // SAFETY: The data is filled.
        Ok(unsafe { dst.assume_init() })
    }

    /// # Safety
    ///
    /// The pointer's position, alignment, and size must be valid. Otherwise, it
    /// will be trapped in an isolated environment. In a non-isolated
    /// environment, unexpected behavior will occur.
    async unsafe fn recv_raw(
        &self,
        src: fd::RawFd,
        dst: *mut c_void,
        count: u64,
        nonblock: bool,
    ) -> Result<u64>;

    #[cfg(feature = "alloc")]
    async fn recv_from<T: buf::BufDyn>(
        &self,
        src: fd::RawFd,
        dst: &mut T,
        count: u64,
    ) -> Result<(u64, ::core::net::SocketAddr)> {
        // Reserve
        dst.try_reserve(count.to_usize_or_max())?;

        // Call
        let len = dst.len().to_u64();
        let dst_ptr = unsafe {
            let base = dst.as_mut_ptr();
            base.byte_add(len.to_usize_or_max()).cast::<c_void>()
        };
        let mut addr = mem::MaybeUninit::<net::RawSocketAddr>::uninit();
        let addr_ptr = addr.as_mut_ptr().cast::<c_void>();
        let read =
            unsafe { self.recv_from_raw(src, dst_ptr, count, addr_ptr).await? };

        // Truncate
        // SAFETY: The data is filled.
        unsafe {
            let new_len = len.saturating_add(read);
            dst.set_len(new_len.to_usize_or_max())
        }

        // Complete
        // SAFETY: The sender is filled.
        let addr = net::SocketAddr::from(unsafe { addr.assume_init() });
        Ok((read, addr.into()))
    }

    /// # Safety
    ///
    /// The pointer's position, alignment, and size must be valid. Otherwise, it
    /// will be trapped in an isolated environment. In a non-isolated
    /// environment, unexpected behavior will occur.
    async unsafe fn recv_from_raw(
        &self,
        src: fd::RawFd,
        dst: *mut c_void,
        count: u64,
        addr: *mut c_void,
    ) -> Result<u64>;

    async fn send<T: buf::Buf>(
        &self,
        src: T,
        dst: fd::RawFd,
        count: u64,
        nonblock: bool,
    ) -> Result<u64> {
        // Truncate
        let len = src.len().to_u64();
        let count = count.min(len);

        // Call
        let src_ptr = {
            let base = src.as_ptr();
            base.cast::<c_void>()
        };
        let write =
            unsafe { self.send_raw(src_ptr, dst, count, nonblock).await? };

        // Complete
        Ok(write)
    }

    async fn send_exact<T: buf::Buf>(
        &self,
        src: T,
        dst: fd::RawFd,
    ) -> Result<()> {
        // Call
        let count = src.len().to_u64();
        let nonblock = false;
        let write = self.send(src, dst, count, nonblock).await?;

        // Truncate
        if write != count {
            bail!(
                UnexpectedEof,
                "send mismatch: expected {count} bytes, but sent {write} bytes"
            )
        }

        // Complete
        Ok(())
    }

    async fn send_typed<T: Copy + Sized>(
        &self,
        src: &T,
        dst: fd::RawFd,
    ) -> Result<()> {
        // Call
        let src_ptr = ptr::from_ref(src).cast::<c_void>();
        let count = size_of::<T>().to_u64();
        let nonblock = false;
        let write =
            unsafe { self.send_raw(src_ptr, dst, count, nonblock).await? };

        // Truncate
        if write != count {
            bail!(
                UnexpectedEof,
                "send mismatch: expected {count} bytes, but sent {write} bytes"
            )
        }

        // Complete
        Ok(())
    }

    /// # Safety
    ///
    /// The pointer's position, alignment, and size must be valid. Otherwise, it
    /// will be trapped in an isolated environment. In a non-isolated
    /// environment, unexpected behavior will occur.
    async unsafe fn send_raw(
        &self,
        src: *const c_void,
        dst: fd::RawFd,
        count: u64,
        nonblock: bool,
    ) -> Result<u64>;

    async fn shutdown(&self, fd: fd::RawFd) -> Result<()>;
}
