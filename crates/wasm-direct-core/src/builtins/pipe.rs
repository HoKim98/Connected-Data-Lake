use core::ffi::c_void;

use crate::{
    buf,
    error::bail,
    fd::{FromRawFd, RawFd},
    pipe::{Pipe2, TypedPipe2},
    primitive::{ShortPrimitive, U64Primitive},
    result::Result,
};

#[::wasm_direct_bindgen::attribute_interface_internal]
pub trait Pipe {
    async fn close(&self, fd: RawFd) -> Result<()>;

    async fn copy_piped(
        &self,
        src: RawFd,
        src_offset: i64,
        dst: RawFd,
        dst_offset: i64,
        count: u64,
    ) -> Result<u64>;

    async fn get_max_pipe_size(&self) -> Result<i32>;

    async fn get_pipe_size(&self, fd: RawFd) -> Result<i32>;

    #[inline]
    async fn pipe2<T>(&self, size: i32) -> Result<TypedPipe2<T>> {
        // Validate the size
        let size = if let Some(size) =
            size_of::<T>().checked_mul(size.to_usize())
            && let Some(size) = size.checked_next_power_of_two()
            && let Ok(size) = size.try_into()
        {
            size
        } else {
            bail!(InvalidInput, "size too large")
        };

        let Pipe2 { rx, tx } = self.pipe2_raw(size).await?;
        let rx = unsafe { FromRawFd::from_raw_fd(rx)? };
        let tx = unsafe { FromRawFd::from_raw_fd(tx)? };
        Ok(Pipe2 { rx, tx })
    }

    async fn pipe2_raw(&self, size: i32) -> Result<Pipe2<RawFd, RawFd>>;

    #[cfg(feature = "alloc")]
    async fn pread<T: buf::BufDyn>(
        &self,
        src: RawFd,
        src_offset: i64,
        dst: &mut T,
        count: u64,
        nonblock: bool,
    ) -> Result<u64> {
        use crate::primitive::Primitive;

        // Reserve
        dst.try_reserve(count.to_usize_or_max())?;

        // Call
        let len = dst.len().to_u64();
        let dst_ptr = unsafe {
            let base = dst.as_mut_ptr();
            base.byte_add(len.to_usize_or_max()).cast::<c_void>()
        };
        let read = unsafe {
            self.pread_raw(src, src_offset, dst_ptr, count, nonblock)
                .await?
        };

        // Truncate
        // SAFETY: The data was filled.
        unsafe {
            let new_len = len.saturating_add(read);
            dst.set_len(new_len.to_usize_or_max())
        }

        // Complete
        Ok(read)
    }

    /// # Safety
    ///
    /// The pointer's position, alignment, and size must be valid. Otherwise, it
    /// will be trapped in an isolated environment. In a non-isolated
    /// environment, unexpected behavior will occur.
    async unsafe fn pread_raw(
        &self,
        src: RawFd,
        src_offset: i64,
        dst: *mut c_void,
        count: u64,
        nonblock: bool,
    ) -> Result<u64>;

    async fn pwrite<T: buf::Buf>(
        &self,
        src: T,
        dst: RawFd,
        dst_offset: i64,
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
        let write = unsafe {
            self.pwrite_raw(src_ptr, dst, dst_offset, count, nonblock)
                .await?
        };

        // Complete
        Ok(write)
    }

    /// # Safety
    ///
    /// The pointer's position, alignment, and size must be valid. Otherwise, it
    /// will be trapped in an isolated environment. In a non-isolated
    /// environment, unexpected behavior will occur.
    async unsafe fn pwrite_raw(
        &self,
        src: *const c_void,
        dst: RawFd,
        dst_offset: i64,
        count: u64,
        nonblock: bool,
    ) -> Result<u64>;

    #[cfg(feature = "alloc")]
    async fn read<T: buf::BufDyn>(
        &self,
        src: RawFd,
        dst: &mut T,
        count: u64,
        nonblock: bool,
    ) -> Result<u64> {
        use crate::primitive::Primitive;

        // Reserve
        dst.try_reserve(count.to_usize_or_max())?;

        // Call
        let len = dst.len().to_u64();
        let dst_ptr = unsafe {
            let base = dst.as_mut_ptr();
            base.byte_add(len.to_usize_or_max()).cast::<c_void>()
        };
        let read =
            unsafe { self.read_raw(src, dst_ptr, count, nonblock).await? };

        // Truncate
        // SAFETY: The data was filled.
        unsafe {
            let new_len = len.saturating_add(read);
            dst.set_len(new_len.to_usize_or_max())
        }

        // Complete
        Ok(read)
    }

    /// # Safety
    ///
    /// The pointer's position, alignment, and size must be valid. Otherwise, it
    /// will be trapped in an isolated environment. In a non-isolated
    /// environment, unexpected behavior will occur.
    async unsafe fn read_raw(
        &self,
        src: RawFd,
        dst: *mut c_void,
        count: u64,
        nonblock: bool,
    ) -> Result<u64>;

    /// # Safety
    ///
    /// The pointer's position, alignment, and size must be valid. Otherwise, it
    /// will be trapped in an isolated environment. In a non-isolated
    /// environment, unexpected behavior will occur.
    async fn splice(
        &self,
        src: RawFd,
        src_offset: i64,
        dst: RawFd,
        dst_offset: i64,
        count: u64,
        nonblock: bool,
    ) -> Result<u64>;

    async fn write<T: buf::Buf>(
        &self,
        src: T,
        dst: RawFd,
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
            unsafe { self.write_raw(src_ptr, dst, count, nonblock).await? };

        // Complete
        Ok(write)
    }

    /// # Safety
    ///
    /// The pointer's position, alignment, and size must be valid. Otherwise, it
    /// will be trapped in an isolated environment. In a non-isolated
    /// environment, unexpected behavior will occur.
    async unsafe fn write_raw(
        &self,
        src: *const c_void,
        dst: RawFd,
        count: u64,
        nonblock: bool,
    ) -> Result<u64>;
}
