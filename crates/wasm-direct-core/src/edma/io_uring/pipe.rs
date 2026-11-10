use core::ffi::c_void;

use io_uring::{opcode, types};

use crate::{
    dylib::abi::CURRENT_GUEST,
    edma::blocking::consts,
    fd::RawFd,
    pipe::Pipe2,
    primitive::{SignedPrimitive, U64Primitive},
    result::Result,
};

impl crate::builtins::pipe::Pipe for super::LocalIoUring {
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    async fn close(&self, fd: RawFd) -> Result<()> {
        let fd = types::Fd(crate::fd::validate(fd)?);
        let entry = opcode::Close::new(fd).build();
        let ret = super::try_block_on(entry).await?;
        debug_assert_eq!(ret, 0); // SUCCESS
        Ok(())
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    async fn copy_piped(
        &self,
        src: RawFd,
        src_offset: i64,
        dst: RawFd,
        dst_offset: i64,
        count: u64,
    ) -> Result<u64> {
        // Create a pipe pair
        let chunk_size = self.get_max_pipe_size().await?;
        let Pipe2 { rx, tx } = self.pipe2_raw(chunk_size).await?;

        // Splice
        let mut total_read: u64 = 0;
        let mut total_send: u64 = 0;
        let result = loop {
            // Read
            if total_read < count {
                match {
                    let src_offset = match src_offset {
                        -1 => -1,
                        offset => offset.saturating_add_unsigned(total_read),
                    };
                    let dst = tx;
                    let dst_offset = -1;
                    let count = count
                        .saturating_sub(total_read)
                        .min(chunk_size.to_u64());
                    let nonblock = true;
                    self.splice(
                        src, src_offset, dst, dst_offset, count, nonblock,
                    )
                    .await
                } {
                    Ok(count) => match count {
                        0 => total_read = count, // EOS; regard as completed
                        count => total_read = total_read.saturating_add(count),
                    },
                    Err(error) => break Err(error),
                }
            }

            // Send
            match {
                let src = rx;
                let src_offset = -1;
                let dst_offset = match dst_offset {
                    -1 => -1,
                    offset => offset.saturating_add_unsigned(total_send),
                };
                let count = total_read
                    .saturating_sub(total_send)
                    .min(chunk_size.to_u64());
                let nonblock = true;
                self.splice(src, src_offset, dst, dst_offset, count, nonblock)
                    .await
            } {
                Ok(count) => match count {
                    0 => break Ok(()),
                    count => total_send = total_send.saturating_add(count),
                },
                Err(error) => break Err(error),
            }

            // Terminate
            if total_send >= count {
                break Ok(());
            }
        };

        // Close
        let closed_tx = crate::builtins::pipe::close(tx).await;
        let closed_rx = crate::builtins::pipe::close(rx).await;

        // Return
        result?;
        closed_tx?;
        closed_rx?;
        Ok(total_send)
    }

    #[inline]
    async fn get_max_pipe_size(&self) -> Result<i32> {
        crate::edma::blocking::pipe::get_max_pipe_size().await
    }

    #[inline]
    async fn get_pipe_size(&self, fd: RawFd) -> Result<i32> {
        crate::edma::blocking::pipe::get_pipe_size(fd).await
    }

    #[inline]
    async fn pipe2_raw(&self, size: i32) -> Result<Pipe2<RawFd, RawFd>> {
        crate::edma::blocking::pipe::pipe2_raw(size).await
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    async unsafe fn pread_raw(
        &self,
        src: RawFd,
        src_offset: i64,
        dst: *mut c_void,
        count: u64,
        nonblock: bool,
    ) -> Result<u64> {
        // do nothing if the count is zero
        if count == 0 {
            return Ok(0);
        }

        // skip using io-uring for small non-blocking I/O
        if nonblock && self.force_nonblock() {
            return unsafe {
                crate::edma::blocking::pipe::pread_raw(
                    src, src_offset, dst, count, nonblock,
                )
            }
            .await;
        }

        // validate the memory boundary
        // SAFETY: impl u8: Copy
        unsafe { CURRENT_GUEST.map_slice_with_ptr(dst, count)? };

        let fd = types::Fd(crate::fd::validate(src)?);
        let handle = move |state: &super::io::AsyncPipeState| {
            let buf = unsafe { dst.byte_add(state.done()).cast::<u8>() };
            let len = state.remaining().try_into().unwrap_or(u32::MAX);
            let offset = if src_offset == -1 {
                (-1i64).to_unsigned()
            } else {
                src_offset
                    .saturating_add(state.done().to_i64())
                    .to_unsigned()
            };
            opcode::Read::new(fd, buf, len).offset(offset).build()
        };
        super::io::AsyncPipeBuilder::default()
            .nonblock(nonblock)
            .total_bytes(count)
            .repeat(handle)
            .await
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    async unsafe fn pwrite_raw(
        &self,
        src: *const c_void,
        dst: RawFd,
        dst_offset: i64,
        count: u64,
        nonblock: bool,
    ) -> Result<u64> {
        // do nothing if the count is zero
        if count == 0 {
            return Ok(0);
        }

        // skip using io-uring for small non-blocking I/O
        if nonblock && self.force_nonblock() {
            return unsafe {
                crate::edma::blocking::pipe::pwrite_raw(
                    src, dst, dst_offset, count, nonblock,
                )
            }
            .await;
        }

        // validate the memory boundary
        // SAFETY: impl u8: Copy
        unsafe { CURRENT_GUEST.map_slice_with_ptr(src, count)? };

        let fd = types::Fd(crate::fd::validate(dst)?);
        let handle = move |state: &super::io::AsyncPipeState| {
            let buf = unsafe { src.byte_add(state.done()).cast::<u8>() };
            let len = state.remaining().try_into().unwrap_or(u32::MAX);
            let offset = if dst_offset == -1 {
                (-1i64).to_unsigned()
            } else {
                dst_offset
                    .saturating_add(state.done().to_i64())
                    .to_unsigned()
            };
            opcode::Write::new(fd, buf, len).offset(offset).build()
        };
        super::io::AsyncPipeBuilder::default()
            .nonblock(nonblock)
            .total_bytes(count)
            .repeat(handle)
            .await
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    async unsafe fn read_raw(
        &self,
        src: RawFd,
        dst: *mut c_void,
        count: u64,
        nonblock: bool,
    ) -> Result<u64> {
        // do nothing if the count is zero
        if count == 0 {
            return Ok(0);
        }

        // skip using io-uring for small non-blocking I/O
        if nonblock && self.force_nonblock() {
            return unsafe {
                crate::edma::blocking::pipe::read_raw(src, dst, count, nonblock)
            }
            .await;
        }

        // validate the memory boundary
        // SAFETY: impl u8: Copy
        unsafe { CURRENT_GUEST.map_slice_with_ptr(dst, count)? };

        let src_offset = -1;
        unsafe { self.pread_raw(src, src_offset, dst, count, nonblock) }.await
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    async fn splice(
        &self,
        src: RawFd,
        src_offset: i64,
        dst: RawFd,
        dst_offset: i64,
        count: u64,
        nonblock: bool,
    ) -> Result<u64> {
        // do nothing if the count is zero
        if count == 0 {
            return Ok(0);
        }

        // skip using io-uring for small non-blocking I/O
        if nonblock && self.force_nonblock() {
            return crate::edma::blocking::pipe::splice(
                src, src_offset, dst, dst_offset, count, nonblock,
            )
            .await;
        }

        // Parse the flags
        let mut flags = consts::SPLICE_F_MOVE | consts::SPLICE_F_MORE;
        if nonblock {
            flags |= consts::SPLICE_F_NONBLOCK;
        }

        let fd_in = types::Fd(crate::fd::validate(src)?);
        let fd_out = types::Fd(crate::fd::validate(dst)?);
        let handle = move |state: &super::io::AsyncPipeState| {
            let offset = |offset: i64| {
                offset.saturating_add_unsigned(state.done().to_u64())
            };

            let off_in = offset(src_offset);
            let off_out = offset(dst_offset);
            let len = state.remaining().try_into().unwrap_or(u32::MAX);
            opcode::Splice::new(fd_in, off_in, fd_out, off_out, len)
                .flags(flags)
                .build()
        };
        super::io::AsyncPipeBuilder::default()
            .nonblock(nonblock)
            .total_bytes(count)
            .repeat(handle)
            .await
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    async unsafe fn write_raw(
        &self,
        src: *const c_void,
        dst: RawFd,
        count: u64,
        nonblock: bool,
    ) -> Result<u64> {
        // do nothing if the count is zero
        if count == 0 {
            return Ok(0);
        }

        // skip using io-uring for small non-blocking I/O
        if nonblock && self.force_nonblock() {
            return unsafe {
                crate::edma::blocking::pipe::write_raw(
                    src, dst, count, nonblock,
                )
            }
            .await;
        }

        // validate the memory boundary
        // SAFETY: impl u8: Copy
        unsafe { CURRENT_GUEST.map_slice_with_ptr(src, count)? };

        let dst_offset = -1;
        unsafe { self.pwrite_raw(src, dst, dst_offset, count, nonblock) }.await
    }
}
