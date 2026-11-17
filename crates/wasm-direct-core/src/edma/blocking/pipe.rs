use core::{cell::LazyCell, ffi::c_void, ptr};

use crate::{
    consts, dylib::abi::CURRENT_GUEST, fd::RawFd, pipe::Pipe2,
    primitive::U64Primitive, result::Result,
};

#[thread_local]
static MAX_PIPE_SIZE: LazyCell<Result<i32>> = LazyCell::new(read_max_pipe_size);

fn max_pipe_size() -> Result<i32> {
    MAX_PIPE_SIZE.as_ref().copied().map_err(Clone::clone)
}

fn read_max_pipe_size() -> Result<i32> {
    cfg_select! {
        target_os = "macos" => {
            // Darwin pipes hold 16 KiB (`PIPE_SIZE`) and take no resize, so a
            // chunk of that size always fits a drained pipe.
            Ok(consts::PIPE_SIZE)
        }
        _ => {
            use crate::error::{Error, ErrorKind};
            // SAFETY: a static NUL-terminated path and read-only flags.
            let fd = unsafe {
                ::libc::open(
                    c"/proc/sys/fs/pipe-max-size".as_ptr(),
                    consts::O_RDONLY | consts::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(Error::last_os_error());
            }
            let result = (|| {
                let mut bytes = [0; consts::PIPE_SIZE_TEXT_BYTES];
                let mut length = 0;
                loop {
                    if length == bytes.len() {
                        return Err(ErrorKind::InvalidData.into());
                    }
                    // SAFETY: the remaining slice is writable and fd is still
                    // open.
                    let count = unsafe {
                        ::libc::read(
                            fd,
                            bytes[length..].as_mut_ptr().cast(),
                            bytes.len() - length,
                        )
                    };
                    if count < 0 {
                        let error = Error::last_os_error();
                        if error.kind() == &ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(error);
                    }
                    if count == 0 {
                        break;
                    }
                    length += count as usize;
                }
                let size: i32 = core::str::from_utf8(&bytes[..length])?
                    .trim()
                    .parse()
                    .map_err(|_| ErrorKind::InvalidData)?;
                if size <= 0 {
                    return Err(ErrorKind::InvalidData.into());
                }
                Ok(size)
            })();
            // SAFETY: fd was opened above and is closed exactly once, on every
            // path.
            let closed = unsafe { ::libc::close(fd) };
            if closed < 0 && result.is_ok() {
                return Err(Error::last_os_error());
            }
            result
        }
    }
}

/// Moves up to `len` bytes from `fd_in` to `fd_out` the way `splice` does,
/// where Darwin names no `splice`.
///
/// The bytes pass through a buffer one Darwin pipe holds, and every byte read
/// leaves through `fd_out` before the call answers: `poll` waits while
/// `fd_out` holds no room, and a write of zero bytes answers the bytes sent
/// so far. A null offset reads or writes at the file position.
#[cfg(target_os = "macos")]
unsafe fn move_through_buffer(
    fd_in: RawFd,
    off_in: *mut i64,
    fd_out: RawFd,
    off_out: *mut i64,
    len: usize,
) -> isize {
    use crate::primitive::ShortPrimitive;

    let mut buf = [0u8; consts::PIPE_SIZE.to_usize()];
    let len = len.min(buf.len());
    let buf = buf.as_mut_ptr().cast::<c_void>();

    // Read
    // SAFETY: the buffer holds `len` bytes, and an offset points to a live
    // value
    let read = unsafe {
        if off_in.is_null() {
            ::libc::read(fd_in, buf, len)
        } else {
            ::libc::pread(fd_in, buf, len, *off_in)
        }
    };
    if read <= 0 {
        return read;
    }

    // Send
    let mut sent = 0;
    while sent < read.cast_unsigned() {
        // SAFETY: `sent` stays below the bytes the buffer holds, and an
        // offset points to a live value
        let ret = unsafe {
            let src = buf.byte_add(sent);
            let count = read.cast_unsigned() - sent;
            if off_out.is_null() {
                ::libc::write(fd_out, src, count)
            } else {
                ::libc::pwrite(fd_out, src, count, *off_out + sent.to_i64())
            }
        };
        match ret {
            -1 if unsafe { *::libc::__error() } == consts::EAGAIN => {
                let mut pollfd = ::libc::pollfd {
                    fd: fd_out,
                    events: consts::POLLOUT,
                    revents: 0,
                };
                // SAFETY: pollfd remains valid for this synchronous call.
                // The next write handles errors.
                unsafe { ::libc::poll(&raw mut pollfd, 1, -1) };
            }
            -1 => return -1,
            0 => return sent.cast_signed(),
            ret => sent += ret.cast_unsigned(),
        }
    }
    read
}

#[::wasm_direct_bindgen::attribute_blocking]
impl crate::builtins::pipe::Pipe for super::Blocking {
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display, level = tracing::Level::DEBUG),
    ))]
    #[inline]
    async fn close(&self, fd: RawFd) -> Result<()> {
        let fd = crate::fd::validate(fd)?;

        // A kqueue drops the events of a descriptor once it closes, so the
        // works that wait on it wake to read it closed.
        #[cfg(all(feature = "edma-kqueue", target_os = "macos"))]
        crate::edma::kqueue::close(fd);

        let handle = move || unsafe {
            // SAFETY: Valid parameters
            ::libc::close(fd)
        };
        super::asyncify::AsyncifyBuilder::default()
            .repeat(handle)
            .return_ok()
            .block_once()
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
        // do nothing if the count is zero
        if count == 0 {
            return Ok(0);
        }

        // Create a pipe pair
        let chunk_size = max_pipe_size()?;
        let Pipe2 { rx, tx } = self::pipe2_raw(chunk_size).await?;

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
                    self::splice(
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
                self::splice(src, src_offset, dst, dst_offset, count, nonblock)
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

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
    #[inline]
    async fn get_max_pipe_size(&self) -> Result<i32> {
        Ok(max_pipe_size()?)
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
    #[inline]
    async fn get_pipe_size(&self, fd: RawFd) -> Result<i32> {
        cfg_select! {
            all(not(miri), not(target_os = "macos")) => {
                let handle = move || unsafe {
                    ::libc::fcntl(fd, consts::F_GETPIPE_SZ)
                };
                super::asyncify::AsyncifyBuilder::default()
                    .repeat(handle)
                    .block_once()
            },
            _ => {
                let _ = fd; // no-op
                Ok(max_pipe_size()?)
            },
        }
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
    async fn pipe2_raw(&self, size: i32) -> Result<Pipe2<RawFd, RawFd>> {
        // Parse the flags
        #[cfg(not(target_os = "macos"))]
        let flags = consts::O_CLOEXEC | consts::O_NONBLOCK;

        // Create a pipe pair
        let mut pair = [-1; 2]; // [rx, tx]
        let fds = pair.as_mut_ptr();
        let handle = cfg_select! {
            // Darwin names no `pipe2`, so both ends take `FD_CLOEXEC` and
            // `O_NONBLOCK` through `fcntl` right after `pipe`.
            target_os = "macos" => move || unsafe {
                let ret = ::libc::pipe(fds);
                if ret == 0 {
                    for fd in [*fds, *fds.add(1)] {
                        ::libc::fcntl(fd, consts::F_SETFD, consts::FD_CLOEXEC);
                        ::libc::fcntl(fd, consts::F_SETFL, consts::O_NONBLOCK);
                    }
                }
                ret
            },
            _ => move || unsafe { ::libc::pipe2(fds, flags) },
        };
        super::asyncify::AsyncifyBuilder::default()
            .repeat(handle)
            .return_ok()
            .block_once()?;

        cfg_select! {
            all(not(miri), not(target_os = "macos")) => {
                use crate::{
                    error::bail,
                    primitive::{SignedPrimitive, UnsignedPrimitive},
                };

                // Select a proper pipe size
                let size = if size == 0 {
                    max_pipe_size()?
                } else if size > max_pipe_size()? {
                    bail!(InvalidData, "too large pipe size")
                } else {
                    size.to_unsigned().next_power_of_two().to_signed()
                };

                let fd = pair[0]; // rx
                let handle = move || unsafe {
                    ::libc::fcntl(fd, consts::F_SETPIPE_SZ, size)
                };
                let ret = super::asyncify::AsyncifyBuilder::default()
                    .repeat(handle)
                    .block_once()?;
                if ret < size {
                    bail!(
                        InvalidInput,
                        "Failed to resize a pipe: expected {size:?} but accepted {ret:?}"
                    )
                }
            },
            _ => {
                let _ = size; // no-op
            }
        }

        let [rx, tx] = pair;
        Ok(Pipe2 { rx, tx })
    }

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

        // validate the memory boundary
        // SAFETY: impl u8: Copy
        unsafe { CURRENT_GUEST.map_slice_with_ptr(dst, count)? };

        let fd = crate::fd::validate(src)?;
        let handle = move |state: &super::io::AsyncPipeState| {
            let buf = unsafe { dst.byte_add(state.done()) };
            let count = state.remaining();
            let offset = if src_offset == -1 {
                -1
            } else {
                src_offset.saturating_add(state.done().to_i64())
            };
            // SAFETY: Valid parameters
            unsafe { ::libc::pread(fd, buf, count, offset) }
        };
        super::io::AsyncPipeBuilder::default()
            .nonblock(nonblock)
            .readiness(fd, consts::POLLIN)
            .total_bytes(count)
            .repeat(handle)
            .await
    }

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

        // validate the memory boundary
        // SAFETY: impl u8: Copy
        unsafe { CURRENT_GUEST.map_slice_with_ptr(src, count)? };

        let fd = crate::fd::validate(dst)?;
        let handle = move |state: &super::io::AsyncPipeState| {
            let buf = unsafe { src.byte_add(state.done()) };
            let count = state.remaining();
            let offset = if dst_offset == -1 {
                -1
            } else {
                dst_offset.to_i64().saturating_add(state.done().to_i64())
            };
            // SAFETY: Valid parameters
            unsafe { ::libc::pwrite(fd, buf, count, offset) }
        };
        super::io::AsyncPipeBuilder::default()
            .nonblock(nonblock)
            .readiness(fd, consts::POLLOUT)
            .total_bytes(count)
            .repeat(handle)
            .await
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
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

        // validate the memory boundary
        // SAFETY: impl u8: Copy
        unsafe { CURRENT_GUEST.map_slice_with_ptr(dst, count)? };

        let fd = crate::fd::validate(src)?;
        let handle = move |state: &super::io::AsyncPipeState| {
            let buf = unsafe { dst.byte_add(state.done()) };
            let count = state.remaining();
            // SAFETY: Valid parameters
            unsafe { ::libc::read(fd, buf, count) }
        };
        super::io::AsyncPipeBuilder::default()
            .nonblock(nonblock)
            .readiness(fd, consts::POLLIN)
            .total_bytes(count)
            .repeat(handle)
            .await
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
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

        // Parse the flags
        #[cfg(not(target_os = "macos"))]
        let flags = consts::SPLICE_F_MOVE
            | consts::SPLICE_F_MORE
            | consts::SPLICE_F_NONBLOCK;

        let fd_in = crate::fd::validate(src)?;
        let fd_out = crate::fd::validate(dst)?;
        let handle = move |state: &super::io::AsyncPipeState| {
            let offset = |offset: i64| {
                offset.saturating_add_unsigned(state.done().to_u64())
            };

            let mut src_offset = offset(src_offset);
            let mut dst_offset = offset(dst_offset);
            let len = state.remaining();

            let off_in = match src_offset {
                -1 => ptr::null_mut(),
                _ => ptr::from_mut(&mut src_offset),
            };
            let off_out = match dst_offset {
                -1 => ptr::null_mut(),
                _ => ptr::from_mut(&mut dst_offset),
            };

            // SAFETY: Valid parameters
            unsafe {
                cfg_select! {
                    target_os = "macos" => {
                        move_through_buffer(fd_in, off_in, fd_out, off_out, len)
                    }
                    _ => ::libc::splice(
                        fd_in, off_in, fd_out, off_out, len, flags,
                    ),
                }
            }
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
        err(Display),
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

        // validate the memory boundary
        // SAFETY: impl u8: Copy
        unsafe { CURRENT_GUEST.map_slice_with_ptr(src, count)? };

        let fd = crate::fd::validate(dst)?;
        let handle = move |state: &super::io::AsyncPipeState| {
            let buf = unsafe { src.byte_add(state.done()) };
            let count = state.remaining();
            // SAFETY: Valid parameters
            unsafe { ::libc::write(fd, buf, count) }
        };
        super::io::AsyncPipeBuilder::default()
            .nonblock(nonblock)
            .readiness(fd, consts::POLLOUT)
            .total_bytes(count)
            .repeat(handle)
            .await
    }
}
