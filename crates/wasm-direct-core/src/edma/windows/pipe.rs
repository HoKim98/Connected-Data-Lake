extern crate alloc;

use alloc::vec::Vec;
use core::ffi::c_void;

use windows_sys::Win32::{
    Foundation::CloseHandle,
    Networking::WinSock::{WSACleanup, WSAGetLastError, closesocket},
    Storage::FileSystem::{
        FILE_BEGIN, FILE_CURRENT, FILE_TYPE_DISK, GetFileType, SetFilePointerEx,
    },
    System::Pipes::GetNamedPipeInfo,
};

use crate::{
    dylib::abi::CURRENT_GUEST,
    fd::RawFd,
    pipe::Pipe2,
    primitive::{ShortPrimitive, SignedPrimitive, U64Primitive},
    result::Result,
};

use super::iocp::{Entry, Operation};

impl crate::builtins::pipe::Pipe for super::LocalIocp {
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    async fn close(&self, fd: RawFd) -> Result<()> {
        let fd = crate::fd::validate(fd)?;
        let socket = super::iocp::is_socket(fd);
        let ret = unsafe {
            if socket {
                closesocket(super::iocp::handle(fd).addr()) == 0
            } else {
                CloseHandle(super::iocp::handle(fd)) != 0
            }
        };
        if !ret {
            return Err(if socket {
                super::iocp::from_error(
                    unsafe { WSAGetLastError() }.cast_unsigned(),
                )
            } else {
                super::iocp::last_error()
            });
        }
        if socket {
            unsafe { WSACleanup() };
        }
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
        // Do nothing if the count is zero
        if count == 0 {
            return Ok(0);
        }

        let mut buf = Vec::<u8>::with_capacity(count.min(1_048_576).to_usize());
        let mut total = 0u64;
        while total < count {
            // Read
            let len = buf.capacity().to_u64().min(count - total);
            let src_offset = if src_offset == -1 {
                -1
            } else {
                src_offset.saturating_add_unsigned(total)
            };
            let dst_offset = if dst_offset == -1 {
                -1
            } else {
                dst_offset.saturating_add_unsigned(total)
            };
            let total_read = unsafe {
                self.pread_raw(
                    src,
                    src_offset,
                    buf.as_mut_ptr().cast(),
                    len,
                    true,
                )
            }
            .await?;
            if total_read == 0 {
                break;
            }
            unsafe { buf.set_len(total_read.to_usize()) };

            // Send
            let mut total_send = 0u64;
            while total_send < total_read {
                let offset = if dst_offset == -1 {
                    -1
                } else {
                    dst_offset.saturating_add_unsigned(total_send)
                };
                let sent = unsafe {
                    self.pwrite_raw(
                        buf.as_ptr().byte_add(total_send.to_usize()).cast(),
                        dst,
                        offset,
                        total_read - total_send,
                        true,
                    )
                }
                .await?;
                if sent == 0 {
                    return Err(crate::error::ErrorKind::WriteZero.into());
                }
                total_send = total_send.saturating_add(sent);
            }
            total = total.saturating_add(total_send);
        }
        Ok(total)
    }

    #[inline]
    async fn get_max_pipe_size(&self) -> Result<i32> {
        Ok(65_536)
    }

    #[inline]
    async fn get_pipe_size(&self, fd: RawFd) -> Result<i32> {
        let fd = crate::fd::validate(fd)?;
        let mut size = 0;
        let ret = unsafe {
            GetNamedPipeInfo(
                super::iocp::handle(fd),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &mut size,
                core::ptr::null_mut(),
            )
        };
        if ret == 0 {
            return Err(super::iocp::last_error());
        }
        Ok(size.cast_signed())
    }

    #[inline]
    async fn pipe2_raw(&self, size: i32) -> Result<Pipe2<RawFd, RawFd>> {
        use core::sync::atomic::{AtomicU64, Ordering};

        use windows_sys::Win32::{
            Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE},
            Storage::FileSystem::{
                CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
                PIPE_ACCESS_INBOUND,
            },
            System::Pipes::{CreateNamedPipeW, PIPE_TYPE_BYTE, PIPE_WAIT},
        };

        // Create a pipe pair; the address of the counter names this image,
        // since each library that links the crate counts on its own
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let image = core::ptr::addr_of!(NEXT_ID).addr();
        let name = alloc::format!(
            "\\\\.\\pipe\\wasm-direct-{}-{image:x}-{id}",
            unsafe {
                windows_sys::Win32::System::Threading::GetCurrentProcessId()
            }
        );
        let name: alloc::vec::Vec<u16> =
            name.encode_utf16().chain(Some(0)).collect();
        let size = size.max(65_536).cast_unsigned();
        // SAFETY: Valid parameters, and owned handles close on failure.
        let rx = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_WAIT,
                1,
                size,
                size,
                0,
                core::ptr::null(),
            )
        };
        if rx == INVALID_HANDLE_VALUE {
            return Err(super::iocp::last_error());
        }
        let tx = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_WRITE,
                0,
                core::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                core::ptr::null_mut(),
            )
        };
        if tx == INVALID_HANDLE_VALUE {
            let error = super::iocp::last_error();
            unsafe { CloseHandle(rx) };
            return Err(error);
        }

        // Complete
        let pair = super::iocp::attach(rx)
            .and_then(|rx| super::iocp::attach(tx).map(|tx| Pipe2 { rx, tx }));
        match pair {
            Ok(pair) => Ok(pair),
            Err(error) => {
                unsafe {
                    CloseHandle(rx);
                    CloseHandle(tx);
                }
                Err(error)
            }
        }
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

        // validate the memory boundary
        // SAFETY: impl u8: Copy
        unsafe { CURRENT_GUEST.map_slice_with_ptr(dst, count)? };

        let fd = crate::fd::validate(src)?;
        let handle = super::iocp::handle(fd);
        let position = src_offset == -1
            && unsafe { GetFileType(handle) } == FILE_TYPE_DISK;
        let offset = if position {
            let mut offset = 0;
            let ret = unsafe {
                SetFilePointerEx(handle, 0, &mut offset, FILE_CURRENT)
            };
            if ret == 0 {
                return Err(super::iocp::last_error());
            }
            offset.to_unsigned()
        } else if src_offset == -1 {
            0
        } else {
            src_offset.to_unsigned()
        };
        let handle = move |state: &super::io::AsyncPipeState| {
            let buf = unsafe { dst.byte_add(state.done()).cast::<u8>() };
            let len = state
                .remaining()
                .min(i32::MAX.cast_unsigned().to_usize())
                .try_into()
                .unwrap_or(i32::MAX.cast_unsigned());
            let offset = offset.saturating_add(state.done().to_u64());
            Entry::new(Operation::Read, Some(fd), Vec::new(), buf, offset, len)
        };
        let ret = super::io::AsyncPipeBuilder::default()
            .nonblock(nonblock)
            .total_bytes(count)
            .repeat(handle)
            .await?;
        if position {
            let offset = offset.saturating_add(ret).cast_signed();
            let ret = unsafe {
                SetFilePointerEx(
                    super::iocp::handle(fd),
                    offset,
                    core::ptr::null_mut(),
                    FILE_BEGIN,
                )
            };
            if ret == 0 {
                return Err(super::iocp::last_error());
            }
        }
        Ok(ret)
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

        // validate the memory boundary
        // SAFETY: impl u8: Copy
        unsafe { CURRENT_GUEST.map_slice_with_ptr(src, count)? };

        let fd = crate::fd::validate(dst)?;
        let handle = super::iocp::handle(fd);
        let position = dst_offset == -1
            && unsafe { GetFileType(handle) } == FILE_TYPE_DISK;
        let offset = if position {
            let mut offset = 0;
            let ret = unsafe {
                SetFilePointerEx(handle, 0, &mut offset, FILE_CURRENT)
            };
            if ret == 0 {
                return Err(super::iocp::last_error());
            }
            offset.to_unsigned()
        } else if dst_offset == -1 {
            0
        } else {
            dst_offset.to_unsigned()
        };
        let handle = move |state: &super::io::AsyncPipeState| {
            let buf = unsafe { src.byte_add(state.done()).cast::<u8>() };
            let len = state
                .remaining()
                .min(i32::MAX.cast_unsigned().to_usize())
                .try_into()
                .unwrap_or(i32::MAX.cast_unsigned());
            let offset = offset.saturating_add(state.done().to_u64());
            Entry::new(
                Operation::Write,
                Some(fd),
                Vec::new(),
                buf.cast_mut(),
                offset,
                len,
            )
        };
        let ret = super::io::AsyncPipeBuilder::default()
            .nonblock(nonblock)
            .total_bytes(count)
            .repeat(handle)
            .await?;
        if position {
            let offset = offset.saturating_add(ret).cast_signed();
            let ret = unsafe {
                SetFilePointerEx(
                    super::iocp::handle(fd),
                    offset,
                    core::ptr::null_mut(),
                    FILE_BEGIN,
                )
            };
            if ret == 0 {
                return Err(super::iocp::last_error());
            }
        }
        Ok(ret)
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
        // Do nothing if the count is zero
        if count == 0 {
            return Ok(0);
        }

        // Read
        let mut buf = Vec::<u8>::with_capacity(count.min(65_536).to_usize());
        let len = buf.capacity().to_u64();
        let total_read = unsafe {
            self.pread_raw(src, src_offset, buf.as_mut_ptr().cast(), len, true)
        }
        .await?;
        if total_read == 0 {
            return Ok(0);
        }
        unsafe { buf.set_len(total_read.to_usize()) };

        // Send
        let mut total_send = 0u64;
        while total_send < total_read {
            let offset = if dst_offset == -1 {
                -1
            } else {
                dst_offset.saturating_add_unsigned(total_send)
            };
            let sent = unsafe {
                self.pwrite_raw(
                    buf.as_ptr().byte_add(total_send.to_usize()).cast(),
                    dst,
                    offset,
                    total_read - total_send,
                    nonblock,
                )
            }
            .await?;
            if sent == 0 {
                return Err(crate::error::ErrorKind::WriteZero.into());
            }
            total_send = total_send.saturating_add(sent);
        }
        Ok(total_send)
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

        // validate the memory boundary
        // SAFETY: impl u8: Copy
        unsafe { CURRENT_GUEST.map_slice_with_ptr(src, count)? };

        let dst_offset = -1;
        unsafe { self.pwrite_raw(src, dst, dst_offset, count, nonblock) }.await
    }
}
