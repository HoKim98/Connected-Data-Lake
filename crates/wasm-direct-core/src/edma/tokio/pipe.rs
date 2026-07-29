use core::ffi::c_void;

use crate::{fd::RawFd, pipe::Pipe2, result::Result};

impl crate::builtins::pipe::Pipe for super::LocalTokio {
    #[inline]
    async fn close(&self, fd: RawFd) -> Result<()> {
        super::spawn_local(crate::edma::blocking::pipe::close(fd)).await
    }

    #[inline]
    async fn copy_piped(
        &self,
        src: RawFd,
        src_offset: i64,
        dst: RawFd,
        dst_offset: i64,
        count: u64,
    ) -> Result<u64> {
        super::spawn_local(crate::edma::blocking::pipe::copy_piped(
            src, src_offset, dst, dst_offset, count,
        ))
        .await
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

    #[inline]
    async unsafe fn pread_raw(
        &self,
        src: RawFd,
        src_offset: i64,
        dst: *mut c_void,
        count: u64,
        nonblock: bool,
    ) -> Result<u64> {
        super::spawn_local(unsafe {
            crate::edma::blocking::pipe::pread_raw(
                src, src_offset, dst, count, nonblock,
            )
        })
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
        super::spawn_local(unsafe {
            crate::edma::blocking::pipe::pwrite_raw(
                src, dst, dst_offset, count, nonblock,
            )
        })
        .await
    }

    #[inline]
    async unsafe fn read_raw(
        &self,
        src: RawFd,
        dst: *mut c_void,
        count: u64,
        nonblock: bool,
    ) -> Result<u64> {
        super::spawn_local(unsafe {
            crate::edma::blocking::pipe::read_raw(src, dst, count, nonblock)
        })
        .await
    }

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
        super::spawn_local(crate::edma::blocking::pipe::splice(
            src, src_offset, dst, dst_offset, count, nonblock,
        ))
        .await
    }

    #[inline]
    async unsafe fn write_raw(
        &self,
        src: *const c_void,
        dst: RawFd,
        count: u64,
        nonblock: bool,
    ) -> Result<u64> {
        super::spawn_local(unsafe {
            crate::edma::blocking::pipe::write_raw(src, dst, count, nonblock)
        })
        .await
    }
}
