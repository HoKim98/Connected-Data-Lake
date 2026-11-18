use core::ffi::c_char;

use crate::{
    fd::RawFd,
    fs::{File, FileMetadata, FileOptions},
    result::Result,
};

impl crate::builtins::fs::Filesystem for super::LocalTokio {
    #[inline]
    async unsafe fn device_control_raw(
        &self,
        fd: RawFd,
        code: u32,
        src_ptr: *const ::core::ffi::c_void,
        src_len: u64,
        dst_ptr: *mut ::core::ffi::c_void,
        dst_len: u64,
    ) -> Result<u64> {
        unsafe {
            crate::edma::blocking::fs::device_control_raw(
                fd, code, src_ptr, src_len, dst_ptr, dst_len,
            )
        }
        .await
    }

    #[inline]
    async fn flock(&self, fd: RawFd, operation: i32) -> Result<()> {
        crate::edma::blocking::fs::flock(fd, operation).await
    }

    #[inline]
    async fn fsync(&self, fd: RawFd) -> Result<()> {
        super::spawn_local(crate::edma::blocking::fs::fsync(fd)).await
    }

    #[inline]
    async unsafe fn mkdir_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
        mode: u32,
        recursive: bool,
    ) -> Result<()> {
        super::spawn_local(unsafe {
            crate::edma::blocking::fs::mkdir_raw(
                path_ptr, path_len, mode, recursive,
            )
        })
        .await
    }

    #[inline]
    async unsafe fn open_file_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
        options: FileOptions,
    ) -> Result<RawFd> {
        super::spawn_local(unsafe {
            crate::edma::blocking::fs::open_file_raw(
                path_ptr, path_len, options,
            )
        })
        .await
    }

    #[inline]
    async unsafe fn open_file_with_statx_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
        options: FileOptions,
    ) -> Result<File<RawFd>> {
        super::spawn_local(unsafe {
            crate::edma::blocking::fs::open_file_with_statx_raw(
                path_ptr, path_len, options,
            )
        })
        .await
    }

    #[inline]
    async unsafe fn read_link_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
        dst_ptr: *mut c_char,
        dst_len: u64,
    ) -> Result<u64> {
        super::spawn_local(unsafe {
            crate::edma::blocking::fs::read_link_raw(
                path_ptr, path_len, dst_ptr, dst_len,
            )
        })
        .await
    }

    #[inline]
    async unsafe fn rename_raw(
        &self,
        source_ptr: *const c_char,
        source_len: u64,
        destination_ptr: *const c_char,
        destination_len: u64,
    ) -> Result<()> {
        super::spawn_local(unsafe {
            crate::edma::blocking::fs::rename_raw(
                source_ptr,
                source_len,
                destination_ptr,
                destination_len,
            )
        })
        .await
    }

    #[inline]
    async unsafe fn rmdir_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
    ) -> Result<()> {
        super::spawn_local(unsafe {
            crate::edma::blocking::fs::rmdir_raw(path_ptr, path_len)
        })
        .await
    }

    #[inline]
    async unsafe fn statx_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
    ) -> Result<FileMetadata> {
        super::spawn_local(unsafe {
            crate::edma::blocking::fs::statx_raw(path_ptr, path_len)
        })
        .await
    }

    #[inline]
    async unsafe fn unlink_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
    ) -> Result<()> {
        super::spawn_local(unsafe {
            crate::edma::blocking::fs::unlink_raw(path_ptr, path_len)
        })
        .await
    }
}
