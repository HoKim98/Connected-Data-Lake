use core::ffi::c_char;

use crate::{
    fd::{FromRawFd, OwnedFd, RawFd},
    fs::{File, FileMetadata, FileOptions},
    path::Path,
    primitive::U64Primitive,
    result::Result,
};

#[::wasm_direct_bindgen::attribute_interface_internal]
pub trait Filesystem {
    #[inline]
    async fn device_control(
        &self,
        fd: RawFd,
        code: u32,
        src: &[u8],
        dst: &mut [u8],
    ) -> Result<u64> {
        let src_ptr = src.as_ptr().cast();
        let src_len = src.len().to_u64();
        let dst_ptr = dst.as_mut_ptr().cast();
        let dst_len = dst.len().to_u64();

        // Call
        unsafe {
            self.device_control_raw(
                fd, code, src_ptr, src_len, dst_ptr, dst_len,
            )
            .await
        }
    }

    /// # Safety
    ///
    /// The pointer's position, alignment, and size must be valid. Otherwise, it
    /// will be trapped in an isolated environment. In a non-isolated
    /// environment, unexpected behavior will occur.
    async unsafe fn device_control_raw(
        &self,
        fd: RawFd,
        code: u32,
        src_ptr: *const ::core::ffi::c_void,
        src_len: u64,
        dst_ptr: *mut ::core::ffi::c_void,
        dst_len: u64,
    ) -> Result<u64>;

    async fn flock(&self, fd: RawFd, operation: i32) -> Result<()>;

    /// Takes the descriptor `fd` of a file or a socket that another process
    /// opened and handed this one into the works of the runtime; a backend
    /// whose works read every descriptor of the process answers `fd`.
    #[inline]
    async fn adopt(&self, fd: RawFd) -> Result<RawFd> {
        Ok(fd)
    }

    async fn fsync(&self, fd: RawFd) -> Result<()>;

    #[inline]
    async fn mkdir(
        &self,
        path: &Path,
        mode: u32,
        recursive: bool,
    ) -> Result<()> {
        // CString
        let path_ptr = path.as_ptr();
        let path_len = path.len_with_nul().to_u64();

        // Call
        unsafe { self.mkdir_raw(path_ptr, path_len, mode, recursive).await }
    }

    /// # Safety
    ///
    /// The pointer's position, alignment, and size must be valid. Otherwise, it
    /// will be trapped in an isolated environment. In a non-isolated
    /// environment, unexpected behavior will occur.
    async unsafe fn mkdir_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
        mode: u32,
        recursive: bool,
    ) -> Result<()>;

    #[inline]
    async fn open_file(
        &self,
        path: &Path,
        options: FileOptions,
    ) -> Result<OwnedFd> {
        // CString
        let path_ptr = path.as_ptr();
        let path_len = path.len_with_nul().to_u64();

        // Call
        let fd =
            unsafe { self.open_file_raw(path_ptr, path_len, options).await? };

        // SAFETY: The fd is open.
        unsafe { OwnedFd::from_raw_fd(fd) }
    }

    /// # Safety
    ///
    /// The pointer's position, alignment, and size must be valid. Otherwise, it
    /// will be trapped in an isolated environment. In a non-isolated
    /// environment, unexpected behavior will occur.
    async unsafe fn open_file_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
        options: FileOptions,
    ) -> Result<RawFd>;

    #[inline]
    async fn open_file_with_statx(
        &self,
        path: &Path,
        options: FileOptions,
    ) -> Result<File> {
        use crate::fd::FromRawFd;

        // CString
        let path_ptr = path.as_ptr();
        let path_len = path.len_with_nul().to_u64();

        let file = unsafe {
            self.open_file_with_statx_raw(path_ptr, path_len, options)
                .await?
        };

        Ok(File {
            // SAFETY: The fd is open.
            fd: unsafe { OwnedFd::from_raw_fd(file.fd)? },
            metadata: file.metadata,
        })
    }

    /// # Safety
    ///
    /// The pointer's position, alignment, and size must be valid. Otherwise, it
    /// will be trapped in an isolated environment. In a non-isolated
    /// environment, unexpected behavior will occur.
    async unsafe fn open_file_with_statx_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
        options: FileOptions,
    ) -> Result<File<RawFd>>;

    #[cfg(all(feature = "alloc", unix))]
    async fn read_link(&self, path: &Path) -> Result<crate::path::PathBuf> {
        extern crate alloc;

        use alloc::vec::Vec;

        use crate::{
            path::PathBuf,
            primitive::{ShortPrimitive, U64Primitive},
        };

        // CString
        let path_ptr = path.as_ptr();
        let path_len = path.len_with_nul().to_u64();

        // Create a buffer
        let mut dst = Vec::<u8>::with_capacity(256);
        let dst_ptr = dst.as_mut_ptr().cast::<c_char>();
        let dst_len = dst.capacity().to_u64();

        loop {
            // Call
            let read = unsafe {
                read_link_raw(path_ptr, path_len, dst_ptr, dst_len)
                    .await?
                    .to_usize()
            };

            // Shrink
            unsafe {
                dst.set_len(read);
            }

            // Validate
            if read != dst.capacity() {
                dst.shrink_to_fit();
                // SAFETY: Valid file path
                return Ok(unsafe {
                    PathBuf::from_vec_without_nul_unchecked(dst)
                });
            }

            // Increase the capacity and try again
            dst.reserve(1)
        }
    }

    /// # Safety
    ///
    /// The pointer's position, alignment, and size must be valid. Otherwise, it
    /// will be trapped in an isolated environment. In a non-isolated
    /// environment, unexpected behavior will occur.
    async unsafe fn read_link_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
        dst_ptr: *mut c_char,
        dst_len: u64,
    ) -> Result<u64>;

    #[inline]
    async fn rmdir(&self, path: &Path) -> Result<()> {
        // CString
        let path_ptr = path.as_ptr();
        let path_len = path.len_with_nul().to_u64();

        // Call
        unsafe { self.rmdir_raw(path_ptr, path_len).await }
    }

    /// Atomically replaces the destination with a file on the same filesystem.
    #[inline]
    async fn rename(&self, source: &Path, destination: &Path) -> Result<()> {
        let source_ptr = source.as_ptr();
        let source_len = source.len_with_nul().to_u64();
        let destination_ptr = destination.as_ptr();
        let destination_len = destination.len_with_nul().to_u64();

        // Call
        unsafe {
            self.rename_raw(
                source_ptr,
                source_len,
                destination_ptr,
                destination_len,
            )
            .await
        }
    }

    /// # Safety
    ///
    /// Both pointers must describe valid NUL-terminated paths in guest memory.
    async unsafe fn rename_raw(
        &self,
        source_ptr: *const c_char,
        source_len: u64,
        destination_ptr: *const c_char,
        destination_len: u64,
    ) -> Result<()>;

    /// # Safety
    ///
    /// The pointer's position, alignment, and size must be valid. Otherwise, it
    /// will be trapped in an isolated environment. In a non-isolated
    /// environment, unexpected behavior will occur.
    async unsafe fn rmdir_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
    ) -> Result<()>;

    #[inline]
    async fn statx(&self, path: &Path) -> Result<FileMetadata> {
        // CString
        let path_ptr = path.as_ptr();
        let path_len = path.len_with_nul().to_u64();

        // Call
        unsafe { self.statx_raw(path_ptr, path_len).await }
    }

    /// # Safety
    ///
    /// The pointer's position, alignment, and size must be valid. Otherwise, it
    /// will be trapped in an isolated environment. In a non-isolated
    /// environment, unexpected behavior will occur.
    async unsafe fn statx_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
    ) -> Result<FileMetadata>;

    #[inline]
    async fn unlink(&self, path: &Path) -> Result<()> {
        // CString
        let path_ptr = path.as_ptr();
        let path_len = path.len_with_nul().to_u64();

        // Call
        unsafe { self.unlink_raw(path_ptr, path_len).await }
    }

    /// # Safety
    ///
    /// The pointer's position, alignment, and size must be valid. Otherwise, it
    /// will be trapped in an isolated environment. In a non-isolated
    /// environment, unexpected behavior will occur.
    async unsafe fn unlink_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
    ) -> Result<()>;
}
