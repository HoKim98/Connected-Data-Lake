extern crate alloc;

use alloc::vec::Vec;
use core::{ffi::c_char, mem, ptr};

use windows_sys::Win32::{
    Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE},
    Storage::FileSystem::*,
};

use crate::{
    builtins::pipe::Pipe,
    consts,
    error::{ErrorKind, bail},
    fd::RawFd,
    fs::{File, FileMetadata, FileOptions},
    result::Result,
};

impl crate::builtins::fs::Filesystem for super::LocalIocp {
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
        // validate the memory boundary
        // SAFETY: impl u8: Copy
        let src = unsafe {
            crate::dylib::abi::CURRENT_GUEST
                .map_slice_with_ptr(src_ptr.cast::<u8>(), src_len)?
        };
        // SAFETY: impl u8: Copy
        unsafe {
            crate::dylib::abi::CURRENT_GUEST
                .map_slice_with_ptr(dst_ptr.cast::<u8>(), dst_len)?
        };

        let fd = crate::fd::validate(fd)?;
        let Ok(len) = u32::try_from(dst_len) else {
            bail!(InvalidInput, "device control output past u32 bytes");
        };
        let make = move |_: &super::io::AsyncPipeState| {
            super::iocp::Entry::new(
                super::iocp::Operation::Control(code),
                Some(fd),
                src.to_vec(),
                dst_ptr.cast(),
                0,
                len,
            )
        };
        super::io::AsyncPipeBuilder::default()
            .nonblock(true)
            .total_bytes(dst_len)
            .repeat(make)
            .await
    }

    #[inline]
    async fn adopt(&self, fd: RawFd) -> Result<RawFd> {
        super::iocp::adopt(super::iocp::handle(fd))
    }

    #[inline]
    async fn flock(&self, fd: RawFd, operation: i32) -> Result<()> {
        let fd = crate::fd::validate(fd)?;
        let lock = operation & !consts::LOCK_NB;
        if !matches!(lock, consts::LOCK_EX | consts::LOCK_SH)
            && operation != consts::LOCK_UN
        {
            bail!(InvalidInput, "invalid file lock operation");
        }
        let flags = if operation & consts::LOCK_EX != 0 {
            LOCKFILE_EXCLUSIVE_LOCK
        } else {
            0
        } | if operation & consts::LOCK_NB != 0 {
            LOCKFILE_FAIL_IMMEDIATELY
        } else {
            0
        };
        let make = move |_: &super::io::AsyncPipeState| {
            let operation = if operation == consts::LOCK_UN {
                super::iocp::Operation::Unlock
            } else {
                super::iocp::Operation::Lock(flags)
            };
            super::iocp::Entry::new(
                operation,
                Some(fd),
                Vec::new(),
                ptr::null_mut(),
                0,
                1,
            )
        };
        super::io::AsyncPipeBuilder::default()
            .total_bytes(1u64)
            .repeat(make)
            .await
            .map(|_| ())
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    async fn fsync(&self, fd: RawFd) -> Result<()> {
        let fd = crate::fd::validate(fd)?;
        // SAFETY: The handle remains owned during the call.
        match unsafe { FlushFileBuffers(super::iocp::handle(fd)) } {
            0 => Err(super::iocp::last_error()),
            _ => Ok(()),
        }
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    async unsafe fn mkdir_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
        mode: u32,
        recursive: bool,
    ) -> Result<()> {
        // Validate path
        let path = validate_path(path_ptr, path_len)?;
        let _ = mode;

        // Handle recursive mkdir
        if recursive {
            let mut prefix = Vec::new();
            for (index, &byte) in path[..path.len() - 1].iter().enumerate() {
                prefix.push(byte);
                if !matches!(byte, 47 | 92) && index + 2 != path.len() {
                    continue;
                }
                if prefix.iter().all(|&byte| matches!(byte, 47 | 92))
                    || (prefix.len() == 3 && prefix[1] == 58)
                {
                    continue;
                }
                prefix.push(0);
                let result =
                    unsafe { CreateDirectoryW(prefix.as_ptr(), ptr::null()) };
                if result == 0 {
                    let error = super::iocp::last_error();
                    if error.kind() != &ErrorKind::AlreadyExists {
                        return Err(error);
                    }
                    let attributes =
                        unsafe { GetFileAttributesW(prefix.as_ptr()) };
                    if attributes == INVALID_FILE_ATTRIBUTES {
                        return Err(super::iocp::last_error());
                    }
                    if attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
                        return Err(ErrorKind::NotADirectory.into());
                    }
                }
                prefix.pop();
            }
            return Ok(());
        }

        // Call
        match unsafe { CreateDirectoryW(path.as_ptr(), ptr::null()) } {
            0 => Err(super::iocp::last_error()),
            _ => Ok(()),
        }
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    async unsafe fn open_file_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
        options: FileOptions,
    ) -> Result<RawFd> {
        // Validate path
        let path = validate_path(path_ptr, path_len)?;

        // Call
        let flags = options.flags();
        let mode = flags & consts::O_ACCMODE;
        let access = match mode {
            consts::O_RDONLY => GENERIC_READ,
            consts::O_WRONLY => GENERIC_WRITE,
            _ => GENERIC_READ | GENERIC_WRITE,
        };
        let append = flags & consts::O_APPEND;
        let read = mode == consts::O_RDWR;
        let access = if append != 0 && mode != consts::O_RDONLY {
            (if read { GENERIC_READ } else { 0 })
                | FILE_APPEND_DATA
                | FILE_READ_ATTRIBUTES
                | SYNCHRONIZE
        } else {
            access
        };
        let disposition = if flags & consts::O_CREAT != 0 {
            if flags & consts::O_EXCL != 0 {
                CREATE_NEW
            } else if flags & consts::O_TRUNC != 0 {
                CREATE_ALWAYS
            } else {
                OPEN_ALWAYS
            }
        } else if flags & consts::O_TRUNC != 0 {
            TRUNCATE_EXISTING
        } else {
            OPEN_EXISTING
        };
        let attributes = if flags
            & (FileOptions::default().direct().flags()
                ^ FileOptions::default().flags())
            != 0
        {
            FILE_FLAG_NO_BUFFERING
        } else {
            0
        };
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                disposition,
                FILE_FLAG_OVERLAPPED | FILE_FLAG_BACKUP_SEMANTICS | attributes,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(super::iocp::last_error());
        }
        match super::iocp::attach(handle) {
            Ok(fd) => Ok(fd),
            Err(error) => {
                unsafe { windows_sys::Win32::Foundation::CloseHandle(handle) };
                Err(error)
            }
        }
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    async unsafe fn open_file_with_statx_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
        options: FileOptions,
    ) -> Result<File<RawFd>> {
        // Open a file
        let fd =
            unsafe { self.open_file_raw(path_ptr, path_len, options).await? };

        // Call
        let metadata = self::metadata(fd);
        let metadata = match metadata {
            Ok(metadata) => metadata,
            Err(error) => {
                // Close
                if let Err(error) = self.close(fd).await {
                    crate::tracing::warn!(
                        "failed to close a descriptor: {error}"
                    );
                }
                return Err(error);
            }
        };
        Ok(File { fd, metadata })
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    async unsafe fn read_link_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
        dst_ptr: *mut c_char,
        dst_len: u64,
    ) -> Result<u64> {
        let _ = (path_ptr, path_len, dst_ptr, dst_len);
        bail!(Unsupported, "Windows reparse-point links are unavailable")
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
    async unsafe fn rename_raw(
        &self,
        source_ptr: *const c_char,
        source_len: u64,
        destination_ptr: *const c_char,
        destination_len: u64,
    ) -> Result<()> {
        // Validate paths
        let source = validate_path(source_ptr, source_len)?;
        let destination = validate_path(destination_ptr, destination_len)?;

        // Call
        match unsafe {
            MoveFileExW(
                source.as_ptr(),
                destination.as_ptr(),
                MOVEFILE_REPLACE_EXISTING,
            )
        } {
            0 => Err(super::iocp::last_error()),
            _ => Ok(()),
        }
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    async unsafe fn rmdir_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
    ) -> Result<()> {
        // Validate path
        let path = validate_path(path_ptr, path_len)?;

        // Call
        match unsafe { RemoveDirectoryW(path.as_ptr()) } {
            0 => Err(super::iocp::last_error()),
            _ => Ok(()),
        }
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    async unsafe fn statx_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
    ) -> Result<FileMetadata> {
        // Validate path
        let path = validate_path(path_ptr, path_len)?;

        // Call
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(super::iocp::last_error());
        }
        let metadata = self::metadata_handle(handle);
        unsafe { windows_sys::Win32::Foundation::CloseHandle(handle) };
        metadata
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    async unsafe fn unlink_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
    ) -> Result<()> {
        // Validate path
        let path = validate_path(path_ptr, path_len)?;

        // Call
        match unsafe { DeleteFileW(path.as_ptr()) } {
            0 => Err(super::iocp::last_error()),
            _ => Ok(()),
        }
    }
}

#[inline]
pub(crate) fn validate_path(ptr: *const c_char, len: u64) -> Result<Vec<u16>> {
    // validate the guest memory boundary
    // SAFETY: impl u8: Copy
    let data = ptr.cast::<u8>();
    let bytes = unsafe {
        crate::dylib::abi::CURRENT_GUEST.map_slice_with_ptr(data, len)?
    };

    // validate the C-style string
    let c_str = core::ffi::CStr::from_bytes_with_nul(bytes)?;
    Ok(c_str.to_str()?.encode_utf16().chain(Some(0)).collect())
}

#[inline]
fn metadata(fd: RawFd) -> Result<FileMetadata> {
    let fd = crate::fd::validate(fd)?;
    metadata_handle(super::iocp::handle(fd))
}

#[inline]
fn metadata_handle(
    handle: windows_sys::Win32::Foundation::HANDLE,
) -> Result<FileMetadata> {
    let mut statx = mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    let ret = unsafe { GetFileInformationByHandle(handle, statx.as_mut_ptr()) };
    if ret == 0 {
        return Err(super::iocp::last_error());
    }
    // SAFETY: The metadata is set.
    Ok(unsafe { statx.assume_init_ref() }.into())
}
