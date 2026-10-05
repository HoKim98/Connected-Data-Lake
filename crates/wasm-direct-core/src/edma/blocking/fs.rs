use core::{
    ffi::{CStr, c_char},
    mem,
};

use crate::{
    dylib::abi::CURRENT_GUEST,
    fd::RawFd,
    fs::{File, FileMetadata, FileOptions, OpenHow},
    primitive::{Primitive, ShortPrimitive},
    result::Result,
};

#[inline]
pub(crate) const fn dirfd() -> RawFd {
    ::libc::AT_FDCWD | ::libc::AT_SYMLINK_NOFOLLOW
}

#[inline]
pub(crate) const fn statx_flags() -> i32 {
    ::libc::AT_STATX_SYNC_AS_STAT
}

#[inline]
pub(crate) const fn statx_mask() -> u32 {
    ::libc::STATX_BASIC_STATS | ::libc::STATX_BTIME
}

#[inline]
pub(crate) fn validate_path<'a>(
    ptr: *const c_char,
    len: u64,
) -> Result<&'a CStr> {
    // validate the guest memory boundary
    // SAFETY: impl u8: Copy
    let data = ptr.cast::<u8>();
    let bytes = unsafe { CURRENT_GUEST.map_slice_with_ptr(data, len)? };

    // validate the C-style string
    let c_str = CStr::from_bytes_with_nul(bytes)?;
    Ok(c_str)
}

#[::wasm_direct_bindgen::attribute_blocking]
impl crate::builtins::fs::Filesystem for super::Blocking {
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
    #[inline]
    async fn flock(&self, fd: RawFd, operation: i32) -> Result<()> {
        let fd = crate::fd::validate(fd)?;
        let handle = move || unsafe {
            // SAFETY: Valid parameters
            ::libc::flock(fd, operation)
        };
        super::asyncify::AsyncifyBuilder::default()
            .repeat(handle)
            .return_ok()
            .await
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
    #[inline]
    async fn fsync(&self, fd: RawFd) -> Result<()> {
        let fd = crate::fd::validate(fd)?;
        let handle = move || unsafe {
            // SAFETY: Valid parameters
            ::libc::fsync(fd)
        };
        super::asyncify::AsyncifyBuilder::default()
            .repeat(handle)
            .return_ok()
            .await
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
    async unsafe fn mkdir_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
        mode: u32,
        recursive: bool,
    ) -> Result<()> {
        // Validate path
        let path = validate_path(path_ptr, path_len)?;

        // Handle recursive mkdir
        if recursive {
            extern crate alloc;
            use crate::error::{Error, ErrorKind};

            let mut prefix = alloc::vec::Vec::new();
            let bytes = path.to_bytes();
            for (index, &byte) in bytes.iter().enumerate() {
                prefix.push(byte);
                if byte != b'/' && index + 1 != bytes.len() {
                    continue;
                }
                if prefix.iter().all(|&byte| byte == b'/') {
                    continue;
                }
                prefix.push(0);
                let name = prefix.as_ptr().cast();
                // SAFETY: prefix owns the NUL-terminated path for this call.
                let result = unsafe { ::libc::mkdir(name, mode & 0o0777) };
                if result != 0 {
                    let error = Error::last_os_error();
                    if error.kind() != &ErrorKind::AlreadyExists {
                        return Err(error);
                    }
                    let mut metadata =
                        mem::MaybeUninit::<::libc::stat>::uninit();
                    // SAFETY: both pointers remain live and stat initializes
                    // metadata.
                    if unsafe { ::libc::stat(name, metadata.as_mut_ptr()) } != 0
                    {
                        return Err(Error::last_os_error());
                    }
                    // SAFETY: stat succeeded.
                    if unsafe { metadata.assume_init() }.st_mode
                        & ::libc::S_IFMT
                        != ::libc::S_IFDIR
                    {
                        return Err(ErrorKind::NotADirectory.into());
                    }
                }
                prefix.pop();
            }
            return Ok(());
        }

        let path = path.as_ptr();
        let mode = mode & 0o0777;
        let handle = move || unsafe {
            // SAFETY: Valid parameters
            ::libc::mkdir(path, mode)
        };
        super::asyncify::AsyncifyBuilder::default()
            .repeat(handle)
            .return_ok()
            .await
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
    async unsafe fn open_file_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
        options: FileOptions,
    ) -> Result<RawFd> {
        // Validate path
        let path = validate_path(path_ptr, path_len)?;

        // Call
        let dirfd = dirfd();
        let pathname = path.as_ptr();
        let flags = options.flags() | ::libc::O_CLOEXEC;
        let handle = move || unsafe {
            if flags & ::libc::O_CREAT == ::libc::O_CREAT {
                let how = OpenHow::new(flags);
                let size = size_of::<OpenHow>();

                // SAFETY: Valid parameters, and `openat2` answers either a
                // file descriptor or a negated `errno`, both of which a
                // `c_int` names whole.
                ::libc::syscall(
                    ::libc::SYS_openat2,
                    dirfd,
                    pathname,
                    &how,
                    size,
                )
                .to_i32_unchecked()
            } else {
                // SAFETY: Valid parameters
                let fd = ::libc::openat(dirfd, pathname, flags);
                if fd == -1 && *::libc::__errno_location() == ::libc::EPERM {
                    // `O_NOATIME` belongs to the file owner
                    let flags = flags & !::libc::O_NOATIME;

                    // SAFETY: Valid parameters
                    ::libc::openat(dirfd, pathname, flags)
                } else {
                    fd
                }
            }
        };
        super::asyncify::AsyncifyBuilder::default()
            .repeat(handle)
            .return_fd()
            .await
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
    async unsafe fn open_file_with_statx_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
        options: FileOptions,
    ) -> Result<File<RawFd>> {
        // Open a file
        let fd = unsafe { open_file_raw(path_ptr, path_len, options).await? };

        // Call
        let dirfd = fd;
        let pathname = c"".as_ptr();
        let flags = self::statx_flags() | ::libc::AT_EMPTY_PATH;
        let mask = self::statx_mask();
        let mut statx = mem::MaybeUninit::uninit();
        let statxbuf = statx.as_mut_ptr();
        let handle = move || unsafe {
            // SAFETY: Valid parameters
            ::libc::statx(dirfd, pathname, flags, mask, statxbuf)
        };
        if let Err(error) = super::asyncify::AsyncifyBuilder::default()
            .repeat(handle)
            .return_ok()
            .await
        {
            // Close
            let _ = super::pipe::close(fd).await;
            return Err(error);
        }

        // SAFETY: The metadata is set.
        let statx = unsafe { statx.assume_init_ref() };
        let metadata = statx.into();

        Ok(File { fd, metadata })
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
    async unsafe fn read_link_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
        dst_ptr: *mut c_char,
        dst_len: u64,
    ) -> Result<u64> {
        // Validate path
        let path = validate_path(path_ptr, path_len)?;

        // Call
        let path = path.as_ptr();
        let buf = dst_ptr;
        let bufsz = dst_len.to_usize();
        let handle = move || unsafe {
            // SAFETY: Valid parameters
            ::libc::readlink(path, buf, bufsz)
        };
        super::asyncify::AsyncifyBuilder::default()
            .repeat(handle)
            .return_u64()
            .await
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
        let source = validate_path(source_ptr, source_len)?;
        let destination = validate_path(destination_ptr, destination_len)?;
        let handle = move || unsafe {
            // SAFETY: Both paths were checked against the current guest and
            // remain borrowed until the system call finishes.
            ::libc::rename(source.as_ptr(), destination.as_ptr())
        };
        super::asyncify::AsyncifyBuilder::default()
            .repeat(handle)
            .return_ok()
            .await
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
    async unsafe fn rmdir_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
    ) -> Result<()> {
        // Validate path
        let path = validate_path(path_ptr, path_len)?;

        // Call
        let path = path.as_ptr();
        let handle = move || unsafe {
            // SAFETY: Valid parameters
            ::libc::rmdir(path)
        };
        super::asyncify::AsyncifyBuilder::default()
            .repeat(handle)
            .return_ok()
            .await
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
    async unsafe fn statx_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
    ) -> Result<FileMetadata> {
        // Validate path
        let path = validate_path(path_ptr, path_len)?;

        // Call
        let dirfd = dirfd();
        let pathname = path.as_ptr();
        let flags = self::statx_flags();
        let mask = self::statx_mask();
        let mut statx = mem::MaybeUninit::uninit();
        let statxbuf = statx.as_mut_ptr();
        let handle = move || unsafe {
            // SAFETY: Valid parameters
            ::libc::statx(dirfd, pathname, flags, mask, statxbuf)
        };
        super::asyncify::AsyncifyBuilder::default()
            .repeat(handle)
            .return_ok()
            .block_once()?;

        // SAFETY: The metadata is set.
        let statx = unsafe { statx.assume_init_ref() };
        let metadata = statx.into();
        Ok(metadata)
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
    async unsafe fn unlink_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
    ) -> Result<()> {
        // Validate path
        let path = validate_path(path_ptr, path_len)?;

        // Call
        let path = path.as_ptr();
        let handle = move || unsafe {
            // SAFETY: Valid parameters
            ::libc::unlink(path)
        };
        super::asyncify::AsyncifyBuilder::default()
            .repeat(handle)
            .return_ok()
            .await
    }
}
