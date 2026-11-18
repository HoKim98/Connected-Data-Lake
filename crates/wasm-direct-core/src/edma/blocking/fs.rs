use core::{
    ffi::{CStr, c_char},
    mem,
};

use crate::{
    consts,
    dylib::abi::CURRENT_GUEST,
    fd::RawFd,
    fs::{File, FileMetadata, FileOptions},
    primitive::ShortPrimitive,
    result::Result,
};
#[cfg(not(target_os = "macos"))]
use crate::{fs::OpenHow, primitive::Primitive};

#[inline]
pub(crate) const fn dirfd() -> RawFd {
    consts::AT_FDCWD | consts::AT_SYMLINK_NOFOLLOW
}

#[cfg(not(target_os = "macos"))]
#[inline]
pub(crate) const fn statx_flags() -> i32 {
    consts::AT_STATX_SYNC_AS_STAT
}

#[cfg(not(target_os = "macos"))]
#[inline]
pub(crate) const fn statx_mask() -> u32 {
    consts::STATX_BASIC_STATS | consts::STATX_BTIME
}

/// Answers the Darwin `open` flags for the Linux flag word a [`FileOptions`]
/// carries, the way the Windows eDMA reads that word.
///
/// Darwin numbers its flags apart from Linux and names no `O_NOATIME`, so
/// each named bit takes its Darwin flag and `O_NOATIME` leaves the word.
/// Darwin turns the page cache off per descriptor (`F_NOCACHE`), so the
/// `O_DIRECT` bit answers apart in the second field.
#[cfg(target_os = "macos")]
#[inline]
fn open_flags(options: FileOptions) -> (i32, bool) {
    let flags = options.flags();
    let base = FileOptions::default().flags();
    let direct = FileOptions::default().direct().flags() ^ base;
    let directory = FileOptions::default().directory().flags() ^ base;
    let no_follow = FileOptions::default().no_follow().flags() ^ base;
    let access = flags & consts::O_ACCMODE;
    let darwin = [
        (consts::linux::O_CREAT, consts::O_CREAT),
        (consts::linux::O_EXCL, consts::O_EXCL),
        (consts::linux::O_TRUNC, consts::O_TRUNC),
        (consts::linux::O_APPEND, consts::O_APPEND),
        (directory, consts::O_DIRECTORY),
        (no_follow, consts::O_NOFOLLOW),
    ]
    .into_iter()
    .filter(|&(linux, _)| flags & linux != 0)
    .fold(access | consts::O_CLOEXEC, |darwin, (_, flag)| {
        darwin | flag
    });
    (darwin, flags & direct != 0)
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
    #[inline]
    async unsafe fn device_control_raw(
        &self,
        _fd: RawFd,
        _code: u32,
        _src_ptr: *const ::core::ffi::c_void,
        _src_len: u64,
        _dst_ptr: *mut ::core::ffi::c_void,
        _dst_len: u64,
    ) -> Result<u64> {
        Err(crate::error::ErrorKind::Unsupported.into())
    }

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

        // Darwin holds a mode in a 16-bit `mode_t`, which the permission bits
        // fit whole.
        let mode = cfg_select! {
            target_os = "macos" => {
                crate::primitive::SplitPrimitive::low_half(mode & 0o0777)
            }
            _ => mode,
        };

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
                        & consts::S_IFMT
                        != consts::S_IFDIR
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
        let handle = cfg_select! {
            target_os = "macos" => {{
                let (flags, direct) = self::open_flags(options);
                move || unsafe {
                    // SAFETY: Valid parameters
                    let fd = ::libc::openat(
                        dirfd,
                        pathname,
                        flags,
                        crate::fs::FILE_MODE,
                    );
                    if fd != -1 && direct {
                        // SAFETY: the descriptor is open
                        ::libc::fcntl(fd, consts::F_NOCACHE, 1);
                    }
                    fd
                }
            }}
            _ => {{
                let flags = options.flags() | consts::O_CLOEXEC;
                move || unsafe {
                    if flags & consts::O_CREAT == consts::O_CREAT {
                        let how = OpenHow::new(flags);
                        let size = size_of::<OpenHow>();

                        // SAFETY: Valid parameters, and `openat2` answers
                        // either a file descriptor or a negated `errno`, both
                        // of which a `c_int` names whole.
                        ::libc::syscall(
                            consts::SYS_OPENAT2,
                            dirfd,
                            pathname,
                            &how,
                            size,
                        )
                        .to_i32_unchecked()
                    } else {
                        // SAFETY: Valid parameters
                        let fd = ::libc::openat(dirfd, pathname, flags);
                        if fd == -1
                            && *::libc::__errno_location() == consts::EPERM
                        {
                            // `O_NOATIME` belongs to the file owner
                            let flags = flags & !consts::O_NOATIME;

                            // SAFETY: Valid parameters
                            ::libc::openat(dirfd, pathname, flags)
                        } else {
                            fd
                        }
                    }
                }
            }}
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
        #[cfg(not(target_os = "macos"))]
        let pathname = c"".as_ptr();
        #[cfg(not(target_os = "macos"))]
        let flags = self::statx_flags() | consts::AT_EMPTY_PATH;
        #[cfg(not(target_os = "macos"))]
        let mask = self::statx_mask();
        let mut statx = mem::MaybeUninit::uninit();
        let statxbuf = statx.as_mut_ptr();
        let handle = cfg_select! {
            // Darwin names no `statx`, so `fstat` reads the open descriptor.
            target_os = "macos" => {
                move || unsafe {
                    // SAFETY: Valid parameters
                    ::libc::fstat(dirfd, statxbuf)
                }
            }
            _ => {
                move || unsafe {
                    // SAFETY: Valid parameters
                    ::libc::statx(dirfd, pathname, flags, mask, statxbuf)
                }
            }
        };
        if let Err(error) = super::asyncify::AsyncifyBuilder::default()
            .repeat(handle)
            .return_ok()
            .await
        {
            // Close
            if let Err(error) = super::pipe::close(fd).await {
                crate::tracing::warn!("failed to close a descriptor: {error}");
            }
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
        #[cfg(not(target_os = "macos"))]
        let flags = self::statx_flags();
        #[cfg(not(target_os = "macos"))]
        let mask = self::statx_mask();
        let mut statx = mem::MaybeUninit::uninit();
        let statxbuf = statx.as_mut_ptr();
        let handle = cfg_select! {
            // Darwin names no `statx`, so `fstatat` reads the path the way the
            // `statx` flags above read it.
            target_os = "macos" => {
                move || unsafe {
                    // SAFETY: Valid parameters
                    ::libc::fstatat(dirfd, pathname, statxbuf, 0)
                }
            }
            _ => {
                move || unsafe {
                    // SAFETY: Valid parameters
                    ::libc::statx(dirfd, pathname, flags, mask, statxbuf)
                }
            }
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
