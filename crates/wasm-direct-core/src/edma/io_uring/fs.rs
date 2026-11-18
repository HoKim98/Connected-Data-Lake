use core::{ffi::c_char, mem};

use io_uring::{opcode, types};

use crate::{
    builtins::pipe::Pipe,
    consts,
    edma::blocking::fs::{dirfd, statx_flags, statx_mask, validate_path},
    fd::RawFd,
    fs::{FILE_MODE, File, FileMetadata, FileOptions},
    result::Result,
};

impl crate::builtins::fs::Filesystem for super::LocalIoUring {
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

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    async fn fsync(&self, fd: RawFd) -> Result<()> {
        let fd = types::Fd(crate::fd::validate(fd)?);
        let entry = opcode::Fsync::new(fd).build();
        let ret = super::try_block_on(entry).await?;
        debug_assert_eq!(ret, 0); // SUCCESS
        Ok(())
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
        // Handle recursive mkdir
        if recursive {
            // TODO: To be implemented!
            return unsafe {
                crate::edma::blocking::fs::mkdir_raw(
                    path_ptr, path_len, mode, recursive,
                )
            }
            .await;
        }

        // Validate path
        let path = validate_path(path_ptr, path_len)?;

        let dirfd = types::Fd(dirfd());
        let pathname = path.as_ptr();
        let mode = mode & 0o0777;
        let entry = opcode::MkDirAt::new(dirfd, pathname).mode(mode).build();
        let ret = super::try_block_on(entry).await?;
        debug_assert_eq!(ret, 0); // SUCCESS
        Ok(())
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
        let dirfd = types::Fd(dirfd());
        let pathname = path.as_ptr();
        let flags = options.flags() | consts::O_CLOEXEC;
        if flags & consts::O_CREAT == consts::O_CREAT {
            let how = types::OpenHow::new()
                .flags(i64::from(flags).cast_unsigned())
                .mode(const { FILE_MODE.into() });
            let entry = opcode::OpenAt2::new(dirfd, pathname, &how).build();
            super::try_block_on(entry).await
        } else {
            // `O_NOATIME` belongs to the file owner
            let flags = flags & !consts::O_NOATIME;
            let entry =
                opcode::OpenAt::new(dirfd, pathname).flags(flags).build();
            super::try_block_on(entry).await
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
        let dirfd = types::Fd(fd);
        let pathname = c"".as_ptr();
        let flags = statx_flags() | consts::AT_EMPTY_PATH;
        let mask = statx_mask();
        let mut statx = mem::MaybeUninit::<::libc::statx>::uninit();
        let statxbuf = statx.as_mut_ptr().cast::<types::statx>();
        let entry = opcode::Statx::new(dirfd, pathname, statxbuf)
            .flags(flags)
            .mask(mask)
            .build();
        let ret = match super::try_block_on(entry).await {
            Ok(ret) => ret,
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
        debug_assert_eq!(ret, 0); // SUCCESS

        // SAFETY: The metadata is set.
        let statx = unsafe { statx.assume_init_ref() };
        let metadata = statx.into();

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
        unsafe {
            crate::edma::blocking::fs::read_link_raw(
                path_ptr, path_len, dst_ptr, dst_len,
            )
        }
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
        unsafe {
            crate::edma::blocking::fs::rename_raw(
                source_ptr,
                source_len,
                destination_ptr,
                destination_len,
            )
            .await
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
        let dirfd = types::Fd(dirfd());
        let pathname = path.as_ptr();
        let entry = opcode::UnlinkAt::new(dirfd, pathname)
            .flags(consts::AT_REMOVEDIR)
            .build();
        let ret = super::try_block_on(entry).await?;
        debug_assert_eq!(ret, 0); // SUCCESS
        Ok(())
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
        let dirfd = types::Fd(dirfd());
        let pathname = path.as_ptr();
        let flags = statx_flags();
        let mask = statx_mask();
        let mut statx = mem::MaybeUninit::<::libc::statx>::uninit();
        let statxbuf = statx.as_mut_ptr().cast::<types::statx>();
        let entry = opcode::Statx::new(dirfd, pathname, statxbuf)
            .flags(flags)
            .mask(mask)
            .build();
        let ret = super::try_block_on(entry).await?;
        debug_assert_eq!(ret, 0); // SUCCESS

        // SAFETY: The metadata is set.
        let statx = unsafe { statx.assume_init_ref() };
        let metadata = statx.into();
        Ok(metadata)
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
        let dirfd = types::Fd(dirfd());
        let pathname = path.as_ptr();
        let entry = opcode::UnlinkAt::new(dirfd, pathname).build();
        let ret = super::try_block_on(entry).await?;
        debug_assert_eq!(ret, 0); // SUCCESS
        Ok(())
    }
}
