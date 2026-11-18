#[cfg(feature = "alloc")]
extern crate alloc;

use core::{
    ffi::{CStr, FromBytesUntilNulError},
    fmt,
};

use jiff::Timestamp;
use zerocopy::{Immutable, KnownLayout};

pub use crate::consts::fs::{DIR_MODE, FILE_MODE};
#[cfg(feature = "builtins-fs")]
use crate::path::Path;
use crate::time::Duration;
#[cfg(feature = "builtins-pipe")]
use crate::{fd, result::Result};

macro libc($field:ident = $value:expr) {
    const {
        let value = $value;
        #[cfg(all(feature = "sys", not(target_os = "macos"), unix))]
        assert!(value == ::libc::$field, "invalid directory type");
        value
    }
}

/// An enumeration for supported file types.
#[derive(Copy, Clone, Debug, KnownLayout, Immutable)]
#[repr(C)]
pub enum FileType {
    /// An unsupported file.
    Unsupported,
    /// A FIFO pipe.
    Pipe,
    /// A character device.
    CharDevice,
    /// A directory.
    Directory,
    /// A block device.
    BlockDevice,
    /// A regular file.
    File,
    /// A symbolic link.
    Symlink,
    /// A socket.
    Socket,
}

/// Instructions on how to open a file.
#[derive(Copy, Clone, Debug, Default)]
#[repr(C)]
pub struct OpenHow {
    pub(crate) flags: u64,
    mode: u64,
    resolve: u64,
}

impl OpenHow {
    /// Creates a new [`OpenHow`] with given `flags`.
    #[inline]
    pub const fn new(flags: i32) -> Self {
        Self {
            flags: i64::from(flags).cast_unsigned(),
            mode: const { FILE_MODE.into() },
            resolve: 0,
        }
    }

    /// Returns the inner `flags`.
    ///
    /// The `open_how` ABI declares a 64-bit field and [`Self::new`] widens the
    /// caller's flag word into it, so the word lives in the less significant
    /// half and this answers that half. The two directions are one
    /// conversion read forwards and backwards, and neither loses a bit.
    #[cfg(feature = "sys")]
    #[inline]
    pub const fn flags(&self) -> i32 {
        use crate::primitive::SplitPrimitive;

        self.flags.low_half().cast_signed()
    }
}

/// A directory entry instance.
#[derive(Copy, Clone, KnownLayout, Immutable)]
#[repr(C)]
pub struct DirEntry {
    name: [u8; 256],
    ty: u8,
}

#[cfg(all(feature = "sys", unix))]
const impl From<&::libc::dirent> for DirEntry {
    #[inline]
    fn from(value: &::libc::dirent) -> Self {
        use core::mem;

        Self {
            // SAFETY: `dirent::d_name` is 256 one-byte `c_char` values on
            // every supported Linux target. `c_char` is signed on x86_64 and
            // unsigned on aarch64, while the bytes and array layout agree.
            name: unsafe { mem::transmute_copy(&value.d_name) },
            ty: value.d_type,
        }
    }
}

#[cfg(all(feature = "edma-windows", windows))]
impl TryFrom<&windows_sys::Win32::Storage::FileSystem::WIN32_FIND_DATAW>
    for DirEntry
{
    type Error = crate::error::Error;

    #[inline]
    fn try_from(
        value: &::windows_sys::Win32::Storage::FileSystem::WIN32_FIND_DATAW,
    ) -> crate::result::Result<Self> {
        use alloc::string::String;

        use crate::error::ErrorKind;

        let length = value
            .cFileName
            .iter()
            .position(|&unit| unit == 0)
            .ok_or(ErrorKind::InvalidData)?;
        let name = String::from_utf16(&value.cFileName[..length])
            .map_err(|_| ErrorKind::InvalidData)?;
        if name.len() >= 256 {
            return Err(ErrorKind::InvalidInput.into());
        }

        let mut name_bytes = [0; 256];
        name_bytes[..name.len()].copy_from_slice(name.as_bytes());

        let ty = if value.dwFileAttributes & 1024 != 0 {
            10
        } else if value.dwFileAttributes & 16 != 0 {
            4
        } else {
            8
        };
        Ok(Self {
            name: name_bytes,
            ty,
        })
    }
}

impl fmt::Debug for DirEntry {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirEntry")
            .field("name", &self.name())
            .field("ty", &self.ty)
            .finish()
    }
}

impl DirEntry {
    /// Returns `true` if the entry refers to a FIFO pipe.
    #[inline]
    pub const fn is_pipe(&self) -> bool {
        self.ty == libc!(DT_FIFO = 1)
    }

    /// Returns `true` if the entry refers to a character device.
    #[inline]
    pub const fn is_cdev(&self) -> bool {
        self.ty == libc!(DT_CHR = 2)
    }

    /// Returns `true` if the entry refers to a directory.
    #[inline]
    pub const fn is_dir(&self) -> bool {
        self.ty == libc!(DT_DIR = 4)
    }

    /// Returns `true` if the entry refers to a block device.
    #[inline]
    pub const fn is_bdev(&self) -> bool {
        self.ty == libc!(DT_BLK = 6)
    }

    /// Returns `true` if the entry refers to a regular file.
    #[inline]
    pub const fn is_file(&self) -> bool {
        self.ty == libc!(DT_REG = 8)
    }

    /// Returns `true` if the entry refers to a symbolic link.
    #[inline]
    pub const fn is_symlink(&self) -> bool {
        self.ty == libc!(DT_LNK = 10)
    }

    /// Returns `true` if the entry refers to a socket.
    #[inline]
    pub const fn is_socket(&self) -> bool {
        self.ty == libc!(DT_SOCK = 12)
    }

    /// Returns the entry file name.
    #[inline]
    pub const fn name(
        &self,
    ) -> ::core::result::Result<&CStr, FromBytesUntilNulError> {
        CStr::from_bytes_until_nul(&self.name)
    }

    /// Returns a corresponding [`FileType`].
    #[inline]
    pub const fn ty(&self) -> FileType {
        match self.ty {
            1 => {
                debug_assert!(self.is_pipe());
                FileType::Pipe
            }
            2 => {
                debug_assert!(self.is_cdev());
                FileType::CharDevice
            }
            4 => {
                debug_assert!(self.is_dir());
                FileType::Directory
            }
            6 => {
                debug_assert!(self.is_bdev());
                FileType::BlockDevice
            }
            8 => {
                debug_assert!(self.is_file());
                FileType::File
            }
            10 => {
                debug_assert!(self.is_symlink());
                FileType::Symlink
            }
            12 => {
                debug_assert!(self.is_socket());
                FileType::Socket
            }
            // Unsupported
            _ => FileType::Unsupported,
        }
    }
}

#[derive(Copy, Clone, Debug, KnownLayout, Immutable)]
#[repr(C)]
pub struct FileMetadata {
    pub mode: u32,
    pub mtime: Duration,
    pub size: u64,
}

#[cfg(all(feature = "sys", not(target_os = "macos"), unix))]
impl From<::libc::stat64> for FileMetadata {
    #[inline]
    fn from(value: ::libc::stat64) -> Self {
        use crate::primitive::{Primitive, SignedPrimitive};

        Self {
            mode: value.st_mode,
            mtime: {
                let secs = value.st_mtime;
                // SAFETY: `st_mtime_nsec` is the sub-second part of a
                // timestamp, which the kernel keeps below one second and an
                // `i32` therefore holds whole.
                let nsecs = unsafe { value.st_mtime_nsec.to_i32_unchecked() };
                Duration::new_unchecked(secs, nsecs)
            },
            size: value.st_size.to_unsigned(),
        }
    }
}

#[cfg(all(feature = "sys", target_os = "macos"))]
impl From<&::libc::stat> for FileMetadata {
    #[inline]
    fn from(value: &::libc::stat) -> Self {
        use crate::primitive::{Primitive, SignedPrimitive};

        Self {
            mode: value.st_mode.into(),
            mtime: {
                let secs = value.st_mtime;
                // SAFETY: `st_mtime_nsec` is the sub-second part of a
                // timestamp, which the kernel keeps below one second and an
                // `i32` therefore holds whole.
                let nsecs = unsafe { value.st_mtime_nsec.to_i32_unchecked() };
                Duration::new_unchecked(secs, nsecs)
            },
            size: value.st_size.to_unsigned(),
        }
    }
}

#[cfg(all(feature = "sys", not(target_os = "macos"), unix))]
impl From<&::libc::statx> for FileMetadata {
    #[inline]
    fn from(value: &::libc::statx) -> Self {
        use crate::primitive::UnsignedPrimitive;

        Self {
            mode: value.stx_mode.into(),
            mtime: {
                let secs = value.stx_mtime.tv_sec;
                let nsecs = value.stx_mtime.tv_nsec.to_signed();
                Duration::new_unchecked(secs, nsecs)
            },
            size: value.stx_size,
        }
    }
}

#[cfg(all(feature = "edma-windows", windows))]
impl
    From<&::windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION>
    for FileMetadata
{
    #[inline]
    fn from(
        value: &::windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION,
    ) -> Self {
        use crate::primitive::{Primitive, SplitPrimitive, U64Primitive};

        let ticks = u64::from_halves(
            value.ftLastWriteTime.dwHighDateTime,
            value.ftLastWriteTime.dwLowDateTime,
        );
        let mode = if value.dwFileAttributes & 1024 != 0 {
            0o12_0000
        } else if value.dwFileAttributes & 16 != 0 {
            0o4_0000
        } else {
            0o10_0000
        };

        Self {
            mode: mode
                | if value.dwFileAttributes & 1 != 0 {
                    0o444
                } else {
                    0o644
                },
            mtime: Duration::new_unchecked(
                (ticks / 10_000_000).to_i64() - 11_644_473_600,
                ((ticks % 10_000_000) * 100).try_to_i32().unwrap(),
            ),
            size: u64::from_halves(value.nFileSizeHigh, value.nFileSizeLow),
        }
    }
}

impl FileMetadata {
    /// An unsized file metadata.
    pub const PIPE: Self = Self {
        mode: 0o777,
        mtime: Duration::UNIX_EPOCH,
        size: u64::MAX,
    };

    /// Returns `true` if the metadata refers to a FIFO pipe.
    #[inline]
    pub const fn is_pipe(&self) -> bool {
        const IF: u32 = libc!(S_IFIFO = 0o1_0000);
        self.mode & IF == IF
    }

    /// Returns `true` if the metadata refers to a character device.
    #[inline]
    pub const fn is_cdev(&self) -> bool {
        const IF: u32 = libc!(S_IFCHR = 0o2_0000);
        self.mode & IF == IF
    }

    /// Returns `true` if the metadata refers to a directory.
    #[inline]
    pub const fn is_dir(&self) -> bool {
        const IF: u32 = libc!(S_IFDIR = 0o4_0000);
        self.mode & IF == IF
    }

    /// Returns `true` if the metadata refers to a block device.
    #[inline]
    pub const fn is_bdev(&self) -> bool {
        const IF: u32 = libc!(S_IFBLK = 0o6_0000);
        self.mode & IF == IF
    }

    /// Returns `true` if the metadata refers to a regular file.
    #[inline]
    pub const fn is_file(&self) -> bool {
        const IF: u32 = libc!(S_IFREG = 0o10_0000);
        self.mode & IF == IF
    }

    /// Returns `true` if the metadata refers to a symbolic link.
    #[inline]
    pub const fn is_symlink(&self) -> bool {
        const IF: u32 = libc!(S_IFLNK = 0o12_0000);
        self.mode & IF == IF
    }

    /// Returns `true` if the metadata refers to a socket.
    #[inline]
    pub const fn is_socket(&self) -> bool {
        const IF: u32 = libc!(S_IFSOCK = 0o14_0000);
        self.mode & IF == IF
    }

    /// Returns the last-modified timestamp.
    #[inline]
    pub fn last_modified(
        &self,
    ) -> ::core::result::Result<Timestamp, ::jiff::Error> {
        self.mtime.try_into()
    }

    /// Returns a corresponding [`FileType`].
    #[inline]
    pub const fn ty(&self) -> FileType {
        const MASK: u32 = libc!(S_IFMT = 0o17_0000);
        match self.mode & MASK {
            0o1_0000 => {
                debug_assert!(self.is_pipe());
                FileType::Pipe
            }
            0o2_0000 => {
                debug_assert!(self.is_cdev());
                FileType::CharDevice
            }
            0o4_0000 => {
                debug_assert!(self.is_dir());
                FileType::Directory
            }
            0o6_0000 => {
                debug_assert!(self.is_bdev());
                FileType::BlockDevice
            }
            0o10_0000 => {
                debug_assert!(self.is_file());
                FileType::File
            }
            0o12_0000 => {
                debug_assert!(self.is_symlink());
                FileType::Symlink
            }
            0o14_0000 => {
                debug_assert!(self.is_socket());
                FileType::Socket
            }
            // Unsupported
            _ => FileType::Unsupported,
        }
    }
}

#[cfg(feature = "builtins-pipe")]
#[derive(Copy, Clone, Debug)]
pub struct File<Fd = fd::OwnedFd> {
    pub fd: Fd,
    pub metadata: FileMetadata,
}

#[cfg(feature = "builtins-pipe")]
const impl<T> fd::AsRawFd for File<T>
where
    T: [const] fd::AsRawFd,
{
    #[inline]
    fn as_raw_fd(&self) -> fd::RawFd {
        self.fd.as_raw_fd()
    }
}

#[cfg(feature = "builtins-pipe")]
const impl<T> fd::IntoRawFd for File<T>
where
    T: [const] fd::IntoRawFd + [const] ::core::marker::Destruct,
{
    #[inline]
    fn into_raw_fd(self) -> fd::RawFd {
        self.fd.into_raw_fd()
    }
}

#[cfg(feature = "builtins-fs")]
impl File {
    /// Creates a [`File`], replacing an older one.
    #[cfg(feature = "alloc")]
    #[inline]
    pub async fn create(path: &Path, mkdir: bool) -> Result<Self> {
        // mkdir
        if mkdir && let Some(path) = path.parent() {
            let path: crate::path::PathBuf = path.try_into()?;
            let mode = 0o755;
            let recursive = true;
            crate::builtins::fs::mkdir(&path, mode, recursive).await?;
        }

        // open
        let options = FileOptions::default().create().write_only();
        Self::open(path, options).await
    }

    /// Opens a [`File`].
    #[inline]
    pub async fn open(path: &Path, options: FileOptions) -> Result<Self> {
        crate::builtins::fs::open_file_with_statx(path, options).await
    }
}

#[cfg(all(feature = "alloc", feature = "builtins-pipe"))]
impl<T> File<T>
where
    T: fd::AsRawFd,
{
    /// Copies the file to the corresponding `path`.
    #[cfg(feature = "builtins-fs")]
    pub async fn copy_to(&self, path: &Path) -> Result<u64> {
        use crate::fd::{AsRawFd, IntoRawFd};

        // Open
        let options = FileOptions::default().create().write_only();
        let fd = crate::builtins::fs::open_file(path, options).await?;

        // Splice
        let offset = 0;
        let result = self.copy_to_pipe(fd.as_raw_fd(), offset).await;

        // Close
        let fd = fd.into_raw_fd();
        let closed = crate::builtins::pipe::close(fd).await;

        // Return
        let count = result?;
        closed?;
        Ok(count)
    }

    /// Copies the file to the corresponding `fd`.
    #[cfg(feature = "builtins-pipe")]
    #[inline]
    pub async fn copy_to_pipe(
        &self,
        dst: crate::fd::RawFd,
        dst_offset: i64,
    ) -> Result<u64> {
        let src = self.fd.as_raw_fd();
        let src_offset = 0;
        let count = self.metadata.size;
        crate::builtins::pipe::copy_piped(
            src, src_offset, dst, dst_offset, count,
        )
        .await
    }

    /// Flushes the whole data.
    #[cfg(feature = "builtins-fs")]
    #[inline]
    pub async fn flush(&self) -> Result<()> {
        let fd = self.fd.as_raw_fd();
        crate::builtins::fs::fsync(fd).await
    }

    /// Reads the whole data.
    pub async fn read(&self) -> Result<alloc::vec::Vec<u8>> {
        use alloc::vec::Vec;

        use crate::primitive::Primitive;

        // Init
        let count = self.metadata.size;
        let offset = 0;
        let mut buf = Vec::<u8>::with_capacity(count.to_usize_or_max());

        // Call
        self.read_buf(&mut buf, offset, count).await?;

        // Return
        Ok(buf)
    }

    /// Reads some data to the given buffer.
    #[inline]
    pub async fn read_buf<B>(
        &self,
        dst: &mut B,
        offset: i64,
        count: u64,
    ) -> Result<u64>
    where
        B: crate::buf::BufDyn<Item = u8>,
    {
        use crate::primitive::UnsignedPrimitive;

        let src = self.fd.as_raw_fd();
        let src_offset = offset.min(self.metadata.size.to_signed());
        let count = count.min(self.metadata.size);
        let nonblock = false;
        crate::builtins::pipe::pread(src, src_offset, dst, count, nonblock)
            .await
    }

    /// Reads the whole data as a `JSON`.
    #[cfg(feature = "serde-json")]
    #[inline]
    pub async fn read_to_json<R>(&self) -> Result<R>
    where
        R: ::serde::de::DeserializeOwned,
    {
        let src = self.read().await?;
        let dst = ::serde_json::from_slice(&src)?;
        Ok(dst)
    }

    /// Reads the whole data as a string.
    pub async fn read_to_string(&self) -> Result<alloc::string::String> {
        use alloc::string::String;

        use crate::primitive::{Primitive, U64Primitive};

        let count = self.metadata.size.to_usize_or_max();
        let mut dst = String::with_capacity(count);
        let mut offset: usize = 0;
        while let Some(remaining) = count.checked_sub(offset)
            && remaining > 0
        {
            // Call
            let src = self.fd.as_raw_fd();
            let src_offset = offset.to_i64();
            let dst = unsafe { dst.as_mut_vec() };
            let count = remaining.to_u64();
            let nonblock = true;
            let read = crate::builtins::pipe::pread(
                src, src_offset, dst, count, nonblock,
            )
            .await?;

            // Validate
            let appended = &dst[offset..];
            if str::from_utf8(appended).is_err() {
                crate::error::bail!(
                    InvalidData,
                    "stream did not contain valid UTF-8"
                )
            }

            // Step
            offset = offset.saturating_add(read.to_usize_or_max());
        }
        Ok(dst)
    }

    /// Write the whole data.
    #[inline]
    pub async fn write_all<B>(&self, src: B) -> Result<u64>
    where
        B: crate::buf::Buf<Item = u8>,
    {
        let offset = 0;
        self.write_to(offset, src).await
    }

    /// Write the whole data from the given offset.
    #[inline]
    pub async fn write_to<B>(&self, offset: i64, src: B) -> Result<u64>
    where
        B: crate::buf::Buf<Item = u8>,
    {
        use crate::primitive::U64Primitive;

        // Call
        let dst = self.fd.as_raw_fd();
        let dst_offset = offset;
        let count = src.len().to_u64();
        let nonblock = false;
        crate::builtins::pipe::pwrite(src, dst, dst_offset, count, nonblock)
            .await
    }
}

#[cfg(feature = "builtins-pipe")]
impl<T> File<T>
where
    T: fd::IntoRawFd,
{
    /// Closes the file.
    #[inline]
    pub async fn close(self) -> Result<()> {
        let fd = fd::IntoRawFd::into_raw_fd(self);
        crate::builtins::pipe::close(fd).await
    }

    /// Forgets about the fd lifetime.
    #[inline]
    pub fn forget(self) -> File<fd::RawFd> {
        let Self { fd, metadata } = self;
        File {
            fd: fd.into_raw_fd(),
            metadata,
        }
    }
}

type RawFileOptions = i32;

#[derive(Copy, Clone, Debug, PartialEq, Eq, KnownLayout, Immutable)]
#[repr(transparent)]
pub struct FileOptions {
    flags: RawFileOptions,
}

// Validate the memory layout
const _: () = {
    assert!(size_of::<FileOptions>() == size_of::<RawFileOptions>());
    assert!(align_of::<FileOptions>() == align_of::<RawFileOptions>());
};

const impl Default for FileOptions {
    #[inline]
    fn default() -> Self {
        Self {
            flags: libc!(O_NOATIME = 0o1000000),
        }
    }
}

#[cfg(feature = "runtime")]
const impl crate::runtime::KnownType for FileOptions {
    const GENERIC: crate::runtime::GenericType =
        <RawFileOptions as crate::runtime::KnownType>::GENERIC;
}

impl FileOptions {
    #[inline]
    pub const fn append(self) -> Self {
        let Self { flags } = self;
        Self {
            flags: flags | libc!(O_APPEND = 1024) | libc!(O_TRUNC = 512),
        }
    }

    #[inline]
    pub const fn create(self) -> Self {
        let Self { flags } = self;
        Self {
            flags: flags | libc!(O_CREAT = 64),
        }
    }

    #[inline]
    pub const fn direct(self) -> Self {
        let Self { flags } = self;
        Self {
            flags: flags
                | libc!(
                    O_DIRECT = cfg_select! {
                        target_arch = "aarch64" => 0x10000,
                        _ => 0x4000,
                    }
                ),
        }
    }

    #[inline]
    pub const fn directory(self) -> Self {
        let Self { flags } = self;
        Self {
            flags: flags
                | libc!(
                    O_DIRECTORY = cfg_select! {
                        target_arch = "aarch64" => 0x4000,
                        _ => 0x10000,
                    }
                ),
        }
    }

    #[inline]
    pub const fn exclusive(self) -> Self {
        let Self { flags } = self;
        Self {
            flags: flags | libc!(O_EXCL = 128),
        }
    }

    #[inline]
    pub const fn no_follow(self) -> Self {
        let Self { flags } = self;
        Self {
            flags: flags
                | libc!(
                    O_NOFOLLOW = cfg_select! {
                        target_arch = "aarch64" => 0x8000,
                        _ => 0x20000,
                    }
                ),
        }
    }

    #[inline]
    pub const fn read_only(self) -> Self {
        let Self { flags } = self;
        Self {
            flags: flags | libc!(O_RDONLY = 0),
        }
    }

    #[inline]
    pub const fn read_write(self) -> Self {
        let Self { flags } = self;
        Self {
            flags: flags | libc!(O_RDWR = 2),
        }
    }

    #[inline]
    pub const fn truncate(self) -> Self {
        let Self { flags } = self;
        Self {
            flags: flags | libc!(O_TRUNC = 512),
        }
    }

    #[inline]
    pub const fn write_only(self) -> Self {
        let Self { flags } = self;
        Self {
            flags: flags | libc!(O_WRONLY = 1),
        }
    }

    /// Returns the inner value.
    #[inline]
    pub const fn flags(&self) -> RawFileOptions {
        let &Self { flags } = self;
        flags
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UnlinkOptions {
    All,
    Directory,
    File,
}

/// Reads a file's binary data.
#[cfg(all(feature = "alloc", feature = "builtins-fs"))]
#[inline]
pub async fn read(path: &Path) -> Result<alloc::vec::Vec<u8>> {
    let options = FileOptions::default().read_only();
    let file = File::open(path, options).await?;
    let result = file.read().await;
    file.close().await?;
    result
}

/// Reads a file's `JSON` data.
#[cfg(all(feature = "alloc", feature = "builtins-fs", feature = "serde-json"))]
#[inline]
pub async fn read_to_json<T>(path: &Path) -> Result<T>
where
    T: ::serde::de::DeserializeOwned,
{
    let options = FileOptions::default().read_only();
    let file = File::open(path, options).await?;
    let result = file.read_to_json().await;
    file.close().await?;
    result
}

/// Reads a file's string data.
#[cfg(all(feature = "alloc", feature = "builtins-fs"))]
#[inline]
pub async fn read_to_string(path: &Path) -> Result<alloc::string::String> {
    let options = FileOptions::default().read_only();
    let file = File::open(path, options).await?;
    let result = file.read_to_string().await;
    file.close().await?;
    result
}
