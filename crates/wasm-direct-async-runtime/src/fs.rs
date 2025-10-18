use std::{os::unix::fs::MetadataExt, path::PathBuf};

use chrono::{DateTime, Utc};

use crate::fd;

const PAGE_EXP: u64 = 12;
pub const PAGE_MASK: u64 = PAGE_SIZE - 1;
pub const PAGE_SIZE: u64 = 1 << PAGE_EXP; // 4096; 4Ki
pub(crate) const PAGE_USIZE: usize = PAGE_SIZE as _;

pub(crate) const DIR_MODE: u32 = 0o0750;
pub(crate) const FILE_MODE: u64 = 0o0640;

#[inline]
pub const fn is_page_size(value: u64) -> bool {
    value & PAGE_MASK == 0
}

#[inline]
pub const fn page_size(value: u64) -> u64 {
    value & !PAGE_MASK
}

#[inline]
pub const fn page_size_upper(value: u64) -> u64 {
    let diff = value - page_size(value);
    let remaining = PAGE_SIZE - diff;
    value + remaining
}

#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct OpenHow {
    pub(crate) flags: u64,
    #[allow(dead_code)]
    mode: u64,
    #[allow(dead_code)]
    resolve: u64,
}

impl OpenHow {
    #[inline]
    pub(crate) const fn new(flags: i32) -> Self {
        Self {
            flags: flags as _,
            mode: FILE_MODE,
            resolve: 0,
        }
    }

    #[inline]
    pub(crate) const fn flags(&self) -> i32 {
        self.flags as _
    }
}

#[derive(Clone, Debug)]
pub struct DirEntry {
    pub metadata: FileMetadata,
    pub path: PathBuf,
}

#[derive(Copy, Clone, Debug)]
pub struct FileMetadata {
    pub mode: u32,
    pub mtime: DateTime<Utc>,
    pub size: u64,
}

impl From<::libc::stat64> for FileMetadata {
    fn from(value: ::libc::stat64) -> Self {
        Self {
            mode: value.st_mode as _,
            mtime: {
                let secs = value.st_mtime;
                let nsecs = value.st_mtime_nsec as _;
                DateTime::from_timestamp(secs, nsecs).unwrap_or(DateTime::<Utc>::MIN_UTC)
            },
            size: value.st_size as _,
        }
    }
}

impl From<&::libc::statx> for FileMetadata {
    fn from(value: &::libc::statx) -> Self {
        Self {
            mode: value.stx_mode as _,
            mtime: {
                let secs = value.stx_mtime.tv_sec;
                let nsecs = value.stx_mtime.tv_nsec;
                DateTime::from_timestamp(secs, nsecs).unwrap_or(DateTime::<Utc>::MIN_UTC)
            },
            size: value.stx_size,
        }
    }
}

impl From<::std::fs::Metadata> for FileMetadata {
    fn from(value: ::std::fs::Metadata) -> Self {
        Self {
            mode: value.mode(),
            mtime: {
                let secs = value.mtime();
                let nsecs = value.mtime_nsec() as _;
                DateTime::from_timestamp(secs, nsecs).unwrap_or(DateTime::<Utc>::MIN_UTC)
            },
            size: value.size(),
        }
    }
}

impl FileMetadata {
    /// An unsized file metadata.
    ///
    pub const PIPE: Self = Self {
        mode: 0o777,
        mtime: DateTime::UNIX_EPOCH,
        size: u64::MAX,
    };
}

#[derive(Copy, Clone, Debug)]
pub struct File<Fd = fd::OwnedAnyFd> {
    pub fd: Fd,
    pub metadata: FileMetadata,
}

impl<T> File<T> {
    /// Forget about the fd lifetime.
    ///
    /// # Safety
    ///
    /// The output file should be closed manually.
    ///
    #[inline]
    pub fn forget(self) -> File<fd::AnyFd>
    where
        T: fd::IntoAnyFd,
    {
        let Self { fd, metadata } = self;
        File {
            fd: fd.into_any_fd(),
            metadata,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FileOptions {
    flags: i32,
}

impl const Default for FileOptions {
    fn default() -> Self {
        Self {
            flags: ::libc::O_NOATIME,
        }
    }
}

impl FileOptions {
    pub const fn append(self) -> Self {
        let Self { flags } = self;
        Self {
            flags: flags | ::libc::O_APPEND | ::libc::O_TRUNC,
        }
    }

    pub const fn create(self) -> Self {
        let Self { flags } = self;
        Self {
            flags: flags | ::libc::O_CREAT,
        }
    }

    pub const fn direct(self) -> Self {
        let Self { flags } = self;
        Self {
            flags: flags | ::libc::O_DIRECT,
        }
    }

    pub const fn directory(self) -> Self {
        let Self { flags } = self;
        Self {
            flags: flags | ::libc::O_DIRECTORY,
        }
    }

    pub const fn read_only(self) -> Self {
        let Self { flags } = self;
        Self {
            flags: flags | ::libc::O_RDONLY,
        }
    }

    pub const fn write_only(self) -> Self {
        let Self { flags } = self;
        Self {
            flags: flags | ::libc::O_WRONLY,
        }
    }

    pub(crate) const fn into_flags(self) -> i32 {
        let Self { flags } = self;
        flags
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UnlinkOptions {
    All,
    Directory,
    File,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_page_size() {
        assert_eq!(is_page_size(0), true);
        assert_eq!(is_page_size(1), false);
        assert_eq!(is_page_size(4095), false);
        assert_eq!(is_page_size(4096), true);
        assert_eq!(is_page_size(4097), false);

        assert_eq!(page_size(0), 0);
        assert_eq!(page_size(1), 0);
        assert_eq!(page_size(4095), 0);
        assert_eq!(page_size(4096), 4096);
        assert_eq!(page_size(4097), 4096);
    }
}
