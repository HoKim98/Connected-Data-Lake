//! The controller side of the file command set over WebSocket.

use wasm_direct_core::{error::ErrorKind, fs::FileMetadata, time::Duration};

/// The writes ahead on a held file at once: the first with the file, and the
/// next three beside it on its descriptor while the first runs.
pub(super) const AHEAD: usize = 4;

/// The names a directory lists for itself and for its parent, which a listing
/// leaves out.
pub(super) const DOTS: [&str; 2] = [".", ".."];

/// The owner a command of the cases names: `u32::MAX`, the -1 of chown(2),
/// in both halves, so each entry keeps the owner of the process of the case.
#[cfg(test)]
pub(super) const KEEP: u64 = u64::MAX;

/// The kind bits of stat(2) of a block device (`S_IFBLK`).
pub(super) const KIND_BLOCK: u32 = 0o6_0000;

/// The kind bits of stat(2) of a character device (`S_IFCHR`).
pub(super) const KIND_CHARACTER: u32 = 0o2_0000;

/// The kind bits of stat(2) of a directory (`S_IFDIR`).
pub(super) const KIND_DIRECTORY: u32 = 0o4_0000;

/// The kind bits of stat(2) of a regular file (`S_IFREG`).
pub(super) const KIND_FILE: u32 = 0o10_0000;

/// The kind bits of stat(2) of a symbolic link (`S_IFLNK`).
pub(super) const KIND_LINK: u32 = 0o12_0000;

/// The kind bits of stat(2) of a FIFO (`S_IFIFO`).
pub(super) const KIND_PIPE: u32 = 0o1_0000;

/// The kind bits of stat(2) of a socket (`S_IFSOCK`).
pub(super) const KIND_SOCKET: u32 = 0o14_0000;

/// The name of the record a stat answers: the record of the path itself.
pub(super) const NAME: &str = "";

/// Whether a create or a directory command makes the parents of its path: the
/// mount names each directory it makes, so a command makes its own entry
/// alone.
pub(super) const PARENTS: bool = false;

/// The faults of the metadata work on an entry a listing names that the
/// controller opens none of: `PermissionDenied`, such as the directory
/// `System Volume Information` of a Windows volume and the links `cwd`, `exe`
/// and `root` of a process of another user of Linux, and `ResourceBusy`, a
/// file its process holds without sharing, such as `pagefile.sys` of Windows.
pub(super) const SHUT: [ErrorKind; 2] =
    [ErrorKind::PermissionDenied, ErrorKind::ResourceBusy];

/// The record of an entry a listing names that the controller opens none of,
/// in the form of `FileMetadata::PIPE` of wasm-direct-core: zero rights, the
/// time of the epoch and zero bytes, beneath the kind bits its listing names.
pub(super) const SHUT_RECORD: FileMetadata = FileMetadata {
    mode: 0,
    mtime: Duration::UNIX_EPOCH,
    size: 0,
};

/// The value of each completion: the data after the entry carries every
/// answer of a command.
pub(super) const VALUE: u32 = 0;

/// The entries of a listing whose reach and metadata one round of eDMA works
/// reads together.
pub(super) const WIDTH: usize = 64;

/// The bytes of writes to a held file after which one fsync work starts its
/// writeback, eight writes of the largest command of a FUSE drive.
pub(super) const WRITEBACK: usize = 8 << 20;

cfg_select! {
    unix => {
        /// The device of each FIFO mknod(2) makes for a `NODE` command: zero,
        /// since a FIFO names no device.
        pub(super) const DEVICE: cfg_select! {
            target_os = "macos" => i32,
            _ => u64,
        } = 0;

        /// The directory a relative path of utimensat(2) starts from, the
        /// working directory (`AT_FDCWD`).
        pub(super) const HERE: i32 = cfg_select! {
            target_os = "macos" => -2,
            _ => -100,
        };

        /// The flag of utimensat(2) that sets the time of a symbolic link
        /// itself (`AT_SYMLINK_NOFOLLOW`).
        pub(super) const NOFOLLOW: i32 = cfg_select! {
            target_os = "macos" => 32,
            _ => 256,
        };

        /// The nanoseconds of a time that utimensat(2) leaves as it stands
        /// (`UTIME_OMIT`): the access time of a `TIMES` command.
        pub(super) const OMIT: i64 = cfg_select! {
            target_os = "macos" => -2,
            _ => (1 << 30) - 2,
        };

        /// The mode of the record of a symbolic link: the kind of a link
        /// (`S_IFLNK`) with every right.
        pub(super) const SYMBOLIC: u32 = 0o120_777;

        /// The flags of the open(2) of a FIFO for its owner and rights:
        /// `O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC`, which answer
        /// without a writer and refuse a symbolic link a user swaps in.
        pub(super) const FIFO_OPEN: i32 = cfg_select! {
            target_os = "macos" => 0x0100_0104,
            target_arch = "aarch64" => 0x0008_8800,
            _ => 0x000A_0800,
        };

        /// The flags of the open(2) of a symbolic link itself for its owner,
        /// so the descriptor names the link: `O_PATH | O_NOFOLLOW |
        /// O_CLOEXEC` on Linux, and `O_SYMLINK | O_NONBLOCK | O_CLOEXEC` on
        /// macOS, whose kernel answers `ELOOP` for `O_NOFOLLOW` at a link
        /// beside `O_SYMLINK` too (vn_open_auth of XNU), and `O_NONBLOCK`
        /// answers at once for a FIFO a user swaps in.
        pub(super) const LINK_OPEN: i32 = cfg_select! {
            target_os = "macos" => 0x0120_0004,
            target_arch = "aarch64" => 0x0028_8000,
            _ => 0x002A_0000,
        };

        /// The bits of the mode of a socket node a case reads back: its kind
        /// and its rights, and its kind alone on macOS, where a socket keeps
        /// the rights its bind gives it.
        #[cfg(test)]
        pub(super) const SOCKET: u32 = cfg_select! {
            target_os = "macos" => 0o170_000,
            _ => u32::MAX,
        };
        /// The name of a directory itself, which a listing joins to its path
        /// so the link-free walk opens the directory too.
        pub(super) const ITSELF: &str = ".";

        /// The one byte that parts the components of a path of
        /// wasm-direct-core, the slash, which the link-free walk of the
        /// parents of a command path splits on.
        pub(super) const SEPARATOR: u8 = b'/';

        /// The user of the superuser, whom chmod(2) and chown(2) admit on
        /// every entry.
        pub(super) const SUPERUSER: u32 = 0;

        /// The flags of the open(2) of the parent directories of a command
        /// path: Linux opens each parent `O_PATH | O_DIRECTORY | O_NOFOLLOW |
        /// O_CLOEXEC` through openat(2), and macOS opens the whole prefix at
        /// once `O_SEARCH | O_NOFOLLOW_ANY | O_CLOEXEC`, so a symbolic link a
        /// user swaps in for any component answers `ELOOP` and the walk stays
        /// within the volume.
        pub(super) const WALK_OPEN: i32 = cfg_select! {
            target_os = "macos" => 0x6110_0000,
            target_arch = "aarch64" => 0x0028_C000,
            _ => 0x002B_0000,
        };

        cfg_select! {
            target_os = "linux" => {
                /// The flag of fchownat(2) and statx(2) that names the entry
                /// of its own descriptor through the empty path
                /// (`AT_EMPTY_PATH`), the owner and the record of a symbolic
                /// link opened `O_PATH`.
                pub(super) const EMPTY_PATH: i32 = 0x1000;
                /// The fields statx(2) answers for the owner of an entry: its
                /// user and its group (`STATX_UID | STATX_GID`).
                pub(super) const OWNER_MASK: u32 = 0x18;
                /// The directory of procfs whose entries name the descriptors
                /// of the process, each the very file its descriptor holds,
                /// so a path under one resolves from that file.
                pub(super) const PROC_FD: &str = "/proc/self/fd";
                /// The fields statx(2) answers for the check of an entry: its
                /// kind and its link count (`STATX_TYPE | STATX_NLINK`).
                pub(super) const STAT_MASK: u32 = 0x5;
            }
            target_os = "macos" => {
                /// The directory of volfs whose entries name each directory of
                /// a mounted volume by its device and its inode,
                /// `/.vol/<device>/<inode>`, so a path under one resolves from
                /// the very directory a held descriptor names.
                pub(super) const VOLUME: &str = "/.vol";
            }
        }
    }
    windows => {
        /// The error of a name another file holds (`ERROR_ALREADY_EXISTS` of
        /// winerror.h), which CreateHardLinkW and CreateSymbolicLinkW leave
        /// for a taken name.
        pub(super) const ALREADY_EXISTS: u32 = 183;

        /// The backslash, the one delimiter a link target of Windows opens
        /// through.
        pub(super) const BACKSLASH: u16 = 0x5C;

        /// The information class of SetFileInformationByHandle that sets the
        /// times and the attributes of a file (`FileBasicInfo` of
        /// minwinbase.h).
        pub(super) const BASIC: i32 = 0;

        /// The bytes of a `FILE_BASIC_INFO`: four `LARGE_INTEGER` times and
        /// the attributes in an aligned fifth word, each zero left as it
        /// stands.
        pub(super) const BASIC_BYTES: u32 = 40;

        /// The attribute of a directory, a link of a directory and a junction
        /// among them (`FILE_ATTRIBUTE_DIRECTORY` of winnt.h).
        pub(super) const DIRECTORY_ATTRIBUTE: u32 = 0x10;

        /// The end of the name of a drive, `C:` of `C:/`, whose root stands
        /// as the root of its volume.
        pub(super) const DRIVE: char = ':';

        /// The information class of SetFileInformationByHandle that sets the
        /// end of a file (`FileEndOfFileInfo` of minwinbase.h).
        pub(super) const END_OF_FILE: i32 = 6;

        /// The bytes of a `FILE_END_OF_FILE_INFO`: its one `LARGE_INTEGER`.
        pub(super) const END_OF_FILE_BYTES: u32 = 8;

        /// The ticks of 100 ns from 1601-01-01 to 1970-01-01, the start of a
        /// Windows file time.
        pub(super) const EPOCH: i64 = 116_444_736_000_000_000;

        /// The disposition of CreateFileW that opens a file standing there
        /// (`OPEN_EXISTING` of fileapi.h).
        pub(super) const EXISTING: u32 = 3;

        /// The error of an absent file (`ERROR_FILE_NOT_FOUND` of
        /// winerror.h).
        pub(super) const FILE_NOT_FOUND: u32 = 2;

        /// The control of DeviceIoControl that reads the reparse point of a
        /// file (`FSCTL_GET_REPARSE_POINT` of winioctl.h).
        pub(super) const GET_REPARSE_POINT: u32 = 0x0009_00A8;

        /// The handle CreateFileW answers on a failure
        /// (`INVALID_HANDLE_VALUE` of handleapi.h).
        pub(super) const INVALID: usize = usize::MAX;

        /// The attributes GetFileAttributesW answers on a failure
        /// (`INVALID_FILE_ATTRIBUTES` of fileapi.h).
        pub(super) const INVALID_ATTRIBUTES: u32 = u32::MAX;

        /// The words of the head of a `REPARSE_DATA_BUFFER` before the names
        /// of a symbolic link: the tag, the two lengths, the four offsets and
        /// lengths of the names and the flags.
        pub(super) const LINK_HEAD: usize = 10;

        /// The tag of the reparse point of a symbolic link
        /// (`IO_REPARSE_TAG_SYMLINK` of winnt.h).
        pub(super) const LINK_TAG: u32 = 0xA000_000C;

        /// The words of the head of a `REPARSE_DATA_BUFFER` before the names
        /// of a junction: the tag, the two lengths and the four offsets and
        /// lengths of the names.
        pub(super) const MOUNT_POINT_HEAD: usize = 8;

        /// The tag of the reparse point of a junction
        /// (`IO_REPARSE_TAG_MOUNT_POINT` of winnt.h).
        pub(super) const MOUNT_POINT_TAG: u32 = 0xA000_0003;

        /// The owner of each entry of a Windows volume: `u32::MAX` in both
        /// halves, the owner of a volume that names no user and group of
        /// unix.
        pub(super) const NAMELESS: u64 = u64::MAX;
        /// The error of an absent directory of a path
        /// (`ERROR_PATH_NOT_FOUND` of winerror.h).
        pub(super) const PATH_NOT_FOUND: u32 = 3;

        /// The sharing of CreateFileW that holds a directory of a command
        /// path: `FILE_SHARE_READ` and `FILE_SHARE_WRITE` of winnt.h beside
        /// every read and write, and no `FILE_SHARE_DELETE`, so no rename or
        /// remove of the directory opens while the handle stands.
        pub(super) const PINNED: u32 = 3;

        /// The flags of CreateFileW that open a file itself, a reparse point
        /// and a directory too (`FILE_FLAG_BACKUP_SEMANTICS` and
        /// `FILE_FLAG_OPEN_REPARSE_POINT` of winbase.h).
        pub(super) const POINT: u32 = 0x0220_0000;

        /// The access of CreateFileW that reads the reparse point of a file:
        /// zero, the query of the file itself.
        pub(super) const QUERY: u32 = 0;

        /// The attribute of a reparse point, a link and a junction among
        /// them (`FILE_ATTRIBUTE_REPARSE_POINT` of winnt.h).
        pub(super) const REPARSE_ATTRIBUTE: u32 = 0x400;

        /// The bytes of the largest reparse point
        /// (`MAXIMUM_REPARSE_DATA_BUFFER_SIZE` of winnt.h).
        pub(super) const REPARSE_BYTES: u32 = 16 * 1024;

        /// The separator of the names of a path of wasm-direct-core.
        pub(super) const SEPARATOR: char = '/';

        /// The sharing of CreateFileW beside every other open of a file
        /// (`FILE_SHARE_READ`, `FILE_SHARE_WRITE` and `FILE_SHARE_DELETE` of
        /// winnt.h).
        pub(super) const SHARE: u32 = 7;

        /// The slash, the one delimiter of every path of wasm-direct-core.
        pub(super) const SLASH: u16 = 0x2F;

        /// The flag of CreateSymbolicLinkW for a link of a directory
        /// (`SYMBOLIC_LINK_FLAG_DIRECTORY` of winbase.h).
        pub(super) const SYMBOLIC_DIRECTORY: u32 = 1;

        /// The flags of CreateSymbolicLinkW for a link of a file: zero.
        pub(super) const SYMBOLIC_FILE: u32 = 0;

        /// The nanoseconds of one tick of a Windows file time.
        pub(super) const TICK: i64 = 100;

        /// The ticks of a Windows file time in one second.
        pub(super) const TICKS: i64 = 10_000_000;

        /// The access of CreateFileW that walks through a directory
        /// (`FILE_TRAVERSE` of winnt.h), which the sharing of its handle
        /// counts as a read, so the handle holds the directory against a
        /// delete.
        pub(super) const TRAVERSE: u32 = 0x20;

        /// The access of CreateFileW that sets the times of a file
        /// (`FILE_WRITE_ATTRIBUTES` of winnt.h).
        pub(super) const WRITE_ATTRIBUTES: u32 = 0x100;
    }
}
