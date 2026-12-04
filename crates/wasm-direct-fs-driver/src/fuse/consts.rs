//! The FUSE drive of a mount on Linux: the values of the FUSE protocol
//! (`include/uapi/linux/fuse.h` of Linux) and of the drive.

use core::ffi::{CStr, c_int, c_ulong};

use wasm_direct_core::error::ErrorKind;

/// The `ACCESS` request: answered at once, since the drive mounts with
/// `default_permissions` and the kernel checks each access against the owner,
/// the group and the mode of each attribute itself.
pub(super) const ACCESS: u32 = 34;

/// The `max_background` and `congestion_threshold` words of `INIT` in the
/// order of the machine, the way `MAX_PAGES` holds `max_pages` beside its
/// `map_alignment`: 64 background requests and a congestion threshold of 48,
/// so the readahead of two windows of `READAHEAD`, sixteen requests of
/// `max_read` (`OPTIONS`) each, stays in flight beneath the congestion where
/// the kernel defaults of 12 and 9 end a window early.
pub(super) const BACKGROUND: u32 = (48 << 16) | 64;

/// The files of the backing device of the drive and the values the mount
/// writes there: `max_ratio`, the share of the dirty pages of the system the
/// drive holds, at 100 percent where FUSE names 1 under its strict limit, and
/// `read_ahead_kb`, the readahead window of the drive, at the 4 MiB of four
/// requests (`MAX_PAGES` each) where the kernel offers 128 KiB at `INIT`.
pub(super) const BACKING: [(&str, &[u8]); 2] =
    [("/max_ratio", b"100"), ("/read_ahead_kb", b"4096")];

/// The `BATCH_FORGET` request: the kernel forgets nodes, answered by nothing.
pub(super) const BATCH_FORGET: u32 = 42;

/// The directory of the backing devices of the kernel, each named by the
/// device numbers of its file system (`/sys/class/bdi/<major>:<minor>`).
pub(super) const BDI: &str = "/sys/class/bdi/";

/// The bytes of a block in the `blocks` of an attribute (`st_blocks`).
pub(super) const BLOCK: u64 = 512;

/// The bytes of a block the drive names in its attributes and its statistics.
pub(super) const BLOCK_SIZE: u32 = 4_096;

/// The bytes the drive reads at once from /dev/fuse: the largest write and the
/// room of its request head (`FUSE_MIN_READ_BUFFER` is 8,192).
pub(super) const BUFFER: u64 = 1_052_672;

/// The identifier of each command: the link answers its commands in their
/// order, so every command of the drive takes the same one.
pub(super) const CID: u16 = 0;

/// The `CREATE` request: a file comes to be and opens.
pub(super) const CREATE: u32 = 35;

/// The device of FUSE.
pub(super) const DEVICE: &str = "/dev/fuse";

/// The alignment of each directory entry of a `READDIR` answer
/// (`FUSE_DIRENT_ALIGN`).
pub(super) const DIRENT_ALIGN: usize = 8;

/// The errno of a fault of a kind outside `FAULTS` (`EIO`).
pub(super) const EIO: i32 = 5;

/// The errno of the answer to each request beside the commands of a drive
/// (`ENOSYS`): the kernel then takes the work itself (fuse(4)).
pub(super) const ENOSYS: i32 = cfg_select! {
    target_os = "macos" => 78,
    _ => 38,
};

/// The errno of each kind of error of wasm-direct-core that the file works of
/// a mount answer (the errno table of wasm-direct-core `error.rs`).
pub(super) const FAULTS: [(ErrorKind, i32); 14] = [
    (ErrorKind::AlreadyExists, 17),
    (ErrorKind::CrossesDevices, 18),
    (ErrorKind::DirectoryNotEmpty, cfg_select! {
        target_os = "macos" => 66,
        _ => 39,
    }),
    (ErrorKind::FileTooLarge, 27),
    (ErrorKind::InvalidData, 22),
    (ErrorKind::InvalidFilename, cfg_select! {
        target_os = "macos" => 63,
        _ => 36,
    }),
    (ErrorKind::InvalidInput, 22),
    (ErrorKind::IsADirectory, 21),
    (ErrorKind::NotADirectory, 20),
    (ErrorKind::NotFound, 2),
    (ErrorKind::PermissionDenied, 13),
    (ErrorKind::ReadOnlyFilesystem, 30),
    (ErrorKind::StorageFull, 28),
    (ErrorKind::Unsupported, ENOSYS),
];

/// The bit of `valid` in a `SETATTR` request that names a new group
/// (`FATTR_GID`).
pub(super) const FATTR_GID: u32 = 1 << 2;

/// The bit of `valid` in a `SETATTR` request that names new rights
/// (`FATTR_MODE`).
pub(super) const FATTR_MODE: u32 = 1 << 0;

/// The bit of `valid` in a `SETATTR` request that names a new modification
/// time (`FATTR_MTIME`), the time of the moment too (`FATTR_MTIME_NOW` stands
/// beside it with that time in the request).
pub(super) const FATTR_MTIME: u32 = 1 << 5;

/// The bit of `valid` in a `SETATTR` request that names a new size
/// (`FATTR_SIZE`).
pub(super) const FATTR_SIZE: u32 = 1 << 3;

/// The bit of `valid` in a `SETATTR` request that names a new user
/// (`FATTR_UID`).
pub(super) const FATTR_UID: u32 = 1 << 1;

/// The mount flags of a drive: zero set-user-ID and zero device files
/// (`MS_NOSUID | MS_NODEV`).
pub(super) const FLAGS: c_ulong = 0b110;

/// The `FLUSH` request: the close of a descriptor of a file.
pub(super) const FLUSH: u32 = 25;

/// The `FORGET` request: the kernel forgets one node, answered by nothing.
pub(super) const FORGET: u32 = 2;

/// The file system type of a drive: FUSE under the subtype of the controller.
pub(super) const FSTYPE: &CStr = c"fuse.data-pond";

/// The `FSYNC` request: the writes of a file move to its storage.
pub(super) const FSYNC: u32 = 20;

/// The `FSYNCDIR` request.
pub(super) const FSYNCDIR: u32 = 30;

/// The `GETATTR` request: the attributes of a node.
pub(super) const GETATTR: u32 = 3;

/// The mount option of a drive ahead of the group of its owner.
pub(super) const GROUP: &str = ",group_id=";

/// The name a drive looks up under its mount point once its owner hands it
/// to the owner that follows, so its read in flight takes a request at once.
pub(super) const HAND: &str = ".wasm-direct-fs-driver-hand";

/// The `INIT` request: the first one of a session.
pub(super) const INIT: u32 = 26;

/// The init flags the drive takes when the kernel offers them: reads the
/// kernel sends ahead of their answers (`FUSE_ASYNC_READ`), writes of up to
/// `MAX_WRITE` bytes (`FUSE_BIG_WRITES`), writes the kernel gathers in its
/// page cache and writes back several at once (`FUSE_WRITEBACK_CACHE`) and
/// requests of up to `MAX_PAGES` pages (`FUSE_MAX_PAGES`).
pub(super) const INIT_FLAGS: u32 = (1 << 22) | (1 << 16) | (1 << 5) | 1;

/// The largest `READ` the drive answers in place, eight pages: its answer
/// becomes its reply, since the four eDMA works of `PIPE` cost more than the
/// copy of so few bytes (the direct reads of 4 KiB at 55, 47 and 50 MB/s
/// through the pipe against 71, 63 and 69 MB/s in place).
pub(super) const INPLACE: u32 = 32_768;

/// The `INTERRUPT` request, answered by nothing: each request of the drive
/// ends with its one command.
pub(super) const INTERRUPT: u32 = 36;

/// The `LINK` request: a second name of a file.
pub(super) const LINK: u32 = 13;

/// The `LOOKUP` request: a name in a directory.
pub(super) const LOOKUP: u32 = 1;

/// The major version of the FUSE protocol (`FUSE_KERNEL_VERSION`).
pub(super) const MAJOR: u32 = 7;

/// The pages of the largest request, the `max_pages` word of `INIT` with its
/// `map_alignment` of zero beside it: 256 pages, the `max_pages_limit` of
/// the kernel.
pub(super) const MAX_PAGES: u32 = 256;

/// The largest write the drive takes at once: `MAX_PAGES` pages.
pub(super) const MAX_WRITE: u32 = 1_048_576;

/// The minor version of the FUSE protocol the drive speaks.
pub(super) const MINOR: u32 = 31;

/// The `MKDIR` request: a directory comes to be.
pub(super) const MKDIR: u32 = 9;

/// The `MKNOD` request: a special file comes to be, a FIFO or a socket.
pub(super) const MKNOD: u32 = 8;

/// The flag of umount2(2) that detaches a drive at once (`MNT_DETACH`).
pub(super) const MNT_DETACH: c_int = 2;

/// The flag of umount2(2) that aborts the session of a drive ahead of its
/// detach (`MNT_FORCE`, the abort of fuse_umount_begin), so a drive a process
/// still holds ends at once.
pub(super) const MNT_FORCE: c_int = 1;

/// The bits of a mode that chmod(2) sets, the rights with the set-user, the
/// set-group and the sticky bits (`S_IALLUGO`), apart from the kind the
/// kernel names beside them in a `SETATTR`.
pub(super) const MODE_BITS: u32 = 0o7777;

/// The mounts of the mount namespace of the drive, one line each.
pub(super) const MOUNTINFO: &str = "/proc/self/mountinfo";

/// The longest name of the drive.
pub(super) const NAME_LENGTH: u32 = 255;

/// The `OPEN` request.
pub(super) const OPEN: u32 = 14;

/// The `OPENDIR` request.
pub(super) const OPENDIR: u32 = 27;

/// The mount options of a drive ahead of the descriptor of /dev/fuse: the
/// root a directory, open to every user, each request checked by the kernel
/// against the owner, the group and the mode the volume holds for its entry,
/// and each `READ` of at most 128 pages (`max_read`), so its reply with its
/// head stays within the slots of `PIPE`.
pub(super) const OPTIONS: &str =
    "rootmode=40000,allow_other,default_permissions,max_read=524288,fd=";

/// The bytes of each read of `MOUNTINFO`.
pub(super) const PAGE: u64 = 4_096;

/// The bytes of each `READ` command the drive sends: the largest `READ` of
/// the kernel (`max_read` of `OPTIONS`), so each `READ` goes as one command
/// whose data passes from the link into `PIPE` in one splice.
pub(super) const PART: u32 = 524_288;

/// The bytes of the pipe each `READ` reply passes through on its way to
/// /dev/fuse: 256 slots of one page, the default of
/// /proc/sys/fs/pipe-max-size, twice the pages of the largest `READ`
/// (`max_read` of `OPTIONS`), so its head and data spliced from the socket
/// in fragments stay within its slots.
pub(super) const PIPE: i32 = 1_048_576;

/// The `READ` request.
pub(super) const READ: u32 = 15;

/// The readahead window the drive answers at `INIT` (`max_readahead`): the 4
/// MiB of eight requests (`max_read` of `OPTIONS` each), the window `BACKING`
/// writes ahead of `INIT`, since the kernel keeps the smaller of the two.
pub(super) const READAHEAD: u32 = 4_194_304;

/// The `READDIR` request.
pub(super) const READDIR: u32 = 28;

/// The `READLINK` request: the target of a symbolic link.
pub(super) const READLINK: u32 = 5;

/// The `RELEASE` request.
pub(super) const RELEASE: u32 = 18;

/// The `RELEASEDIR` request.
pub(super) const RELEASEDIR: u32 = 29;

/// The `RENAME` request, the one without flags: the kernel asks
/// `RENAME_NOREPLACE` and `RENAME_EXCHANGE` as `RENAME2`, which takes the
/// `ENOSYS` answer of a request beside the commands of a mount.
pub(super) const RENAME: u32 = 12;

/// The permission bits of every attribute of a drive: every user holds every
/// right to every file, so the kernel runs each file a user runs
/// (`fuse_permission` asks an execute bit of a regular file).
pub(super) const RIGHTS: u32 = 0o777;

/// The `RMDIR` request.
pub(super) const RMDIR: u32 = 11;

/// The bytes in front of each request the drive reads from /dev/fuse: the room
/// in which a `WRITE` takes the frame head, the entry and the path of its
/// command, a path of `PATH_MAX` bytes among them.
pub(super) const ROOM: usize = 4_096;

/// The node of the root of a drive (`FUSE_ROOT_ID`).
pub(super) const ROOT: u64 = 1;

/// The `SETATTR` request.
pub(super) const SETATTR: u32 = 4;

/// The source of a drive in the mount table.
pub(super) const SOURCE: &CStr = c"data-pond";

/// The `STATFS` request.
pub(super) const STATFS: u32 = 17;

/// The offset of the pipe and of /dev/fuse in a splice: the position each
/// holds of its own.
pub(super) const STREAM: i64 = -1;

/// The `SYMLINK` request: a symbolic link, its name and then its target.
pub(super) const SYMLINK: u32 = 6;

/// The longest target of a symbolic link the kernel reads in the answer to
/// `READLINK` (`PAGE_SIZE - 1` bytes of `fuse_readlink_page`, a page of 4,096
/// bytes at the least); a longer answer ends the write of the drive with
/// `EINVAL` (`copy_out_args`), so a longer target answers its first bytes, as
/// readlink(2) fills its buffer.
pub(super) const TARGET: usize = 4_095;

/// The node number of each directory entry of a `READDIR` answer: the kernel
/// takes the number of a node from its `LOOKUP` (`FUSE_UNKNOWN_INO`).
pub(super) const UNKNOWN_INO: u64 = 0xFFFF_FFFF;

/// The `UNLINK` request.
pub(super) const UNLINK: u32 = 10;

/// The mount option of a drive ahead of the user who owns it, the one whose
/// `fusermount3 -u` unmounts it (fusermount3(1)).
pub(super) const USER: &str = ",user_id=";

/// The seconds the kernel keeps an attribute or an entry of the drive.
pub(super) const VALID: u64 = 1;

/// The `WRITE` request.
pub(super) const WRITE: u32 = 16;

/// The byte of each field of a request and of the bodies the drive reads
/// (`fuse_in_header`, `fuse_init_in`, `fuse_read_in`, `fuse_setattr_in`).
pub(super) mod at {
    /// The bytes of the head of a request (`fuse_in_header`).
    pub(in super::super) const BODY: usize = 40;

    /// The group of the user of a request.
    pub(in super::super) const GID: usize = 28;

    /// The init flags the kernel offers in `INIT`.
    pub(in super::super) const INIT_FLAGS: usize = 12;
    /// The mode of a `CREATE` in `fuse_create_in`, after its flags: the kind
    /// and the rights the user asked, the umask of that user applied.
    pub(in super::super) const MODE_CREATE: usize = 4;

    /// The name of a `CREATE` after `fuse_create_in`.
    pub(in super::super) const NAME_CREATE: usize = 16;

    /// The name of a `MKDIR` after `fuse_mkdir_in`.
    pub(in super::super) const NAME_MKDIR: usize = 8;

    /// The name of a `MKNOD` after `fuse_mknod_in`.
    pub(in super::super) const NAME_MKNOD: usize = 16;

    /// The name of a `LINK` after `fuse_link_in`.
    pub(in super::super) const NAME_LINK: usize = 8;

    /// The names of a `RENAME` after `fuse_rename_in`.
    pub(in super::super) const NAME_RENAME: usize = 8;

    /// The nodes of a `BATCH_FORGET` after `fuse_batch_forget_in`.
    pub(in super::super) const NODES: usize = 8;

    /// The node of a request.
    pub(in super::super) const NODEID: usize = 16;

    /// The opcode of a request.
    pub(in super::super) const OPCODE: usize = 4;

    /// The byte offset of a `READ`, a `READDIR` or a `WRITE`.
    pub(in super::super) const OFFSET: usize = 8;

    /// The new group of a `SETATTR`.
    pub(in super::super) const SETATTR_GID: usize = 80;

    /// The new rights of a `SETATTR`.
    pub(in super::super) const SETATTR_MODE: usize = 68;

    /// The seconds of the new modification time of a `SETATTR`.
    pub(in super::super) const SETATTR_MTIME: usize = 40;

    /// The nanoseconds of the new modification time of a `SETATTR`.
    pub(in super::super) const SETATTR_MTIMENSEC: usize = 60;

    /// The new size of a `SETATTR`.
    pub(in super::super) const SETATTR_SIZE: usize = 16;

    /// The new user of a `SETATTR`.
    pub(in super::super) const SETATTR_UID: usize = 76;

    /// The byte count of a `READ`, a `READDIR` or a `WRITE`.
    pub(in super::super) const SIZE: usize = 16;

    /// The identifier of a request, which its answer names.
    pub(in super::super) const UNIQUE: usize = 8;

    /// The user of a request.
    pub(in super::super) const UID: usize = 24;

    /// The data of a `WRITE` after `fuse_write_in`.
    pub(in super::super) const WRITE_DATA: usize = 40;
}

/// The bytes of the answer of `INIT` (`fuse_init_out`).
pub(super) const INIT_OUT: usize = 64;

/// The bytes of one node of a `BATCH_FORGET` (`fuse_forget_one`).
pub(super) const FORGET_ONE: usize = 16;

/// The bytes of the head of each answer (`fuse_out_header`).
pub(super) const OUT_HEADER: usize = 16;

/// The bytes of the answer of `OPEN` and `OPENDIR` (`fuse_open_out`): the
/// handle of a directory first, every other field zero.
pub(super) const OPEN_OUT: usize = 16;

/// The bytes of the answer of `STATFS` (`fuse_kstatfs`).
pub(super) const STATFS_OUT: usize = 80;

/// The bytes of the head of one entry of a `READDIR` answer (`fuse_dirent`).
pub(super) const DIRENT: usize = 24;

/// The bits of the mode that name the kind of a file, as `d_type` names it.
pub(super) const KIND_SHIFT: u32 = 12;
