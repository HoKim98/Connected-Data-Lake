//! The FUSE drive of a mount on Linux: the values of the FUSE protocol
//! (`include/uapi/linux/fuse.h` of Linux) and of the drive.

use core::ffi::{CStr, c_int, c_ulong};

use wasm_direct_core::error::ErrorKind;

/// The `ACCESS` request: every access stands, since the drive gives every
/// right (the drive mounts with `allow_other` and without
/// `default_permissions`).
pub(super) const ACCESS: u32 = 34;

/// The `BATCH_FORGET` request: the kernel forgets nodes, answered by nothing.
pub(super) const BATCH_FORGET: u32 = 42;

/// The bytes of a block in the `blocks` of an attribute (`st_blocks`).
pub(super) const BLOCK: u64 = 512;

/// The bytes of a block the drive names in its attributes and its statistics.
pub(super) const BLOCK_SIZE: u32 = 4_096;

/// The bytes the drive reads at once from /dev/fuse: the largest write and the
/// room of its request head (`FUSE_MIN_READ_BUFFER` is 8,192).
pub(super) const BUFFER: u64 = 135_168;

/// The identifier of each command: the drive asks one command at a time.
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

/// The errno of each kind of error of wasm-direct-core that the file works of
/// a mount answer (the errno table of wasm-direct-core `error.rs`).
pub(super) const FAULTS: [(ErrorKind, i32); 14] = [
    (ErrorKind::AlreadyExists, 17),
    (ErrorKind::CrossesDevices, 18),
    (ErrorKind::DirectoryNotEmpty, 39),
    (ErrorKind::FileTooLarge, 27),
    (ErrorKind::InvalidData, 22),
    (ErrorKind::InvalidFilename, 36),
    (ErrorKind::InvalidInput, 22),
    (ErrorKind::IsADirectory, 21),
    (ErrorKind::NotADirectory, 20),
    (ErrorKind::NotFound, 2),
    (ErrorKind::PermissionDenied, 13),
    (ErrorKind::ReadOnlyFilesystem, 30),
    (ErrorKind::StorageFull, 28),
    (ErrorKind::Unsupported, 38),
];

/// The bit of `valid` in a `SETATTR` request that names a new size
/// (`FATTR_SIZE`).
pub(super) const FATTR_SIZE: u32 = 1 << 3;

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

/// The `INIT` request: the first one of a session.
pub(super) const INIT: u32 = 26;

/// The init flags the drive takes when the kernel offers them: writes of up
/// to `MAX_WRITE` bytes (`FUSE_BIG_WRITES`).
pub(super) const INIT_FLAGS: u32 = 1 << 5;

/// The `INTERRUPT` request, answered by nothing: each request of the drive
/// ends with its one command.
pub(super) const INTERRUPT: u32 = 36;

/// The `LOOKUP` request: a name in a directory.
pub(super) const LOOKUP: u32 = 1;

/// The major version of the FUSE protocol (`FUSE_KERNEL_VERSION`).
pub(super) const MAJOR: u32 = 7;

/// The largest write the drive takes at once: 32 pages, the default
/// `max_pages` of the kernel.
pub(super) const MAX_WRITE: u32 = 131_072;

/// The minor version of the FUSE protocol the drive speaks.
pub(super) const MINOR: u32 = 31;

/// The `MKDIR` request: a directory comes to be.
pub(super) const MKDIR: u32 = 9;

/// The flag of umount2(2) that detaches a drive at once (`MNT_DETACH`).
pub(super) const MNT_DETACH: c_int = 2;

/// The longest name of the drive.
pub(super) const NAME_LENGTH: u32 = 255;

/// The `OPEN` request.
pub(super) const OPEN: u32 = 14;

/// The `OPENDIR` request.
pub(super) const OPENDIR: u32 = 27;

/// The mount options of a drive ahead of the descriptor of /dev/fuse: the
/// root a directory, owned by root, open to every user.
pub(super) const OPTIONS: &str =
    "rootmode=40000,user_id=0,group_id=0,allow_other,fd=";

/// The `READ` request.
pub(super) const READ: u32 = 15;

/// The `READDIR` request.
pub(super) const READDIR: u32 = 28;

/// The `RELEASE` request.
pub(super) const RELEASE: u32 = 18;

/// The `RELEASEDIR` request.
pub(super) const RELEASEDIR: u32 = 29;

/// The `RENAME` request.
pub(super) const RENAME: u32 = 12;

/// The `RENAME2` request.
pub(super) const RENAME2: u32 = 45;

/// The `RMDIR` request.
pub(super) const RMDIR: u32 = 11;

/// The node of the root of a drive (`FUSE_ROOT_ID`).
pub(super) const ROOT: u64 = 1;

/// The `SETATTR` request.
pub(super) const SETATTR: u32 = 4;

/// The source of a drive in the mount table.
pub(super) const SOURCE: &CStr = c"data-pond";

/// The `STATFS` request.
pub(super) const STATFS: u32 = 17;

/// The node number of each directory entry of a `READDIR` answer: the kernel
/// takes the number of a node from its `LOOKUP` (`FUSE_UNKNOWN_INO`).
pub(super) const UNKNOWN_INO: u64 = 0xFFFF_FFFF;

/// The `UNLINK` request.
pub(super) const UNLINK: u32 = 10;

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

    /// The read-ahead the kernel offers in `INIT`.
    pub(in super::super) const INIT_READAHEAD: usize = 8;

    /// The name of a `CREATE` after `fuse_create_in`.
    pub(in super::super) const NAME_CREATE: usize = 16;

    /// The name of a `MKDIR` after `fuse_mkdir_in`.
    pub(in super::super) const NAME_MKDIR: usize = 8;

    /// The names of a `RENAME` after `fuse_rename_in`.
    pub(in super::super) const NAME_RENAME: usize = 8;

    /// The names of a `RENAME2` after `fuse_rename2_in`.
    pub(in super::super) const NAME_RENAME2: usize = 16;

    /// The nodes of a `BATCH_FORGET` after `fuse_batch_forget_in`.
    pub(in super::super) const NODES: usize = 8;

    /// The node of a request.
    pub(in super::super) const NODEID: usize = 16;

    /// The opcode of a request.
    pub(in super::super) const OPCODE: usize = 4;

    /// The byte offset of a `READ`, a `READDIR` or a `WRITE`.
    pub(in super::super) const OFFSET: usize = 8;

    /// The new size of a `SETATTR`.
    pub(in super::super) const SETATTR_SIZE: usize = 16;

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

/// The bytes of the answer of `OPEN` and `OPENDIR` (`fuse_open_out`): every
/// field zero.
pub(super) const OPEN_OUT: usize = 16;

/// The bytes of the answer of `STATFS` (`fuse_kstatfs`) and of its five
/// counts ahead of the block size.
pub(super) const STATFS_OUT: [usize; 2] = [80, 40];

/// The bytes of the head of one entry of a `READDIR` answer (`fuse_dirent`).
pub(super) const DIRENT: usize = 24;

/// The bits of the mode that name the kind of a file, as `d_type` names it.
pub(super) const KIND_SHIFT: u32 = 12;
