//! The volumes of the machine and their space.

/// The dash between the groups of digits of a UUID, a GUID or a serial.
pub(super) const DASH: char = '-';

/// The places of the dashes of the UUID form, `8-4-4-4-12` (RFC 9562
/// clause 4).
pub(super) const DASHES: [usize; 4] = [8, 12, 16, 20];

cfg_select! {
    target_os = "linux" => {
        /// The word of the free bytes in blocks for a caller, `f_bavail` of
        /// `struct statfs`.
        pub(super) const AVAILABLE: usize = 4;

        /// The word of the blocks of the file system, `f_blocks` of `struct
        /// statfs`.
        pub(super) const BLOCKS: usize = 2;

        /// The directory of the devices, before the name of each device.
        pub(super) const DEVICE: &str = "/dev/";

        /// The octal escapes of a mount point and the bytes they stand for,
        /// the backslash last (proc_pid_mounts(5)).
        pub(super) const ESCAPES: [(&str, &str); 4] = [
            ("\\040", " "),
            ("\\011", "\t"),
            ("\\012", "\n"),
            ("\\134", "\\"),
        ];

        /// The separator of the fields of a mount line.
        pub(super) const FIELD: char = ' ';

        /// The word of the bytes of a block, `f_frsize` of `struct statfs`.
        pub(super) const FRAGMENT: usize = 9;

        /// A notification group that closes on exec (FAN_CLOEXEC), takes
        /// notices without access decisions (FAN_CLASS_NOTIF) and reports
        /// mounts (FAN_REPORT_MNT), fanotify_init(2).
        pub(super) const GROUP: u32 = 0x0000_4001;

        /// The directory a relative path of fanotify_mark(2) starts at, the
        /// working directory (AT_FDCWD).
        pub(super) const HERE: i32 = -100;

        /// The links of the file systems that carry an identity, each named
        /// by its identity and naming its device (udev).
        pub(super) const IDENTITIES: &str = "/dev/disk/by-uuid";

        /// A new mark of a mount namespace, FAN_MARK_ADD with
        /// FAN_MARK_MNTNS of fanotify_mark(2).
        pub(super) const MARK: u32 = 0x0000_0111;

        /// The mounts of the process, one line each: device, mount point,
        /// type, options and two numbers (proc_pid_mounts(5)).
        pub(super) const MOUNTS: &str = "/proc/self/mounts";

        /// The notices of a mount and an unmount, FAN_MNT_ATTACH and
        /// FAN_MNT_DETACH of fanotify(7).
        pub(super) const MOUNTS_CHANGED: u64 = 0x0300_0000;

        /// The mount namespace of the process.
        pub(super) const NAMESPACE: &str = "/proc/self/ns/mnt";

        /// The opening flags of the files of the notices, reading alone
        /// (O_RDONLY), for a group that names no file.
        pub(super) const NOTICE_FILES: u32 = 0;

        /// The bytes of each read of `/proc/self/mounts` and of each read of
        /// the mount notices, one page.
        pub(super) const PAGE: u64 = 4_096;

        /// The radix of the digits of an identity.
        pub(super) const RADIX: u32 = 16;

        /// The root of the file tree, the one volume of a machine without
        /// `IDENTITIES`.
        pub(super) const ROOT: &str = "/";

        // 교시: "DGX Spark 37 등 컨테이너 데스크톱 환경에서도 동작해야 한다."
        /// The bits the identity of the machine takes for the identity of
        /// its root on a machine without `IDENTITIES`, such as a container
        /// without udev, "root" in ASCII in its last bytes, so the root
        /// stands apart from the controller that the same identity names.
        pub(super) const ROOT_MARK: u128 = 0x726f_6f74;

        /// The 64-bit words of `struct statfs` of x86_64 and aarch64, 120
        /// bytes.
        pub(super) const WORDS: usize = 15;
    }
    target_os = "macos" => {
        use core::{
            ffi::{CStr, c_int, c_ulong},
            ops::Range,
        };

        /// The `struct attrlist` of sys/attr.h that asks the UUID of a
        /// volume, in 32-bit words of a little-endian machine:
        /// `ATTR_BIT_MAP_COUNT` in the low half of its first word and
        /// `ATTR_VOL_INFO | ATTR_VOL_UUID` in `volattr`.
        pub(super) const ATTRIBUTES: [u32; 6] = [5, 0, 0x8004_0000, 0, 0, 0];

        /// The word of the free bytes in blocks for a caller, `f_bavail` of
        /// `struct statfs`.
        pub(super) const AVAILABLE: usize = 3;

        /// The word of the blocks of the file system, `f_blocks` of `struct
        /// statfs`.
        pub(super) const BLOCKS: usize = 1;

        /// `MNT_DONTBROWSE` of sys/mount.h: a volume the system keeps out of
        /// sight.
        pub(super) const BROWSE: u64 = 0x0010_0000;

        /// The word that holds `f_bsize` of `struct statfs`, the bytes of a
        /// block, in its low half.
        pub(super) const BSIZE: usize = 0;

        /// The directory of the devices, before the name of each device.
        pub(super) const DEVICE: &str = "/dev/";

        /// The word that holds `f_flags` of `struct statfs` in its low half.
        pub(super) const FLAGS: usize = 8;

        /// The words of `f_mntfromname` of `struct statfs`, bytes 1,112 to
        /// 2,136.
        pub(super) const FROM: Range<usize> = 139..267;

        /// The bytes of the `uuid_t` in the reply of getattrlist(2) to
        /// `ATTRIBUTES`, after its length word.
        pub(super) const IDENTITY: Range<usize> = 4..20;

        /// `MNT_LOCAL` of sys/mount.h: a volume of a local device.
        pub(super) const LOCAL: u64 = 0x0000_1000;

        /// The low half of a word, where a 32-bit field of `struct statfs`
        /// stands on a little-endian machine.
        pub(super) const LOW: u64 = 0xFFFF_FFFF;

        /// The notice of notify(3) that macOS posts at each mount of a
        /// volume.
        pub(super) const MOUNTED: &CStr = c"com.apple.system.kernel.mount";

        /// The flags of notify_register_file_descriptor(3) for a new
        /// descriptor.
        pub(super) const NEW: i32 = 0;

        /// The request that turns the nonblocking mode of a descriptor on or
        /// off (`FIONBIO`, `_IOW('f', 126, int)`).
        pub(super) const NONBLOCK: c_ulong = 0x8004_667E;

        /// The value of `FIONBIO` that turns the nonblocking mode on.
        pub(super) const NONBLOCKING: c_int = 1;

        /// `MNT_NOWAIT` of sys/mount.h: the counts the kernel holds, without
        /// a wait on any file system.
        pub(super) const NOWAIT: i32 = 2;

        /// The words of `f_mntonname` of `struct statfs`, bytes 88 to 1,112.
        pub(super) const ON: Range<usize> = 11..139;

        /// The bytes of each read of the mount notices, one page of tokens
        /// of four bytes.
        pub(super) const PAGE: u64 = 4_096;

        /// `NOTIFY_STATUS_OK` of notify.h: a registration made.
        pub(super) const REGISTERED: u32 = 0;

        /// The bytes of the reply of getattrlist(2) to `ATTRIBUTES`: its
        /// length word and the `uuid_t`.
        pub(super) const REPLY: usize = 20;

        /// `NOTIFY_REUSE` of notify.h: a registration on the descriptor that
        /// `fd` already names.
        pub(super) const REUSE: i32 = 1;

        /// The notice of notify(3) that macOS posts at each unmount of a
        /// volume.
        pub(super) const UNMOUNTED: &CStr = c"com.apple.system.kernel.unmount";

        /// The 64-bit words of `struct statfs` with 64-bit inodes, 2,168
        /// bytes.
        pub(super) const WORDS: usize = 271;
    }
    windows => {
        use core::ops::{Range, RangeInclusive};

        /// `DRIVE_FIXED` of winbase.h: a drive of a fixed disk.
        pub(super) const FIXED: u32 = 3;

        /// The bytes of the GUID in the volume name
        /// `\\?\Volume{<GUID>}\`.
        pub(super) const GUID: Range<usize> = 11..47;

        /// The place of the letter in `ROOT`.
        pub(super) const LETTER: usize = 0;

        /// The letters of the drives, one bit each of `GetLogicalDrives`.
        pub(super) const LETTERS: RangeInclusive<u8> = b'A'..=b'Z';

        /// The bytes of the name of a drive in `ROOT`, such as `C:`.
        pub(super) const NAME: usize = 2;

        /// The bytes of the root directory of a drive in `ROOT`, such as
        /// `C:\`.
        pub(super) const POINT: usize = 3;

        /// The radix of the digits of a GUID.
        pub(super) const RADIX: u32 = 16;

        /// The root directory of a drive with its NUL, its letter set first.
        pub(super) const ROOT: [u8; 4] = *b"A:\\\0";

        /// The bytes of the volume name `\\?\Volume{<GUID>}\` with its NUL.
        pub(super) const VOLUME: u32 = 50;
    }
}
