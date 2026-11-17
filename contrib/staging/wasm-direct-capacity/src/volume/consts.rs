//! The volumes of the machine and their space.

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

        /// The mounts of the process, one line each: device, mount point,
        /// type, options and two numbers (proc_pid_mounts(5)).
        pub(super) const MOUNTS: &str = "/proc/self/mounts";

        /// The bytes of each read of `/proc/self/mounts`, one page.
        pub(super) const PAGE: u64 = 4_096;

        /// The 64-bit words of `struct statfs` of x86_64 and aarch64, 120
        /// bytes.
        pub(super) const WORDS: usize = 15;
    }
    target_os = "macos" => {
        use core::ops::Range;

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

        /// `MNT_LOCAL` of sys/mount.h: a volume of a local device.
        pub(super) const LOCAL: u64 = 0x0000_1000;

        /// The low half of a word, where a 32-bit field of `struct statfs`
        /// stands on a little-endian machine.
        pub(super) const LOW: u64 = 0xFFFF_FFFF;

        /// `MNT_NOWAIT` of sys/mount.h: the counts the kernel holds, without
        /// a wait on any file system.
        pub(super) const NOWAIT: i32 = 2;

        /// The words of `f_mntonname` of `struct statfs`, bytes 88 to 1,112.
        pub(super) const ON: Range<usize> = 11..139;

        /// The 64-bit words of `struct statfs` with 64-bit inodes, 2,168
        /// bytes.
        pub(super) const WORDS: usize = 271;
    }
    windows => {
        use core::ops::RangeInclusive;

        /// `DRIVE_FIXED` of winbase.h: a drive of a fixed disk.
        pub(super) const FIXED: u32 = 3;

        /// The place of the letter in `ROOT`.
        pub(super) const LETTER: usize = 0;

        /// The letters of the drives, one bit each of `GetLogicalDrives`.
        pub(super) const LETTERS: RangeInclusive<u8> = b'A'..=b'Z';

        /// The bytes of the name of a drive in `ROOT`, such as `C:`.
        pub(super) const NAME: usize = 2;

        /// The bytes of the root directory of a drive in `ROOT`, such as
        /// `C:\`.
        pub(super) const POINT: usize = 3;

        /// The root directory of a drive with its NUL, its letter set first.
        pub(super) const ROOT: [u8; 4] = *b"A:\\\0";
    }
}
