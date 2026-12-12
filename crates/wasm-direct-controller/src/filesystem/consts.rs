//! The filesystem subsystem of the controller.

use core::ops::Range;

// 교시: "파일시스템의 경우 파일 관리, 디렉토리 업로드, 압축 등이 가능해야
// 하며"
/// The arguments of the archiver of the system ahead of the archive and the
/// folder it extracts into (`-x -f <archive> -C <folder>`, the form GNU tar
/// and bsdtar take alike).
pub(super) const ARCHIVER: [&str; 2] = ["-x", "-f"];

/// The argument of the archiver ahead of the folder it extracts into.
pub(super) const ARCHIVER_FOLDER: &str = "-C";

/// The waits of `ARCHIVER_WAIT` the archiver takes at most for one archive:
/// one hour.
pub(super) const ARCHIVER_ROUNDS: u32 = 30;

/// The milliseconds of one wait of the archiver, the deadline the process
/// work of wasm-direct-core takes at most (`edma/blocking/process.rs:232`).
pub(super) const ARCHIVER_WAIT: u32 = 120_000;

/// The bytes of one block of a TAR archive, a header or a part of the data
/// of an entry (POSIX pax, ustar).
pub(super) const BLOCK: u64 = 512;

/// The standard output and the standard error of the archiver, closed.
pub(super) const CLOSED: &str = "";

// 교시: "파일시스템의 경우 파일 관리, 디렉토리 업로드, 압축 등이 가능해야
// 하며"
/// The arguments of the decompressor of a single compressed file ahead of
/// the file, its bytes written to the standard output (`-d -c <file>`, the
/// form bzip2, gzip, xz and zstd take alike).
pub(super) const DECOMPRESS: [&str; 2] = ["-d", "-c"];

/// The bytes of one answer buffer of wasm-direct-http (its `CHUNK_SIZE`,
/// consts.rs:8): a file of up to this size answers through the buffered
/// answer, and a larger one splices, more than one TCP segment of the widest
/// link (65,483 bytes on loopback), so its last bytes leave on the
/// acknowledgement of the first.
pub(super) const BUFFER: u64 = 1 << 16;

/// The route of each change of the files on the local HTTP owner.
pub(super) const CHANGE: &str = "^/v1/files/change$";

/// The header that names the media type of an answer (RFC 9110 clause
/// 8.3).
pub(super) const CONTENT_TYPE: &str = "content-type";

/// The type flag of a directory of a ustar header.
pub(super) const DIRECTORY: u8 = b'5';

/// The names a directory lists for itself and for its parent.
pub(super) const DOTS: [&str; 2] = [".", ".."];

/// The environment value of the switch of the subsystem.
pub(super) const ENV: &str = "WASM_DIRECT_CONTROLLER_FILESYSTEM";

// 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각
// 반응하고"
/// The route of the bytes of a file of a folder by its name on the local
/// HTTP owner, the address a viewer drags out of the page.
pub(super) const EXPORT: &str = "^/v1/files/export/[^/]+$";

// 교시: "파일시스템의 경우 파일 관리, 디렉토리 업로드, 압축 등이 가능해야
// 하며"
/// The route of a folder of a folder by its name as TAR under gzip on the
/// local HTTP owner, the address a viewer drags out of the page.
pub(super) const EXPORT_ARCHIVE: &str = "^/v1/files/export/archive/[^/]+$";

/// The type flag of a regular file of a ustar header.
pub(super) const FILE: u8 = b'0';

/// The type flag of a regular file of a header of the TAR before ustar.
pub(super) const FILE_OLD: u8 = 0;

/// The characters a part of the name of an entry never holds: a separator
/// or a drive of Windows.
pub(super) const FOREIGN: [char; 2] = ['\\', ':'];

/// The radix of the two digits of a percent escape (RFC 3986 clause 2.1).
pub(super) const HEX: u32 = 16;

/// The switch of the subsystem, `--filesystem`.
pub(super) const ID: &str = "filesystem";

/// The media type of a listing (RFC 8259 clause 11).
pub(super) const JSON: &str = "application/json";

/// The type flag of a ustar header.
pub(super) const KIND: usize = 156;

/// The magic of a ustar header.
pub(super) const MAGIC: Range<usize> = 257..262;

/// The name of the entry of a header.
pub(super) const NAME: Range<usize> = 0..100;

/// The radix of the size of a header.
pub(super) const OCTAL: u32 = 8;

/// The route of the bytes of a file on the local HTTP owner.
pub(super) const OPEN: &str = "^/v1/files/content$";

/// The route of a part of the bytes of a file on the local HTTP owner.
pub(super) const PART: &str = "^/v1/files/part$";

/// The bytes one part of a file answers at most: sixteen parts of 1 MiB of
/// the console page.
pub(super) const PART_BYTES: u64 = 16 << 20;

/// The arguments of the archiver of the system that pack TAR under gzip
/// into a file ahead of it (`-c -z -f <file>`, the form GNU tar and bsdtar
/// take alike).
pub(super) const PACK: [&str; 3] = ["-c", "-z", "-f"];

/// The tail of the name of a packed folder of an export.
pub(super) const PACKED: &str = ".tar.gz";

/// The random bytes of the name of a packed folder of an export.
pub(super) const PACKED_RANDOM: usize = 8;

/// The byte that opens a percent escape (RFC 3986 clause 2.1).
pub(super) const PERCENT: u8 = b'%';

/// The prefix of the name of a ustar header.
pub(super) const PREFIX: Range<usize> = 345..500;

/// The route of the listing of a directory on the local HTTP owner.
pub(super) const ROUTE: &str = "^/v1/files$";

/// The size of the data of a header, in octal digits.
pub(super) const SIZE: Range<usize> = 124..136;

/// The `statx` works of the entries of one listing in flight at once, so a
/// listing of many entries waits for a few rounds of the kernel and not for
/// one round each, with the works of one request bounded.
pub(super) const STATS: usize = 64;

/// The separator of the parts of the name of an entry.
pub(super) const SLASH: char = '/';

/// The tail of the name of an archive the controller reads itself, a plain
/// TAR archive; the archiver of the system takes every other one.
pub(super) const TAR: &str = ".tar";

/// The magic of ustar.
pub(super) const USTAR: Option<&[u8]> = Some(b"ustar".as_slice());

/// The working directory of the archiver.
pub(super) const WORKING: &str = "/";

cfg_select! {
    target_os = "linux" => {
        // 교시: "파일시스템의 경우 파일 관리, 디렉토리 업로드, 압축 등이
        // 가능해야 하며"
        /// The program that hands a path to the owner of another
        /// (chown of coreutils).
        pub(super) const OWNER_PROGRAM: &str = "/usr/bin/chown";

        // 교시: "파일시스템의 경우 파일 관리, 디렉토리 업로드, 압축 등이
        // 가능해야 하며"
        /// The decompressor of each single compressed file by the tail of
        /// its name: bzip2, gzip, xz and zstd of the dependencies of the
        /// controller packages.
        pub(super) const DECOMPRESSORS: [(&str, &str); 4] = [
            (".bz2", "/usr/bin/bzip2"),
            (".gz", "/usr/bin/gzip"),
            (".xz", "/usr/bin/xz"),
            (".zst", "/usr/bin/zstd"),
        ];

        /// The argument of `OWNER_PROGRAM` that takes everything under a
        /// folder too.
        pub(super) const OWNER_RECURSIVE: &str = "-R";

        /// The head of the argument of `OWNER_PROGRAM` that names the path
        /// whose owner and group it hands on.
        pub(super) const OWNER_REFERENCE: &str = "--reference=";
    }
    target_os = "macos" => {
        // 교시: "파일시스템의 경우 파일 관리, 디렉토리 업로드, 압축 등이
        // 가능해야 하며"
        /// The decompressor of each single compressed file by the tail of
        /// its name: gzip of macOS, which also reads bzip2 and xz.
        pub(super) const DECOMPRESSORS: [(&str, &str); 3] = [
            (".bz2", "/usr/bin/gzip"),
            (".gz", "/usr/bin/gzip"),
            (".xz", "/usr/bin/gzip"),
        ];

        /// The name of the command of `OWNER_SCRIPT`, `$0` of the shell.
        pub(super) const OWNER_NAME: &str = "own";

        /// The program that hands a path to the owner of another: the
        /// shell, as chown of BSD takes no reference path.
        pub(super) const OWNER_PROGRAM: &str = "/bin/sh";

        /// The command of the shell: the owner and the group of the parent
        /// folder `$1` (stat of BSD) handed to the path `$2` and everything
        /// under it (chown -R of BSD).
        pub(super) const OWNER_SCRIPT: &str = "exec /usr/sbin/chown -R \"$(/usr/bin/stat -f %u:%g \"$1\")\" \"$2\"";

        /// The argument of the shell ahead of its command.
        pub(super) const OWNER_SHELL: &str = "-c";
    }
    _ => {
        /// The decompressor of each single compressed file by the tail of
        /// its name: none on Windows, whose system holds only bsdtar.
        pub(super) const DECOMPRESSORS: [(&str, &str); 0] = [];
    }
}

// 교시: "단하나의하드코딩도용납안한다" The system directory and the temporary
// directory of Windows stand on whatever volume it installed to, so both come
// from the environment values the system sets in every process.
cfg_select! {
    windows => {
        /// The archiver of the system under its system directory: bsdtar of
        /// Windows, which reads TAR under gzip, bzip2 and xz, ZIP and 7z.
        pub(super) const ARCHIVER_PROGRAM: &str = "System32\\tar.exe";

        /// The separator of the paths of the platform.
        pub(super) const SEPARATOR: char = '\\';

        /// The environment value that names the system directory, and its
        /// default: none, as Windows names it in every process.
        pub(super) const SYSTEM: (Option<&str>, Option<&str>) =
            (Some("SystemRoot"), None);

        /// The environment value that names the temporary directory, and its
        /// default: none, as Windows names it in every process.
        pub(super) const TEMPORARY_DIRECTORY: (&str, Option<&str>) =
            ("TEMP", None);
    }
    _ => {
        /// The archiver of the system under its root: GNU tar on Linux,
        /// which reads TAR under gzip, bzip2, xz and zstd through their
        /// programs, and bsdtar on macOS, which also reads ZIP and 7z.
        pub(super) const ARCHIVER_PROGRAM: &str = "usr/bin/tar";

        /// The separator of the paths of the platform.
        pub(super) const SEPARATOR: char = '/';

        /// The environment value that names the system directory, and its
        /// default: none and the root, as POSIX roots its programs there.
        pub(super) const SYSTEM: (Option<&str>, Option<&str>) =
            (None, Some(""));

        /// An explicit temporary directory from the environment. On macOS
        /// the fallback is the account's private directory from Darwin.
        pub(super) const TEMPORARY_DIRECTORY: (&str, Option<&str>) =
            ("TMPDIR", cfg_select! {
                target_os = "macos" => None,
                _ => Some("/tmp"),
            });
    }
}

/// The argument of the system directory, `--filesystem-system`.
pub(super) const SYSTEM_ID: &str = "filesystem-system";

/// The head of the name of a packed folder of an export in the temporary
/// directory.
pub(super) const TEMPORARY: &str = "data-pond-export-";

/// The argument of the temporary directory, `--filesystem-temporary`.
pub(super) const TEMPORARY_ID: &str = "filesystem-temporary";
