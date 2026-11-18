//! The mount subsystem of the controller.

/// The messages the answer pipe of one listing holds: the owner answers once.
pub(super) const ANSWER: i32 = 1;

/// The opcode of a binary frame (RFC 6455 clause 5.2, `%x2`).
pub(super) const BINARY: u8 = 0x2;

/// The opcode of a closing frame (RFC 6455 clause 5.5.1, `%x8`).
pub(super) const CLOSE: u8 = 0x8;

/// The header that names the media type of an answer (RFC 9110 clause
/// 8.3).
pub(super) const CONTENT_TYPE: &str = "content-type";

/// The route of the drives of the machine on the local HTTP owner.
pub(super) const DRIVES: &str = "^/v1/mounts$";

/// The environment value of the switch of the subsystem.
pub(super) const ENV: &str = "WASM_DIRECT_CONTROLLER_MOUNT";

/// The switch of the subsystem, `--mount`.
pub(super) const ID: &str = "mount";

/// The media type of the drives (RFC 8259 clause 11).
pub(super) const JSON: &str = "application/json";

/// The owner a command of the cases names: `u32::MAX`, the -1 of chown(2),
/// in both halves, so each entry keeps the owner of the process of the case.
#[cfg(test)]
pub(super) const KEEP: u64 = u64::MAX;

/// The orders the pipe of the mount owner holds at once (the worker pipe of
/// wasm-direct-core `thread::pool` holds 64 signals).
pub(super) const QUEUE: i32 = 64;

/// The route of the mounts on the local HTTP owner.
pub(super) const ROUTE: &str = "^/v1/mount$";

/// The messages the stop pipe of one mount holds: its owner ends it by
/// closing the sending end, so one, the least room, serves it.
pub(super) const STOP: i32 = 1;

cfg_select! {
    target_os = "linux" => {
        use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

        /// The name of a directory itself (path_resolution(7)).
        pub(super) const CURRENT: &str = ".";

        /// The dash of the UUID form (RFC 9562 clause 4).
        pub(super) const DASH: char = '-';

        /// The places of the dashes of the UUID form, `8-4-4-4-12` (RFC 9562
        /// clause 4).
        pub(super) const DASHES: [usize; 4] = [8, 12, 16, 20];

        /// The head of the line of the group identities of the process, the
        /// real one first (proc_pid_status(5)).
        pub(super) const GID: &str = "Gid:";

        /// The links one walk of a path reads at most, the bound of the
        /// kernel (`MAXSYMLINKS`, path_resolution(7)).
        pub(super) const LINKS: usize = 40;

        /// The local HTTP owner, `http://127.0.0.1:17832`, the
        /// `controllerUrl` of the console: the drive of a resource of the
        /// machine links to the mounts of its own controller there.
        pub(super) const LOCAL: SocketAddr =
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 17_832));

        /// The bytes of the read of `/proc/self/status`, one page, which
        /// holds its `Uid:` and `Gid:` lines.
        pub(super) const PAGE: u64 = 4_096;

        /// The name of the parent of a directory (path_resolution(7)).
        pub(super) const PARENT: &str = "..";

        /// The user identity of the superuser.
        pub(super) const ROOT: u32 = 0;

        /// The directory of the drives of the superuser, `/run`.
        pub(super) const RUN: &str = "/run";

        /// The delimiter of the names of a path (path_resolution(7)).
        pub(super) const SLASH: char = '/';

        /// The status of the process, one `Name:` line each
        /// (proc_pid_status(5)).
        pub(super) const STATUS: &str = "/proc/self/status";

        /// The head of the line of the user identities of the process, the
        /// real one first (proc_pid_status(5)).
        pub(super) const UID: &str = "Uid:";

        /// The directory of the directory of each user, `/run/user`.
        pub(super) const USERS: &str = "/run/user";
    }
    windows => {
        use core::{
            net::{Ipv4Addr, SocketAddr, SocketAddrV4},
            ops::RangeInclusive,
        };

        /// The separator of a drive letter and the root directory of its
        /// drive, `\`.
        pub(super) const BACKSLASH: char = '\\';

        /// The mark of a drive letter, the `:` of `D:`.
        pub(super) const COLON: char = ':';

        /// The dash of the UUID form (RFC 9562 clause 4).
        pub(super) const DASH: char = '-';

        /// The places of the dashes of the UUID form, `8-4-4-4-12` (RFC 9562
        /// clause 4).
        pub(super) const DASHES: [usize; 4] = [8, 12, 16, 20];

        /// The letters a drive takes, `D` to `Z`, past the floppy and the
        /// system letters `A` to `C`.
        pub(super) const LETTERS: RangeInclusive<u8> = b'D'..=b'Z';

        /// The local HTTP owner, `http://127.0.0.1:17832`, the
        /// `controllerUrl` of the console: the drive of a resource of the
        /// machine links to the mounts of its own controller there.
        pub(super) const LOCAL: SocketAddr =
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 17_832));

        /// The messages each reply pipe of a volume owner holds: it answers
        /// once.
        pub(super) const REPLIES: i32 = 1;

        /// The separators of the names of a path on Windows, `\` and `/`.
        pub(super) const SEPARATORS: [char; 2] = ['\\', '/'];

        /// The worker threads of the volume owner of one drive.
        pub(super) const THREADS: usize = 1;
    }
    _ => {}
}
