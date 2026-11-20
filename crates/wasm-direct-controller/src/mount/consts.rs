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

/// The route of the hand of the drives to the release that follows on the
/// local HTTP owner.
pub(super) const HAND: &str = "^/v1/hand$";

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
/// closing the sending end, or asks the hand of a drive with one message,
/// so one, the least room, serves it.
pub(super) const STOP: i32 = 1;

cfg_select! {
    target_os = "linux" => {
        use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

        /// The Fabrics options of each block drive beside its address, port
        /// and Subsystem NQN: one I/O queue and a keep alive of zero, so the
        /// NVMe host of Linux sends zero commands at rest, and a reconnect
        /// delay of one second, so after the hand the host reaches the
        /// target of the release that follows within a second.
        pub(super) const ATTACH: &str =
            "transport=tcp,nr_io_queues=1,keep_alive_tmo=0,reconnect_delay=1";

        /// The directory of each NVMe controller of the host around its
        /// instance, and the attribute whose write of `DELETE` ends it.
        pub(super) const CONTROLLERS: [&str; 2] =
            ["/sys/class/nvme/nvme", "/delete_controller"];

        /// The name of a directory itself (path_resolution(7)).
        pub(super) const CURRENT: &str = ".";

        /// The write of `delete_controller` that ends an NVMe controller of
        /// the host.
        pub(super) const DELETE: &[u8] = b"1";

        /// The control device of the NVMe over Fabrics host of Linux.
        pub(super) const FABRICS: &str = "/dev/nvme-fabrics";

        /// The field of the answer of `FABRICS` that names the instance of
        /// the controller it connected.
        pub(super) const INSTANCE: &str = "instance=";

        /// The status Internal Error of a completion entry, its phase tag
        /// clear.
        pub(super) const INTERNAL: u16 = 0x06 << 1;

        /// The block device of the first namespace of an NVMe controller of
        /// the host around its instance, `/dev/nvme<N>n1`.
        pub(super) const NODE: [&str; 2] = ["/dev/nvme", "n1"];

        /// The head of the Subsystem NQN of each block drive, the UUID form
        /// of the NVM Express Base Specification, the UUID of its resource
        /// after it.
        pub(super) const NQN: &str = "nqn.2014-08.org.nvmexpress:uuid:";

        /// The namespace route of this controller before the UUID of the
        /// empty disk of a block drive.
        pub(super) const RESOURCE: &str = "/v1/namespace?resource=";

        /// The first octet of the loopback network and the port of NVMe/TCP,
        /// 4420, of the target of each block drive, whose address takes the
        /// low 24 bits of the identity of its disk after that octet, so a
        /// disk takes the same address in every release.
        pub(super) const TARGET: (u8, u16) = (127, 4_420);

        /// The command of fcntl(2) that sets the flags of a descriptor, here
        /// to none, so the release that follows inherits it.
        #[cfg(feature = "update")]
        pub(super) const F_SETFD: i32 = 2;

        /// The directory of the descriptors of the process, each a link to
        /// the file it names (proc_pid_fd(5)).
        pub(super) const DESCRIPTORS: &str = "/proc/self/fd";

        /// The device each drive reads and writes (fuse(4)).
        pub(super) const DEVICE: &str = "/dev/fuse";

        /// The head of the line of the group identities of the process, the
        /// real one first (proc_pid_status(5)).
        pub(super) const GID: &str = "Gid:";

        /// The path the release that follows posts to take the drives of the
        /// controller before it.
        pub(super) const HANDOVER: &str = "/v1/hand";

        /// The links one walk of a path reads at most, the bound of the
        /// kernel (`MAXSYMLINKS`, path_resolution(7)).
        pub(super) const LINKS: usize = 40;

        /// The local HTTP owner, `http://127.0.0.1:17832`, the
        /// `controllerUrl` of the console: the drive of a resource of the
        /// machine links to the mounts of its own controller there.
        pub(super) const LOCAL: SocketAddr =
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 17_832));

        /// The route of the namespace of each empty disk of the machine,
        /// NVMe-over-WebSocket, on each HTTP owner that shows the drives.
        pub(super) const NAMESPACE: &str = "^/v1/namespace$";

        /// The directory of the device nodes, before the name of each disk.
        pub(super) const NODES: &str = "/dev/";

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

        /// The device a block drive hands: none, since the release that
        /// follows binds its target again at the address of its disk.
        pub(super) const UNHELD: i32 = -1;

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
