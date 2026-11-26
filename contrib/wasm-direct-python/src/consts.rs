//! Every constant this crate defines.

use core::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use rustpython_std::host::SockAddr;

/// The bytes one pipe or socket read asks the eDMA ring for.
pub(crate) const CHUNK: u64 = 64 << 10;

/// The device number every stored file reports.
pub(crate) const DEVICE: u64 = 1;

/// Permission bits of every directory.
pub(crate) const DIRECTORY_MODE: u32 = 0o755;

/// Permission bits of every stored file.
pub(crate) const FILE_MODE: u32 = 0o644;

/// The first descriptor the guest hands out for files, directories and
/// sockets.
pub(crate) const FIRST_FD: i32 = 3;

/// The FNV-1a 64-bit offset basis, which starts the inode number of a name.
pub(crate) const INODE_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// The FNV-1a 64-bit prime, which folds each byte of a name into its inode
/// number.
pub(crate) const INODE_PRIME: u64 = 0x0100_0000_01b3;

/// The nanoseconds of one millisecond, the unit of the store's timestamps.
pub(crate) const NANOS_PER_MILLI: i64 = 1_000_000;

/// The pause between two nonblocking attempts of a read, an accept, a poll
/// round or a send that waits: a blocking pipe or socket read of the eDMA
/// rings waits for its whole count, so every wait is a nonblocking attempt
/// plus this sleep.
pub(crate) const RETRY: Duration = Duration::from_millis(1);

/// Permission bits of the standard streams and the sockets.
pub(crate) const STREAM_MODE: u32 = 0o600;

/// The address a socket reports for an unnamed side.
pub(crate) const UNNAMED: SockAddr =
    SockAddr::Inet(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));

/// The request keys of the work `python/run`.
pub(crate) mod request {
    /// The program arguments, the script path first.
    pub(crate) const ARGV: &str = "argv";
    /// The working directory, a Python path.
    pub(crate) const CWD: &str = "cwd";
    /// The environment, an object of strings.
    pub(crate) const ENV: &str = "env";
    /// The module search path, Python paths.
    pub(crate) const PATH: &str = "path";
    /// The host directory of the wasm-direct-fs store.
    pub(crate) const ROOT: &str = "root";
}

/// The standard streams, which the eDMA pipes serve.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Stdio {
    /// Standard input.
    Input,
    /// Standard output.
    Output,
    /// Standard error.
    Error,
}

impl Stdio {
    /// Every standard stream.
    pub(crate) const ALL: [Self; 3] = [Self::Input, Self::Output, Self::Error];

    /// The descriptor the stream holds.
    pub(crate) const fn descriptor(self) -> i32 {
        match self {
            Self::Input => 0,
            Self::Output => 1,
            Self::Error => 2,
        }
    }
}
