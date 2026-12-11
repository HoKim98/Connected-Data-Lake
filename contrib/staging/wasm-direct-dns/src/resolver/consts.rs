//! The recursive name servers of the machine.

use core::time::Duration;

/// The start of a comment of the hosts file (hosts(5)).
pub(super) const COMMENT: u8 = b'#';

/// The end of a line of the hosts file and of `resolv.conf`.
pub(super) const LINE: u8 = b'\n';

/// The port of a name server (RFC 1035, 4.2.1).
pub(super) const PORT: u16 = 53;

/// The longest message over UDP, the room of a reply (RFC 1035, 4.2.1).
pub(super) const REPLY: u64 = 512;

/// The wait for the reply of one name server, the default `timeout` of
/// `resolv.conf` (resolv.conf(5), `RES_TIMEOUT`).
pub(super) const WAIT: Duration = Duration::from_secs(5);

cfg_select! {
    windows => {
        /// The answer of `GetNetworkParams` that names the length of its
        /// buffer (`ERROR_BUFFER_OVERFLOW` of winerror.h).
        pub(super) const BUFFER_OVERFLOW: u32 = 111;

        /// The answer of `GetNetworkParams` that fills its buffer
        /// (`NO_ERROR` of winerror.h).
        pub(super) const FILLED: u32 = 0;

        /// The static table of names of the machine, the hosts file in the
        /// default `DataBasePath` of the TCP/IP parameters of Windows, under
        /// the system directory of the machine on whatever volume it stands.
        pub(super) const HOSTS: &str = "\\System32\\drivers\\etc\\hosts";

        /// The UTF-16 units of the longest system directory the resolver
        /// reads (`MAX_PATH` of minwindef.h).
        pub(super) const SYSTEM: usize = 260;

        /// The bytes of one word of the buffer, the alignment of its
        /// pointers.
        pub(super) const WORD: usize = 8;
    }
    _ => {
        /// The static table of names of the machine (hosts(5)).
        pub(super) const HOSTS: &str = "/etc/hosts";

        /// The keyword of a name server line (resolv.conf(5)).
        pub(super) const NAMESERVER: &str = "nameserver";

        /// The configuration of the resolver of the machine (resolv.conf(5)).
        pub(super) const RESOLV_CONF: &str = "/etc/resolv.conf";
    }
}
