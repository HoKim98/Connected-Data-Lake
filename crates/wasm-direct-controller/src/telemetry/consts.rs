//! The telemetry of the machine.

/// The header that names the media type of an answer (RFC 9110 clause
/// 8.3).
pub(super) const CONTENT_TYPE: &str = "content-type";

/// The media type of the sample (RFC 8259 clause 11).
pub(super) const JSON: &str = "application/json";

/// The route of the telemetry on the local HTTP owner.
pub(super) const ROUTE: &str = "^/v1/telemetry$";

/// The route of the routing table on the local HTTP owner.
pub(super) const ROUTING: &str = "^/v1/routing$";

/// The maximum age in milliseconds for reuse of a usage sample.
pub(super) const USAGE_MAX_AGE: i64 = 500;

/// Maximum time a previously collected usage sample can serve during refresh.
/// The console polls every 15 seconds. Allow for scheduling delays so it
/// can display the previous rates while a new sample is collected.
pub(super) const USAGE_STALE_LIMIT: i64 = 20_000;

/// The longest a request for an expired sample joins the collector, four
/// times the longest interval of a usage read (one second on Windows);
/// past it the request answers memory, so the waiters of the collector stay
/// a few (data-pond-ubuntu 629 under TCG: 1,965 requests joined one
/// collector, each eDMA poll of it woke all of them, the owner spun in
/// `Notifier::wake_by_ref` and the VPN, workspace and relay owners stood).
pub(super) const USAGE_JOIN_WAIT: core::time::Duration =
    core::time::Duration::from_secs(4);

cfg_select! {
    target_os = "linux" => {
        /// The radix of the addresses of `/proc/net/route`.
        pub(super) const HEX: u32 = 16;

        /// The index of each network interface (sysfs-class-net), between
        /// this head and `INDEX_TAIL`.
        pub(super) const INDEX_HEAD: &str = "/sys/class/net/";

        /// The tail of the path of the index of an interface.
        pub(super) const INDEX_TAIL: &str = "/ifindex";

        /// The bytes of each read of a kernel file: the IPv4 routes of a
        /// machine take far less.
        pub(super) const LIMIT: u64 = 65_536;

        /// The IPv4 routes of the kernel (proc_net(5)): one line of heads,
        /// then one line per route.
        pub(super) const ROUTES: &str = "/proc/net/route";
    }
    windows => {
        /// The byte offset of `Alias` of a `MIB_IF_ROW2` of netioapi.h, 257
        /// UTF-16 units that end in NUL.
        pub(super) const ALIAS: usize = 28;

        /// The UTF-16 units of `Alias`.
        pub(super) const ALIAS_UNITS: usize = 257;

        /// The `u32` fields of one `MIB_IPFORWARDROW` of ipmib.h: the
        /// destination, the mask, the policy, the next hop, the index of the
        /// interface, the type, the protocol, the age, the autonomous system
        /// of the next hop and five metrics.
        pub(super) const FORWARD_ROW: usize = 14;

        /// The byte offset of `InterfaceIndex` of a `MIB_IF_ROW2`.
        pub(super) const IF_INDEX: usize = 8;

        /// The bytes of one `MIB_IF_ROW2` of netioapi.h.
        pub(super) const IF_ROW: usize = 1_352;

        /// The byte offset of the first row of a `MIB_IF_TABLE2`, after its
        /// count and the padding to the alignment of its rows.
        pub(super) const IF_ROWS: usize = 8;

        /// `ERROR_INSUFFICIENT_BUFFER` of winerror.h.
        pub(super) const INSUFFICIENT: u32 = 122;
    }
    target_os = "macos" => {
        /// The byte offset of `rtm_addrs` of an `rt_msghdr` of net/route.h.
        pub(super) const ADDRS: usize = 12;

        /// The flag of a route cloned from another (`RTF_WASCLONED`).
        pub(super) const CLONED: u32 = 0x2_0000;

        /// The names of the IPv4 routing table of the kernel: `CTL_NET`,
        /// `PF_ROUTE`, zero, `AF_INET`, `NET_RT_DUMP`, zero (sysctl(3)).
        pub(super) const DUMP: [i32; 6] = [4, 17, 0, 2, 1, 0];

        /// The byte offset of `rtm_flags` of an `rt_msghdr`.
        pub(super) const FLAGS: usize = 8;

        /// The bytes of one `rt_msghdr`, the 36 of its head and the 56 of its
        /// `rt_metrics`.
        pub(super) const HEADER: usize = 92;

        /// The byte offset of `rmx_hopcount` of the `rt_metrics` of an
        /// `rt_msghdr`.
        pub(super) const HOPS: usize = 44;

        /// The byte offset of `rtm_index` of an `rt_msghdr`.
        pub(super) const INDEX: usize = 4;

        /// The address family of IPv4 (`AF_INET` of sys/socket.h).
        pub(super) const INET: u8 = 2;

        /// The flag of a route of the link layer (`RTF_LLINFO`).
        pub(super) const LLINFO: u32 = 0x400;

        /// The bytes of the name of an interface (`IF_NAMESIZE` of net/if.h).
        pub(super) const NAME_SIZE: usize = 16;

        /// The bit of the netmask among the socket addresses of a route
        /// (`RTAX_NETMASK`), after the destination and the gateway.
        pub(super) const NETMASK: usize = 2;

        /// The names of `DUMP`.
        pub(super) const PLACES: u32 = 6;

        /// The bytes each socket address of a route rounds up to.
        pub(super) const WORD: usize = 4;
    }
    _ => {}
}

/// The remote desktop sessions of a controller without its remote desktop
/// owner.
pub(super) const SESSIONS: u32 = 0;
