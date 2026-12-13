//! Every constant this crate defines.

use core::time::Duration;

/// Bytes one read of the listen address on standard input asks for.
pub(crate) const ADDRESS_CHUNK: u64 = 128;

/// Lit and dark phase pairs of one blink.
pub(crate) const BLINK_CYCLES: u32 = 5;

/// The time the LED holds each phase of a blink.
pub(crate) const BLINK_PHASE: Duration = Duration::from_millis(500);

/// The store file of the build facts.
pub(crate) const BUILD: &str = "assets/build.json";

/// Connections the page serves side by side, and the listen backlog.
pub(crate) const CONNECTIONS: usize = 8;

/// The kernel file of the processors and the bytes it reads at most.
pub(crate) const CPUINFO: (&str, u64) = ("/proc/cpuinfo", 32_768);

/// Bytes one receive of a request header asks for.
pub(crate) const HEADER_CHUNK: usize = 512;

/// Bytes of one request header at most.
pub(crate) const HEADER_LIMIT: usize = 4096;

/// The store file of the board page.
pub(crate) const INDEX: &str = "assets/index.html";

/// The Linux LED and network interface class directories.
pub(crate) const LEDS: &str = "/sys/class/leds";
pub(crate) const INTERFACES: &str = "/sys/class/net";

/// The kernel IPv4 routing table and the bytes it reads at most.
pub(crate) const ROUTES: (&str, u64) = ("/proc/net/route", 65_536);

/// The Linux overview: each field, the kernel file it carries and the
/// bytes that file reads at most.
pub(crate) const LINUX: [(&str, (&str, u64)); 13] = [
    ("cpuinfo", CPUINFO),
    ("min_free_kbytes", ("/proc/sys/vm/min_free_kbytes", 256)),
    (
        "watermark_boost_factor",
        ("/proc/sys/vm/watermark_boost_factor", 256),
    ),
    ("meminfo", MEMINFO),
    ("process", ("/proc/self/status", 16_384)),
    ("kernel_build", ("/proc/version", 4096)),
    ("hostname", ("/proc/sys/kernel/hostname", 256)),
    ("loadavg", ("/proc/loadavg", 256)),
    ("mounts", ("/proc/mounts", 32_768)),
    ("partitions", ("/proc/partitions", 16_384)),
    ("filesystems", ("/proc/filesystems", 16_384)),
    ("modules", ("/proc/modules", 32_768)),
    ("os_release", ("/etc/os-release", 8192)),
];

/// The overview fields read relative to the selected interface directory.
pub(crate) const NETWORK: [(&str, &str); 12] = [
    ("mac", "address"),
    ("duplex", "duplex"),
    ("mtu", "mtu"),
    ("carrier", "carrier"),
    ("rx_bytes", "statistics/rx_bytes"),
    ("tx_bytes", "statistics/tx_bytes"),
    ("rx_packets", "statistics/rx_packets"),
    ("tx_packets", "statistics/tx_packets"),
    ("rx_errors", "statistics/rx_errors"),
    ("tx_errors", "statistics/tx_errors"),
    ("rx_dropped", "statistics/rx_dropped"),
    ("tx_dropped", "statistics/tx_dropped"),
];

/// The kernel file of the memory counters and the bytes it reads at most.
pub(crate) const MEMINFO: (&str, u64) = ("/proc/meminfo", 16_384);

/// The kernel file of the kernel release and the bytes it reads at most.
pub(crate) const OSRELEASE: (&str, u64) = ("/proc/sys/kernel/osrelease", 256);

/// The wasm-direct-fs root of the store: the working directory.
pub(crate) const STORE_ROOT: &str = ".";

/// The kernel file of the seconds since boot and the bytes it reads at
/// most.
pub(crate) const UPTIME: (&str, u64) = ("/proc/uptime", 256);
