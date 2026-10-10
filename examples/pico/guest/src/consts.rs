//! Every constant this crate defines.

use core::time::Duration;

/// Bytes one read of the listen address on standard input asks for.
pub(crate) const ADDRESS_CHUNK: u64 = 128;

/// The host directory the store takes in at start, under the same name.
pub(crate) const ASSETS: &str = "assets";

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

/// The LED attribute of the brightness and the bytes it reads at most.
pub(crate) const LED_BRIGHTNESS: (&str, u64) =
    ("/sys/class/leds/run led/brightness", 128);

/// The LED attribute of the full brightness and the bytes it reads at most.
pub(crate) const LED_MAX_BRIGHTNESS: (&str, u64) =
    ("/sys/class/leds/run led/max_brightness", 128);

/// The LED attribute of the triggers, the active one in brackets, and the
/// bytes it reads at most.
pub(crate) const LED_TRIGGER: (&str, u64) =
    ("/sys/class/leds/run led/trigger", 4096);

/// The attribute of the link speed in Mbit/s and the bytes it reads at
/// most.
pub(crate) const LINK_SPEED: (&str, u64) = ("/sys/class/net/eth0/speed", 128);

/// The Linux overview: each field, the kernel file it carries and the
/// bytes that file reads at most.
pub(crate) const LINUX: [(&str, (&str, u64)); 25] = [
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
    ("mac", ("/sys/class/net/eth0/address", 128)),
    ("duplex", ("/sys/class/net/eth0/duplex", 128)),
    ("mtu", ("/sys/class/net/eth0/mtu", 128)),
    ("carrier", ("/sys/class/net/eth0/carrier", 128)),
    ("rx_bytes", ("/sys/class/net/eth0/statistics/rx_bytes", 128)),
    ("tx_bytes", ("/sys/class/net/eth0/statistics/tx_bytes", 128)),
    (
        "rx_packets",
        ("/sys/class/net/eth0/statistics/rx_packets", 128),
    ),
    (
        "tx_packets",
        ("/sys/class/net/eth0/statistics/tx_packets", 128),
    ),
    (
        "rx_errors",
        ("/sys/class/net/eth0/statistics/rx_errors", 128),
    ),
    (
        "tx_errors",
        ("/sys/class/net/eth0/statistics/tx_errors", 128),
    ),
    (
        "rx_dropped",
        ("/sys/class/net/eth0/statistics/rx_dropped", 128),
    ),
    (
        "tx_dropped",
        ("/sys/class/net/eth0/statistics/tx_dropped", 128),
    ),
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
