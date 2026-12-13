//! The use of the cores, the memory and the network of the machine.

cfg_select! {
    target_os = "linux" => {
        use core::time::Duration;

        /// The label of `MemAvailable` in `/proc/meminfo` (proc_meminfo(5)).
        pub(super) const AVAILABLE: &str = "MemAvailable:";

        /// The fields of the first line of `/proc/stat` the busy time sums:
        /// user, nice, system, idle, iowait, irq, softirq and steal
        /// (proc_stat(5)), guest time counted inside user already.
        pub(super) const FIELDS: usize = 8;

        /// The fields of the idle time of that line: idle and iowait.
        pub(super) const IDLE: [usize; 2] = [3, 4];

        /// The interval between the two reads of a use: long enough for the
        /// counters of a quiet machine to move, short enough for a request of
        /// the console.
        pub(super) const INTERVAL: Duration = Duration::from_millis(250);

        /// The bytes of one kibibyte, the unit of `/proc/meminfo`.
        pub(super) const KIB: u64 = 1_024;

        /// The bytes of each read of a kernel file: the first line of
        /// `/proc/stat` and the lines of `/proc/net/dev` take far less.
        pub(super) const LIMIT: u64 = 16_384;

        /// Interface flags reported by sysfs (sysfs-class-net).
        pub(super) const FLAGS: &str = "flags";

        /// IFF_LOOPBACK in Linux's network interface flags.
        pub(super) const LOOPBACK: u32 = 0x8;

        /// The bits per second of one megabit, the unit of the speed of a
        /// link of sysfs.
        pub(super) const MEGABIT: u64 = 1_000_000;

        /// The memory of the kernel (proc_meminfo(5)).
        pub(super) const MEMORY: &str = "meminfo";

        /// The counters of each network interface (proc_net(5)): two lines
        /// of heads, then one line per interface.
        pub(super) const NET: &str = "net/dev";

        /// The lines of heads of `/proc/net/dev`.
        pub(super) const NET_HEADS: usize = 2;

        /// The reads of one second for one `INTERVAL`, which turn the bytes
        /// of the interval into bytes per second.
        pub(super) const PER_SECOND: u64 = 4;

        /// The interface class relative to the sysfs mount.
        pub(super) const INTERFACES: &str = "class/net";

        /// The tail of the path of the speed of a link.
        pub(super) const SPEED_TAIL: &str = "speed";

        /// The time of the cores (proc_stat(5)).
        pub(super) const STAT: &str = "stat";

        /// The first word of the line of every core of `/proc/stat`.
        pub(super) const STAT_CPU: &str = "cpu ";

        /// The field of the transmitted bytes of a line of `/proc/net/dev`
        /// after its name: the eight receive fields come first.
        pub(super) const TRANSMITTED: usize = 8;

        /// The unit of `/proc/meminfo`.
        pub(super) const UNIT: &str = "kB";

        /// The percent of the whole.
        pub(super) const WHOLE: f64 = 100.0;
    }
    target_os = "macos" => {
        use core::{ffi::CStr, time::Duration};

        /// The byte offset of `ifa_addr` of an `ifaddrs` of ifaddrs.h.
        pub(super) const ADDRESS: usize = 24;

        /// The byte offset of `ifi_baudrate` of an `if_data`.
        pub(super) const BAUD: usize = 16;

        /// The byte offset of `ifa_data` of an `ifaddrs`.
        pub(super) const DATA: usize = 48;

        /// The byte offset of `sa_family` of a `sockaddr` of sys/socket.h.
        pub(super) const FAMILY: usize = 1;

        /// The byte offset of `ifa_flags` of an `ifaddrs`.
        pub(super) const FLAGS: usize = 16;

        /// The byte offset of `ifi_ibytes` of an `if_data` of net/if_var.h.
        pub(super) const IN_BYTES: usize = 40;

        /// The idle ticks among the ticks of `HOST_CPU_LOAD_INFO`
        /// (`CPU_STATE_IDLE` of mach/machine.h).
        pub(super) const IDLE: usize = 2;

        /// The address family of a link (`AF_LINK` of sys/socket.h).
        pub(super) const LINK: u8 = 18;

        /// The flag of a loopback interface (`IFF_LOOPBACK` of net/if.h).
        pub(super) const LOOPBACK: u32 = 0x8;

        /// The byte offset of `ifa_name` of an `ifaddrs`.
        pub(super) const NAME: usize = 8;

        /// The byte offset of `ifa_next` of an `ifaddrs`.
        pub(super) const NEXT: usize = 0;

        /// The byte offset of `ifi_obytes` of an `if_data`.
        pub(super) const OUT_BYTES: usize = 44;

        /// The reads of one second for one `INTERVAL`, which turn the bytes
        /// of the interval into bytes per second.
        pub(super) const PER_SECOND: u64 = 4;

        /// The interval between the two reads of the ticks of the cores.
        pub(super) const INTERVAL: Duration = Duration::from_millis(250);

        /// The percent of the memory available (`kern.memorystatus_level`).
        pub(super) const LEVEL: &CStr = c"kern.memorystatus_level";

        /// The flavor `HOST_CPU_LOAD_INFO` of mach/host_info.h.
        pub(super) const LOAD: i32 = 3;

        /// The integers of `HOST_CPU_LOAD_INFO`, one per state
        /// (`CPU_STATE_MAX` of mach/machine.h).
        pub(super) const LOAD_COUNT: usize = 4;

        /// The bytes of the physical memory of the machine.
        pub(super) const MEMORY: &CStr = c"hw.memsize";

        /// The parts of the whole of one percent.
        pub(super) const PERCENT: u64 = 100;

        /// The percent of the whole.
        pub(super) const WHOLE: f64 = 100.0;
    }
    windows => {
        use core::time::Duration;

        /// The byte offset of `Alias` of a `MIB_IF_ROW2` of netioapi.h, 257
        /// UTF-16 units that end in NUL.
        pub(super) const ALIAS: usize = 28;

        /// The UTF-16 units of `Alias`.
        pub(super) const ALIAS_UNITS: usize = 257;

        /// The field `ullAvailPhys` of a `MEMORYSTATUSEX` of sysinfoapi.h.
        pub(super) const AVAILABLE: usize = 2;

        /// The byte offset of `InterfaceAndOperStatusFlags` of a
        /// `MIB_IF_ROW2`, whose bit 0 marks a hardware interface and bit 1 a
        /// filter interface.
        pub(super) const FLAGS: usize = 1_152;

        /// The bit of a hardware interface in `FLAGS`.
        pub(super) const HARDWARE: u8 = 1;

        /// The byte offset of `InOctets` of a `MIB_IF_ROW2`.
        pub(super) const IN_OCTETS: usize = 1_208;

        // 교시: "남은일같은소리하네복구다끝냈냐고"
        /// The interval between the two reads of the times of the cores and
        /// of the octets: one second, as NDIS moves the octets of an adapter
        /// about once a second (Get-NetAdapterStatistics of DataPond-VM read
        /// every 250 ms during a download: steps of 3.2 MB and 2.8 MB one
        /// second apart, zero between), so the interval holds one step.
        pub(super) const INTERVAL: Duration = Duration::from_secs(1);

        /// The byte offset of `OutOctets` of a `MIB_IF_ROW2`.
        pub(super) const OUT_OCTETS: usize = 1_280;

        /// The reads of one second for one `INTERVAL`, which turn the bytes
        /// of the interval into bytes per second.
        pub(super) const PER_SECOND: u64 = 1;

        /// The byte offset of `ReceiveLinkSpeed` of a `MIB_IF_ROW2`, in bits
        /// per second.
        pub(super) const RECEIVE_SPEED: usize = 1_200;

        /// The bytes of one `MIB_IF_ROW2` of netioapi.h.
        pub(super) const ROW: usize = 1_352;

        /// The byte offset of the first row of a `MIB_IF_TABLE2`, after its
        /// count and the padding to the alignment of its rows.
        pub(super) const ROWS: usize = 8;

        /// A `MEMORYSTATUSEX` of sysinfoapi.h that holds its size: `dwLength`
        /// 64 in its first field.
        pub(super) const STATUS: [u64; 8] = [64, 0, 0, 0, 0, 0, 0, 0];

        /// The byte offset of `TransmitLinkSpeed` of a `MIB_IF_ROW2`, in bits
        /// per second.
        pub(super) const TRANSMIT_SPEED: usize = 1_192;

        /// The percent of the whole.
        pub(super) const WHOLE: f64 = 100.0;
    }
    _ => {}
}
