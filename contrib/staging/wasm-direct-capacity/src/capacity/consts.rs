//! The logical cores and the memory of the machine.

cfg_select! {
    target_os = "linux" => {
        /// The online CPUs of the machine, a list of ranges such as
        /// `0-11,24-35` (sysfs-devices-system-cpu).
        pub(super) const CORES: &str = "/sys/devices/system/cpu/online";

        /// The bytes of a sysfs attribute, at most one page of 4,096 bytes.
        pub(super) const CORES_LIMIT: u64 = 4_096;

        /// The bytes of one kibibyte, the unit of `/proc/meminfo`.
        pub(super) const KIB: u64 = 1_024;

        /// The end of a line of `/proc/meminfo`.
        pub(super) const LINE: char = '\n';

        /// The separator of the ranges of the CPU list.
        pub(super) const LIST: char = ',';

        /// The memory of the kernel, whose first line holds `MemTotal`
        /// (proc_meminfo(5)).
        pub(super) const MEMORY: &str = "/proc/meminfo";

        /// The bytes of the read of the first line of `/proc/meminfo`:
        /// `MemTotal:`, its blanks, at most 20 digits and ` kB` with the line
        /// end take at most 40.
        pub(super) const MEMORY_LIMIT: u64 = 64;

        /// The dash between the first and the last CPU of a range.
        pub(super) const RANGE: char = '-';

        /// The name of the first line of `/proc/meminfo`.
        pub(super) const TOTAL: &str = "MemTotal:";

        /// The unit after the number of the first line of `/proc/meminfo`.
        pub(super) const UNIT: &str = " kB";
    }
    target_os = "macos" => {
        use core::ffi::CStr;

        /// The kernel state of the logical cores of the current power mode.
        pub(super) const CORES: &CStr = c"hw.logicalcpu";

        /// The kernel state of the bytes of the physical memory.
        pub(super) const MEMORY: &CStr = c"hw.memsize";
    }
    windows => {
        /// `ALL_PROCESSOR_GROUPS` of winnt.h: every processor group.
        pub(super) const GROUPS: u16 = 0xFFFF;

        /// A `MEMORYSTATUSEX` of sysinfoapi.h that holds its size: `dwLength`
        /// of 64 and `dwMemoryLoad` of 0 share the first eight bytes, then
        /// `ullTotalPhys` and the six other fields follow.
        pub(super) const STATUS: [u64; 8] = [64, 0, 0, 0, 0, 0, 0, 0];

        /// The field `ullTotalPhys` of `STATUS`.
        pub(super) const TOTAL: usize = 1;
    }
}
