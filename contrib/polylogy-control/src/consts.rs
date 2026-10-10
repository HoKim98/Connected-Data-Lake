//! Every constant this crate defines.

pub(crate) mod action {
    /// DPC Status: trigger status and interrupt status, both
    /// write-one-to-clear.
    pub(crate) const DPC_STATUS_W1C: u16 = 0x0009;

    /// ACS Control bits that an ACS Capability register grants at most.
    pub(crate) const ACS_BITS: u16 = 0x007f;
}

pub(crate) mod attr {
    /// One `pread` asks for this many bytes.
    pub(crate) const CHUNK: u64 = 4096;

    /// A symbolic link target starts with this much room and doubles.
    pub(crate) const LINK_ROOM: usize = 256;
}

pub(crate) mod cgroup {
    /// The controllers a polylogy group enables in its parents.
    pub(crate) const CONTROLLERS: [&str; 4] =
        ["cpuset", "cpu", "memory", "pids"];
}

pub(crate) mod config {
    /// The configuration file every polylogy crate reads.
    pub const CONFIG_PATH: &str = "/etc/polylogy/config.json";
}

pub(crate) mod ledger {
    /// The label naming the cgroup of a lease's VM.
    pub const VM_GROUP_LABEL: &str = "polylogy.io/vm-cgroup";
}

pub(crate) mod lock {
    /// `flock` operation: exclusive.
    pub(crate) const LOCK_EX: i32 = 2;

    /// `flock` operation: answer at once instead of waiting.
    pub(crate) const LOCK_NB: i32 = 4;

    /// The owner file of a mkdir-protocol lock that names none.
    pub const OWNER_FILE: &str = "owner";
}

pub(crate) mod pci {
    /// Standard capability id of the PCI Express capability.
    pub const CAP_PCIE: u16 = 0x10;

    /// Extended capability id of Advanced Error Reporting.
    pub const EXT_AER: u16 = 0x0001;

    /// Extended capability id of the Device Serial Number.
    pub const EXT_DSN: u16 = 0x0003;

    /// Extended capability id of Access Control Services.
    pub const EXT_ACS: u16 = 0x000d;

    /// Extended capability id of Downstream Port Containment.
    pub const EXT_DPC: u16 = 0x001d;

    /// The configuration-space header ends here and the capabilities begin.
    pub(crate) const HEADER_END: usize = 0x40;

    /// The extended configuration space begins here.
    pub(crate) const EXTENDED: usize = 0x100;

    /// A capability list holds at most this many entries.
    pub(crate) const LIST_ROOM: usize = 64;

    /// `IORESOURCE_PREFETCH` and `IORESOURCE_MEM_64` of a `resource` line.
    pub(crate) const PREFETCH_64: u64 = 0x2000 | 0x10_0000;
}

pub(crate) mod process {
    /// `process::status` answers this while the process runs.
    pub(crate) const RUNNING: i32 = -1;
}

pub(crate) mod vfio {
    /// The PCI driver of VFIO.
    pub const DRIVER: &str = "vfio-pci";
}

pub(crate) mod vm {
    /// The `meminfo` field of a host node's free memory, in KiB.
    pub(crate) const FREE_FIELD: &str = "MemFree:";

    /// The `meminfo` field of a host node's page cache, in KiB: memory the
    /// kernel reclaims for a new allocation.
    pub(crate) const CACHE_FIELD: &str = "FilePages:";

    /// The unit suffix of a `meminfo` field.
    pub(crate) const FIELD_UNIT: &str = "kB";

    /// KiB per MiB.
    pub(crate) const KIB_PER_MIB: u64 = 1024;
}

#[cfg(feature = "works")]
pub(crate) mod works {
    /// Bytes one read of standard input asks for.
    pub(crate) const CHUNK: u64 = 1 << 16;
}
