//! Every constant this crate defines.

pub(crate) mod config {
    /// Standard capability id of the PCI Express capability.
    pub(crate) const CAP_PCIE: u8 = 0x10;

    /// Extended capability ids.
    pub(crate) const EXT_AER: u16 = 0x0001;
    pub(crate) const EXT_DSN: u16 = 0x0003;
    pub(crate) const EXT_ACS: u16 = 0x000d;
    pub(crate) const EXT_SRIOV: u16 = 0x0010;
    pub(crate) const EXT_DPC: u16 = 0x001d;
    pub(crate) const EXT_DVSEC: u16 = 0x0023;

    /// The DVSEC vendor id the CXL specification assigns.
    pub(crate) const DVSEC_VENDOR_CXL: u16 = 0x1e98;
}

pub(crate) mod discover {
    /// The directory the kernel publishes loaded modules under.
    pub(crate) const MODULES: &str = "/sys/module";
}

pub(crate) mod kernel {
    /// The directory the kernel publishes block devices under.
    pub(crate) const BLOCK: &str = "/sys/class/block";

    /// The `device` links one walk from a block device toward its PCI
    /// function follows at most.
    pub(crate) const DEVICE_CHAIN: usize = 8;
}

pub(crate) mod kube {
    /// The API paths of one read: the version, every node, every pod and the
    /// `resource.k8s.io` group document.
    pub(crate) const VERSION: &str = "/version";
    pub(crate) const NODES: &str = "/api/v1/nodes";
    pub(crate) const PODS: &str = "/api/v1/pods";
    pub(crate) const RESOURCE_GROUP: &str = "/apis/resource.k8s.io";
}

pub(crate) mod net {
    /// The `/proc/net/arp` entry flag of a completed resolution.
    pub(crate) const ATF_COM: u32 = 0x2;
    /// The directories the kernel publishes network and InfiniBand devices
    /// under.
    pub(crate) const NET: &str = "/sys/class/net";
    pub(crate) const INFINIBAND: &str = "/sys/class/infiniband";
}

pub(crate) mod pci {
    /// The directory the kernel publishes devices under.
    pub const DEVICES: &str = "/sys/devices";

    /// The directory the kernel publishes device classes under.
    pub const CLASSES: &str = "/sys/class";

    /// The directory the kernel publishes IOMMU groups under.
    pub const IOMMU_GROUPS: &str = "/sys/kernel/iommu_groups";

    /// `IORESOURCE_MEM` of a `resource` line: the region is memory.
    pub(crate) const IORESOURCE_MEM: u64 = 0x200;
}

#[cfg(feature = "snmp")]
pub(crate) mod snmp {
    pub(crate) mod ber {
        /// BER tags of the universal and SNMP application types.
        pub const INTEGER: u8 = 0x02;
        pub const OCTET_STRING: u8 = 0x04;
        pub const NULL: u8 = 0x05;
        pub const OBJECT_IDENTIFIER: u8 = 0x06;
        pub const SEQUENCE: u8 = 0x30;
        pub const IP_ADDRESS: u8 = 0x40;
        pub const COUNTER32: u8 = 0x41;
        pub const GAUGE32: u8 = 0x42;
        pub const TIMETICKS: u8 = 0x43;
        pub const OPAQUE: u8 = 0x44;
        pub const COUNTER64: u8 = 0x46;

        /// BER tags of the SNMPv2 varbind exceptions.
        pub const NO_SUCH_OBJECT: u8 = 0x80;
        pub const NO_SUCH_INSTANCE: u8 = 0x81;
        pub const END_OF_MIB_VIEW: u8 = 0x82;
    }

    pub(crate) mod client {
        /// BER tags of the SNMP PDUs.
        pub const GET: u8 = 0xa0;
        pub const GET_NEXT: u8 = 0xa1;
        pub const RESPONSE: u8 = 0xa2;
        pub const GET_BULK: u8 = 0xa5;
        pub const REPORT: u8 = 0xa8;

        /// The largest UDP payload over IPv4.
        pub(crate) const DATAGRAM: usize = 65_507;

        /// `tooBig` in a response's error-status.
        pub(crate) const TOO_BIG: i64 = 1;
    }

    pub(crate) mod crawl {
        /// The scalar instances one crawl reads first: `sysObjectID.0`,
        /// `sysName.0`, `lldpLocChassisId.0` and `dot1dBaseBridgeAddress.0`.
        pub(crate) const SYS_OBJECT_ID: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 2, 0];
        pub(crate) const SYS_NAME: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 5, 0];
        pub(crate) const LLDP_LOC_CHASSIS_ID: &[u32] =
            &[1, 0, 8802, 1, 1, 2, 1, 3, 2, 0];
        pub(crate) const BRIDGE_ADDRESS: &[u32] =
            &[1, 3, 6, 1, 2, 1, 17, 1, 1, 0];
    }

    pub(crate) mod join {
        /// LLDP port id subtypes (IEEE 802.1AB).
        pub(crate) const PORT_MAC: i64 = 3;
        pub(crate) const PORT_NAME: i64 = 5;

        /// LLDP system capability bits, most significant first in the octets.
        pub(crate) const CAPABILITY_BRIDGE: u8 = 0x20;
        pub(crate) const CAPABILITY_ROUTER: u8 = 0x08;
    }

    pub(crate) mod mib {
        /// SNMPv2-MIB `system`.
        pub(crate) const SYSTEM: &[u32] = &[1, 3, 6, 1, 2, 1, 1];

        /// IF-MIB `ifEntry` and `ifXEntry`.
        pub(crate) const IF_ENTRY: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1];
        pub(crate) const IFX_ENTRY: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1];

        /// LLDP-MIB (IEEE 802.1AB) `lldpLocalSystemData`, `lldpLocPortEntry`,
        /// `lldpRemEntry` and `lldpRemManAddrEntry`.
        pub(crate) const LLDP_LOCAL: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 3];
        pub(crate) const LLDP_LOC_PORT: &[u32] =
            &[1, 0, 8802, 1, 1, 2, 1, 3, 7, 1];
        pub(crate) const LLDP_REM: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 4, 1, 1];
        pub(crate) const LLDP_REM_MAN_ADDR: &[u32] =
            &[1, 0, 8802, 1, 1, 2, 1, 4, 2, 1];

        /// BRIDGE-MIB `dot1dBaseBridgeAddress`, `dot1dBasePortEntry`,
        /// `dot1dTpFdbEntry`.
        pub(crate) const BRIDGE_ADDRESS: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 1, 1];
        pub(crate) const BRIDGE_PORT: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 1, 4, 1];
        pub(crate) const BRIDGE_FDB: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 4, 3, 1];

        /// Q-BRIDGE-MIB `dot1qTpFdbEntry`, `dot1qVlanStaticName`, `dot1qPvid`.
        pub(crate) const QBRIDGE_FDB: &[u32] =
            &[1, 3, 6, 1, 2, 1, 17, 7, 1, 2, 2, 1];
        pub(crate) const QBRIDGE_VLAN_NAME: &[u32] =
            &[1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 3, 1, 1];
        pub(crate) const QBRIDGE_PVID: &[u32] =
            &[1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 5, 1, 1];

        /// ENTITY-MIB `entPhysicalEntry`.
        pub(crate) const ENTITY: &[u32] = &[1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1];

        /// IP-MIB `ipAdEntry`, `ipNetToMediaEntry`, `ipNetToPhysicalEntry`.
        pub(crate) const IP_ADDR: &[u32] = &[1, 3, 6, 1, 2, 1, 4, 20, 1];
        pub(crate) const IP_NET_TO_MEDIA: &[u32] =
            &[1, 3, 6, 1, 2, 1, 4, 22, 1];
        pub(crate) const IP_NET_TO_PHYSICAL: &[u32] =
            &[1, 3, 6, 1, 2, 1, 4, 35, 1];

        /// IP-FORWARD-MIB `inetCidrRouteEntry`.
        pub(crate) const INET_CIDR_ROUTE: &[u32] =
            &[1, 3, 6, 1, 2, 1, 4, 24, 7, 1];
    }
}

pub(crate) mod sysfs {
    /// The bytes one `pread` asks for.
    pub(crate) const CHUNK: u64 = 4096;
}

pub(crate) mod system {
    /// The directories the kernel publishes NUMA nodes, CPUs, memory tiers,
    /// CXL devices and the DMI identity under.
    pub(crate) const NODES: &str = "/sys/devices/system/node";
    pub(crate) const CPUS: &str = "/sys/devices/system/cpu";
    pub(crate) const MEMORY_TIERS: &str = "/sys/devices/virtual/memory_tiering";
    pub(crate) const CXL_DEVICES: &str = "/sys/bus/cxl/devices";
    pub(crate) const DMI: &str = "/sys/class/dmi/id";
}

pub(crate) mod tool {
    /// `process::status` answers this while the process runs.
    pub(crate) const RUNNING: i32 = -1;
}

#[cfg(feature = "works")]
pub(crate) mod works {
    /// The configuration file a request falls back to.
    pub(crate) const CONFIG: &str = "/etc/polylogy/config.json";

    /// The bytes one read of standard input asks for.
    pub(crate) const CHUNK: u64 = 1 << 16;
    /// The polylogy state directory a request falls back to.
    pub(crate) const STATE: &str = "/run/polylogy";
}
