// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const CPU: &str = "/proc/stat";
pub(super) const MEMORY: &str = "/proc/meminfo";
pub(super) const NETWORK: &str = "/proc/net/dev";
pub(super) const INTERFACES: &str = "/sys/class/net";
pub(super) const EMPTY_MAC: &str = "00:00:00:00:00:00";
pub(super) const KERNEL: &str = "/proc/sys/kernel/osrelease";
pub(super) const CPU_FIELDS: usize = 8;
pub(super) const INITIAL_SAMPLE_MILLISECONDS: u64 = 200;
pub(super) const KIBIBYTE: u64 = 1024;
pub(super) const IPV6_INTERFACES: &str = "/proc/net/if_inet6";
pub(super) const IPV6_FIELDS: usize = 6;
pub(super) const IPV6_ADDRESS_HEX: usize = 32;
pub(super) const BLOCKS: &str = "/sys/class/block";
pub(super) const UDEV_BLOCKS: &str = "/run/udev/data/b";
pub(super) const MOUNT_INFO: &str = "/proc/self/mountinfo";
pub(super) const MOUNT_INFO_SEPARATOR: &str = " - ";
pub(super) const BLOCK_SECTOR_BYTES: u64 = 512;
pub(super) const BLOCK_UUID_LINKS: [(&str, &str); 2] = [
    ("/dev/disk/by-uuid", "uuid"),
    ("/dev/disk/by-partuuid", "partuuid"),
];
pub(super) const PSEUDO_FILESYSTEMS: [&str; 18] = [
    "rootfs",
    "sysfs",
    "proc",
    "devtmpfs",
    "cgroup",
    "cgroup2",
    "pstore",
    "squashfs",
    "rpc_pipefs",
    "iso9660",
    "devpts",
    "hugetlbfs",
    "mqueue",
    "tmpfs",
    "cifs",
    "nfs",
    "nfs4",
    "autofs",
];
