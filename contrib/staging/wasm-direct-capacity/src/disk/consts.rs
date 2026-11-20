//! The empty disks of the machine.

/// The characters of the serial number of a controller (NVMe Base
/// Specification, Identify Controller SN, bytes 23:04).
pub(super) const CHARACTERS: usize = 20;

/// The block devices of the machine, one link each, named by the device
/// (sysfs-block(5)).
pub(super) const CLASS: &str = "/sys/class/block";

/// The bits of one character of the serial number of a controller.
pub(super) const CODE: u32 = 6;

/// The name of a directory itself (path_resolution(7)).
pub(super) const CURRENT: &str = ".";

/// The dash between the groups of digits of a UUID.
pub(super) const DASH: char = '-';

/// The places of the dashes of the UUID form, `8-4-4-4-12` (RFC 9562
/// clause 4).
pub(super) const DASHES: [usize; 4] = [8, 12, 16, 20];

/// The directory of the devices, before the name of each device.
pub(super) const DEVICE: &str = "/dev/";

/// The IEEE Extended Unique Identifier of a namespace, eight bytes in
/// hexadecimal apart by spaces (NVMe Base Specification, Identify Namespace
/// EUI64).
pub(super) const EUI: &str = "eui";

/// The separator of the fields of a mount line.
pub(super) const FIELD: char = ' ';

/// The mark of a block device that stands without a node of its own, `1`
/// for each path of a namespace that its multipath head shows.
pub(super) const HIDDEN: &str = "hidden";

/// The directory of the devices that hold a block device, such as a volume
/// group, a RAID array or a mapped device.
pub(super) const HOLDERS: &str = "holders";

/// The mounts of the process, one line each: device, mount point, type,
/// options and two numbers (proc_pid_mounts(5)).
pub(super) const MOUNTS: &str = "/proc/self/mounts";

/// The low bits of an identity that the `CHARACTERS` characters of `CODE`
/// bits of a serial number fill, above which its namespace identifier
/// stands.
pub(super) const NAMESPACE: u32 = 120;

/// The namespace identifier of a namespace on its controller (NVMe Base
/// Specification, NSID), in decimal.
pub(super) const NSID: &str = "nsid";

/// The value of `hidden` for a device without a node of its own.
pub(super) const ON: &str = "1";

/// The bytes of each read of `/proc/self/mounts`, one page.
pub(super) const PAGE: u64 = 4_096;

/// The name of the parent of a directory (path_resolution(7)).
pub(super) const PARENT: &str = "..";

/// The transport of a controller on the PCI Express bus of the machine, as
/// against a controller of NVMe over Fabrics (`tcp`, `rdma`, `fc`, `loop`).
pub(super) const PCIE: &str = "pcie";

/// The first character of the six-bit code of a serial number, the space,
/// ahead of the digits and the capitals of ASCII.
pub(super) const PRINTABLE: u8 = b' ';

/// The radix of the digits of an identity.
pub(super) const RADIX: u32 = 16;

/// The bytes of a sector, the unit of `size` on every block device.
pub(super) const SECTOR: u64 = 512;

/// The serial number of the controller of a namespace, up to `CHARACTERS`
/// ASCII characters padded with spaces (sysfs-class-nvme).
pub(super) const SERIAL: &str = "device/serial";

/// The sectors of a block device.
pub(super) const SIZE: &str = "size";

/// The separator of the bytes of `eui`.
pub(super) const SPACE: char = ' ';

/// The transport of the controller of a namespace.
pub(super) const TRANSPORT: &str = "device/transport";

/// The UUID of a namespace or, without one, its NGUID, in the UUID form.
pub(super) const UUID: &str = "uuid";
