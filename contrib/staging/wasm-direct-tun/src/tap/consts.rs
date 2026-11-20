//! The virtual interface of a tunnel on Windows: the values of the
//! TAP-Windows6 driver (`tap-windows.h` of its distribution).

use core::time::Duration;

/// The bits of an IPv4 address.
pub(super) const BITS: u32 = 32;

/// The request that hands the address of the interface and its mask to the
/// DHCP answers of the driver, so the DHCP client of Windows takes that
/// address (`TAP_WIN_IOCTL_CONFIG_DHCP_MASQ`,
/// `TAP_WIN_CONTROL_CODE (7, METHOD_BUFFERED)`).
pub(super) const CONFIG_DHCP: u32 = 0x0022_001C;

/// The request that turns the interface into a layer 3 interface of the
/// address, the network and the mask it hands, whose every read and write
/// carries one IP packet (`TAP_WIN_IOCTL_CONFIG_TUN`,
/// `TAP_WIN_CONTROL_CODE (10, METHOD_BUFFERED)`).
pub(super) const CONFIG_TUN: u32 = 0x0022_0028;

/// The state of the media of an interface that carries packets.
pub(super) const CONNECTED: u32 = 1;

/// The directory of the devices of the driver (`USERMODEDEVICEDIR`).
pub(super) const DIRECTORY: &str = r"\\.\Global\";

/// The IPv4 header of the datagram of the witness up to its addresses
/// (RFC 791): version 4 with a header of five words, 32 bytes in all, the
/// flag that keeps it whole, 64 hops, the protocol of UDP and its checksum,
/// written in place.
pub(super) const HEADER: [u8; 12] =
    [0x45, 0, 0, 32, 0, 0, 0x40, 0, 64, 17, 0, 0];

/// The family of an IPv4 address (`AF_INET`).
pub(super) const INET: u16 = 2;

/// The seconds of the lease of the DHCP answers of the driver: one year, so
/// the address stays for the life of the interface.
pub(super) const LEASE: u32 = 31_536_000;

/// The longest prefix that leaves room in its network for the address of the
/// DHCP server of the driver beside the address of the interface.
pub(super) const LONGEST: u8 = 30;

/// The bytes a read of the device takes at once: the largest IPv4 or IPv6
/// packet without jumbo options, so each read answers one packet whole.
pub(super) const PACKET: u64 = 65_535;

/// The pause between two reads of the state of the address while Windows
/// takes the lease of the driver, and between two writes of the datagram of
/// the witness.
pub(super) const PAUSE: Duration = Duration::from_millis(10);

/// The state of an address that Windows lets every socket use
/// (`IpDadStatePreferred` of `NL_DAD_STATE`).
pub(super) const PREFERRED: i32 = 4;

/// The reads of the state of the address at most while Windows takes the
/// lease of the driver, and the writes of the datagram of the witness at
/// most while it reaches its socket: 30 seconds of pauses each.
pub(super) const PROBES: usize = 3_000;

/// The request that sets the state of the media of the interface
/// (`TAP_WIN_IOCTL_SET_MEDIA_STATUS`, `TAP_WIN_CONTROL_CODE (6,
/// METHOD_BUFFERED)`).
pub(super) const SET_MEDIA: u32 = 0x0022_0018;

/// The suffix of the name of a device of the driver (`TAP_WIN_SUFFIX`).
pub(super) const SUFFIX: &str = ".tap";

/// The UDP header of the datagram of the witness past its ports and the data
/// it carries (RFC 768): 12 bytes of length, a checksum of zero, which names
/// a datagram sent without one, and four bytes of data.
pub(super) const TAIL: [u8; 8] = [0, 12, 0, 0, b'p', b'o', b'n', b'd'];

/// The UDP port of both ends of the datagram of the witness, which the
/// device writes from the DHCP server of the driver to a socket bound on the
/// address of the interface.
pub(super) const WITNESS: u16 = 17_341;
