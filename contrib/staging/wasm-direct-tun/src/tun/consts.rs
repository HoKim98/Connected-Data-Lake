//! The virtual interface of a tunnel on Linux: the values of the TUN driver
//! (`include/uapi/linux/if_tun.h` of Linux) and of the interface requests
//! (`include/uapi/linux/sockios.h`, `include/uapi/linux/if.h`).

use crate::os::linux::Request;

/// The offset of the address of a `struct ifreq` (`ifr_addr`), a
/// `struct sockaddr_in` for IPv4.
pub(super) const ADDRESS_AT: usize = 16;

/// The bits of an IPv4 address.
pub(super) const BITS: u32 = 32;

/// The device of the TUN driver.
pub(super) const DEVICE: &str = "/dev/net/tun";

/// The offset of the flags of a `struct ifreq` (`ifr_flags`), a `short`.
pub(super) const FLAGS_AT: usize = 16;

/// The request that reads the flags of an interface (`SIOCGIFFLAGS`).
pub(super) const GET_FLAGS: Request = 0x8913;

/// The family of an IPv4 address in a `struct sockaddr_in` (`AF_INET`).
pub(super) const INET: u16 = 2;

/// The offset of the four bytes of the IPv4 address in a `struct ifreq`
/// (`sin_addr` of its `struct sockaddr_in`).
pub(super) const IP_AT: usize = 20;

/// The offset of the MTU of a `struct ifreq` (`ifr_mtu`), an `int`.
pub(super) const MTU_AT: usize = 16;

/// The flags of the interface a tunnel attaches to: a layer 3 interface
/// whose every packet stands alone, with zero bytes of packet information
/// ahead of it (`IFF_TUN | IFF_NO_PI`).
pub(super) const MODE: u16 = 0x1001;

/// The bytes of the name of an interface with its closing NUL (`IFNAMSIZ`).
pub(super) const NAME: usize = 16;

/// The bytes a read of the device takes at once: the largest IPv4 or IPv6
/// packet without jumbo options, so each read answers one packet whole.
pub(super) const PACKET: u64 = 65_535;

/// The bytes of a `struct ifreq` on a 64-bit target: the name and a union of
/// 24 bytes.
pub(super) const REQUEST: usize = 40;

/// The request that sets the IPv4 address of an interface (`SIOCSIFADDR`).
pub(super) const SET_ADDRESS: Request = 0x8916;

/// The request that sets the flags of an interface (`SIOCSIFFLAGS`).
pub(super) const SET_FLAGS: Request = 0x8914;

/// The request that attaches a descriptor of the device to an interface
/// (`TUNSETIFF`, `_IOW('T', 202, int)`).
pub(super) const SET_INTERFACE: Request = 0x4004_54CA;

/// The request that sets the MTU of an interface (`SIOCSIFMTU`).
pub(super) const SET_MTU: Request = 0x8922;

/// The request that sets the IPv4 netmask of an interface
/// (`SIOCSIFNETMASK`).
pub(super) const SET_NETMASK: Request = 0x891C;

/// The flag of an interface that carries packets (`IFF_UP`).
pub(super) const UP: u16 = 0x1;
