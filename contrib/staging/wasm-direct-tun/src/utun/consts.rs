//! The virtual interface of a tunnel on macOS: the values of the utun kernel
//! control (`sys/kern_control.h`, `sys/sys_domain.h`, `net/if_utun.h` of the
//! macOS SDK), of the interface requests (`sys/sockio.h`, `sys/filio.h`,
//! `net/if.h`) and of the routing socket (`net/route.h`).

use core::ffi::{c_int, c_ulong};

/// The request that adds an address, its destination and its netmask to an
/// interface (`SIOCAIFADDR`, `_IOW('i', 26, struct ifaliasreq)`).
pub(super) const ADD_ADDRESS: c_ulong = 0x8040_691A;

/// The offset of the address of a `struct ifaliasreq` (`ifra_addr`).
pub(super) const ADDRESS_AT: usize = 16;

/// The sockaddrs a message of the routing socket carries: its destination,
/// its gateway and its netmask (`RTA_DST | RTA_GATEWAY | RTA_NETMASK`).
pub(super) const ADDRESSES: c_int = 0x7;

/// The offset of the sockaddr bits of a `struct rt_msghdr` (`rtm_addrs`).
pub(super) const ADDRESSES_AT: usize = 12;

/// The bytes of a `struct ifaliasreq`: the name and three sockaddrs.
pub(super) const ALIAS: usize = 64;

/// The part of a name after `PREFIX` that stands for the first free number
/// of a utun interface.
pub(super) const ANY: &str = "%d";

/// The bits of an IPv4 address.
pub(super) const BITS: u32 = 32;

/// The request that marks a descriptor to close at each exec (`FIOCLEX`,
/// `_IO('f', 1)`).
pub(super) const CLOSE_ON_EXEC: c_ulong = 0x2000_6601;

/// The protocol of a kernel control socket and the level of its options
/// (`SYSPROTO_CONTROL`).
pub(super) const CONTROL: c_int = 2;

/// The bytes of a `struct sockaddr_ctl`.
pub(super) const CONTROL_ADDRESS: usize = 32;

/// The length a `struct sockaddr_ctl` names in its `sc_len` byte.
pub(super) const CONTROL_LENGTH: u8 = 32;

/// The kernel control of the utun interfaces (`UTUN_CONTROL_NAME`).
pub(super) const CONTROL_NAME: &[u8] = b"com.apple.net.utun_control";

/// The type of a kernel control socket (`SOCK_DGRAM`).
pub(super) const DATAGRAM: c_int = 2;

/// The offset of the destination of a `struct ifaliasreq`
/// (`ifra_broadaddr`, the destination of a point-to-point interface).
pub(super) const DESTINATION_AT: usize = 32;

/// The offset of the flags of a `struct ifreq` (`ifr_flags`), a `short`.
pub(super) const FLAGS_AT: usize = 16;

/// The request that reads the flags of an interface (`SIOCGIFFLAGS`,
/// `_IOWR('i', 17, struct ifreq)`).
pub(super) const GET_FLAGS: c_ulong = 0xC020_6911;

/// The request that turns the name of a kernel control into its id
/// (`CTLIOCGINFO`, `_IOWR('N', 3, struct ctl_info)`).
pub(super) const GET_INFO: c_ulong = 0xC064_4E03;

/// The bytes of the address family ahead of every packet of a utun
/// interface, a `u_int32_t` in network order.
pub(super) const HEAD: usize = 4;

/// The offset of the controller id of a `struct sockaddr_ctl` (`sc_id`).
pub(super) const ID_AT: usize = 4;

/// The bytes of a `struct ctl_info`: its id and its name of
/// `MAX_KCTL_NAME` bytes.
pub(super) const INFO: usize = 100;

/// The offset of the name of a `struct ctl_info` (`ctl_name`).
pub(super) const INFO_NAME_AT: usize = 4;

/// The bytes of a `struct sockaddr_in`.
pub(super) const INET: usize = 16;

/// The address family of an IPv4 address (`AF_INET`).
pub(super) const INET_FAMILY: u8 = 2;

/// The head of an IPv4 packet of a utun interface: `AF_INET` in network
/// order.
pub(super) const INET_HEAD: [u8; HEAD] = [0, 0, 0, 2];

/// The length a `struct sockaddr_in` names in its `sin_len` byte.
pub(super) const INET_LENGTH: u8 = 16;

/// The head of an IPv6 packet of a utun interface: `AF_INET6` in network
/// order.
pub(super) const INET6_HEAD: [u8; HEAD] = [0, 0, 0, 30];

/// The option of a utun socket that names its interface
/// (`UTUN_OPT_IFNAME`).
pub(super) const INTERFACE_NAME: c_int = 2;

/// The offset of the index of the interface in a `struct sockaddr_dl`
/// (`sdl_index`).
pub(super) const INDEX_AT: usize = 2;

/// The offset of the four bytes of the IPv4 address of a
/// `struct sockaddr_in` (`sin_addr`).
pub(super) const IP_AT: usize = 4;

/// The bytes of a `struct sockaddr_dl` without a name or an address
/// (`net/if_dl.h`).
pub(super) const LINK: usize = 20;

/// The address family of an interface (`AF_LINK`).
pub(super) const LINK_FAMILY: u8 = 18;

/// The length a `struct sockaddr_dl` names in its `sdl_len` byte.
pub(super) const LINK_LENGTH: u8 = 20;

/// The offset of the netmask of a `struct ifaliasreq` (`ifra_mask`).
pub(super) const MASK_AT: usize = 48;

/// The bytes of the message that adds the route of a network: a
/// `struct rt_msghdr`, the `struct sockaddr_in` of its destination, the
/// `struct sockaddr_dl` of its interface and the `struct sockaddr_in` of its
/// netmask.
pub(super) const MESSAGE: usize = 144;

/// The length a `struct rt_msghdr` names in `rtm_msglen` for `MESSAGE`.
pub(super) const MESSAGE_LENGTH: u16 = 144;

/// The bytes of a `struct rt_msghdr`, where the sockaddrs of its message
/// begin.
pub(super) const MESSAGE_HEAD: usize = 92;

/// The offset of the MTU of a `struct ifreq` (`ifr_mtu`), an `int`.
pub(super) const MTU_AT: usize = 16;

/// The bytes of the name of an interface with its closing NUL (`IFNAMSIZ`).
pub(super) const NAME: usize = 16;

/// The bytes of `NAME` as the length getsockopt(2) takes.
pub(super) const NAME_LENGTH: u8 = 16;

/// The request that turns the nonblocking mode of a socket on or off
/// (`FIONBIO`, `_IOW('f', 126, int)`).
pub(super) const NONBLOCK: c_ulong = 0x8004_667E;

/// The value of `FIONBIO` that turns the nonblocking mode on.
pub(super) const NONBLOCKING: c_int = 1;

/// The bytes a read of a utun socket takes at once: the head and the
/// largest IPv4 or IPv6 packet without jumbo options, so each read answers
/// one packet whole.
pub(super) const PACKET: u64 = 65_539;

/// The name of every utun interface ahead of its number.
pub(super) const PREFIX: &str = "utun";

/// The type of a routing socket (`SOCK_RAW`).
pub(super) const RAW: c_int = 3;

/// The bytes of a `struct ifreq` of macOS: the name and a union of 16 bytes.
pub(super) const REQUEST: usize = 32;

/// The family of a routing socket (`PF_ROUTE`).
pub(super) const ROUTE: c_int = 17;

/// The message type and version of a message that adds a route
/// (`RTM_VERSION`, then `RTM_ADD`), the bytes 2 and 3 of a
/// `struct rt_msghdr`.
pub(super) const ROUTE_ADD: [u8; 2] = [5, 1];

/// The message type and version of a message that changes a route
/// (`RTM_VERSION`, then `RTM_CHANGE`), the bytes 2 and 3 of a
/// `struct rt_msghdr`.
pub(super) const ROUTE_CHANGE: [u8; 2] = [5, 3];

/// The offset of the flags of a `struct rt_msghdr` (`rtm_flags`).
pub(super) const ROUTE_FLAGS_AT: usize = 8;

/// The flags of a route added to the network of an interface: usable and
/// added by hand, with the address of the interface as its gateway
/// (`RTF_UP | RTF_STATIC`).
pub(super) const ROUTE_FLAGS: c_int = 0x801;

/// The protocol of a routing socket that takes every address family.
pub(super) const ROUTE_PROTOCOL: c_int = 0;

/// The request that sets the flags of an interface (`SIOCSIFFLAGS`,
/// `_IOW('i', 16, struct ifreq)`).
pub(super) const SET_FLAGS: c_ulong = 0x8020_6910;

/// The request that sets the MTU of an interface (`SIOCSIFMTU`,
/// `_IOW('i', 52, struct ifreq)`).
pub(super) const SET_MTU: c_ulong = 0x8020_6934;

/// The family of a kernel control socket (`PF_SYSTEM`).
pub(super) const SYSTEM: c_int = 32;

/// The sub-address of a kernel control in a `struct sockaddr_ctl`
/// (`AF_SYS_CONTROL`).
pub(super) const SYSTEM_CONTROL: u16 = 2;

/// The address family of a `struct sockaddr_ctl` (`AF_SYSTEM`).
pub(super) const SYSTEM_FAMILY: u8 = 32;

/// The offset of the unit of a `struct sockaddr_ctl` (`sc_unit`): the
/// number of the utun interface plus one, zero for the first free one.
pub(super) const UNIT_AT: usize = 8;

/// The flag of an interface that carries packets (`IFF_UP`).
pub(super) const UP: u16 = 0x1;

/// The shift of the version nibble of an IP header.
pub(super) const VERSION_SHIFT: u8 = 4;

/// The version of an IPv6 header.
pub(super) const VERSION6: u8 = 6;
