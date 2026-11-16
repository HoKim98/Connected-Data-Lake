//! Linux kernel event socket layout.

// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const HEADER: usize = 16;
pub(super) const DATAGRAM: usize = 8 * 1024;
pub(super) const SEQUENCE: u32 = 1;
pub(super) const LINKS: [u16; 2] = [libc::RTM_NEWLINK, libc::RTM_DELLINK];
pub(super) const ADDRESSES: [u16; 2] = [libc::RTM_NEWADDR, libc::RTM_DELADDR];
pub(super) const WALKED: [&[u8]; 2] = [b"/devices/pci", b"/devices/system"];
pub(super) const SUBSYSTEMS: [&[u8]; 3] = [b"cxl", b"infiniband", b"module"];
pub(super) const BLOCK: &[u8] = b"block";
pub(super) const NET: &[u8] = b"net";
pub(super) const DEVPATH: &[u8] = b"DEVPATH=";
pub(super) const SUBSYSTEM: &[u8] = b"SUBSYSTEM=";
pub(super) const FAMILIES: [(i32, u32); 2] = [
    (libc::NETLINK_KOBJECT_UEVENT, 1),
    (
        libc::NETLINK_ROUTE,
        (libc::RTMGRP_LINK
            | libc::RTMGRP_IPV4_IFADDR
            | libc::RTMGRP_IPV6_IFADDR
            | libc::RTMGRP_IPV4_ROUTE
            | libc::RTMGRP_IPV6_ROUTE) as u32,
    ),
];
