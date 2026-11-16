//! Linux route and link message layout.

// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const HEADER: usize = 16;
pub(super) const ATTRIBUTE: usize = 4;
pub(super) const ATTRIBUTE_KIND: u16 = 0x3fff;
pub(super) const ALIGNMENT: usize = 4;
pub(super) const LINK: usize = 16;
pub(super) const ROUTE: usize = 12;
pub(super) const DATAGRAM: usize = 1024 * 1024;
pub(super) const SEQUENCE: u32 = 1;
pub(super) const NAME: u16 = 3;
pub(super) const ADDRESS: u16 = 1;
pub(super) const PERMANENT_ADDRESS: u16 = 54;
pub(super) const LINK_INFO: u16 = 18;
pub(super) const LINK_KIND: u16 = 1;
pub(super) const LOGICAL_LINKS: [&str; 3] = ["bond", "bridge", "vlan"];
pub(super) const DESTINATION: u16 = 1;
pub(super) const INTERFACE: u16 = 4;
pub(super) const GATEWAY: u16 = 5;
pub(super) const METRIC: u16 = 6;
pub(super) const TABLE: u16 = 15;
pub(super) const ID_KIND: &str = "route";
pub(super) const NETWORK_KIND: &str = "network";
pub(super) const LINK_ID_KIND: &str = "network-link";
pub(super) const INTERFACE_KIND: &str = "network-interface";
pub(super) const VPN_ID_KIND: &str = "vpn";
pub(super) const VPN_NAME_PREFIX: &str = "wd";
pub(super) const VPN_NAME_CHARS: usize = 12;
