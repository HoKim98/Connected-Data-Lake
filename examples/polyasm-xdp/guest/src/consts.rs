//! Every constant this crate defines.

/// The bytes of one Ethernet header: two addresses and the EtherType.
pub const ETHERNET_HEADER: usize = 14;

/// The EtherType of an IPv4 payload.
pub const ETHERTYPE_IPV4: u16 = 0x0800;
