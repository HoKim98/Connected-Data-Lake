//! SNMPv2c over the core's UDP socket operations: the BER codec, requests
//! with retransmission, the MIB walks, the breadth-first crawl and the join
//! of what it finds into a graph fragment.

pub mod ber;
pub mod client;
pub mod crawl;
pub mod join;
pub mod mib;
