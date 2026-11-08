//! A packet filter dropping untagged IPv4 frames and incomplete Ethernet
//! headers.

#![feature(type_alias_impl_trait)]
#![no_std]

use core::hint::black_box;

use polyasm::{BoundedLoops, require_always};
use wasm_direct_core::{export, result::Result};

use self::consts::{ETHERNET_HEADER, ETHERTYPE_IPV4};

pub mod consts;

/// Verdict of the filter: `1` drops the frame and `2` passes it on.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Action {
    /// Drops the frame.
    Drop = 1,
    /// Passes the frame on.
    Pass = 2,
}

/// Decides the verdict of one frame from its bytes alone.
#[inline(always)]
pub fn filter(packet: &[u8]) -> Action {
    let Some(header) = packet.get(..ETHERNET_HEADER) else {
        return Action::Drop;
    };
    match u16::from_be_bytes([header[12], header[13]]) {
        ETHERTYPE_IPV4 => Action::Drop,
        _ => Action::Pass,
    }
}

/// Publishes the filter as this crate's PolyASM entry point.
pub fn polyasm_entry(packet: &[u8]) -> Action {
    filter(packet)
}

/// `polyasm/xdp`: the verdict of the entry on an untagged IPv4 header; the
/// compiler keeps the entry as a record whose every loop ends.
#[export(namespace = "polyasm")]
pub async fn xdp() -> Result<Action> {
    require_always::<BoundedLoops, _>(polyasm_entry);
    let mut frame = [0; ETHERNET_HEADER];
    frame[ETHERNET_HEADER - 2..].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    Ok(polyasm_entry(black_box(&frame)))
}
