//! An XDP filter dropping untagged IPv4 frames and incomplete Ethernet
//! headers.

#![no_std]

use wasm_direct_core as _;

use self::consts::{ETHERNET_HEADER, ETHERTYPE_IPV4};

pub mod consts;

/// Verdict of the filter, numbered as the Linux XDP return values.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Action {
    /// Drops the frame.
    Drop = 1,
    /// Passes the frame on.
    Pass = 2,
}

/// Decides the verdict of one frame from its bytes alone, whatever device
/// supplies them.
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

/// Adapts the runtime-lent packet context to the portable packet filter.
#[cfg(target_abi = "polyasm")]
#[allow(
    clippy::as_conversions,
    reason = "the `repr(u32)` discriminant of a verdict is its XDP return value"
)]
pub fn polyasm_entry(context: &polyasm::PacketContext) -> u32 {
    let Some(header) = context.window().prefix::<ETHERNET_HEADER>() else {
        return Action::Drop as u32;
    };
    filter(header) as u32
}

/// Requires the filter and its entry to compile for XDP on every path.
#[cfg(target_abi = "polyasm")]
pub fn require_filter() {
    use polyasm::property::{XDP, arch, require_always};
    require_always::<XDP, arch::Xdp, _>(filter);
    require_always::<XDP, arch::Xdp, _>(polyasm_entry);
}
