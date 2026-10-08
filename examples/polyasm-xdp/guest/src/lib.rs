//! Drop untagged IPv4 frames and incomplete Ethernet headers.

#![no_std]

use wasm_direct_core as _;

/// Verdict of the filter, numbered as the Linux XDP return values.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Action {
    /// Drops the frame.
    Drop = 1,
    /// Passes the frame on.
    Pass = 2,
}

/// Keep packet parsing independent of the device that supplies the bytes.
#[inline(always)]
pub fn filter(packet: &[u8]) -> Action {
    let Some(header) = packet.get(..14) else {
        return Action::Drop;
    };
    match u16::from_be_bytes([header[12], header[13]]) {
        0x0800 => Action::Drop,
        _ => Action::Pass,
    }
}

/// Adapt the runtime-lent packet context to the portable packet filter.
#[cfg(target_abi = "polyasm")]
pub fn polyasm_entry(context: &polyasm::PacketContext) -> u32 {
    let Some(header) = context.window().prefix::<14>() else {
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
