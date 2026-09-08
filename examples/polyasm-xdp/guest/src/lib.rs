//! Drop untagged IPv4 frames and incomplete Ethernet headers.

#![no_std]

use wasm_direct_core as _;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Action {
    Drop = 1,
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
    use polyasm::packet::{PacketDataLoad16BeAbs, packet_data_load16be_abs};

    if context.bytes().len() < 14 {
        return Action::Drop as u32;
    }
    match packet_data_load16be_abs(PacketDataLoad16BeAbs::<12> { context }) {
        0x0800 => Action::Drop as u32,
        _ => Action::Pass as u32,
    }
}

#[cfg(target_abi = "polyasm")]
#[unsafe(no_mangle)]
pub fn prove_filter() {
    use polyasm::property::{XDP, arch, require_always};
    require_always::<XDP, arch::Xdp, _>(filter);
}
