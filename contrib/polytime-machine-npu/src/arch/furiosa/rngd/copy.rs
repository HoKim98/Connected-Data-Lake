//! Native 32-byte fetch/commit copy configuration verified on RNGD.
//! This is data movement, not an arithmetic or inference kernel.
use super::{addressing::TensorAddressing, commit, fetch};

/// Encode the 352-byte main-map prefix for a single local SRAM copy.
/// Addresses are 32-byte-aligned offsets within each 4 MiB logical slice.
/// Execution uses main context 0 and subunit mask 0x23. The caller must own
/// the accessed SRAM windows across all active slices and supply input data.
pub fn configuration_32(
    source: u32,
    destination: u32,
) -> crate::Result<[u8; 352]> {
    if [source, destination]
        .iter()
        .any(|&a| a % 32 != 0 || a > 0x400000 - 32)
    {
        return Err(crate::Error::Invalid(
            "copy SRAM window is unaligned or out of range",
        ));
    }
    let mut map = [0; 0x528];
    let mut block = [0; 0x80];
    block[8..16].copy_from_slice(&0x8000000000_u64.to_le_bytes());
    block[16..24].fill(0xff);
    TensorAddressing {
        base: source,
        size: 8,
        limits: [4, 1, 1, 1, 1, 1, 1, 1],
        strides: [8, 0, 0, 0, 0, 0, 0, 0],
    }
    .write_fetch(&mut block);
    block[0x50..0x54].copy_from_slice(&1_u32.to_le_bytes());
    block[0x54..0x56].copy_from_slice(&4_u16.to_le_bytes());
    map[..0x80].copy_from_slice(&block);
    fetch::write_direct_network(&mut map, fetch::Channels::One, 64)?;
    // Native isolation: 8 completes this copy; 0 stalls at WAIT_TU.
    // Other main data-path bit combinations are not inferred here.
    map[0x80] = 8;
    let commit = commit::Configuration {
        addressing: TensorAddressing {
            base: destination,
            size: 32,
            limits: [1; 8],
            strides: [32, 0, 0, 0, 0, 0, 0, 0],
        },
        in_size: 32,
        conversion: commit::Conversion::None,
    }
    .encode();
    map[0x100..0x160].copy_from_slice(&commit);
    let mut prefix = [0; 352];
    prefix.copy_from_slice(&map[..352]);
    Ok(prefix)
}
