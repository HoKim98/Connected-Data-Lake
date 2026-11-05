//! FP32 intra-slice tree and temporal accumulation on RNGD.

use crate::compiler::isa::{DirectDmaDescriptor, MainSfrImage};
pub(crate) use crate::consts::compiler::device_reduce::{
    INPUT_BYTES, OUTPUT_BYTES, PACKET_ELEMENTS, PACKETS,
};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReduceOperation {
    Sum,
    Max,
}

impl ReduceOperation {
    pub(crate) const fn identity_bits(self) -> u32 {
        match self {
            Self::Sum => 0,
            Self::Max => f32::NEG_INFINITY.to_bits(),
        }
    }

    const fn row_operation(self) -> u32 {
        match self {
            Self::Sum => 3,
            Self::Max => 4,
        }
    }
}

pub(crate) struct NativeFp32ReduceConfiguration {
    pub(crate) main_sfr: MainSfrImage,
    pub(crate) dma: [DirectDmaDescriptor; 3],
}

/// Four FP32 lanes feed a two-level tree. One accumulator collects every
/// packet and commits its scalar result in the first destination word.
pub(crate) fn configuration(
    operation: ReduceOperation,
    input: u64,
    output: u64,
) -> Result<NativeFp32ReduceConfiguration, String> {
    configuration_for_packets(operation, input, output, PACKETS as u16)
}

/// Set the temporal extent for packets stored below SRAM byte 0x1000.
/// The caller supplies 1..=MAX_PACKETS and rounds its input window to 32 bytes.
pub(crate) fn configuration_for_packets(
    operation: ReduceOperation,
    input: u64,
    output: u64,
    packets: u16,
) -> Result<NativeFp32ReduceConfiguration, String> {
    let input_bytes = u64::from(packets) * PACKET_ELEMENTS * 4;
    let mut main = MainSfrImage::zeroed();
    // Each input word already carries FP32 or integer bits. Fetch preserves
    // those 32 bits with type_conversion=None in MainFetchLastDimInfo.
    main.set_u32(0x0c, 0x0000_0080)?;
    for offset in 0x10..0x18 {
        main.set_u8(offset, 0xff)?;
    }
    main.set_u8(0x1c, 16)?;
    for axis in 0..8 {
        main.set_u16(0x20 + axis * 2, if axis == 0 { packets } else { 1 })?;
    }
    main.set_i32(0x30, 16)?;
    main.set_u32(0x50, u32::from(packets))?;
    // Fetch counts eight-byte SRAM words; Collect pads each sixteen-byte
    // packet to one thirty-two-byte flit for the four-lane reduction.
    main.set_u16(0x54, (PACKET_ELEMENTS * 4 / 8) as u16)?;
    // Direct forwarding spans the sixty-four physical slices addressed by
    // this PE; its two topology dimensions each have extent one.
    main.set_u8(0x59, 6)?;
    main.set_u8(0x5c, 1)?;
    main.set_u8(0x80, 10)?;
    main.set_u32(0x108, 0x1000)?;
    main.set_u16(0x10c, 0x2020)?;
    for axis in 0..8 {
        main.set_u16(0x110 + axis * 2, 1)?;
    }
    main.set_i32(0x120, OUTPUT_BYTES as i32)?;
    for offset in 0x140..0x160 {
        main.set_u8(offset, 0xff)?;
    }
    main.set_u16(0x160, 0x1005)?;
    main.set_u8(0x164, 0xff)?;
    main.set_u32(0x1c8, 0x50000)?;
    for (offset, route) in [
        (0x20, 0x600000),
        (0xa0, 0x50000),
        (0x108, 0x600000),
        (0x1c8, 0x4000),
    ] {
        main.set_u32(0x230 + offset, route)?;
    }
    // Shipped FP32 reduction images use rows=1, depth=2, Blocking and
    // AccWithReset: 0x10330125 for 16 Sum packets, 0x10440125 for Max.
    let row = operation.row_operation();
    main.set_u32(0x3b0, 0x125 | (row << 16) | (row << 20))?;
    main.set_u16(0x3b3, packets)?;
    main.set_u32(0x3b8, operation.identity_bits())?;
    main.set_u32(0x3bc, operation.identity_bits())?;
    for axis in 0..8 {
        main.set_u16(0x3c0 + axis * 2, if axis == 0 { packets } else { 1 })?;
    }
    main.set_u8(0x3d1, 1)?;
    main.set_u8(0x3f2, 1)?;
    let dma = [
        (input, 0x10000000, input_bytes),
        (output, 0x10001000, OUTPUT_BYTES),
        (0x10001000, output, OUTPUT_BYTES),
    ]
    .map(|(source_base, destination_base, bytes)| {
        let mut limits = [1; 8];
        limits[0] = bytes.div_ceil(32) as u16;
        DirectDmaDescriptor {
            source_base,
            destination_base,
            source_limits: limits,
            destination_limits: limits,
            source_strides: [32, 0, 0, 0, 0, 0, 0, 0],
            destination_strides: [32, 0, 0, 0, 0, 0, 0, 0],
        }
    });
    Ok(NativeFp32ReduceConfiguration {
        main_sfr: main,
        dma,
    })
}
