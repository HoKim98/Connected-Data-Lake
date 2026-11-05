//! Native RNGD device instructions for stage set compilation.

use crate::compiler::isa::{DirectDmaDescriptor, MainSfrImage};

/// RNGD SRAM has sixteen physical 32 KiB pages. Each table byte combines
/// the physical page index with the enabled bit at bit seven.
pub(crate) const fn sram_page_table() -> [u8; 128] {
    let mut pages = [0x80; 128];
    let mut physical = 0;
    while physical < 16 {
        pages[physical] = 0x80 | physical as u8;
        physical += 1;
    }
    pages
}

mod source_attention;
pub(crate) use source_attention::NativeSplitBf16OnlineAttention;

/// One X0 pointer-table entry of a stage and a compile-time checked tensor
/// slice.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct TensorSlot {
    pub(crate) table_slot: u32,
    pub(crate) offset: u64,
    pub(crate) block_bytes: u64,
}

impl TensorSlot {}

/// Device bytes remain an stage task image.
/// The stage loader must preserve the alignment recorded here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeDeviceTask {
    pub(crate) bytes: Vec<u8>,
    pub(crate) required_load_alignment: u64,
}

/// One 128-row, two-Time-group BF16 GEMV tensor schedule. The 64 physical
/// slices execute one output row per group, and each 16-column reduction
/// step consumes one 32-byte BF16 flit. Wider outputs repeat this schedule.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeGroupedBf16Gemv {
    /// Logical columns in the PolyASM/checkpoint matrix.
    pub(crate) input_columns: u64,
    /// Physical DPE columns after 256-byte packet padding.
    pub(crate) padded_columns: u64,
    pub(crate) column_packets: u16,
    pub(crate) reduction_flits: u16,
    pub(crate) logical_input_bytes: u64,
    pub(crate) input_bytes: u64,
    pub(crate) weight_bytes: u64,
    pub(crate) output_packet_bytes: u64,
    pub(crate) dense_output_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeGroupedBf16GemvConfiguration {
    pub(crate) main_sfr: MainSfrImage,
    pub(crate) trf_sfr: [u8; 256],
    /// Input broadcast, matrix distribution, and FP32 packet readback.
    pub(crate) dma: [DirectDmaDescriptor; 3],
}

impl NativeGroupedBf16Gemv {
    pub(crate) const BF16_PER_FLIT: u64 = 16;
    pub(crate) const BF16_PER_PACKET: u64 = Self::BF16_PER_FLIT;
    pub(crate) const OUTPUT_ROWS: u64 = 128;
    pub(crate) const PHYSICAL_SLICES: u64 = 64;
    pub(crate) const TIME_GROUPS: u64 = 2;

    pub(crate) fn new(input_columns: u64) -> Result<Self, String> {
        if input_columns == 0 {
            return Err(String::from(
                "grouped BF16 GEMV requires a positive column count",
            ));
        }
        let packets = input_columns
            .checked_add(Self::BF16_PER_PACKET - 1)
            .ok_or("grouped GEMV padded column count overflows")?
            / Self::BF16_PER_PACKET;
        let padded_columns = packets
            .checked_mul(Self::BF16_PER_PACKET)
            .ok_or("grouped GEMV padded column count overflows")?;
        let flits = padded_columns / Self::BF16_PER_FLIT;
        let column_packets = u16::try_from(packets)
            .map_err(|_| "grouped GEMV packet axis exceeds hardware field")?;
        let reduction_flits = u16::try_from(flits).map_err(
            |_| "grouped GEMV reduction axis exceeds hardware field",
        )?;
        let _ = u16::try_from(
            flits
                .checked_mul(8)
                .ok_or("grouped GEMV TRF limit overflows")?,
        )
        .map_err(|_| "grouped GEMV TRF limit exceeds hardware field")?;
        let logical_input_bytes = input_columns
            .checked_mul(2)
            .ok_or("grouped GEMV logical input byte count overflows")?;
        let input_bytes = padded_columns
            .checked_mul(2)
            .ok_or("grouped GEMV input byte count overflows")?;
        let weight_bytes = input_bytes
            .checked_mul(Self::OUTPUT_ROWS)
            .ok_or("grouped GEMV weight byte count overflows")?;
        let _ = i32::try_from(input_bytes)
            .map_err(|_| "grouped GEMV row stride exceeds DMA field")?;
        let group_bytes = input_bytes
            .checked_mul(Self::PHYSICAL_SLICES)
            .ok_or("grouped GEMV group byte count overflows")?;
        let _ = i32::try_from(group_bytes)
            .map_err(|_| "grouped GEMV group stride exceeds DMA field")?;
        Ok(Self {
            input_columns,
            padded_columns,
            column_packets,
            reduction_flits,
            logical_input_bytes,
            input_bytes,
            weight_bytes,
            output_packet_bytes: Self::OUTPUT_ROWS * 32,
            dense_output_bytes: Self::OUTPUT_ROWS * 4,
        })
    }

    pub(crate) fn configuration(
        &self,
        input: u64,
        weights: u64,
        output: u64,
    ) -> Result<NativeGroupedBf16GemvConfiguration, String> {
        let spans = [
            (input, self.input_bytes),
            (weights, self.weight_bytes),
            (output, self.output_packet_bytes),
        ];
        for (base, len) in spans {
            if base % 32 != 0
                || base.checked_add(len).is_none_or(|end| end > (1_u64 << 40))
            {
                return Err(format!(
                    "grouped GEMV HBM span {base:#x}+{len} leaves aligned 40-bit space"
                ));
            }
        }
        for a in 0..spans.len() {
            for b in a + 1..spans.len() {
                if spans[a].0 < spans[b].0 + spans[b].1
                    && spans[b].0 < spans[a].0 + spans[a].1
                {
                    return Err(String::from(
                        "grouped GEMV tensor HBM spans overlap",
                    ));
                }
            }
        }
        let row_stride = i32::try_from(self.input_bytes)
            .map_err(|_| "grouped GEMV row stride exceeds i32")?;
        let group_stride = i32::try_from(
            self.input_bytes
                .checked_mul(Self::PHYSICAL_SLICES)
                .ok_or("grouped GEMV group byte count overflows")?,
        )
        .map_err(|_| "grouped GEMV group stride exceeds i32")?;
        let packet_bytes = (Self::BF16_PER_PACKET * 2) as i32;
        let limits = [1, 64, 2, self.column_packets, 1, 1, 1, 1];
        let input_dma = DirectDmaDescriptor {
            source_base: input,
            destination_base: 0x1000_0000,
            source_limits: limits,
            source_strides: [packet_bytes, 0, 0, packet_bytes, 0, 0, 0, 0],
            destination_limits: limits,
            destination_strides: [
                packet_bytes,
                0x400000,
                row_stride,
                packet_bytes,
                0,
                0,
                0,
                0,
            ],
        };
        let weight_dma = DirectDmaDescriptor {
            source_base: weights,
            destination_base: 0x1001_0000,
            source_limits: limits,
            source_strides: [
                packet_bytes,
                row_stride,
                group_stride,
                packet_bytes,
                0,
                0,
                0,
                0,
            ],
            destination_limits: limits,
            destination_strides: [
                packet_bytes,
                0x400000,
                row_stride,
                packet_bytes,
                0,
                0,
                0,
                0,
            ],
        };
        let output_limits = [1, 64, 2, 1, 1, 1, 1, 1];
        let output_dma = DirectDmaDescriptor {
            source_base: 0x1002_0000,
            destination_base: output,
            source_limits: output_limits,
            source_strides: [32, 0x400000, 32, 0, 0, 0, 0, 0],
            destination_limits: output_limits,
            destination_strides: [32, 32, 2048, 0, 0, 0, 0, 0],
        };
        let mut sfr = MainSfrImage::zeroed();
        sfr.set_u32(0x0c, 0x80)?;
        for i in 0..8 {
            sfr.set_u8(0x10 + i, 0xff)?;
        }
        sfr.set_u8(0x1a, 1)?;
        sfr.set_u8(0x1c, 32)?;
        for i in 0..8 {
            sfr.set_u16(
                0x20 + 2 * i,
                if i == 0 {
                    2
                } else if i == 1 {
                    self.reduction_flits
                } else {
                    1
                },
            )?;
        }
        sfr.set_i32(0x30, row_stride)?;
        sfr.set_i32(0x34, 32)?;
        sfr.set_u32(0x50, u32::from(self.reduction_flits) * 2)?;
        sfr.set_u16(0x54, 8)?;
        sfr.set_u8(0x59, Self::PHYSICAL_SLICES.ilog2() as u8)?;
        sfr.set_u8(0x5c, 1)?;
        sfr.set_u8(0x80, 9)?;
        for (i, v) in [2, 0, 8, 1, 1, 1, 0, 3].into_iter().enumerate() {
            sfr.set_u8(0x90 + i, v)?;
        }
        for i in 0..8 {
            sfr.set_u16(
                0xa0 + 2 * i,
                if i == 0 {
                    2
                } else if i == 1 {
                    self.reduction_flits
                } else {
                    1
                },
            )?;
        }
        sfr.set_i32(0xb4, 16)?;
        sfr.set_u16(0xd0, 1)?;
        sfr.set_u32(0xe0, 0x1002_0000 | u32::from(self.reduction_flits))?;
        for (i, v) in
            [0, 4, 4, 1, 0, 0, 0, 0, 3, 4, 0, 1].into_iter().enumerate()
        {
            sfr.set_u8(0xe8 + i, v)?;
        }
        sfr.set_u16(0x10a, 2)?;
        sfr.set_u16(0x10c, 0x1010)?;
        for i in 0..8 {
            sfr.set_u16(0x110 + 2 * i, if i == 0 { 2 } else { 1 })?;
        }
        sfr.set_i32(0x120, 32)?;
        for i in 0..32 {
            sfr.set_u8(0x140 + i, 0xff)?;
        }

        let mut trf = [0_u8; 256];
        fn put16(bytes: &mut [u8], at: usize, value: u16) {
            bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
        }
        let trf_rows = u16::try_from(u64::from(self.reduction_flits) * 8)
            .map_err(|_| "grouped GEMV TRF axis exceeds u16")?;
        put16(&mut trf, 0x10, trf_rows);
        for i in 0..7 {
            put16(&mut trf, 0x12 + 2 * i, 1);
        }
        trf[0x20] = 8;
        put16(&mut trf, 0x40, self.reduction_flits * 2);
        put16(&mut trf, 0x44, trf_rows);
        trf[0x49] = Self::PHYSICAL_SLICES.ilog2() as u8;
        trf[0x4c] = 1;
        trf[0x70] = 16;
        let write_rows = u64::from(self.reduction_flits) * Self::TIME_GROUPS;
        let write_geometry = 0x0010_0100_0000_0004_u64 | (write_rows << 28);
        trf[0x80..0x88].copy_from_slice(&write_geometry.to_le_bytes());
        Ok(NativeGroupedBf16GemvConfiguration {
            main_sfr: sfr,
            trf_sfr: trf,
            dma: [input_dma, weight_dma, output_dma],
        })
    }

    /// Narrow the contraction result in the Commit Adapter. The 32-byte DMA
    /// packet stride carries the first BF16 value at the same row address.
    pub(crate) fn configuration_bf16(
        &self,
        input: u64,
        weights: u64,
        output: u64,
    ) -> Result<NativeGroupedBf16GemvConfiguration, String> {
        let mut configuration = self.configuration(input, weights, output)?;
        let input_bytes = configuration.main_sfr.bytes()[0x10c];
        configuration.main_sfr.set_u8(0x100, 1)?;
        configuration.main_sfr.set_u8(0x10d, input_bytes / 2)?;
        Ok(configuration)
    }
}
