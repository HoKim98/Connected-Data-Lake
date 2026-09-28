//! Input-row tiles over a resident two-group BF16 weight panel.

use crate::device::{NativeGroupedBf16Gemv, NativeGroupedBf16GemvConfiguration};
use crate::native_matrix::MatrixOutput;

#[derive(Clone, Copy)]
pub(super) struct Tile {
    pub vector: NativeGroupedBf16Gemv,
    pub rows: u16,
    pub input_bytes: u64,
    pub output_bytes: u64,
}

impl Tile {
    pub fn new(columns: u64) -> Result<Self, String> {
        let vector = NativeGroupedBf16Gemv::new(columns)?;
        let rows = 1;
        Ok(Self {
            vector,
            rows,
            input_bytes: vector.input_bytes * u64::from(rows),
            output_bytes: vector.output_packet_bytes * u64::from(rows),
        })
    }

    pub fn workspace_bytes(self) -> u64 {
        self.input_bytes + self.vector.weight_bytes + self.output_bytes
    }

    /// Both groups share each input row while the weight panel stays in SRAM.
    pub fn configuration(self, output: MatrixOutput)
        -> Result<NativeGroupedBf16GemvConfiguration, String> {
        let vector = self.vector;
        let mut configuration = match output {
            MatrixOutput::Bf16 => vector.configuration_bf16(0x1000,
                0x1_0000_0000, 0x3_0000_0000),
            MatrixOutput::F32 => vector.configuration(0x1000,
                0x1_0000_0000, 0x3_0000_0000),
        }?;
        let rows = self.rows;
        let row_stride = vector.input_bytes as i32;
        let flits = u32::from(vector.reduction_flits) * 2 * u32::from(rows);
        let trf_rows = (flits * 4) as u16;

        configuration.dma[0].source_limits[4] = rows;
        configuration.dma[0].destination_limits[4] = rows;
        configuration.dma[0].source_strides[4] = row_stride;
        configuration.dma[0].destination_strides[4] = row_stride * 2;
        configuration.dma[2].source_limits[3] = rows;
        configuration.dma[2].destination_limits[3] = rows;
        configuration.dma[2].source_strides[3] = 64;
        configuration.dma[2].destination_strides[3] = vector.output_packet_bytes as i32;

        let main = &mut configuration.main_sfr;
        main.set_u16(0x24, rows)?;
        main.set_i32(0x38, 0)?;
        main.set_u32(0x50, flits)?;
        main.set_u16(0xa4, rows)?;
        main.set_i32(0xb8, (vector.padded_columns * 2) as i32)?;
        main.set_u16(0x112, rows)?;
        main.set_i32(0x124, 64)?;

        let trf = &mut configuration.trf_sfr;
        trf[0x10..0x12].copy_from_slice(&trf_rows.to_le_bytes());
        trf[0x40..0x42].copy_from_slice(&(flits as u16).to_le_bytes());
        trf[0x44..0x46].copy_from_slice(&trf_rows.to_le_bytes());
        let write_geometry = 0x0010_0100_0000_0004_u64 | (u64::from(flits) << 28);
        trf[0x80..0x88].copy_from_slice(&write_geometry.to_le_bytes());
        Ok(configuration)
    }
}
