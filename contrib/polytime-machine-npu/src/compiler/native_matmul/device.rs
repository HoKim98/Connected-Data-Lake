//! BF16 K leaves and an ascending device FP32 partial fold.

use crate::compiler::device::{
    NativeGroupedBf16Gemv, NativeGroupedBf16GemvConfiguration,
};
use crate::compiler::native_matrix::MatrixOutput;
pub(super) use crate::consts::compiler::native_matmul::device::GROUPS;

#[derive(Copy, Clone)]
pub(super) struct Tile {
    pub vector: NativeGroupedBf16Gemv,
    pub rows: u16,
    pub groups: u16,
    pub logical_leaf: u64,
    pub products_per_root: u64,
    pub leaf_columns: u64,
    pub input_bytes: u64,
    pub weight_scratch_bytes: u64,
    pub output_bytes: u64,
}

impl Tile {
    pub fn new(
        columns: u64,
        groups: u16,
        _output: MatrixOutput,
    ) -> Result<Self, String> {
        let lanes = NativeGroupedBf16Gemv::BF16_PER_FLIT;
        let logical_leaf = columns.div_ceil(u64::from(groups));
        // Tree3's eight BF16 products occupy the active half of each Tree4
        // root. Suppressed zero products retain its mantissa alignment and
        // single FP32 rounding while using the resident Tree4 datapath.
        let products_per_root = if matches!(groups, 4 | 16) {
            lanes / 2
        } else {
            lanes
        };
        let leaf_columns = logical_leaf.div_ceil(products_per_root) * lanes;
        let padded_columns = leaf_columns
            .checked_mul(u64::from(groups))
            .ok_or("matrix K-leaf extent overflows")?;
        let mut vector = NativeGroupedBf16Gemv::new(padded_columns)?;
        vector.input_columns = columns;
        vector.logical_input_bytes = columns
            .checked_mul(2)
            .ok_or("matrix logical input span overflows")?;
        let resident_bytes =
            leaf_columns * 2 * NativeGroupedBf16Gemv::TIME_GROUPS;
        if resident_bytes > 0x1_0000 {
            return Err("matrix resident K leaf exceeds SRAM panel span".into());
        }
        Ok(Self {
            vector,
            rows: 1,
            groups,
            logical_leaf,
            products_per_root,
            leaf_columns,
            input_bytes: vector.input_bytes,
            weight_scratch_bytes: vector.weight_bytes
                + if groups > 1 {
                    64 * u64::from(groups) * 32 + 2048
                } else {
                    0
                },
            output_bytes: vector.output_packet_bytes * u64::from(groups),
        })
    }

    pub fn workspace_bytes(self) -> u64 {
        self.input_bytes + self.weight_scratch_bytes + self.output_bytes
    }

    pub fn configuration(
        self,
        output: MatrixOutput,
    ) -> Result<NativeGroupedBf16GemvConfiguration, String> {
        let partial_output = if self.groups > 1 {
            MatrixOutput::F32
        } else {
            output
        };
        let leaf = NativeGroupedBf16Gemv::new(self.leaf_columns)?;
        let mut configuration = match partial_output {
            MatrixOutput::Bf16 => {
                leaf.configuration_bf16(0x1000, 0x1_0000_0000, 0x3_0000_0000)
            }
            MatrixOutput::F32 => {
                leaf.configuration(0x1000, 0x1_0000_0000, 0x3_0000_0000)
            }
        }?;
        let row_bytes = i32::try_from(self.vector.input_bytes)
            .map_err(|_| "matrix padded row stride exceeds i32")?;
        configuration.dma[1].source_strides[1] = row_bytes;
        configuration.dma[1].source_strides[2] =
            row_bytes * NativeGroupedBf16Gemv::PHYSICAL_SLICES as i32;
        Ok(configuration)
    }
}
