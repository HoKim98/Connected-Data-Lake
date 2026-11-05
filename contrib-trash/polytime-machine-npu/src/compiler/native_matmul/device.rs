//! BF16 K leaves and an ascending device FP32 partial fold.

use crate::compiler::device::NativeGroupedBf16Gemv;
use crate::compiler::native_matrix::MatrixOutput;

#[derive(Copy, Clone)]
pub(super) struct Tile {
    pub(crate) vector: NativeGroupedBf16Gemv,
    pub(crate) input_bytes: u64,
    pub(crate) weight_scratch_bytes: u64,
    pub(crate) output_bytes: u64,
}

impl Tile {
    pub(crate) fn new(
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

    pub(crate) fn workspace_bytes(self) -> u64 {
        self.input_bytes + self.weight_scratch_bytes + self.output_bytes
    }
}
