//! Packed operand-register words recovered from pinned RNGD field formatters.
//! These encode raw hardware fields. They do not validate a schedule, address
//! ownership, topology, or conversion semantics. See REVERSE_ENGINEERING.md.
use crate::{Error, Result};

macro_rules! packed_argument {
    ($name:ident { $($field:ident: ($shift:literal, $width:literal)),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct $name { $(pub $field: u64,)+ }
        impl $name {
            /// Pack range-checked raw fields; reserved bits remain zero.
            pub fn encode(self) -> Result<[u8; 8]> {
                let mut word = 0_u64;
                $(
                    if self.$field >= (1_u64 << $width) {
                        return Err(Error::Invalid(concat!(stringify!($name), ".", stringify!($field), " out of range")));
                    }
                    word |= self.$field << $shift;
                )+
                Ok(word.to_le_bytes())
            }
        }
    };
}

packed_argument!(RegisterFileWriteMode {
    branch_write_mode: (0, 1),
    branch_write_base: (16, 16),
    branch_write_limit: (32, 16),
    write_cmp_op: (48, 2),
    write_execution_id: (56, 4),
    write_execution_id_mask: (60, 4),
});

// Static formatter loads: 0x6c7ea38 / 0x6c7ea6e (two u32 fields).
packed_argument!(ImmToSfrArg {
    address: (0, 32),
    size: (32, 32),
});

// Static formatter loads: 0x6c7eea8 / 0x6c7eede; upper 24 bits reserved.
packed_argument!(SetSfrFromRegisterArg {
    sfr_address: (0, 32),
    size: (32, 8),
});

packed_argument!(FxpFpConvert {
    enable: (0, 1),
    integer_width: (1, 5),
});

packed_argument!(ReduceLayerMode {
    data_path: (0, 1),
    num_rows: (2, 2),
    depth: (4, 2),
    accumulation_mode: (8, 3),
    acc_indexer_proceed: (12, 1),
    fxp_shift_rounding_mode: (14, 2),
    row0_op_mode: (16, 3),
    row1_op_mode: (20, 3),
    accumulation_limit: (24, 16),
    acc_indexer_base: (40, 8),
});

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ReduceDataPath { Snoop = 0, Blocking = 1 }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ReduceAccumulation {
    Nop = 0,
    WithReset = 1,
    WithoutReset = 2,
    ReadRow = 3,
    ReadBroadcast = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ReduceRounding {
    AwayFromZero = 0,
    ToNearestEven = 1,
    KeepStickyBit = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ReduceRowOperation {
    IntAdd = 0, IntMax = 1, IntMin = 2,
    FloatAdd = 3, FloatMax = 4, FloatMin = 5,
}

/// Named reduction-mode values recovered from the pinned formatter tables.
/// Row-count, depth and limit fields retain their raw hardware representation.
/// A complete schedule additionally owns routing, initialization, indexer
/// limits/strides, output cardinality and accumulator lifetime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReductionMode {
    pub data_path: ReduceDataPath,
    pub row_count_code: u8,
    pub depth_code: u8,
    pub accumulation: ReduceAccumulation,
    pub indexer_always_proceeds: bool,
    pub rounding: ReduceRounding,
    pub row_operations: [ReduceRowOperation; 2],
    pub accumulation_limit: u16,
    pub indexer_base: u8,
}

impl ReductionMode {
    pub fn encode(self) -> Result<[u8; 8]> {
        ReduceLayerMode {
            data_path: self.data_path as u64,
            num_rows: u64::from(self.row_count_code),
            depth: u64::from(self.depth_code),
            accumulation_mode: self.accumulation as u64,
            acc_indexer_proceed: u64::from(self.indexer_always_proceeds),
            fxp_shift_rounding_mode: self.rounding as u64,
            row0_op_mode: self.row_operations[0] as u64,
            row1_op_mode: self.row_operations[1] as u64,
            accumulation_limit: u64::from(self.accumulation_limit),
            acc_indexer_base: u64::from(self.indexer_base),
        }.encode()
    }
}

packed_argument!(ParallelMemSetArg1 {
    immediate_value: (0, 32),
    dim1_size_log: (32, 8),
});

packed_argument!(ParallelCopyArg1 {
    destination_address: (0, 32),
    slice_size_log: (32, 8),
    dim1_size_log: (40, 8),
    words_per_packet: (48, 8),
});

packed_argument!(LoadTableArg0 {
    fetch_base: (0, 24),
    fetch_limit: (24, 24),
    table_lookup_width: (48, 4),
    table_banks: (52, 12),
});

packed_argument!(LoadTableArg1 {
    commit_base: (0, 24),
    topology: (24, 8),
    slice_dim: (32, 8),
    dim0_size: (40, 8),
    dim1_size: (48, 8),
    words_per_packet: (56, 8),
});

packed_argument!(ParallelMemSetArg2 {
    limit1: (0, 16),
    stride1: (16, 16),
});

packed_argument!(ParallelCopyArg0 {
    source_address_begin: (0, 32),
    source_address_end: (32, 32),
});

packed_argument!(LoadRegisterFileArg0 {
    fetch_base: (0, 24),
    fetch_size: (24, 8),
    rx_flit_count: (32, 16),
    type_conversion: (48, 4),
    register_file_write_mode: (52, 2),
    fetch_sequencer_mode: (54, 1),
    write_mac_row_interleaving: (55, 1),
    zeropoint: (56, 8),
});

packed_argument!(LoadRegisterFileArg3 {
    limit1: (0, 8),
    limit2: (8, 8),
    limit3: (16, 8),
    limit4: (24, 8),
    stride1: (32, 8),
    stride2: (40, 8),
    stride3: (48, 8),
    stride4: (56, 8),
});

packed_argument!(LoadVectorRegisterFileArg0 {
    fetch_base: (0, 24),
    fetch_size: (24, 8),
    rx_flit_count: (32, 16),
    type_conversion: (48, 4),
    fetch_sequencer_mode: (54, 1),
});

packed_argument!(LoadVectorRegisterFileArg1 {
    topology: (0, 8),
    slice_dim: (8, 8),
    dim0_size: (16, 8),
    dim1_size: (24, 8),
    words_per_packet: (32, 16),
    register_file_write_skip_flit_count: (48, 16),
});

packed_argument!(LoadRegisterFileArg1 {
    topology: (0, 8),
    slice_dim: (8, 8),
    dim0_size: (16, 8),
    dim1_size: (24, 8),
    flits_per_packet: (32, 8),
    dim0_chunk_size: (40, 8),
    register_file_write_skip_flit_count: (48, 10),
    interleaving_flit_count_high: (58, 6),
});

packed_argument!(LoadRegisterFileArg2 {
    register_file_write_row_base: (0, 12),
    register_file_write_row_count: (16, 12),
    register_file_write_mac_rows: (28, 4),
    register_file_write_flits_per_period: (32, 12),
    register_file_write_valid_flits_per_period: (48, 12),
    interleaving_flit_count_low: (60, 4),
});

packed_argument!(LoadVectorRegisterFileArg2 {
    register_file_write_row_base: (0, 16),
    register_file_write_row_count: (16, 16),
    register_file_write_row_stride: (32, 8),
});

packed_argument!(LoadVectorRegisterFileArg3 {
    limit1: (0, 8),
    limit2: (8, 8),
    limit3: (16, 8),
    limit4: (24, 8),
    stride1: (32, 8),
    stride2: (40, 8),
    stride3: (48, 8),
    stride4: (56, 8),
});

packed_argument!(LoadSfrArg0 {
    fetch_base: (0, 24),
    fetch_limit: (24, 24),
    sfr_address: (48, 16),
});

packed_argument!(LoadSfrArg1 {
    topology: (0, 8),
    slice_log_size: (8, 8),
    dim0_log_size: (16, 8),
    dim1_log_size: (24, 8),
    data_offset: (32, 8),
    size: (40, 16),
    words_per_packet: (56, 8),
});

packed_argument!(ParallelMemSetArg0 {
    source_address_begin: (0, 32),
    source_address_end: (32, 32),
});

packed_argument!(LoadSfrFromMemoryArg {
    address: (0, 24),
    size: (24, 8),
    sfr_address: (32, 32),
});

packed_argument!(CastCompactionMode {
    mode: (0, 3),
    count: (4, 4),
});

packed_argument!(VectorUnitOpMode {
    op_mode: (0, 4),
    arg_mode: (4, 4),
    reg0_cmp_op: (8, 2),
    reg1_cmp_op: (10, 2),
    reg2_cmp_op: (12, 2),
    rhs_or_rf_cmp_op: (16, 2),
    acc_cmp_op: (18, 2),
    reg0_execution_id: (24, 4),
    reg0_execution_id_mask: (28, 4),
    reg1_execution_id: (32, 4),
    reg1_execution_id_mask: (36, 4),
    reg2_execution_id: (40, 4),
    reg2_execution_id_mask: (44, 4),
    rhs_or_rf_execution_id: (48, 4),
    rhs_or_rf_execution_id_mask: (52, 4),
    acc_execution_id: (56, 4),
    acc_execution_id_mask: (60, 4),
});

packed_argument!(MainFetchLastDimInfo {
    last_dim_pad_value: (0, 32),
    last_dim: (32, 3),
    pad_order: (35, 1),
    last_dim_rightmost_valid_count_dim: (36, 4),
    last_dim_left_pad_size: (40, 7),
    type_conversion: (48, 4),
    last_dim_left_pad_mode: (54, 1),
    zero_point_dims: (56, 8),
});

packed_argument!(MainFetchModeIndirectTableInfo {
    fetch_mode: (0, 2),
    num_zero_points: (4, 2),
    zero_point0: (8, 8),
    zero_point1: (16, 8),
    indirect_pointers_table_entry_size: (24, 3),
    tables: (28, 4),
    indirect_pointer_table_base: (32, 22),
    indirect_access_dim: (56, 3),
    table_base_mode: (59, 1),
    indirect_table_pointer_size: (60, 2),
    zero_point_tail_mode: (63, 1),
});

packed_argument!(DotProductEngineAccInfo {
    acc_limit: (0, 16),
    acc_cols: (16, 6),
    acc_reset: (24, 1),
    acc_major: (28, 1),
});

packed_argument!(RegisterFileInterleaving {
    write_interleaving_flit_count: (0, 10),
});

packed_argument!(RegisterFileFetch {
    write_mode: (0, 2),
    write_mac_rows: (2, 4),
    write_skip_flit_count: (6, 10),
    write_row_base: (16, 11),
    write_mac_row_interleaving: (27, 1),
    write_row_count: (28, 12),
    write_flits_per_period: (40, 12),
    write_valid_flits_per_period: (52, 12),
});
