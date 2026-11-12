//! Every constant this crate defines.

/// The byte boundary every grid block starts on, and the elements a grid
/// block holds past the count it is built for.
pub const ALIGN: usize = 64;
/// The bytes of the elapsed-nanoseconds word ahead of every answer.
pub const ELAPSED_BYTES: usize = 8;
/// The bytes of one input or output element.
pub const ELEMENT_BYTES: usize = 4;
/// The scale `v` of every grid `addcmul` and `addcdiv` work.
pub const GRID_SCALE: f64 = 0.5;
/// The seed every grid block counts its levels from.
pub const GRID_SEED: usize = 0;
/// The counts of the grid works.
pub const GRID_SIZES: usize = 11;
/// The bytes of the frame header: count, operation, repeats and scale.
pub const HEADER_BYTES: usize = 32;
/// The input tensors of one row.
pub const INPUTS: usize = 3;
/// The period, the step and the offset of the levels of each grid operand:
/// element `i` holds `(i mod period)·step - offset`, so every divisor stays
/// positive and every weight stays between -0.52 and 0.52.
pub const LEVELS: [(u8, f32, f32); INPUTS] = [
    (251, 0.031_25, 3.906_25),
    (127, 0.0625, -0.0625),
    (67, 0.015_625, 0.515_625),
];
/// The bytes one read of standard input asks for at most.
pub const READ_BYTES: usize = 65_536;
/// How many times a `-1000-x` grid work repeats its operator.
pub const REPEAT: usize = 1_000;
/// The elements an unaligned grid work starts past the boundary.
pub const SKEW: usize = 1;
/// The step between two elements of the first operand of a strided grid
/// work.
pub const STRIDE: usize = 2;
/// The bytes of one header word.
pub const WORD_BYTES: usize = 8;
/// The work the guest publishes.
pub const WORK_NAME: &str = "run";
/// The namespace the guest publishes its work under.
pub const WORK_NAMESPACE: &str = "operators";
