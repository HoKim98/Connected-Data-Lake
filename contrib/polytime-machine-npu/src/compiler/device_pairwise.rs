//! Two-by-two BF16 transforms through separate FP32 multiply and add passes.

use crate::compiler::device_vector::{self, BinaryFormat, BinaryOperation,
    NativeBinaryConfiguration};

pub const PACKET_SPAN: u64 = device_vector::PHYSICAL_SLICES * device_vector::PACKET_BYTES;
pub const BATCH_PAIRS: u64 = device_vector::PHYSICAL_SLICES
    * device_vector::FP32_LANES_PER_PACKET / 2;
pub const WORKSPACE_BYTES: u64 = PACKET_SPAN * 6;

/// Adjacent lanes carry the two rows of a transform. Input values repeat in
/// those lanes, while coefficient streams carry (a,c) and (b,d).
pub fn configuration() -> Result<[NativeBinaryConfiguration; 3], String> {
    Ok([
        device_vector::binary_configuration(BinaryOperation::Mul, BinaryFormat::F32,
            0, 2 * PACKET_SPAN, 4 * PACKET_SPAN)?,
        device_vector::binary_configuration(BinaryOperation::Mul, BinaryFormat::F32,
            PACKET_SPAN, 3 * PACKET_SPAN, 5 * PACKET_SPAN)?,
        device_vector::binary_configuration(BinaryOperation::Add, BinaryFormat::Bf16,
            4 * PACKET_SPAN, 5 * PACKET_SPAN, 0)?,
    ])
}
