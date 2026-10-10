//! Two-by-two BF16 transforms through separate FP32 multiply and add passes.

use crate::compiler::device_vector::{
    self, BinaryFormat, BinaryOperation, NativeBinaryConfiguration,
};
pub(crate) use crate::consts::compiler::device_pairwise::{
    BATCH_PAIRS, PACKET_SPAN, WORKSPACE_BYTES,
};

/// Adjacent lanes carry the two rows of a transform. Input values repeat in
/// those lanes, while coefficient streams carry (a,c) and (b,d).
pub(crate) fn configuration() -> Result<[NativeBinaryConfiguration; 3], String>
{
    Ok([
        device_vector::binary_configuration(
            BinaryOperation::Mul,
            BinaryFormat::F32,
            0,
            2 * PACKET_SPAN,
            4 * PACKET_SPAN,
        )?,
        device_vector::binary_configuration(
            BinaryOperation::Mul,
            BinaryFormat::F32,
            PACKET_SPAN,
            3 * PACKET_SPAN,
            5 * PACKET_SPAN,
        )?,
        device_vector::binary_configuration(
            BinaryOperation::Add,
            BinaryFormat::Bf16,
            4 * PACKET_SPAN,
            5 * PACKET_SPAN,
            0,
        )?,
    ])
}
