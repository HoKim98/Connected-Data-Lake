//! Naturally aligned PTX accesses with a little-endian byte fallback.

use polyasm_format::register::Register;
use polytime_core::Result;
use wasm_direct_core::error::error;

use super::sink::Sink;
use crate::consts::REGISTER_BYTES;

pub(super) fn integer64<const STORE: bool>(
    sink: &mut Sink<'_>,
    value: Register,
    labels: &mut u64,
) -> Result<()> {
    let label = *labels;
    let next = label
        .checked_add(1)
        .ok_or_else(|| error!(InvalidInput, "PTX label range exhausted"))?;
    sink.text("    {\n    .reg .b64 %unaligned_value;\n    .reg .b32 %unaligned_byte;\n    .reg .pred %aligned;\n    and.b64 %unaligned_value, %addr, ")?;
    sink.decimal(u64::from(REGISTER_BYTES - 1))?;
    sink.text(
        ";\n    setp.eq.u64 %aligned, %unaligned_value, 0;\n    @%aligned ",
    )?;
    if STORE {
        sink.text("st.global.u64 [%addr], ")?;
        sink.register(value)?;
    } else {
        sink.text("ld.global.u64 ")?;
        sink.register(value)?;
        sink.text(", [%addr]")?;
    }
    sink.text(";\n    @%aligned bra $access_end_")?;
    sink.decimal(label)?;
    sink.text(";\n")?;
    if !STORE {
        sink.text("    mov.u64 ")?;
        sink.register(value)?;
        sink.text(", 0;\n")?;
    }
    for byte in 0..REGISTER_BYTES {
        if STORE {
            sink.text("    shr.u64 %unaligned_value, ")?;
            sink.register(value)?;
            sink.text(", ")?;
            sink.decimal(u64::from(byte * u8::BITS))?;
            sink.text(";\n    cvt.u32.u64 %unaligned_byte, %unaligned_value;\n    st.global.u8 [%addr+")?;
            sink.decimal(u64::from(byte))?;
            sink.text("], %unaligned_byte;\n")?;
        } else {
            sink.text("    ld.global.u8 %unaligned_byte, [%addr+")?;
            sink.decimal(u64::from(byte))?;
            sink.text("];\n    cvt.u64.u32 %unaligned_value, %unaligned_byte;\n    shl.b64 %unaligned_value, %unaligned_value, ")?;
            sink.decimal(u64::from(byte * u8::BITS))?;
            sink.text(";\n    or.b64 ")?;
            sink.register(value)?;
            sink.text(", ")?;
            sink.register(value)?;
            sink.text(", %unaligned_value;\n")?;
        }
    }
    sink.text("$access_end_")?;
    sink.decimal(label)?;
    sink.text(":\n    }\n")?;
    *labels = next;
    Ok(())
}
