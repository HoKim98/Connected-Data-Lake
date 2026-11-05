//! Guest stack offsets and the canonical saved-register slots.

use polyasm_format::saved;
use polytime_core::Result;
use wasm_direct_core::error::error;

use super::sink::Sink;
use crate::consts::STACK_POINTER;

pub(super) fn pointer<const REGISTERS: usize>(
    sink: &mut Sink<'_>,
) -> Result<()> {
    if usize::from(STACK_POINTER.number()) < REGISTERS {
        sink.register(STACK_POINTER)
    } else {
        sink.text("%sp")
    }
}

pub(super) fn adjust<const REGISTERS: usize>(
    sink: &mut Sink<'_>,
    operation: &str,
    bytes: u32,
) -> Result<()> {
    sink.text("    ")?;
    sink.text(operation)?;
    sink.text(".s64 ")?;
    pointer::<REGISTERS>(sink)?;
    sink.text(", ")?;
    pointer::<REGISTERS>(sink)?;
    sink.text(", ")?;
    sink.decimal(u64::from(bytes))?;
    sink.text(";\n")
}

pub(super) fn bank<const REGISTERS: usize, const RESTORE: bool>(
    sink: &mut Sink<'_>,
    preserved: u32,
) -> Result<()> {
    let saved = (0..u32::BITS).filter(|bit| preserved & (1_u32 << bit) != 0);
    for (ordinal, bit) in (0_u32..).zip(saved) {
        let register = saved::named(bit)
            .ok_or_else(|| error!(InvalidInput, "invalid saved register"))?;
        let offset = saved::slot(ordinal)
            .ok_or_else(|| error!(InvalidInput, "invalid saved slot"))?;
        if usize::from(STACK_POINTER.number()) < REGISTERS {
            sink.text("    add.u64 %addr, %base, ")?;
        } else {
            sink.text("    mov.u64 %addr, ")?;
        }
        pointer::<REGISTERS>(sink)?;
        sink.text(";\n    add.s64 %addr, %addr, ")?;
        sink.signed(offset)?;
        if RESTORE {
            sink.text(";\n    ld.u64 ")?;
            sink.register(register)?;
            sink.text(", [%addr];\n")?;
        } else {
            sink.text(";\n    st.u64 [%addr], ")?;
            sink.register(register)?;
            sink.text(";\n")?;
        }
    }
    Ok(())
}
