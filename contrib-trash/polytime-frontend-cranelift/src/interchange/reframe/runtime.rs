//! Fixed runtime imports select typed operations, ahead of raw syscalls.

use ::alloc::{vec, vec::Vec};
use ::polyasm_format::{
    executable::{AbiParam, InstructionRecord, Opcode, ScalarType},
    syscall::PointerWidth,
};

/// Names the dedicated runtime operation one host import is, where it is
/// one.
///
/// The names are the format's one table of dedicated builtins, and every
/// name there selects its typed row at the call: the ePipe host run and the
/// four runtime work operations.
pub(crate) fn operation(name: &str) -> Option<Opcode> {
    ::polyasm_format::syscall::dedicated_by_name(name)
}

/// Answers whether one import's ABI is the ABI its runtime operation takes.
///
/// The ePipe host run is the C ABI `fn(*mut Return, *const u8, u64) ->
/// WorkId`, so its two addresses take the width of the target.
pub(crate) fn matches(
    opcode: Opcode,
    params: &[AbiParam],
    returns: &[AbiParam],
    width: PointerWidth,
) -> bool {
    let work = [AbiParam::normal(ScalarType::I32)];
    match opcode {
        Opcode::EpipeRunHost => {
            params
                == [
                    width.address(),
                    width.address(),
                    AbiParam::normal(ScalarType::I64),
                ]
                && returns == work
        }
        Opcode::RuntimeWorkRead => params.is_empty() && returns == work,
        Opcode::RuntimeWorkAbort | Opcode::RuntimeWorkWake => {
            params == work && returns.is_empty()
        }
        Opcode::RuntimeWorkWakeCurrent => {
            params.is_empty() && returns.is_empty()
        }
        _ => false,
    }
}

/// Frames one runtime operation over the call it replaces.
///
/// Calls already carry their inputs in the leading integer registers and
/// their result in integer register zero, so each row names the registers the
/// call left its values in. The frame keeps the original counter extent
/// where its operands fit in it, and grows to its operand count otherwise;
/// [`grown`] answers by how much.
pub(crate) fn frame(opcode: Opcode, advance: u16) -> InstructionRecord {
    let operands: Vec<u8> = match opcode {
        Opcode::RuntimeWorkWakeCurrent | Opcode::Ret => Vec::new(),
        // The work id answers in `x0`, which also held the return slot, and
        // the command pointer and length follow in `x1` and `x2`.
        Opcode::EpipeRunHost => vec![0, 0, 1, 2],
        _ => vec![0],
    };
    let width = u16::try_from(operands.len()).unwrap_or(u16::MAX);
    let advance = advance.max(width);
    InstructionRecord {
        advance,
        opcode,
        operand_offset: advance - width,
        operands,
    }
}

/// Answers how many counters one framed runtime operation spends beyond the
/// call it replaced.
pub(crate) fn grown(record: &InstructionRecord, source_advance: u16) -> u16 {
    record.advance.saturating_sub(source_advance)
}
