//! Fixed runtime imports select typed operations, ahead of raw syscalls.

use ::alloc::{vec, vec::Vec};
use ::polyasm_format::executable::{
    AbiParam, InstructionRecord, Opcode, ScalarType,
};

/// Names the dedicated runtime work operation one host import is, where it
/// is one.
///
/// The names are the format's one table of dedicated builtins. The ePipe
/// builtin of that table takes three arguments and stays the host call the
/// syscall table describes, so the operations framed over a one-register call
/// are the four runtime work operations.
pub(crate) fn operation(name: &str) -> Option<Opcode> {
    ::polyasm_format::syscall::dedicated_by_name(name).filter(|opcode| {
        matches!(
            opcode,
            Opcode::RuntimeWorkAbort
                | Opcode::RuntimeWorkRead
                | Opcode::RuntimeWorkWake
                | Opcode::RuntimeWorkWakeCurrent
        )
    })
}

/// Answers whether one import's ABI is the ABI its runtime operation takes.
pub(crate) fn matches(
    opcode: Opcode,
    params: &[AbiParam],
    returns: &[AbiParam],
) -> bool {
    let work = [AbiParam::normal(ScalarType::I32)];
    match opcode {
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
/// Calls already carry their sole input or result in integer register zero,
/// so the frame keeps the original counter extent and every branch and
/// relocation site stays where it is.
pub(crate) fn frame(opcode: Opcode, advance: u16) -> InstructionRecord {
    let operands: Vec<u8> = match opcode {
        Opcode::RuntimeWorkWakeCurrent | Opcode::Ret => Vec::new(),
        _ => vec![0],
    };
    let width = u16::from(!operands.is_empty());
    InstructionRecord {
        advance,
        opcode,
        operand_offset: advance - width,
        operands,
    }
}
