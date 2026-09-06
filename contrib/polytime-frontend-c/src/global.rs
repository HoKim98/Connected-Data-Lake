//! Every static this crate defines.
//!
//! There is one, and it exists because the placement policy has to name a
//! register set, and no single register: everything else this frontend
//! decides is either a constant in [`crate::consts`] or a field on
//! [`crate::Options`].

/// The registers a record may keep a C object in across a call.
///
/// PolyASM's frame-save spellings take a mask over `x16` upward, so those
/// are the only registers a value can be held in while a call runs. The
/// set is listed rather than computed so that a reader sees exactly which
/// registers a local may land in, and it stops below the stack pointer
/// because [`::polytime_core::portable::abi`] gives that register another
/// job.
use ::polyasm_format::register::Register;

pub static CALLEE_SAVED: [Register; 14] = [
    Register::R16,
    Register::R17,
    Register::R18,
    Register::R19,
    Register::R20,
    Register::R21,
    Register::R22,
    Register::R23,
    Register::R24,
    Register::R25,
    Register::R26,
    Register::R27,
    Register::R28,
    Register::R29,
];
