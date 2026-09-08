//! PolyASM registers placed in the Linux local-call register convention.
//!
//! Linux carries only R1 through R5 into a callee. PolyASM passes its first
//! argument in X0, so X0 occupies R5; X5 occupies the caller-clobbered R0.
//! X1 through X4 and X6 through X9 keep their native numbers. Returns copy
//! X0 to native R0 at EXIT and copy native R0 back to X0 after CALL.
//! Native 64-bit argument spills retain the verifier's pointer types.

use ::polyasm_format::register::Register;

pub(crate) const REGISTERS: [Register; 10] = [
    Register::R5,
    Register::R1,
    Register::R2,
    Register::R3,
    Register::R4,
    Register::R0,
    Register::R6,
    Register::R7,
    Register::R8,
    Register::R9,
];

