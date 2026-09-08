//! The PolyASM integer file placed in Linux's argument register file.
//!
//! X0 through X8 occupy native R1 through R9. Native R0 is reserved for
//! instruction temporaries and the kernel return ABI. A local call copies
//! its native R0 result back into X0; a return copies X0 into native R0.
//! Thus the kernel context and a Rust function's first argument both arrive
//! in X0. X5 through X8 occupy the four native callee-saved registers.

use ::polyasm_format::register::Register;

pub(crate) const REGISTERS: [Register; 10] = [
    Register::R1,
    Register::R2,
    Register::R3,
    Register::R4,
    Register::R5,
    Register::R6,
    Register::R7,
    Register::R8,
    Register::R9,
    Register::R0,
];
