//! Whole-process termination for a standalone packet invocation.

use super::{
    Byte, Escaped, Extended, Folded, ImmediateDoubleword, OperandSize, Primary,
    Register, Rex,
};
use polytime_core::Result;

pub(super) struct Exiting {
    pub(super) status: u8,
}

impl super::Machine<'_> {
    pub(super) fn packet_exit(&mut self, exit: Exiting) -> Result<()> {
        for (register, value) in [
            (Register::Rdi, i32::from(exit.status)),
            (
                Register::Rax,
                crate::sys::linux::executable::EXIT_X86_64 as i32,
            ),
        ] {
            self.assembler.rex(Rex {
                size: OperandSize::Doubleword,
                register: Extended::Low,
                index: Extended::Low,
                base: register.extended(),
            })?;
            self.assembler.byte(Byte {
                value: Primary::LoadImmediateIntoRegister
                    .folded(Folded { register }),
            })?;
            self.assembler
                .immediate_doubleword(ImmediateDoubleword { value })?;
        }
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::SystemCall.byte(),
        })
    }
}
