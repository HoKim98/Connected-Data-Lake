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
    /// Admission is tied to the original record and PC alone, apart from
    /// pointer bits.
    pub(super) fn window_bound(
        &self,
    ) -> Result<crate::executable::packet::Bound> {
        use wasm_direct_core::error::error;
        let location = crate::executable::window::Location {
            record: self
                .opened
                .ok_or_else(|| {
                    error!(InvalidData, "packet window has no open record")
                })?
                .record,
            pc: self.pc.ok_or_else(|| {
                error!(InvalidData, "packet window has no PC")
            })?,
        };
        if !self
            .window
            .is_some_and(|admitted| admitted.operations.contains(&location))
        {
            return Err(error!(
                InvalidData,
                "packet window operation lacks a provenance admission at {location:?}"
            ));
        }
        self.packet.ok_or_else(|| {
            error!(Unsupported, "packet window has no bound context")
        })
    }

    pub(super) fn packet_exit(&mut self, exit: Exiting) -> Result<()> {
        for (register, value) in [
            (Register::Rdi, i32::from(exit.status)),
            (
                Register::Rax,
                i32::from(crate::sys::linux::executable::EXIT_X86_64),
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
