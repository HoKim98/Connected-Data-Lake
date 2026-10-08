//! A private native stack extent surrounding exactly one record invocation.
use polytime_core::Result;

use super::{Register, Resolved};
pub(super) use crate::consts::arch::aarch64::private::FREESTANDING_SAVED_BYTES;
use crate::consts::arch::aarch64::private::{STACK_POINTER, ZERO_REGISTER};

impl super::Emitter<'_> {
    pub(super) fn private_entrance(&mut self, body: usize) -> Result<()> {
        let bytes = self.private.bytes();
        if bytes == 0 && !self.freestanding {
            return Ok(());
        }
        let wrapper = self.assembler.written;
        if self.freestanding {
            self.assembler.word(0xa9bf_7bf5)?; // stp x21, x30, [sp, #-16]!
            self.assembler.word(0xf81f_0ffc)?; // str x28, [sp, #-16]!
        } else {
            self.assembler.word(
                0xa9bf_0000
                    | (Register::X30.bits() << 10)
                    | (STACK_POINTER << 5)
                    | Register::X28.bits(),
            )?;
        }
        self.assembler
            .word(0xd100_03ff | (u32::from(bytes) << 10))?;
        self.assembler.word(0x9100_03e0 | Register::X28.bits())?;
        for offset in (8..bytes).step_by(16) {
            self.assembler.word(
                0xf900_0000
                    | ((u32::from(offset) / 8) << 10)
                    | (Register::X28.bits() << 5)
                    | ZERO_REGISTER,
            )?;
        }
        let entered = self.assembler.pending_call()?;
        if self.freestanding {
            // Each return status leaves through the invocation's saved base.
            // A source frame may still be active after a nested device return.
            self.assembler.word(0x9100_039f)?; // mov sp, x28
        }
        self.assembler
            .word(0x9100_03ff | (u32::from(bytes) << 10))?;
        if self.freestanding {
            self.assembler.word(0xf841_07fc)?; // ldr x28, [sp], #16
            self.assembler.word(0xa8c1_7bf5)?; // ldp x21, x30, [sp], #16
        } else {
            self.assembler.word(
                0xa8c1_0000
                    | (Register::X30.bits() << 10)
                    | (STACK_POINTER << 5)
                    | Register::X28.bits(),
            )?;
        }
        self.assembler.returns()?;
        let end = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: entered,
            landing: end,
        })?;
        crate::private::Wrapping {
            bytes: self.assembler.into,
            body,
            wrapper,
            end,
            pending: self.pending,
        }
        .finish()
    }
}
