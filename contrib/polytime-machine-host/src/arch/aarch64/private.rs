//! A private native stack extent surrounding exactly one record invocation.
use super::{Register, Resolved};

#[derive(Copy, Clone)]
#[repr(u32)]
enum StackPointer {
    Sp = 31,
}

#[derive(Copy, Clone)]
#[repr(u32)]
enum ZeroRegister {
    Xzr = 31,
}
use polytime_core::Result;

pub(super) const FREESTANDING_SAVED_BYTES: usize = 32;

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
                    | ((StackPointer::Sp as u32) << 5)
                    | Register::X28.bits(),
            )?;
        }
        self.assembler.word(0xd100_03ff | ((bytes as u32) << 10))?;
        self.assembler.word(0x9100_03e0 | Register::X28.bits())?;
        for offset in (8..bytes).step_by(16) {
            self.assembler.word(
                0xf900_0000
                    | ((offset as u32 / 8) << 10)
                    | (Register::X28.bits() << 5)
                    | (ZeroRegister::Xzr as u32),
            )?;
        }
        let entered = self.assembler.pending_call()?;
        if self.freestanding {
            // Each return status leaves through the invocation's saved base.
            // A source frame may still be active after a nested device return.
            self.assembler.word(0x9100_039f)?; // mov sp, x28
        }
        self.assembler.word(0x9100_03ff | ((bytes as u32) << 10))?;
        if self.freestanding {
            self.assembler.word(0xf841_07fc)?; // ldr x28, [sp], #16
            self.assembler.word(0xa8c1_7bf5)?; // ldp x21, x30, [sp], #16
        } else {
            self.assembler.word(
                0xa8c1_0000
                    | (Register::X30.bits() << 10)
                    | ((StackPointer::Sp as u32) << 5)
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
