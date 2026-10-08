//! A private native stack extent surrounding exactly one record invocation.
use super::{
    IntegerImmediate, IntegerLoad, IntegerStore, Link, Register, Resolved,
};
use polytime_core::Result;

impl super::Emitter<'_> {
    pub(super) fn private_entrance(&mut self, body: usize) -> Result<()> {
        let bytes = self.private.bytes();
        if bytes == 0 {
            return Ok(());
        }
        let half = i32::from(bytes / 2);
        let wrapper = self.assembler.written;
        self.assembler.addi(IntegerImmediate {
            destination: Register::Sp,
            source: Register::Sp,
            immediate: -16,
        })?;
        self.assembler.sd(IntegerStore {
            source: Register::S11,
            base: Register::Sp,
            offset: 0,
        })?;
        self.assembler.sd(IntegerStore {
            source: Register::Ra,
            base: Register::Sp,
            offset: 8,
        })?;
        self.assembler.addi(IntegerImmediate {
            destination: Register::Sp,
            source: Register::Sp,
            immediate: -half,
        })?;
        self.assembler.addi(IntegerImmediate {
            destination: Register::Sp,
            source: Register::Sp,
            immediate: -half,
        })?;
        self.assembler.addi(IntegerImmediate {
            destination: Register::S11,
            source: Register::Sp,
            immediate: 0,
        })?;
        for offset in (8..bytes).step_by(16) {
            self.assembler.sd(IntegerStore {
                source: Register::Zero,
                base: Register::S11,
                offset: i32::from(offset),
            })?;
        }
        let entered = self.assembler.pending_jump(Link::Yes)?;
        self.assembler.addi(IntegerImmediate {
            destination: Register::Sp,
            source: Register::Sp,
            immediate: half,
        })?;
        self.assembler.addi(IntegerImmediate {
            destination: Register::Sp,
            source: Register::Sp,
            immediate: half,
        })?;
        self.assembler.ld(IntegerLoad {
            destination: Register::S11,
            base: Register::Sp,
            offset: 0,
        })?;
        self.assembler.ld(IntegerLoad {
            destination: Register::Ra,
            base: Register::Sp,
            offset: 8,
        })?;
        self.assembler.addi(IntegerImmediate {
            destination: Register::Sp,
            source: Register::Sp,
            immediate: 16,
        })?;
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
