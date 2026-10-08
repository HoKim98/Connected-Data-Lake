//! A private native stack extent surrounding exactly one record invocation.
use super::{
    Address, ArithmeticExtension, Byte, Extended, Folded, ImmediateDoubleword,
    Memory, ModRm, Mode, MoveExtension, OperandSize, Primary, Register,
    Resolved, Rex,
};
use polytime_core::Result;

impl super::Emitter<'_> {
    pub(super) fn private_entrance(&mut self, body: usize) -> Result<()> {
        let bytes = self.private.bytes();
        if bytes == 0 {
            return Ok(());
        }
        let wrapper = self.assembler.written;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: Register::R15.extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: Register::R15,
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: Register::Rsp.extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ArithmeticExtension::Subtract.field(),
            memory: Register::Rsp.field(),
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(bytes),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Register::Rsp.extended(),
            index: Extended::Low,
            base: Register::R15.extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: Register::Rsp.field(),
            memory: Register::R15.field(),
        })?;
        for offset in (8..bytes).step_by(16) {
            self.assembler.rex(Rex {
                size: OperandSize::Quadword,
                register: Extended::Low,
                index: Extended::Low,
                base: Register::R15.extended(),
            })?;
            self.assembler.byte(Byte {
                value: Primary::StoreImmediate.byte(),
            })?;
            self.assembler.address(Address {
                register: MoveExtension::Immediate.field(),
                memory: Memory {
                    base: Register::R15,
                    displacement: i32::from(offset),
                },
            })?;
            self.assembler
                .immediate_doubleword(ImmediateDoubleword { value: 0 })?;
        }
        self.assembler.byte(Byte {
            value: Primary::CallRelative.byte(),
        })?;
        let entered = self.assembler.pending()?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: Register::Rsp.extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ArithmeticExtension::Add.field(),
            memory: Register::Rsp.field(),
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(bytes),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: Register::R15.extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: Register::R15,
            }),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Return.byte(),
        })?;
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
