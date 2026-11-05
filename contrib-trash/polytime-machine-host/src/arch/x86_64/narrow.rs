//! Zero-extending guest memory reads into resident integer cells.

use super::*;

pub(super) enum ZeroExtendedWidth {
    Byte,
    Word,
}

pub(super) struct NarrowIntegerLoad {
    pub(super) into: Slot,
    pub(super) base: Slot,
    pub(super) address_size: OperandSize,
    pub(super) width: ZeroExtendedWidth,
    pub(super) displacement: i32,
}

impl Assembler<'_> {
    pub(super) fn integer_narrow_load(
        &mut self,
        load: NarrowIntegerLoad,
    ) -> Result<bool> {
        let into = slot(load.into)?;
        let base = slot(load.base)?;
        let Some(destination) = self.integer_destination(into) else {
            return Ok(false);
        };
        if !self.integer_readable(base) {
            return Ok(false);
        }
        let native_base = self.integer_source(base).filter(|_| {
            load.address_size == OperandSize::Quadword
                || self.seats.at(base) == Seated::Cleared
        });
        let native_base = match native_base {
            Some(register) => register,
            None => {
                self.integer_operand(
                    scratch(),
                    base,
                    load.address_size,
                    Primary::Load,
                )?;
                scratch()
            }
        };
        // MOVZX writes the full 32-bit destination and clears its upper
        // half. The address is consumed before an aliased base is replaced.
        self.rex(Rex {
            size: OperandSize::Doubleword,
            register: destination.extended(),
            index: native_base.extended(),
            base: linear_memory().extended(),
        })?;
        self.escape()?;
        self.byte(Byte {
            value: match load.width {
                ZeroExtendedWidth::Byte => Escaped::LoadZeroExtendedByte,
                ZeroExtendedWidth::Word => Escaped::LoadZeroExtendedWord,
            }
            .byte(),
        })?;
        self.indexed_address(IndexedAddress {
            register: destination.field(),
            base: linear_memory(),
            index: native_base,
            scale: Scale::Byte,
            displacement: load.displacement,
        })?;
        self.integer_written(into, OperandSize::Doubleword);
        Ok(true)
    }
}
