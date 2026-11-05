//! An odd-width integer, one whose width sits between two powers of two,
//! stores its store size alone.
//!
//! [`Lowering::measure`] seats an `i24`, `i40`, `i48` or `i56` in the register
//! the next power of two names, and LLVM stores exactly the type's store size:
//! an `i56` writes seven bytes and the eighth byte belongs to whatever the
//! object places after it. LLVM spells such stores where a small aggregate
//! comes back in one register and SROA splits it, as a 64-bit target does
//! with `Poll<Result<i32, Error>>`: a tag byte at one offset and the `i56`
//! payload right after it, ending one byte short of the next field. So the
//! bytes go out as the power-of-two pieces that add up to the store size,
//! lowest address first, each piece the register shifted down to its own
//! offset.
//!
//! A load of such an integer reads the register's whole width and then keeps
//! the store size alone, the zero-extended form a truncation to the same type
//! answers, so every reader of the value sees the bits the type states.

use super::*;

/// One scalar integer store the scalar path of [`Lowering::store`] reached.
pub(super) struct OddStore<'w, 'ctx> {
    pub(crate) kept: BasicValueEnum<'ctx>,
    pub(crate) value: Register,
    pub(crate) address: Register,
    pub(crate) displacement: i32,
    pub(crate) width: u32,
    pub(crate) address_width: &'w address::Width,
}

impl<'a, 'ctx> Lowering<'a, 'ctx> {
    /// Writes the store size of one integer whose register is wider than its
    /// store size, and answers whether it did.
    pub(super) fn odd_store(
        &mut self,
        store: OddStore<'_, 'ctx>,
        temporary: &mut Vec<Register>,
    ) -> Result<bool> {
        let OddStore {
            kept,
            value,
            address,
            displacement,
            width,
            address_width,
        } = store;
        if !kept.is_int_value() {
            return Ok(false);
        }
        let bytes = self.store_size(kept.get_type())?;
        if bytes.saturating_mul(u8::BITS) >= width {
            return Ok(false);
        }
        let guarded = self.holding(&[value, address]);
        let shifted = self.take()?;
        self.unhold(guarded);
        temporary.push(shifted);
        let base = Banked {
            register: address,
            file: IntegerFile,
        };
        let mut offset = 0_u32;
        while offset < bytes {
            let piece = 1_u32 << (bytes - offset).ilog2();
            let source = if offset == 0 {
                value
            } else {
                let Ok(by) = u8::try_from(offset * u8::BITS) else {
                    bail!(Unsupported, "a store piece sits past its register");
                };
                Emitter::emit(
                    &mut self.body,
                    &OpCode::Xshr64UU6(operands::Xshr64UU6 {
                        into: Banked {
                            register: shifted,
                            file: IntegerFile,
                        },
                        from: Banked {
                            register: value,
                            file: IntegerFile,
                        },
                        by,
                    }),
                )?;
                shifted
            };
            let value = Banked {
                register: source,
                file: IntegerFile,
            };
            let Ok(at) = i32::try_from(offset) else {
                bail!(OutOfMemory, "a store piece sits past a displacement");
            };
            let displacement = self.placed(at, displacement)?;
            Emitter::emit(
                &mut self.body,
                &address_width.store(
                    piece,
                    address::Piece {
                        value,
                        base,
                        displacement,
                    },
                ),
            )?;
            offset += piece;
        }
        Ok(true)
    }

    /// Keeps the store size of one integer loaded into a wider register.
    pub(super) fn odd_load(
        &mut self,
        held: Option<BasicTypeEnum<'ctx>>,
        destination: Register,
        width: u32,
    ) -> Result<()> {
        let Some(held) = held.filter(|held| held.is_int_type()) else {
            return Ok(());
        };
        let bits = self.store_size(held)?.saturating_mul(u8::BITS);
        if bits >= width {
            return Ok(());
        }
        let Some(by) = u64::BITS
            .checked_sub(bits)
            .and_then(|amount| u8::try_from(amount).ok())
        else {
            bail!(Unsupported, "a {bits}-bit load names zero shift");
        };
        let register = Banked {
            register: destination,
            file: IntegerFile,
        };
        Emitter::emit(
            &mut self.body,
            &OpCode::Xshl64U6(operands::Xshl64U6 {
                into: register,
                from: register,
                by,
            }),
        )?;
        Emitter::emit(
            &mut self.body,
            &OpCode::Xshr64UU6(operands::Xshr64UU6 {
                into: register,
                from: register,
                by,
            }),
        )
    }
}
