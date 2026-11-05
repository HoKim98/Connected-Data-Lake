//! Arithmetic on authoritative guest integer registers without scratch trips.

use super::*;

impl Assembler<'_> {
    /// MOVZX writes the complete narrow result directly to its resident
    /// destination. It avoids a copy for distinct operands and the larger
    /// immediate encoding needed by a byte or word mask.
    pub(super) fn integer_zero_extend(
        &mut self,
        into: Slot,
        from: Slot,
        extension: Escaped,
    ) -> Result<bool> {
        let into = slot(into)?;
        let from = slot(from)?;
        let Some(destination) = self.integer_destination(into) else {
            return Ok(false);
        };
        if !self.integer_readable(from) {
            return Ok(false);
        }
        let source = self.integer_source(from);
        let prefix = Rex {
            size: OperandSize::Doubleword,
            register: destination.extended(),
            index: Extended::Low,
            base: source.map_or(from.base.extended(), Register::extended),
        };
        if extension == Escaped::LoadZeroExtendedByte
            && matches!(
                source,
                Some(
                    Register::Rsp
                        | Register::Rbp
                        | Register::Rsi
                        | Register::Rdi
                )
            )
        {
            // These low bytes require even an otherwise empty REX prefix;
            // omitting it would select AH/CH/DH/BH instead.
            self.rex_always(prefix)?;
        } else {
            self.rex(prefix)?;
        }
        self.escape()?;
        self.byte(Byte {
            value: extension.byte(),
        })?;
        match source {
            Some(source) => self.modrm(ModRm {
                mode: Mode::Direct,
                register: destination.field(),
                memory: source.field(),
            })?,
            None => self.filed(Address {
                register: destination.field(),
                memory: from,
            })?,
        }
        self.integer_written(into, OperandSize::Doubleword);
        Ok(true)
    }

    /// Copy two resident cells without passing through the scratch register.
    pub(super) fn integer_move(
        &mut self,
        into: Slot,
        from: Slot,
    ) -> Result<bool> {
        let into = slot(into)?;
        let from = slot(from)?;
        let Some(destination) = self.integer_destination(into) else {
            return Ok(false);
        };
        let Some(source) = self.integer_source(from) else {
            return Ok(false);
        };
        if !self.integer_readable(from) {
            return Ok(false);
        }
        let cleared = self.seats.at(from) == Seated::Cleared;
        if source != destination {
            self.integer_operand(
                destination,
                from,
                OperandSize::Quadword,
                Primary::Load,
            )?;
        }
        self.integer_written(
            into,
            if cleared {
                OperandSize::Doubleword
            } else {
                OperandSize::Quadword
            },
        );
        Ok(true)
    }

    /// Materialize the complete guest value in its authoritative register.
    /// Positive u32 values use MOV r32,imm32 and negative i32 values use the
    /// sign-extending MOV r64,imm32; all other bit patterns use MOVABS.
    pub(super) fn integer_constant(
        &mut self,
        into: Slot,
        value: i64,
    ) -> Result<bool> {
        let memory = slot(into)?;
        let Some(destination) = self.integer_destination(memory) else {
            return Ok(false);
        };
        let narrow = u32::try_from(value).is_ok();
        let short = !narrow && i32::try_from(value).is_ok();
        let size = if narrow {
            OperandSize::Doubleword
        } else {
            OperandSize::Quadword
        };
        self.rex(Rex {
            size,
            register: Extended::Low,
            index: Extended::Low,
            base: destination.extended(),
        })?;
        if short {
            self.byte(Byte {
                value: Primary::StoreImmediate.byte(),
            })?;
            self.modrm(ModRm {
                mode: Mode::Direct,
                register: MoveExtension::Immediate.field(),
                memory: destination.field(),
            })?;
        } else {
            self.byte(Byte {
                value: Primary::LoadImmediateIntoRegister.folded(Folded {
                    register: destination,
                }),
            })?;
        }
        if narrow || short {
            self.immediate_doubleword(ImmediateDoubleword {
                value: value.cast_unsigned().low_half().cast_signed(),
            })?;
        } else {
            self.immediate_quadword(ImmediateQuadword { value })?;
        }
        self.integer_written(memory, size);
        Ok(true)
    }

    pub(super) fn integer_destination(
        &self,
        memory: Memory,
    ) -> Option<Register> {
        self.housed
            .iter()
            .flatten()
            .find(|seat| seat.memory == memory && seat.home == Home::Register)
            .map(|seat| seat.register)
    }

    pub(super) fn integer_source(&self, memory: Memory) -> Option<Register> {
        self.housed
            .iter()
            .flatten()
            .find(|seat| {
                seat.memory == memory && seat.freshness == Freshness::Fresh
            })
            .map(|seat| seat.register)
    }

    /// An authoritative register marked stale needs the existing residence
    /// reconciliation; a stale memory-backed copy simply reads its cell.
    pub(super) fn integer_readable(&self, memory: Memory) -> bool {
        !self.housed.iter().flatten().any(|seat| {
            seat.memory == memory
                && seat.home == Home::Register
                && seat.freshness != Freshness::Fresh
        })
    }

    pub(super) fn integer_operand(
        &mut self,
        destination: Register,
        source: Memory,
        size: OperandSize,
        opcode: Primary,
    ) -> Result<()> {
        let register = self.integer_source(source);
        self.rex(Rex {
            size,
            register: destination.extended(),
            index: Extended::Low,
            base: register.map_or(source.base.extended(), Register::extended),
        })?;
        self.byte(Byte {
            value: opcode.byte(),
        })?;
        match register {
            Some(register) => self.modrm(ModRm {
                mode: Mode::Direct,
                register: destination.field(),
                memory: register.field(),
            }),
            None => self.filed(Address {
                register: destination.field(),
                memory: source,
            }),
        }
    }

    pub(super) fn integer_written(
        &mut self,
        memory: Memory,
        size: OperandSize,
    ) {
        for seat in self.housed.iter_mut().flatten() {
            if seat.memory == memory {
                seat.freshness = Freshness::Fresh;
            }
        }
        self.seats.seat(Seat {
            memory,
            above: if size == OperandSize::Doubleword {
                Seated::Cleared
            } else {
                Seated::Kept
            },
        });
        // These records describe earlier scratch-register writes, apart from
        // the authoritative destination just changed by this instruction.
        self.prefixed = None;
        self.held = None;
        self.loaded = None;
        self.preceding = None;
        self.clearings = Clearings::joined();
    }

    pub(super) fn integer_binary(
        &mut self,
        into: Slot,
        lhs: Slot,
        rhs: Slot,
        size: OperandSize,
        opcode: Primary,
    ) -> Result<bool> {
        let into = slot(into)?;
        let mut lhs = slot(lhs)?;
        let mut rhs = slot(rhs)?;
        let Some(destination) = self.integer_destination(into) else {
            return Ok(false);
        };
        if !self.integer_readable(lhs) || !self.integer_readable(rhs) {
            return Ok(false);
        }
        if into == rhs && into != lhs {
            // These integer operations commute at both supported widths,
            // including their flags. Keep the destination's existing value
            // as the native left operand instead of copying through scratch.
            match opcode {
                Primary::AddIntoRegister
                | Primary::AndIntoRegister
                | Primary::OrIntoRegister
                | Primary::ExclusiveOrIntoRegister => {
                    core::mem::swap(&mut lhs, &mut rhs);
                }
                _ => return Ok(false),
            }
        }
        if self.integer_source(lhs) != Some(destination) {
            self.integer_operand(destination, lhs, size, Primary::Load)?;
        }
        self.integer_operand(destination, rhs, size, opcode)?;
        self.integer_written(into, size);
        Ok(true)
    }

    pub(super) fn integer_immediate(
        &mut self,
        into: Slot,
        from: Slot,
        size: OperandSize,
        operation: ArithmeticExtension,
        immediate: i64,
    ) -> Result<bool> {
        let into = slot(into)?;
        let from = slot(from)?;
        let Some(destination) = self.integer_destination(into) else {
            return Ok(false);
        };
        if !self.integer_readable(from) {
            return Ok(false);
        }
        // REX.W arithmetic sign-extends imm32. Larger unsigned constants
        // retain the original emitter's explicit full-width operand path.
        if size == OperandSize::Quadword && i32::try_from(immediate).is_err() {
            return Ok(false);
        }
        if self.integer_source(from) != Some(destination) {
            self.integer_operand(destination, from, size, Primary::Load)?;
        }
        self.rex(Rex {
            size,
            register: Extended::Low,
            index: Extended::Low,
            base: destination.extended(),
        })?;
        let short = i8::try_from(immediate).ok();
        self.byte(Byte {
            value: if short.is_some() {
                Primary::ArithmeticByImmediateByte
            } else {
                Primary::ArithmeticByImmediateDoubleword
            }
            .byte(),
        })?;
        self.modrm(ModRm {
            mode: Mode::Direct,
            register: operation.field(),
            memory: destination.field(),
        })?;
        match short {
            Some(value) => self.immediate_byte(ImmediateByte { value })?,
            None => self.immediate_doubleword(ImmediateDoubleword {
                value: immediate.cast_unsigned().low_half().cast_signed(),
            })?,
        }
        self.integer_written(into, size);
        Ok(true)
    }

    pub(super) fn integer_shift(
        &mut self,
        into: Slot,
        from: Slot,
        size: OperandSize,
        operation: ShiftExtension,
        by: u8,
    ) -> Result<bool> {
        let into = slot(into)?;
        let from = slot(from)?;
        let Some(destination) = self.integer_destination(into) else {
            return Ok(false);
        };
        if !self.integer_readable(from) {
            return Ok(false);
        }
        let count = by
            & if size == OperandSize::Doubleword {
                31
            } else {
                63
            };
        // A zero-count narrow shift still owes a zero-extended guest result;
        // explicitly copy the low word even when source and destination alias.
        if self.integer_source(from) != Some(destination)
            || (size == OperandSize::Doubleword && count == 0)
        {
            self.integer_operand(destination, from, size, Primary::Load)?;
        }
        if count != 0 {
            self.rex(Rex {
                size,
                register: Extended::Low,
                index: Extended::Low,
                base: destination.extended(),
            })?;
            self.byte(Byte {
                value: Primary::ShiftByImmediate.byte(),
            })?;
            self.modrm(ModRm {
                mode: Mode::Direct,
                register: operation.field(),
                memory: destination.field(),
            })?;
            self.immediate_byte(ImmediateByte {
                value: count.cast_signed(),
            })?;
        }
        self.integer_written(into, size);
        Ok(true)
    }
}
