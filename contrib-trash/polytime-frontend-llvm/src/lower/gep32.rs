//! GEP arithmetic uses the address space's index width, including wrapping.

use super::*;

/// Names one register of the integer file.
fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

impl<'a, 'ctx> Lowering<'a, 'ctx> {
    /// Both widths must be 32: a 64-bit pointer with a 32-bit index retains
    /// its high pointer bits and needs more than this low-word result.
    #[allow(
        clippy::as_conversions,
        reason = "32-bit GEP arithmetic wraps modulo 2^32, so the cast keeps \
                  the low word the index width means"
    )]
    pub(super) fn element_pointer32(
        &mut self,
        instruction: InstructionValue<'ctx>,
        base: Register,
        destination: Register,
        held: Option<(Register, BasicValueEnum<'ctx>, i64)>,
    ) -> Result<bool> {
        let Some(pointer) =
            instruction.basic_operand(0).and_then(|value| value.value())
        else {
            return Ok(false);
        };
        if self.measure(pointer.get_type()) != Some(32)
            || pointer_index_bits(self.environment.layout, pointer) != Some(32)
        {
            return Ok(false);
        }
        let bits = match held {
            Some((_, value, _)) => {
                match declared_bits(Some(value.get_type())) {
                    Some(bits @ (8 | 16 | 32 | 64)) => bits,
                    _ => return Ok(false),
                }
            }
            None => 32,
        };
        let constant = if held.is_some()
            && self.displaced.contains_key(&key_value(instruction))
        {
            0
        } else {
            self.gep_constant32(instruction)?
        };
        let Some((register, _, stride)) = held else {
            self.displace32(destination, base, constant)?;
            return Ok(true);
        };
        let factor = stride as u32;
        if factor == 0 {
            self.displace32(destination, base, constant)?;
            return Ok(true);
        }
        // The low 32 bits already contain every bit used by a 32-bit index
        // type, even when LLVM's operand is a signed i32 or a wider i64.
        // Smaller operands still require sign extension before scaling.
        let needs_temporary = factor != 1 || bits < 32;
        let scaled = if needs_temporary {
            let scaled = self.take()?;
            self.grounded(&[base, register], &[scaled])?;
            match bits {
                8 => Emitter::emit(
                    &mut self.body,
                    &OpCode::Sext8(operands::Sext8 {
                        into: integer(scaled),
                        from: integer(register),
                    }),
                )?,
                16 => Emitter::emit(
                    &mut self.body,
                    &OpCode::Sext16(operands::Sext16 {
                        into: integer(scaled),
                        from: integer(register),
                    }),
                )?,
                _ => {}
            }
            if factor > 1 && factor.is_power_of_two() {
                Emitter::emit(
                    &mut self.body,
                    &OpCode::Xshl32U6(operands::Xshl32U6 {
                        into: integer(scaled),
                        from: integer(if bits < 32 {
                            scaled
                        } else {
                            register
                        }),
                        by: u8::try_from(factor.trailing_zeros())
                            .unwrap_or(u8::MAX),
                    }),
                )?;
            } else if factor != 1 {
                let coefficient = self.take()?;
                self.grounded(&[base, register, scaled], &[coefficient])?;
                Emitter::emit(
                    &mut self.body,
                    &OpCode::Xconst32(operands::Xconst32 {
                        into: integer(coefficient),
                        immediate: factor.cast_signed(),
                    }),
                )?;
                Emitter::emit(
                    &mut self.body,
                    &OpCode::XMul32(operands::XMul32 {
                        into: integer(scaled),
                        lhs: integer(if bits < 32 { scaled } else { register }),
                        rhs: integer(coefficient),
                    }),
                )?;
                self.registers.release(coefficient);
            }
            scaled
        } else {
            register
        };
        Emitter::emit(
            &mut self.body,
            &OpCode::Xadd32(operands::Xadd32 {
                into: integer(destination),
                lhs: integer(base),
                rhs: integer(scaled),
            }),
        )?;
        if needs_temporary {
            self.registers.release(scaled);
        }
        if constant != 0 {
            self.displace32(destination, destination, constant)?;
        }
        Ok(true)
    }

    /// Adds a 32-bit offset to a base and leaves a 32-bit pointer.
    fn displace32(
        &mut self,
        destination: Register,
        base: Register,
        offset: u32,
    ) -> Result<()> {
        // Even adding zero normalizes the full guest cell to a 32-bit
        // pointer, independently of any upper bits left by its producer.
        if let Ok(immediate) = u8::try_from(offset) {
            Emitter::emit(
                &mut self.body,
                &OpCode::Xadd32U8(operands::Xadd32U8 {
                    into: integer(destination),
                    from: integer(base),
                    immediate,
                }),
            )
        } else {
            Emitter::emit(
                &mut self.body,
                &OpCode::Xadd32U32(operands::Xadd32U32 {
                    into: integer(destination),
                    from: integer(base),
                    immediate: offset,
                }),
            )
        }
    }

    /// Recompute constants in the actual index width. The general selector's
    /// saturating i64 accumulator loses low bits after a large
    /// constant index is multiplied by its type's allocation size.
    #[allow(
        clippy::as_conversions,
        reason = "32-bit GEP arithmetic wraps modulo 2^32, so each cast keeps \
                  the low word the index width means"
    )]
    fn gep_constant32(
        &self,
        instruction: InstructionValue<'ctx>,
    ) -> Result<u32> {
        let Ok(mut walked) = instruction.get_gep_source_element_type() else {
            bail!(Unsupported, "a GEP names zero source element type");
        };
        let mut constant = 0_u32;
        for index in 1..instruction.get_num_operands() {
            let Some(BasicValueEnum::IntValue(value)) = instruction
                .basic_operand(index)
                .and_then(|operand| operand.value())
            else {
                continue;
            };
            let selected = value.get_sign_extended_constant();
            if index == 1 {
                if let Some(selected) = selected {
                    constant = constant.wrapping_add(
                        (selected as u32)
                            .wrapping_mul(self.stride(walked)? as u32),
                    );
                }
                continue;
            }
            let element = match walked {
                BasicTypeEnum::ArrayType(array) => array.get_element_type(),
                BasicTypeEnum::VectorType(vector) => vector.get_element_type(),
                BasicTypeEnum::StructType(structure) => {
                    let Some(field) =
                        selected.and_then(|field| u32::try_from(field).ok())
                    else {
                        bail!(
                            Unsupported,
                            "a GEP selects a struct field by a moving index"
                        );
                    };
                    let Some(offset) = self
                        .environment
                        .layout
                        .offset_of_element(&structure, field)
                    else {
                        bail!(
                            Unsupported,
                            "a struct carries zero field {field}"
                        );
                    };
                    constant = constant.wrapping_add(offset as u32);
                    let Some(element) =
                        structure.get_field_type_at_index(field)
                    else {
                        bail!(
                            Unsupported,
                            "a struct carries zero field {field}"
                        );
                    };
                    walked = element;
                    continue;
                }
                other => {
                    bail!(
                        Unsupported,
                        "zero PolyASM GEP descends into {other:?}"
                    )
                }
            };
            if let Some(selected) = selected {
                constant = constant.wrapping_add(
                    (selected as u32)
                        .wrapping_mul(self.stride(element)? as u32),
                );
            }
            walked = element;
        }
        Ok(constant)
    }
}
