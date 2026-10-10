//! A switch whose condition is a pair of halves.
//!
//! A hundred and twenty-eight bit condition stands in two registers, so the
//! single-register chain [`Lowering::switch`] writes reads one half of it and
//! answers for a value the condition only partly is. A switch over a type
//! identity is the common shape: `core::any::TypeId` is a pair, and a match on
//! one compiles to a switch over it. So each arm is two equalities, one per
//! half, joined by a conjunction, and the branch reads the conjunction. The
//! arms stay a chain for the reason the narrow chain is one: each arm is a
//! place of its own, so an edge into a block with phis carries its moves.

use super::*;

impl<'a, 'ctx> Lowering<'a, 'ctx> {
    /// Selects one switch over a pair as a chain of pair equalities.
    pub(super) fn wide_switch(
        &mut self,
        block: BasicBlock<'ctx>,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<()> {
        let Some(examined) = instruction
            .basic_operand(0)
            .and_then(|operand| operand.value())
        else {
            bail!(Unsupported, "a switch names zero conditions");
        };
        let mut temporary = Vec::new();
        let halves = self.spread_value(examined, &mut temporary)?;
        let &[low, high] = halves.as_slice() else {
            bail!(Unsupported, "a wide switch condition lacks its two halves");
        };
        let owed = self.holding(&[low, high]);
        let Some(default) = instruction
            .basic_operand(1)
            .and_then(|operand| operand.block())
        else {
            bail!(Unsupported, "a switch names zero default blocks");
        };
        let mut arms = Vec::new();
        let mut index = crate::consts::SWITCH_FIRST_ARM;
        while index < instruction.get_num_operands() {
            // SAFETY: `instruction` is a switch of this module, and `index - 1`
            // names one of its arm successors, which every successor past the
            // default is.
            let held = unsafe {
                ::llvm_sys::core::LLVMGetSwitchCaseValue(
                    instruction.as_value_ref(),
                    index - 1,
                )
            };
            if held.is_null() {
                bail!(Unsupported, "a switch arm names zero values");
            }
            // SAFETY: a switch arm value is an integer constant of this
            // module.
            let value = unsafe { BasicValueEnum::new(held) };
            let Some(target) = instruction
                .basic_operand(index)
                .and_then(|operand| operand.block())
            else {
                bail!(Unsupported, "a switch arm names zero blocks");
            };
            let landing = self.arrive(target)?;
            let branch_target = u32::try_from(landing.label).map_err(|_| {
                error!(
                    InvalidData,
                    "a branch target is outside the PolyASM body"
                )
            })?;
            let mut scratch = Vec::new();
            let constant = self.spread_value(value, &mut scratch)?;
            let &[constant_low, constant_high] = constant.as_slice() else {
                bail!(Unsupported, "a wide switch arm lacks its two halves");
            };
            let arm = self.holding(&[constant_low, constant_high]);
            let low_equal = self.take()?;
            self.half_equal(low_equal, low, constant_low)?;
            let high_equal = self.take()?;
            self.half_equal(high_equal, high, constant_high)?;
            Emitter::emit(
                &mut self.body,
                &OpCode::XBand32(operands::XBand32 {
                    into: Banked {
                        register: low_equal,
                        file: IntegerFile,
                    },
                    lhs: Banked {
                        register: low_equal,
                        file: IntegerFile,
                    },
                    rhs: Banked {
                        register: high_equal,
                        file: IntegerFile,
                    },
                }),
            )?;
            Emitter::emit(
                &mut self.body,
                &OpCode::BrIf(operands::BrIf {
                    condition: Banked {
                        register: low_equal,
                        file: IntegerFile,
                    },
                    target: branch_target,
                }),
            )?;
            self.unhold(arm);
            self.registers.release(low_equal);
            self.registers.release(high_equal);
            self.discard(scratch);
            arms.push(Settling {
                crossed: Crossed {
                    from: block,
                    to: target,
                },
                landing,
            });
            index += 1;
        }
        self.unhold(owed);
        self.discard(temporary);
        self.expire(instruction, order);
        self.transfer(Crossed {
            from: block,
            to: default,
        })?;
        for settling in arms {
            self.settle(settling)?;
        }
        Ok(())
    }

    /// Writes into one register whether two sixty-four bit halves are equal.
    fn half_equal(
        &mut self,
        into: Register,
        lhs: Register,
        rhs: Register,
    ) -> Result<()> {
        Emitter::emit(
            &mut self.body,
            &OpCode::Xeq64(operands::Xeq64 {
                into: Banked {
                    register: into,
                    file: IntegerFile,
                },
                lhs: Banked {
                    register: lhs,
                    file: IntegerFile,
                },
                rhs: Banked {
                    register: rhs,
                    file: IntegerFile,
                },
            }),
        )
    }
}
