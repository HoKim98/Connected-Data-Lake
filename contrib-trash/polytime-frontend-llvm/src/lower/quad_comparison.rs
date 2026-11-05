//! The two quadruple comparisons that hold for two arrangements at once.
//!
//! An ordered inequality holds where one quadruple stands below the other
//! and where it stands above, and an unordered equality holds where the two
//! are equal and where either is a NaN. Every record of the soft-float
//! convention answers one arrangement, so each of these two predicates is
//! rewritten here into the two comparisons it joins and the `or` of their
//! answers, and [`quad_ordering`] then answers each half with its record.
//! `f128::is_finite` is the shape that reaches this: `fcmp one` of the
//! magnitude against infinity.

use ::inkwell::{FloatPredicate, module::Module, values::FloatValue};

use super::*;

/// Rewrites every ordered inequality and every unordered equality of two
/// quadruples into the two comparisons it joins.
pub(crate) fn split_quad_comparisons(module: &Module<'_>) -> Result<()> {
    let mut found = Vec::new();
    for function in module.get_functions() {
        for block in function.get_basic_blocks() {
            for instruction in block.get_instructions() {
                if instruction.get_opcode() != InstructionOpcode::FCmp {
                    continue;
                }
                let halves = match instruction.get_fcmp_predicate() {
                    Some(FloatPredicate::ONE) => {
                        (FloatPredicate::OLT, FloatPredicate::OGT)
                    }
                    Some(FloatPredicate::UEQ) => {
                        (FloatPredicate::OEQ, FloatPredicate::UNO)
                    }
                    _ => continue,
                };
                let (
                    Some(BasicValueEnum::FloatValue(left)),
                    Some(BasicValueEnum::FloatValue(right)),
                ) = (
                    instruction.basic_operand(0).and_then(|held| held.value()),
                    instruction.basic_operand(1).and_then(|held| held.value()),
                )
                else {
                    continue;
                };
                if crate::is_wide_float(&left.get_type()) {
                    found.push((instruction, halves, left, right));
                }
            }
        }
    }
    let builder = module.get_context().create_builder();
    for (instruction, (first, second), left, right) in found {
        builder.position_before(&instruction);
        let joined = joined(&builder, (first, second), left, right)?;
        // SAFETY: both values belong to this live module, and the joined
        // answer has the comparison's own type.
        unsafe {
            ::llvm_sys::core::LLVMReplaceAllUsesWith(
                instruction.as_value_ref(),
                joined.as_value_ref(),
            );
        }
        instruction.erase_from_basic_block();
    }
    Ok(())
}

/// Builds the two comparisons and the `or` that joins their answers.
fn joined<'ctx>(
    builder: &::inkwell::builder::Builder<'ctx>,
    (first, second): (FloatPredicate, FloatPredicate),
    left: FloatValue<'ctx>,
    right: FloatValue<'ctx>,
) -> Result<::inkwell::values::IntValue<'ctx>> {
    let built = builder
        .build_float_compare(first, left, right, "quad_first")
        .and_then(|one| {
            builder
                .build_float_compare(second, left, right, "quad_second")
                .and_then(|other| builder.build_or(one, other, "quad_joined"))
        });
    match built {
        Ok(joined) => Ok(joined),
        Err(error) => bail!(
            InvalidData,
            "the joined quadruple comparison builds with {error}"
        ),
    }
}
