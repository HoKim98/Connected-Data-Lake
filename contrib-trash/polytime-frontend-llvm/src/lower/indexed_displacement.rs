//! Disjoint constant OR indices share their unshifted input.

use super::*;

/// The caller has proved an inbounds, NUW GEP with a full pointer-width
/// index and a stride of two, four or eight. A disjoint OR is addition
/// with zero carries. Removing a nonnegative constant therefore decreases both
/// the unsigned index and its scaled offset, so the indexed instruction's
/// intermediate sums stay unwrapped up to the same final address.
pub(super) fn disjoint(
    index: BasicValueEnum<'_>,
    stride: i64,
) -> Option<(BasicValueEnum<'_>, i32)> {
    use ::inkwell::values::BasicValue as _;

    let instruction = index.as_instruction_value()?;
    if instruction.get_opcode() != InstructionOpcode::Or
        // SAFETY: the accessor is valid for an OR, the one opcode that
        // carries the disjoint flag.
        || unsafe {
            ::llvm_sys::core::LLVMGetIsDisjoint(instruction.as_value_ref())
        } == 0
    {
        return None;
    }
    for (constant, common) in [(0, 1), (1, 0)] {
        let BasicValueEnum::IntValue(integer) =
            instruction.basic_operand(constant)?.value()?
        else {
            continue;
        };
        if !integer.is_const() || integer.is_undef() || integer.is_poison() {
            continue;
        }
        let Some(value) = integer.get_sign_extended_constant() else {
            continue;
        };
        if value < 0 {
            continue;
        }
        let displacement = i32::try_from(value.checked_mul(stride)?).ok()?;
        return Some((
            instruction.basic_operand(common)?.value()?,
            displacement,
        ));
    }
    None
}

/// Other consumers must retain the OR's original value. Covered GEPs alone
/// are aliases for their base, and their loads carry the removed constant.
pub(super) fn covered_readers(
    index: BasicValueEnum<'_>,
    covered: &HashSet<usize>,
) -> bool {
    use ::inkwell::values::BasicValue as _;

    let mut reading = index.get_first_use();
    while let Some(read) = reading {
        let user = match read.get_user() {
            ::inkwell::values::AnyValueEnum::InstructionValue(user) => user,
            value => {
                let Some(user) = BasicValueEnum::try_from(value)
                    .ok()
                    .and_then(|value| value.as_instruction_value())
                else {
                    return false;
                };
                user
            }
        };
        if !covered.contains(&key_value(user))
            && !(user.get_opcode() == InstructionOpcode::Call
                && transparent(user))
        {
            return false;
        }
        reading = read.get_next_use();
    }
    true
}
