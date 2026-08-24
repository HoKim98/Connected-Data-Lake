use crate::{
    error::{Error, ErrorKind, Result},
    graph::{
        Function, Immediate, Instruction, Operand, integer_division_operators,
        signed_integer_division_operators,
    },
};

pub(crate) fn validate_llvm_eligibility(function: &Function) -> Result<()> {
    for (block_index, block) in function.blocks.iter().enumerate() {
        for (instruction_index, instruction) in
            block.instructions.iter().enumerate()
        {
            let Instruction::Binary {
                operator, ty, rhs, ..
            } = instruction
            else {
                continue;
            };
            if ty.is_float()
                || !matches!(operator, integer_division_operators!())
            {
                continue;
            }
            let valid = match rhs {
                Operand::Immediate(Immediate::I32(value)) => {
                    *value != 0
                        && (!matches!(
                            operator,
                            signed_integer_division_operators!()
                        ) || *value != -1)
                }
                Operand::Immediate(Immediate::I64(value)) => {
                    *value != 0
                        && (!matches!(
                            operator,
                            signed_integer_division_operators!()
                        ) || *value != -1)
                }
                Operand::Immediate(Immediate::U32(value)) => *value != 0,
                Operand::Immediate(Immediate::U64(value)) => *value != 0,
                Operand::Immediate(Immediate::F32(_) | Immediate::F64(_))
                | Operand::Register(_) => false,
            };
            if !valid {
                return Err(Error::new(ErrorKind::InvalidImmediate)
                    .at_block(block_index as u32)
                    .at_instruction(instruction_index as u32));
            }
        }
    }
    Ok(())
}
