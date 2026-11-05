//! Select typed scalar FP32 expression dataflow for device execution.

use polyasm_format::{
    executable::{Opcode, ScalarType},
    ir::{Program as _, Site},
    register::Register,
};
use polytime_core::ir::Image;
use polytime_machine_host::file::Region;

use super::{UnaryCallable, find_unary_functions};
use crate::compiler::{
    native_reduce::ReduceArguments,
    native_scalar::{
        ConvertedInteger, ReducedPrologue, ScalarExpression, ScalarInstruction,
        ScalarOperation, ScalarValue,
    },
    native_vector::UnaryOperation,
};

#[derive(Clone, Debug)]
pub(crate) struct ScalarExpressionCallable {
    pub(crate) record: u32,
    pub(crate) expression: ScalarExpression,
}

fn float_offset(slot: usize) -> u32 {
    (Region::Floating.offset()
        + slot * (Region::Floating.bytes() / Register::WIDTH)) as u32
}

fn select(
    image: &Image,
    record: u32,
    unary: &[UnaryCallable],
) -> Option<ScalarExpressionCallable> {
    let program = image.program();
    let function = program.function_by_record(record)?;
    if function.params.is_empty()
        || function.params.len() > Register::WIDTH
        || function
            .params
            .iter()
            .any(|parameter| parameter.ty != ScalarType::F32)
        || function.returns.len() != 1
        || function.returns[0].ty != ScalarType::F32
    {
        return None;
    }
    let mut values = [None; Register::WIDTH];
    for (slot, value) in
        values.iter_mut().enumerate().take(function.params.len())
    {
        *value = Some(ScalarValue::Register(float_offset(slot)));
    }
    let mut instructions = Vec::new();
    let mut result = None;
    for index in 0..function.count {
        if result.is_some() {
            return None;
        }
        let step = program.at(function.first + index)?;
        let registers = step
            .regs
            .iter()
            .flatten()
            .map(|register| usize::from(register.number()))
            .collect::<Vec<_>>();
        match step.opcode {
            Opcode::Fmov => values[registers[0]] = values[registers[1]],
            Opcode::FConst32 => {
                values[registers[0]] = Some(ScalarValue::Constant(step.aux))
            }
            Opcode::Fadd32
            | Opcode::Fsub32
            | Opcode::Fmul32
            | Opcode::Fdiv32 => {
                let operation = match step.opcode {
                    Opcode::Fadd32 => ScalarOperation::Add,
                    Opcode::Fsub32 => ScalarOperation::Sub,
                    Opcode::Fmul32 => ScalarOperation::Mul,
                    _ => ScalarOperation::Div,
                };
                let instruction = ScalarInstruction {
                    operation,
                    lhs: values[registers[1]]?,
                    rhs: Some(values[registers[2]]?),
                };
                values[registers[0]] =
                    Some(ScalarValue::Temporary(instructions.len()));
                instructions.push(instruction);
            }
            Opcode::Fsqrt32 | Opcode::Fexp32 => {
                let operation = if step.opcode == Opcode::Fsqrt32 {
                    ScalarOperation::Sqrt
                } else {
                    ScalarOperation::Exp
                };
                let instruction = ScalarInstruction {
                    operation,
                    lhs: values[registers[1]]?,
                    rhs: None,
                };
                values[registers[0]] =
                    Some(ScalarValue::Temporary(instructions.len()));
                instructions.push(instruction);
            }
            Opcode::Call | Opcode::Call1 => {
                let callee = program.callee(Site { record, index })?;
                let function =
                    unary.iter().find(|function| function.record == callee)?;
                let operation = match function.operation {
                    UnaryOperation::Sqrt => ScalarOperation::Sqrt,
                    UnaryOperation::Exp => ScalarOperation::Exp,
                };
                let instruction = ScalarInstruction {
                    operation,
                    lhs: values[0]?,
                    rhs: None,
                };
                values[0] = Some(ScalarValue::Temporary(instructions.len()));
                instructions.push(instruction);
            }
            Opcode::PushFrame
            | Opcode::PushFrameSave
            | Opcode::PopFrame
            | Opcode::PopFrameRestore => {}
            Opcode::Ret => result = Some(values[0]?),
            _ => return None,
        }
    }
    if instructions.len() < 2 {
        return None;
    }
    Some(ScalarExpressionCallable {
        record,
        expression: ScalarExpression {
            instructions,
            result: result?,
            output_float: float_offset(0),
            prologue: None,
        },
    })
}

/// Collect expressions from floating-point operations and typed unary callees,
/// and expressions over one array reduction, which run the reduction first.
pub(crate) fn find_scalar_expression_functions(
    image: &Image,
) -> Vec<ScalarExpressionCallable> {
    let unary = find_unary_functions(image);
    let mut found = image
        .program()
        .records()
        .filter_map(|record| select(image, record, &unary))
        .collect::<Vec<_>>();
    let plain = found
        .iter()
        .map(|callable| callable.record)
        .collect::<Vec<_>>();
    found.extend(super::kernels(image).into_iter().filter_map(
        |(record, kernel)| match kernel {
            super::Kernel::ReducedExpression {
                operation,
                square_bf16,
                input,
                length,
                converted,
                instructions,
                result,
                floats,
            } => {
                if plain.contains(&record) {
                    return None;
                }
                Some(ScalarExpressionCallable {
                    record,
                    expression: ScalarExpression {
                        instructions,
                        result,
                        output_float: super::float_offset(0),
                        prologue: Some(ReducedPrologue {
                            operation,
                            square_bf16,
                            arguments: ReduceArguments {
                                input: input.into(),
                                length: length.into(),
                                output_float: super::float_offset(0),
                            },
                            moves: (0..floats)
                                .rev()
                                .map(|register| {
                                    (
                                        super::float_offset(register),
                                        super::float_offset(8 + register),
                                    )
                                })
                                .collect(),
                            converted: converted.map(|(slot, signed)| {
                                ConvertedInteger {
                                    slot: slot.into(),
                                    signed,
                                    float: super::float_offset(1),
                                }
                            }),
                        }),
                    },
                })
            }
            _ => None,
        },
    ));
    found
}
