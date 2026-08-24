extern crate alloc;

use alloc::{format, vec::Vec};

use polyasm::{
    DebugLocation, DebugScope, Function, Hint, Instruction as PolyInstruction,
    Module, Opcode, Register as PolyRegister, Source, SourceLanguage,
    UNUSED_REGISTER, ValueType, limits,
};
use wasm_direct_core::{error::bail, result::Result};

use crate::{
    ast::{BinaryOperator, ScalarType},
    ir::{Instruction, LoweredFunction, LoweredProgram, Register},
    options::CompileOptions,
};

/// Emits a linked source program as a self-contained PolyASM module.
pub(crate) fn emit(
    program: LoweredProgram,
    source: &str,
    language: SourceLanguage,
    options: CompileOptions,
) -> Result<Module> {
    if source.len() > limits::MAX_SOURCE_BYTES {
        bail!(InvalidInput, "source debug record exceeds encoding limits")
    }
    if program.functions.len() > limits::MAX_FUNCTIONS {
        bail!(InvalidInput, "source contains too many functions")
    }

    let mut module = Module::new(1);
    let source_index = if options.includes_debug_info() {
        let extension = match language {
            SourceLanguage::C => "c",
            SourceLanguage::Cpp => "cpp",
            SourceLanguage::Rust => "rs",
        };
        let path = format!("module.{extension}");
        if path.len() > limits::MAX_PATH_BYTES {
            bail!(InvalidInput, "debug source path exceeds encoding limits")
        }
        Some(module.push_source(Source::new(
            language,
            path,
            source.as_bytes().to_vec(),
        )))
    } else {
        None
    };

    for function in program.functions {
        module.push_function(emit_function(function, source, source_index)?);
    }
    module.set_entry(program.entry);
    polyasm::verify(&module).map_err(|_| {
        wasm_direct_core::error::error!(
            InvalidData,
            "frontend emitted an invalid PolyASM module"
        )
    })?;
    Ok(module)
}

fn emit_function(
    function: LoweredFunction,
    source: &str,
    source_index: Option<u32>,
) -> Result<Function> {
    let LoweredFunction {
        hints,
        instructions,
        name,
        parameters,
        registers,
        result,
    } = function;
    if name.is_empty()
        || name.len() > limits::MAX_NAME_BYTES
        || parameters.len() > limits::MAX_PARAMETERS
        || registers.len() > limits::MAX_REGISTERS
        || instructions.len() > limits::MAX_CODE
        || hints.len() > limits::MAX_HINTS
    {
        bail!(InvalidInput, "function exceeds PolyASM encoding limits")
    }
    let params = parameters
        .iter()
        .map(|parameter| value_type(parameter.ty))
        .collect();
    let register_types = registers.into_iter().map(value_type).collect();
    let code = emit_instructions(&instructions, result)?;
    let mut output = Function::new(
        name,
        params,
        result.map(value_type),
        register_types,
        code,
    );
    for hint in hints {
        output
            .push_hint(Hint::new(hint.kind, hint.start, hint.end, hint.value));
    }

    if let Some(source_index) = source_index {
        output.set_source(Some(source_index));
        output.push_debug_scope(DebugScope::new(None));
        for (pc, instruction) in instructions.iter().enumerate() {
            let pc = u32::try_from(pc).map_err(|_| {
                wasm_direct_core::error::error!(
                    InvalidInput,
                    "too many debug locations"
                )
            })?;
            let (line, column) = source_position(source, instruction.offset());
            output.push_location(DebugLocation::new(
                pc,
                source_index,
                line,
                column,
            ));
        }
    }
    Ok(output)
}

fn emit_instructions(
    instructions: &[Instruction],
    result: Option<ScalarType>,
) -> Result<Vec<PolyInstruction>> {
    let mut code = Vec::new();
    code.try_reserve_exact(instructions.len())
        .map_err(|_| wasm_direct_core::error::error!(OutOfMemory))?;
    for instruction in instructions {
        code.push(match *instruction {
            Instruction::Binary {
                destination,
                lhs,
                operator,
                rhs,
                ty,
                ..
            } => PolyInstruction::binary(
                opcode(operator),
                value_type(ty),
                register(destination)?,
                register(lhs)?,
                register(rhs)?,
            ),
            Instruction::Branch { target, .. } => {
                PolyInstruction::branch(target)
            }
            Instruction::BranchIf {
                condition, target, ..
            } => PolyInstruction::branch_if(register(condition)?, target),
            Instruction::Call {
                argument_count,
                destination,
                first_argument,
                function,
                ty,
                ..
            } => emit_call(
                ty,
                destination,
                first_argument,
                argument_count,
                function,
            )?,
            Instruction::Constant {
                destination,
                ty,
                value,
                ..
            } => PolyInstruction::constant(
                value_type(ty),
                register(destination)?,
                constant_bits(ty, value),
            ),
            Instruction::Move {
                destination,
                source,
                ty,
                ..
            } => PolyInstruction::unary(
                Opcode::Move,
                value_type(ty),
                register(destination)?,
                register(source)?,
            ),
            Instruction::Negate {
                destination,
                source,
                ty,
                ..
            } => PolyInstruction::unary(
                Opcode::Neg,
                value_type(ty),
                register(destination)?,
                register(source)?,
            ),
            Instruction::Not {
                destination,
                source,
                ty,
                ..
            } => PolyInstruction::unary(
                Opcode::Not,
                value_type(ty),
                register(destination)?,
                register(source)?,
            ),
            Instruction::Return { source, .. } => match (result, source) {
                (Some(result), Some(source)) => PolyInstruction::return_(
                    value_type(result),
                    register(source)?,
                ),
                (None, None) => PolyInstruction::return_void(),
                _ => bail!(InvalidInput, "return instruction has invalid ABI"),
            },
            Instruction::Select {
                condition,
                destination,
                ty,
                when_false,
                when_true,
                ..
            } => PolyInstruction::new(
                Opcode::Select,
                value_type(ty),
                register(destination)?,
                register(condition)?,
                register(when_true)?,
                i64::from(register(when_false)?),
            ),
        });
    }
    Ok(code)
}

fn emit_call(
    ty: Option<ScalarType>,
    destination: Option<Register>,
    first_argument: Register,
    argument_count: u16,
    function: u32,
) -> Result<PolyInstruction> {
    let first_argument = if argument_count == 0 {
        UNUSED_REGISTER
    } else {
        register(first_argument)?
    };
    Ok(match (ty, destination) {
        (Some(ty), Some(destination)) => PolyInstruction::call(
            value_type(ty),
            register(destination)?,
            first_argument,
            argument_count,
            function,
        ),
        (None, None) => PolyInstruction::call(
            ValueType::I32,
            UNUSED_REGISTER,
            first_argument,
            argument_count,
            function,
        ),
        _ => bail!(InvalidInput, "call instruction has invalid ABI"),
    })
}

fn source_position(source: &str, offset: usize) -> (u32, u32) {
    let mut column = 1_u32;
    let mut line = 1_u32;
    for &byte in &source.as_bytes()[..offset.min(source.len())] {
        if byte == b'\n' {
            column = 1;
            line = line.saturating_add(1);
        } else {
            column = column.saturating_add(1);
        }
    }
    (line, column)
}

#[inline]
const fn constant_bits(ty: ScalarType, value: u64) -> i64 {
    match ty {
        ScalarType::F32 => value as u32 as i64,
        ScalarType::F64 => value as i64,
        ScalarType::I32 => value as u32 as i32 as i64,
        ScalarType::I64 | ScalarType::U64 => value as i64,
        ScalarType::U32 => value as u32 as i64,
    }
}

#[inline]
const fn opcode(operator: BinaryOperator) -> Opcode {
    match operator {
        BinaryOperator::Add => Opcode::Add,
        BinaryOperator::BitAnd => Opcode::And,
        BinaryOperator::BitOr => Opcode::Or,
        BinaryOperator::BitXor => Opcode::Xor,
        BinaryOperator::Divide => Opcode::Div,
        BinaryOperator::Equal => Opcode::CompareEq,
        BinaryOperator::Greater => Opcode::CompareGt,
        BinaryOperator::GreaterEqual => Opcode::CompareGe,
        BinaryOperator::Less => Opcode::CompareLt,
        BinaryOperator::LessEqual => Opcode::CompareLe,
        BinaryOperator::Multiply => Opcode::Mul,
        BinaryOperator::NotEqual => Opcode::CompareNe,
        BinaryOperator::Remainder => Opcode::Rem,
        BinaryOperator::ShiftLeft => Opcode::ShiftLeft,
        BinaryOperator::ShiftRight => Opcode::ShiftRight,
        BinaryOperator::Subtract => Opcode::Sub,
    }
}

fn register(register: Register) -> Result<PolyRegister> {
    PolyRegister::try_from(register.0).map_err(|_| {
        wasm_direct_core::error::error!(
            InvalidInput,
            "function requires too many registers"
        )
    })
}

#[inline]
const fn value_type(ty: ScalarType) -> ValueType {
    macro_rules! map_scalar_type {
        ($($variant:ident: $signed:literal, $float:literal,
            $maximum:expr, $rust:literal, $c:literal;)+) => {
            match ty {
                $(ScalarType::$variant => ValueType::$variant),+
            }
        };
    }
    scalar_types!(map_scalar_type)
}

#[cfg(test)]
mod tests {
    use polyasm::{HintKind, Opcode, SourceLanguage};

    use crate::{lowering::lower, options::CompileOptions, parser::parse};

    use super::emit;

    #[test]
    fn linked_functions_debug_locations_and_hints_are_emitted() {
        let source = "#include <stdint.h>\n\
            int run(void) { int x = 0; while (x < 2) { x = x + 1; }\
            return twice(x); } int twice(int x) { return x * 2; }";
        let program =
            lower(parse(source, SourceLanguage::C).unwrap(), SourceLanguage::C)
                .unwrap();
        let module =
            emit(program, source, SourceLanguage::C, CompileOptions::debug())
                .unwrap();
        assert_eq!(module.functions().len(), 2);
        assert_eq!(module.sources()[0].contents(), source.as_bytes());
        assert!(
            module.functions()[0]
                .code()
                .iter()
                .any(|instruction| instruction.opcode == Opcode::Call)
        );
        assert_eq!(module.functions()[0].hints()[0].kind, HintKind::Machine);
        for function in module.functions() {
            assert_eq!(function.locations().len(), function.code().len());
        }
    }

    #[test]
    fn release_removes_all_source_and_location_records() {
        let source = "fn first(x: i32) -> i32 { second(x) }\n\
                      fn second(x: i32) -> i32 { x }";
        let program = lower(
            parse(source, SourceLanguage::Rust).unwrap(),
            SourceLanguage::Rust,
        )
        .unwrap();
        let module = emit(
            program,
            source,
            SourceLanguage::Rust,
            CompileOptions::release(),
        )
        .unwrap();
        assert!(module.sources().is_empty());
        assert!(
            module
                .functions()
                .iter()
                .all(|function| function.source().is_none()
                    && function.locations().is_empty())
        );
    }
}
