extern crate alloc;

use alloc::vec::Vec;

use polyasm::{
    AlwaysScopeKind, ByteOrder, DebugLocation, DebugScope, Function, Hint,
    Instruction as PolyInstruction, Module, Opcode, Register as PolyRegister,
    Source, SourceLanguage, UNUSED_REGISTER, ValueType, limits,
};
use wasm_direct_core::{error::bail, result::Result};

use crate::{
    ast::{BinaryOperator, ScalarType},
    ir::{Instruction, LoweredFunction, LoweredProgram, Register},
    options::CompileOptions,
    preprocess::Preprocessed,
};

/// Emits a linked source program as a self-contained PolyASM module.
///
/// Every unit the preprocessor opened is retained under a debug profile, so a
/// `#include` line and the unit it named are both recoverable, and each
/// instruction's location names the unit that actually produced it.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "emit_module",
    level = tracing::Level::INFO,
    skip(program, unit, options),
    err(Display),
))]
pub(crate) fn emit(
    program: LoweredProgram,
    unit: &Preprocessed,
    language: SourceLanguage,
    options: CompileOptions,
) -> Result<Module> {
    if program.functions.len() > limits::MAX_FUNCTIONS {
        bail!(InvalidInput, "source contains too many functions")
    }

    let mut module = Module::new(1);
    let mut sources = Vec::new();
    if options.includes_debug_info() {
        sources
            .try_reserve_exact(unit.units().len())
            .map_err(|_| ::wasm_direct_core::error::error!(OutOfMemory))?;
        for retained in unit.units() {
            if retained.contents.len() > limits::MAX_SOURCE_BYTES {
                bail!(
                    InvalidInput,
                    "source debug record exceeds encoding limits"
                )
            }
            if retained.path.len() > limits::MAX_PATH_BYTES {
                bail!(InvalidInput, "debug source path exceeds encoding limits")
            }
            sources.push(module.push_source(Source::new(
                language,
                retained.path.clone(),
                retained.contents.as_bytes().to_vec(),
            )));
        }
    }

    for function in program.functions {
        module.push_function(emit_function(function, unit, &sources)?);
    }
    module.set_entry(program.entry);
    ::polyasm::verify(&module).map_err(|_| {
        ::wasm_direct_core::error::error!(
            InvalidData,
            "frontend emitted an invalid PolyASM module"
        )
    })?;
    Ok(module)
}

#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "emit_function",
    level = tracing::Level::INFO,
    skip(function, unit, sources),
    err(Display),
))]
fn emit_function(
    function: LoweredFunction,
    unit: &Preprocessed,
    sources: &[u32],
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

    // A source `fn` is one callable scope holding one statement scope per
    // retained instruction. The frontend decides no target, so it reports the
    // whole partition and excludes no capability; the analyzer downstream
    // reproves every bit from the decoded graph.
    let Some(scopes) = ::polyasm::always_scopes(
        &output,
        AlwaysScopeKind::Function,
        ::polyasm::ALWAYS_CAPABILITY_MASK,
    ) else {
        bail!(
            InvalidInput,
            "function has no representable Always scope partition"
        )
    };
    for scope in scopes {
        output.push_always_scope(scope);
    }

    for hint in hints {
        output
            .push_hint(Hint::new(hint.kind, hint.start, hint.end, hint.value));
    }

    if let Some(&primary) = sources.first() {
        output.set_source(Some(primary));
        output.push_debug_scope(DebugScope::new(None));
        for (pc, instruction) in instructions.iter().enumerate() {
            let pc = u32::try_from(pc).map_err(|_| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "too many debug locations"
                )
            })?;
            let (retained, line, column) = unit.position(instruction.offset());
            let Some(&source) = sources.get(retained as usize) else {
                bail!(InvalidData, "debug location names no retained unit")
            };
            output.push_location(DebugLocation::new(pc, source, line, column));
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
        .map_err(|_| ::wasm_direct_core::error::error!(OutOfMemory))?;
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
            // Rule 27 leaves `polyasm-unknown-unknown` without a native byte
            // order, so a whole-scalar slot access names the container's own
            // little order; no byte view is reinterpreted here.
            Instruction::Load {
                address,
                destination,
                ty,
                ..
            } => PolyInstruction::load(
                ByteOrder::Little,
                value_type(ty),
                register(destination)?,
                register(address)?,
                0,
            ),
            Instruction::Store {
                address,
                source,
                ty,
                ..
            } => PolyInstruction::store(
                ByteOrder::Little,
                value_type(ty),
                register(address)?,
                register(source)?,
                0,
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
        ::wasm_direct_core::error::error!(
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
    use polyasm::{AlwaysScopeKind, HintKind, Opcode, SourceLanguage};

    use crate::{lowering::lower, options::CompileOptions, parser::parse};

    use crate::emitter::emit;

    #[test]
    fn linked_functions_debug_locations_and_hints_are_emitted() {
        let source = "#include <stdint.h>\n\
            int run(void) { int x = 0; while (x < 2) { x = x + 1; }\
            return twice(x); } int twice(int x) { return x * 2; }";
        let unit = crate::preprocess::run(
            source,
            "module.c",
            &crate::preprocess::NoIncludes,
        )
        .unwrap();
        let program = lower(
            parse(unit.text(), SourceLanguage::C).unwrap(),
            SourceLanguage::C,
        )
        .unwrap();
        let module =
            emit(program, &unit, SourceLanguage::C, CompileOptions::debug())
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

            // Every emitted `fn` is one automatic callable scope over one
            // automatic scope per statement the partition retains, which is
            // every instruction that does not terminate its own block.
            let scopes = function.always_scopes();
            let statements = function
                .code()
                .iter()
                .filter(|instruction| {
                    !matches!(
                        instruction.opcode,
                        Opcode::Branch
                            | Opcode::BranchIf
                            | Opcode::PortableFallback
                            | Opcode::Return
                            | Opcode::Trap
                    )
                })
                .count();
            assert_eq!(scopes.len(), statements + 1);
            assert_eq!(scopes[0].kind(), AlwaysScopeKind::Function);
            assert_eq!(scopes[0].block(), u32::MAX);
            assert_eq!(scopes[0].instruction(), u32::MAX);
            assert!(
                scopes[1..]
                    .iter()
                    .all(|scope| scope.kind() == AlwaysScopeKind::Statement)
            );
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
            &crate::preprocess::Preprocessed::verbatim(source, "module.rs"),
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
