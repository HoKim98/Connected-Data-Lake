extern crate alloc;

use alloc::{format, string::String, vec, vec::Vec};
use core::fmt::Write;

use crate::{
    capability::{AnalysisHints, Capability, FunctionAnalyzer},
    error::{Error, ErrorKind, Result},
    graph::{
        BinaryOperator, CompareOperator, Function, Immediate, Instruction,
        Operand, Terminator, UnaryOperator, ValueType,
    },
    target::Target,
};

/// Emits CUDA-compatible NVVM LLVM text through verified Cranelift IR.
#[derive(Copy, Clone, Debug, Default)]
pub struct CudaEmitter;

/// Emits a deterministic DPA C kernel with a portable SDK boundary.
#[derive(Copy, Clone, Debug, Default)]
pub struct DpaEmitter;

impl CudaEmitter {
    /// Emits an NVVM kernel without loading or executing LLVM.
    pub fn emit(&self, function: &Function) -> Result<String> {
        validate_pure(function, Backend::Cuda)?;
        super::llvm::LlvmBridgeEmitter.emit_cuda(function, 1)
    }
}

impl DpaEmitter {
    /// Emits a pure straight-line DPA kernel.
    pub fn emit(&self, function: &Function) -> Result<String> {
        let canonical = super::canonicalize_aot(function, 1)?;
        emit_c(canonical.function())
    }
}

/// Emits a deterministic PTX function.
#[derive(Copy, Clone, Debug, Default)]
pub struct PtxEmitter;

/// Emits a deterministic P4_16 compute control.
#[derive(Copy, Clone, Debug, Default)]
pub struct P4Emitter;

impl PtxEmitter {
    /// Emits PTX without invoking CUDA, LLVM, or a driver.
    pub fn emit(&self, function: &Function) -> Result<String> {
        let canonical = super::canonicalize_aot(function, 1)?;
        let function = canonical.function();
        validate_pure(function, Backend::Ptx)?;
        if function.registers.iter().any(|ty| ty.is_float()) {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
        let block = &function.blocks[function.entry as usize];
        let returns = returns(block)?;
        let mut output =
            String::from(".version 8.0\n.target sm_70\n.address_size 64\n\n");
        output.push_str(".visible .func ");
        if !returns.is_empty() {
            output.push('(');
            for (index, &register) in returns.iter().enumerate() {
                if index != 0 {
                    output.push_str(", ");
                }
                write!(
                    &mut output,
                    ".param .{} result_{index}",
                    ptx_bits(function.registers[register as usize])?
                )
                .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
            }
            output.push_str(") ");
        }
        output.push_str("polyasm_function(");
        for (index, &ty) in function.signature.params.iter().enumerate() {
            if index != 0 {
                output.push_str(", ");
            }
            write!(&mut output, ".param .{} arg_{index}", ptx_bits(ty)?)
                .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        output.push_str(")\n{\n");
        for (register, &ty) in function.registers.iter().enumerate() {
            writeln!(&mut output, "    .reg .{} %r{register};", ptx_bits(ty)?)
                .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        for instruction in &block.instructions {
            match instruction {
                Instruction::Compare { dst, .. }
                | Instruction::Select { dst, .. } => {
                    writeln!(&mut output, "    .reg .pred %p{dst};").map_err(
                        |_| Error::new(ErrorKind::ArithmeticOverflow),
                    )?;
                }
                Instruction::Binary {
                    operator:
                        BinaryOperator::ShiftLeft
                        | BinaryOperator::ShiftRightSigned
                        | BinaryOperator::ShiftRightUnsigned,
                    dst,
                    ..
                } => {
                    writeln!(&mut output, "    .reg .u32 %shift{dst};")
                        .map_err(|_| {
                            Error::new(ErrorKind::ArithmeticOverflow)
                        })?;
                }
                _ => {}
            }
        }
        for (index, &ty) in function.signature.params.iter().enumerate() {
            writeln!(
                &mut output,
                "    ld.param.{} %r{index}, [arg_{index}];",
                ptx_bits(ty)?
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        for (instruction_index, instruction) in
            block.instructions.iter().enumerate()
        {
            emit_ptx_instruction(function, instruction, &mut output).map_err(
                |error| error.at_instruction(instruction_index as u32),
            )?;
        }
        for (index, &register) in returns.iter().enumerate() {
            writeln!(
                &mut output,
                "    st.param.{} [result_{index}], %r{register};",
                ptx_bits(function.registers[register as usize])?
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        output.push_str("    ret;\n}\n");
        Ok(output)
    }
}

impl P4Emitter {
    /// Emits a P4_16 control for the integer pure subset.
    pub fn emit(&self, function: &Function) -> Result<String> {
        let canonical = super::canonicalize_aot(function, 1)?;
        let function = canonical.function();
        validate_pure(function, Backend::P4)?;
        if function.registers.iter().any(|ty| ty.is_float()) {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
        let block = &function.blocks[function.entry as usize];
        let _ = returns(block)?;
        let mut output = String::from("#include <core.p4>\n\n");
        output.push_str("struct polyasm_metadata_t {\n");
        for (register, &ty) in function.registers.iter().enumerate() {
            writeln!(
                &mut output,
                "    {}<{}> r{register};",
                if ty.is_signed() { "int" } else { "bit" },
                ty.width()
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        output.push_str("}\n\ncontrol PolyasmCompute(inout polyasm_metadata_t meta) {\n    action execute() {\n");
        for (instruction_index, instruction) in
            block.instructions.iter().enumerate()
        {
            if matches!(instruction, Instruction::Nop) {
                continue;
            }
            let (dst, expression) =
                pure_expression(function, instruction, Flavor::P4).map_err(
                    |error| error.at_instruction(instruction_index as u32),
                )?;
            writeln!(&mut output, "        meta.r{dst} = {expression};")
                .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        output.push_str("    }\n    apply {\n        execute();\n    }\n}\n");
        Ok(output)
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Backend {
    Cuda,
    Dpa,
    P4,
    Ptx,
}

fn emit_c(function: &Function) -> Result<String> {
    validate_pure(function, Backend::Dpa)?;
    let block = &function.blocks[function.entry as usize];
    let returns = returns(block)?;
    let mut output = String::from("#include <stdint.h>\n");
    emit_c_helpers(&mut output)?;
    output.push_str(
        "\n#ifndef POLYASM_DPA_GLOBAL\n#error \"define POLYASM_DPA_GLOBAL for the selected DPA SDK\"\n#endif\n\nPOLYASM_DPA_GLOBAL\n",
    );
    output.push_str("void polyasm_function(");
    let mut parameters = Vec::new();
    for (index, &ty) in function.signature.params.iter().enumerate() {
        parameters.push(format!("{} in_{index}", c_type(ty)));
    }
    for (index, &register) in returns.iter().enumerate() {
        parameters.push(format!(
            "{} *out_{index}",
            c_type(function.registers[register as usize])
        ));
    }
    output.push_str(&parameters.join(", "));
    output.push_str(")\n{\n");
    for (register, &ty) in function.registers.iter().enumerate() {
        if register < function.signature.params.len() {
            writeln!(
                &mut output,
                "    {} r{register} = in_{register};",
                c_type(ty)
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        } else {
            writeln!(&mut output, "    {} r{register} = 0;", c_type(ty))
                .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
    }
    for (instruction_index, instruction) in
        block.instructions.iter().enumerate()
    {
        if matches!(instruction, Instruction::Nop) {
            continue;
        }
        let (dst, expression) =
            pure_expression(function, instruction, Flavor::C).map_err(
                |error| error.at_instruction(instruction_index as u32),
            )?;
        writeln!(&mut output, "    r{dst} = {expression};")
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    }
    for (index, register) in returns.iter().enumerate() {
        writeln!(&mut output, "    *out_{index} = r{register};")
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    }
    output.push_str("}\n");
    Ok(output)
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Flavor {
    C,
    P4,
}

fn pure_expression(
    function: &Function,
    instruction: &Instruction,
    flavor: Flavor,
) -> Result<(u16, String)> {
    match instruction {
        Instruction::Nop => Err(Error::new(ErrorKind::UnsupportedOpcode)),
        Instruction::Const { dst, value } => {
            Ok((*dst, accelerator_immediate(*value, flavor)?))
        }
        Instruction::Move { dst, src } => Ok((*dst, variable(*src, flavor))),
        Instruction::Unary {
            operator,
            ty,
            dst,
            src,
        } => {
            let src = variable(*src, flavor);
            let expression = match (operator, ty.is_float(), flavor) {
                (UnaryOperator::Not, false, _) => format!("(~{src})"),
                (UnaryOperator::Neg, true, Flavor::C) => format!("(-{src})"),
                (UnaryOperator::Neg, false, Flavor::C) => {
                    format!("(({})0 - {src})", c_type(*ty))
                }
                (UnaryOperator::Neg, false, Flavor::P4) => {
                    let width = ty.width();
                    let one = if ty.is_signed() {
                        format!("int<{width}>({width}w1)")
                    } else {
                        format!("{width}w1")
                    };
                    format!("(~{src} + {one})")
                }
                _ => return Err(Error::new(ErrorKind::UnsupportedOpcode)),
            };
            Ok((*dst, expression))
        }
        Instruction::Binary {
            operator,
            ty,
            dst,
            lhs,
            rhs,
        } => {
            if ty.is_float()
                && !matches!(
                    operator,
                    BinaryOperator::Add
                        | BinaryOperator::Sub
                        | BinaryOperator::Mul
                        | BinaryOperator::DivSigned
                )
            {
                return Err(Error::new(ErrorKind::UnsupportedOpcode));
            }
            let lhs = accelerator_operand(*lhs, flavor)?;
            let rhs = accelerator_operand(*rhs, flavor)?;
            let width = ty.width();
            let shift = match flavor {
                Flavor::C => format!(
                    "({rhs} & {})",
                    if width == 32 { "31U" } else { "63ULL" }
                ),
                Flavor::P4 => {
                    format!("(bit<{width}>({rhs}) & {width}w{})", width - 1)
                }
            };
            let expression = match operator {
                BinaryOperator::Add => format!("({lhs} + {rhs})"),
                BinaryOperator::Sub => format!("({lhs} - {rhs})"),
                BinaryOperator::Mul => format!("({lhs} * {rhs})"),
                BinaryOperator::DivSigned => match flavor {
                    Flavor::C => {
                        format!("polyasm_sdiv{width}({lhs}, {rhs})")
                    }
                    Flavor::P4 => {
                        return Err(Error::new(ErrorKind::UnsupportedOpcode));
                    }
                },
                BinaryOperator::DivUnsigned => format!("({lhs} / {rhs})"),
                BinaryOperator::RemSigned => match flavor {
                    Flavor::C => {
                        format!("polyasm_srem{width}({lhs}, {rhs})")
                    }
                    Flavor::P4 => {
                        return Err(Error::new(ErrorKind::UnsupportedOpcode));
                    }
                },
                BinaryOperator::RemUnsigned => format!("({lhs} % {rhs})"),
                BinaryOperator::And => format!("({lhs} & {rhs})"),
                BinaryOperator::Or => format!("({lhs} | {rhs})"),
                BinaryOperator::Xor => format!("({lhs} ^ {rhs})"),
                BinaryOperator::ShiftLeft => format!("({lhs} << {shift})"),
                BinaryOperator::ShiftRightSigned => match flavor {
                    Flavor::C => {
                        format!("polyasm_ashr{width}({lhs}, {shift})")
                    }
                    Flavor::P4 => {
                        format!("int<{width}>({lhs}) >> bit<{width}>({shift})")
                    }
                },
                BinaryOperator::ShiftRightUnsigned => match flavor {
                    Flavor::C => format!("({lhs} >> {shift})"),
                    Flavor::P4 => {
                        format!("(bit<{width}>({lhs}) >> {shift})")
                    }
                },
            };
            Ok((*dst, expression))
        }
        Instruction::Compare {
            operator,
            ty,
            dst,
            lhs,
            rhs,
        } => {
            let lhs = accelerator_operand(*lhs, flavor)?;
            let rhs = accelerator_operand(*rhs, flavor)?;
            let symbol = match operator {
                CompareOperator::Equal => "==",
                CompareOperator::NotEqual => "!=",
                CompareOperator::LessSigned | CompareOperator::LessUnsigned => {
                    "<"
                }
                CompareOperator::LessOrEqualSigned
                | CompareOperator::LessOrEqualUnsigned => "<=",
                CompareOperator::GreaterSigned
                | CompareOperator::GreaterUnsigned => ">",
                CompareOperator::GreaterOrEqualSigned
                | CompareOperator::GreaterOrEqualUnsigned => ">=",
            };
            let signed = matches!(
                operator,
                CompareOperator::LessSigned
                    | CompareOperator::LessOrEqualSigned
                    | CompareOperator::GreaterSigned
                    | CompareOperator::GreaterOrEqualSigned
            );
            let comparison = if signed && !ty.is_float() && flavor == Flavor::C
            {
                let sign = if ty.width() == 32 {
                    "0x80000000U"
                } else {
                    "0x8000000000000000ULL"
                };
                format!("(({lhs} ^ {sign}) {symbol} ({rhs} ^ {sign}))")
            } else if signed {
                format!(
                    "(int<{}>({lhs}) {symbol} int<{}>({rhs}))",
                    ty.width(),
                    ty.width()
                )
            } else if flavor == Flavor::P4
                && !matches!(
                    operator,
                    CompareOperator::Equal | CompareOperator::NotEqual
                )
            {
                format!(
                    "(bit<{}>({lhs}) {symbol} bit<{}>({rhs}))",
                    ty.width(),
                    ty.width()
                )
            } else {
                format!("({lhs} {symbol} {rhs})")
            };
            let expression = if flavor == Flavor::P4 {
                let result = function.registers[*dst as usize];
                let width = result.width();
                format!(
                    "{}<{width}>({comparison} ? {width}w1 : {width}w0)",
                    if result.is_signed() { "int" } else { "bit" }
                )
            } else {
                comparison
            };
            Ok((*dst, expression))
        }
        Instruction::Select {
            dst,
            condition,
            when_true,
            when_false,
            ..
        } => {
            let condition = variable(*condition, flavor);
            Ok((
                *dst,
                format!(
                    "(({condition} != 0) ? {} : {})",
                    variable(*when_true, flavor),
                    variable(*when_false, flavor)
                ),
            ))
        }
        Instruction::Load { .. }
        | Instruction::Store { .. }
        | Instruction::Atomic { .. }
        | Instruction::Call { .. }
        | Instruction::Syscall { .. }
        | Instruction::MemoryGrow { .. }
        | Instruction::MemorySize { .. }
        | Instruction::HeapAlloc { .. } => {
            Err(Error::new(ErrorKind::UnsupportedOpcode))
        }
    }
}

fn emit_ptx_instruction(
    function: &Function,
    instruction: &Instruction,
    output: &mut String,
) -> Result<()> {
    match instruction {
        Instruction::Nop => output.push_str("    // nop\n"),
        Instruction::Const { dst, value } => {
            writeln!(
                output,
                "    mov.b{} %r{dst}, {};",
                value.value_type().width(),
                ptx_immediate(*value)?
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        Instruction::Move { dst, src } => {
            writeln!(
                output,
                "    mov.b{} %r{dst}, %r{src};",
                function.registers[*dst as usize].width()
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        Instruction::Unary {
            operator,
            ty,
            dst,
            src,
        } => {
            let operation = match operator {
                UnaryOperator::Not => "not.b",
                UnaryOperator::Neg => "neg.s",
            };
            writeln!(output, "    {operation}{} %r{dst}, %r{src};", ty.width())
                .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        Instruction::Binary {
            operator,
            ty,
            dst,
            lhs,
            rhs,
        } => {
            if matches!(
                operator,
                BinaryOperator::ShiftLeft
                    | BinaryOperator::ShiftRightSigned
                    | BinaryOperator::ShiftRightUnsigned
            ) {
                emit_ptx_shift(*operator, *ty, *dst, *lhs, *rhs, output)?;
                return Ok(());
            }
            let operation = ptx_binary(*operator, *ty)?;
            writeln!(
                output,
                "    {operation} %r{dst}, {}, {};",
                ptx_operand(*lhs)?,
                ptx_operand(*rhs)?
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        Instruction::Compare {
            operator,
            ty,
            dst,
            lhs,
            rhs,
        } => {
            let predicate = format!("%p{dst}");
            let (comparison, signed) = match operator {
                CompareOperator::Equal => ("eq", "u"),
                CompareOperator::NotEqual => ("ne", "u"),
                CompareOperator::LessSigned => ("lt", "s"),
                CompareOperator::LessUnsigned => ("lt", "u"),
                CompareOperator::LessOrEqualSigned => ("le", "s"),
                CompareOperator::LessOrEqualUnsigned => ("le", "u"),
                CompareOperator::GreaterSigned => ("gt", "s"),
                CompareOperator::GreaterUnsigned => ("gt", "u"),
                CompareOperator::GreaterOrEqualSigned => ("ge", "s"),
                CompareOperator::GreaterOrEqualUnsigned => ("ge", "u"),
            };
            writeln!(
                output,
                "    setp.{comparison}.{signed}{} {predicate}, {}, {};",
                ty.width(),
                ptx_operand(*lhs)?,
                ptx_operand(*rhs)?
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
            writeln!(
                output,
                "    selp.{} %r{dst}, 1, 0, {predicate};",
                ptx_bits(function.registers[*dst as usize])?
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        Instruction::Select {
            ty,
            dst,
            condition,
            when_true,
            when_false,
        } => {
            writeln!(
                output,
                "    setp.ne.u{} %p{dst}, %r{condition}, 0;",
                function.registers[*condition as usize].width()
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
            writeln!(
                output,
                "    selp.b{} %r{dst}, %r{when_true}, %r{when_false}, %p{dst};",
                ty.width()
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        Instruction::Load { .. }
        | Instruction::Store { .. }
        | Instruction::Atomic { .. }
        | Instruction::Call { .. }
        | Instruction::Syscall { .. }
        | Instruction::MemoryGrow { .. }
        | Instruction::MemorySize { .. }
        | Instruction::HeapAlloc { .. } => {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
    }
    Ok(())
}

fn ptx_binary(operator: BinaryOperator, ty: ValueType) -> Result<String> {
    let width = ty.width();
    let operation = match operator {
        BinaryOperator::Add => format!("add.u{width}"),
        BinaryOperator::Sub => format!("sub.u{width}"),
        BinaryOperator::Mul => format!("mul.lo.u{width}"),
        BinaryOperator::DivSigned => format!("div.s{width}"),
        BinaryOperator::DivUnsigned => format!("div.u{width}"),
        BinaryOperator::RemSigned => format!("rem.s{width}"),
        BinaryOperator::RemUnsigned => format!("rem.u{width}"),
        BinaryOperator::And => format!("and.b{width}"),
        BinaryOperator::Or => format!("or.b{width}"),
        BinaryOperator::Xor => format!("xor.b{width}"),
        BinaryOperator::ShiftLeft
        | BinaryOperator::ShiftRightSigned
        | BinaryOperator::ShiftRightUnsigned => {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
    };
    Ok(operation)
}

fn emit_ptx_shift(
    operator: BinaryOperator,
    ty: ValueType,
    dst: u16,
    lhs: Operand,
    rhs: Operand,
    output: &mut String,
) -> Result<()> {
    let width = ty.width();
    match rhs {
        Operand::Register(register) if width == 64 => {
            writeln!(output, "    cvt.u32.u64 %shift{dst}, %r{register};")
        }
        Operand::Register(register) => {
            writeln!(output, "    mov.b32 %shift{dst}, %r{register};")
        }
        Operand::Immediate(value) => writeln!(
            output,
            "    mov.b32 %shift{dst}, {};",
            immediate_bits(value)? as u32 & u32::from(width - 1)
        ),
    }
    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    if matches!(rhs, Operand::Register(_)) {
        writeln!(
            output,
            "    and.b32 %shift{dst}, %shift{dst}, {};",
            width - 1
        )
        .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    }
    let operation = match operator {
        BinaryOperator::ShiftLeft => "shl.b",
        BinaryOperator::ShiftRightSigned => "shr.s",
        BinaryOperator::ShiftRightUnsigned => "shr.u",
        _ => return Err(Error::new(ErrorKind::UnsupportedOpcode)),
    };
    writeln!(
        output,
        "    {operation}{width} %r{dst}, {}, %shift{dst};",
        ptx_operand(lhs)?
    )
    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    Ok(())
}

fn validate_pure(function: &Function, backend: Backend) -> Result<()> {
    let report =
        FunctionAnalyzer.analyze(function, AnalysisHints::default())?;
    if !report.proves(Capability::Accelerator) {
        return Err(Error::new(ErrorKind::TargetIneligible));
    }
    validate_pure_body(function, backend)
}

pub(crate) fn validate_target(
    function: &Function,
    target: &Target,
) -> Result<()> {
    let backend = match target {
        Target::Cuda => Backend::Cuda,
        Target::Dpa => Backend::Dpa,
        Target::P4 => Backend::P4,
        Target::Ptx => Backend::Ptx,
        _ => return Err(Error::new(ErrorKind::TargetIneligible)),
    };
    validate_pure_body(function, backend)
}

fn validate_pure_body(function: &Function, backend: Backend) -> Result<()> {
    if matches!(backend, Backend::P4 | Backend::Ptx)
        && function.registers.iter().any(|ty| ty.is_float())
    {
        return Err(Error::new(ErrorKind::UnsupportedOpcode));
    }
    let block = &function.blocks[function.entry as usize];
    let mut defined = vec![false; function.registers.len()];
    let mut scratch = String::new();
    defined[..function.signature.params.len()].fill(true);
    for (instruction_index, instruction) in
        block.instructions.iter().enumerate()
    {
        let mut invalid = false;
        instruction.visit_inputs(|register| {
            invalid |= !defined[register as usize];
        });
        if invalid {
            return Err(Error::new(ErrorKind::InvalidRegister)
                .at_instruction(instruction_index as u32));
        }
        validate_backend_instruction(instruction, backend)
            .map_err(|error| error.at_instruction(instruction_index as u32))?;
        match backend {
            Backend::Cuda => Ok(()),
            Backend::Dpa if !matches!(instruction, Instruction::Nop) => {
                pure_expression(function, instruction, Flavor::C).map(|_| ())
            }
            Backend::P4 if !matches!(instruction, Instruction::Nop) => {
                pure_expression(function, instruction, Flavor::P4).map(|_| ())
            }
            Backend::Ptx => {
                scratch.clear();
                emit_ptx_instruction(function, instruction, &mut scratch)
            }
            Backend::Dpa | Backend::P4 => Ok(()),
        }
        .map_err(|error| error.at_instruction(instruction_index as u32))?;
        let mut duplicate = false;
        instruction.visit_outputs(|register| {
            duplicate |= defined[register as usize];
            defined[register as usize] = true;
        });
        if duplicate {
            return Err(Error::new(ErrorKind::DuplicateDefinition)
                .at_instruction(instruction_index as u32));
        }
    }
    let return_registers = returns(block)?;
    if return_registers
        .iter()
        .any(|&register| !defined[register as usize])
    {
        return Err(Error::new(ErrorKind::InvalidRegister));
    }
    Ok(())
}

fn validate_backend_instruction(
    instruction: &Instruction,
    backend: Backend,
) -> Result<()> {
    match instruction {
        Instruction::Const { value, .. }
            if value.value_type().is_float()
                && matches!(backend, Backend::P4 | Backend::Ptx) =>
        {
            Err(Error::new(ErrorKind::UnsupportedOpcode))
        }
        Instruction::Binary {
            operator, ty, rhs, ..
        } if !ty.is_float()
            && matches!(
                operator,
                BinaryOperator::DivSigned
                    | BinaryOperator::DivUnsigned
                    | BinaryOperator::RemSigned
                    | BinaryOperator::RemUnsigned
            ) =>
        {
            if backend == Backend::P4 {
                return Err(Error::new(ErrorKind::UnsupportedOpcode));
            }
            validate_divisor(*operator, *rhs)
        }
        Instruction::Unary { ty, .. }
        | Instruction::Binary { ty, .. }
        | Instruction::Compare { ty, .. }
        | Instruction::Select { ty, .. }
            if ty.is_float()
                && matches!(backend, Backend::P4 | Backend::Ptx) =>
        {
            Err(Error::new(ErrorKind::UnsupportedOpcode))
        }
        Instruction::Load { .. }
        | Instruction::Store { .. }
        | Instruction::Atomic { .. }
        | Instruction::Call { .. }
        | Instruction::Syscall { .. }
        | Instruction::MemoryGrow { .. }
        | Instruction::MemorySize { .. }
        | Instruction::HeapAlloc { .. } => {
            Err(Error::new(ErrorKind::UnsupportedOpcode))
        }
        _ => Ok(()),
    }
}

fn validate_divisor(operator: BinaryOperator, rhs: Operand) -> Result<()> {
    let Operand::Immediate(value) = rhs else {
        return Err(Error::new(ErrorKind::UnsupportedOpcode));
    };
    let (zero, negative_one) = match value {
        Immediate::I32(value) => (value == 0, value == -1),
        Immediate::I64(value) => (value == 0, value == -1),
        Immediate::U32(value) => (value == 0, false),
        Immediate::U64(value) => (value == 0, false),
        Immediate::F32(_) | Immediate::F64(_) => return Ok(()),
    };
    let signed = matches!(
        operator,
        BinaryOperator::DivSigned | BinaryOperator::RemSigned
    );
    if zero || (signed && negative_one) {
        Err(Error::new(ErrorKind::InvalidImmediate))
    } else {
        Ok(())
    }
}

fn returns(block: &crate::graph::BasicBlock) -> Result<&[u16]> {
    match &block.terminator {
        Terminator::Return(registers) => Ok(registers),
        Terminator::Jump(_)
        | Terminator::Branch { .. }
        | Terminator::PortableFallback { .. }
        | Terminator::Unreachable => {
            Err(Error::new(ErrorKind::UnsupportedOpcode))
        }
    }
}

fn accelerator_operand(operand: Operand, flavor: Flavor) -> Result<String> {
    match operand {
        Operand::Register(register) => Ok(variable(register, flavor)),
        Operand::Immediate(value) => accelerator_immediate(value, flavor),
    }
}

/// Writes one IEEE-754 bit pattern as an exact C hexadecimal float literal.
macro_rules! c_hex_float {
    ($bits:expr, $mantissa:literal, $exponent:literal, $suffix:literal) => {{
        let mantissa_bits: usize = $mantissa;
        let exponent_bits: usize = $exponent;
        let bits = u64::from($bits);
        let limit = (1_u64 << exponent_bits) - 1;
        let exponent = (bits >> mantissa_bits) & limit;
        if exponent == limit {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
        let bias = (1_i32 << (exponent_bits - 1)) - 1;
        let (leading, power) = if exponent == 0 {
            (0, 1 - bias)
        } else {
            (1, exponent as i32 - bias)
        };
        let digits = mantissa_bits.div_ceil(4);
        let fraction = (bits & ((1_u64 << mantissa_bits) - 1))
            << (digits * 4 - mantissa_bits);
        let sign = if bits >> (mantissa_bits + exponent_bits) == 0 {
            ""
        } else {
            "-"
        };
        let suffix = $suffix;
        Ok(format!(
            "{sign}0x{leading}.{fraction:0digits$x}p{power:+}{suffix}"
        ))
    }};
}

fn accelerator_immediate(value: Immediate, flavor: Flavor) -> Result<String> {
    match (value, flavor) {
        (Immediate::I32(value), Flavor::C) => {
            Ok(format!("0x{:08x}U", value as u32))
        }
        (Immediate::I64(value), Flavor::C) => {
            Ok(format!("0x{:016x}ULL", value as u64))
        }
        (Immediate::U32(value), Flavor::C) => Ok(format!("0x{value:08x}U")),
        (Immediate::U64(value), Flavor::C) => Ok(format!("0x{value:016x}ULL")),
        (Immediate::I32(value), Flavor::P4) => {
            Ok(format!("int<32>(32w0x{:08x})", value as u32))
        }
        (Immediate::I64(value), Flavor::P4) => {
            Ok(format!("int<64>(64w0x{:016x})", value as u64))
        }
        (Immediate::U32(value), Flavor::P4) => Ok(format!("32w0x{value:08x}")),
        (Immediate::U64(value), Flavor::P4) => Ok(format!("64w0x{value:016x}")),
        (Immediate::F32(bits), Flavor::C) => c_hex_float!(bits, 23, 8, "f"),
        (Immediate::F64(bits), Flavor::C) => c_hex_float!(bits, 52, 11, ""),
        (Immediate::F32(_), Flavor::P4) | (Immediate::F64(_), Flavor::P4) => {
            Err(Error::new(ErrorKind::UnsupportedOpcode))
        }
    }
}

fn variable(register: u16, flavor: Flavor) -> String {
    match flavor {
        Flavor::C => format!("r{register}"),
        Flavor::P4 => format!("meta.r{register}"),
    }
}

fn c_type(ty: ValueType) -> &'static str {
    match ty {
        ValueType::I32 | ValueType::U32 => "uint32_t",
        ValueType::I64 | ValueType::U64 => "uint64_t",
        ValueType::F32 => "float",
        ValueType::F64 => "double",
    }
}

fn emit_c_helpers(output: &mut String) -> Result<()> {
    let inline = "static inline";
    macro_rules! helper {
        ($bits:literal, $ty:literal, $shift:literal) => {
            let bits = $bits;
            let ty = $ty;
            let shift = $shift;
            writeln!(
                output,
                "\n{inline} {ty} polyasm_abs{bits}({ty} value) {{ {ty} sign = value >> {shift}; return (value ^ (({ty})0 - sign)) + sign; }}\n{inline} {ty} polyasm_ashr{bits}({ty} value, {ty} shift) {{ shift &= {shift}; if (shift == 0) return value; return (value >> shift) | ((({ty})0 - (value >> {shift})) << ({bits} - shift)); }}\n{inline} {ty} polyasm_sdiv{bits}({ty} lhs, {ty} rhs) {{ {ty} sign = (lhs ^ rhs) >> {shift}; {ty} value = polyasm_abs{bits}(lhs) / polyasm_abs{bits}(rhs); return (value ^ (({ty})0 - sign)) + sign; }}\n{inline} {ty} polyasm_srem{bits}({ty} lhs, {ty} rhs) {{ {ty} sign = lhs >> {shift}; {ty} value = polyasm_abs{bits}(lhs) % polyasm_abs{bits}(rhs); return (value ^ (({ty})0 - sign)) + sign; }}"
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        };
    }
    helper!(32, "uint32_t", 31);
    helper!(64, "uint64_t", 63);
    Ok(())
}

fn ptx_bits(ty: ValueType) -> Result<&'static str> {
    match ty {
        ValueType::I32 | ValueType::U32 => Ok("b32"),
        ValueType::I64 | ValueType::U64 => Ok("b64"),
        ValueType::F32 | ValueType::F64 => {
            Err(Error::new(ErrorKind::UnsupportedOpcode))
        }
    }
}

fn ptx_operand(operand: Operand) -> Result<String> {
    match operand {
        Operand::Register(register) => Ok(format!("%r{register}")),
        Operand::Immediate(value) => ptx_immediate(value),
    }
}

fn ptx_immediate(value: Immediate) -> Result<String> {
    match value {
        Immediate::I32(value) => Ok(format!("0x{:08x}", value as u32)),
        Immediate::I64(value) => Ok(format!("0x{:016x}", value as u64)),
        Immediate::U32(value) => Ok(format!("0x{value:08x}")),
        Immediate::U64(value) => Ok(format!("0x{value:016x}")),
        Immediate::F32(_) | Immediate::F64(_) => {
            Err(Error::new(ErrorKind::UnsupportedOpcode))
        }
    }
}

fn immediate_bits(value: Immediate) -> Result<u64> {
    match value {
        Immediate::I32(value) => Ok(u64::from(value as u32)),
        Immediate::I64(value) => Ok(value as u64),
        Immediate::U32(value) => Ok(u64::from(value)),
        Immediate::U64(value) => Ok(value),
        Immediate::F32(_) | Immediate::F64(_) => {
            Err(Error::new(ErrorKind::InvalidImmediate))
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use alloc::vec;
    use std::{
        io::Write,
        process::{Command, Stdio},
        string::String,
    };

    use super::{CudaEmitter, DpaEmitter, P4Emitter, PtxEmitter};
    use crate::{
        capability::{AnalysisHints, Capability, FunctionAnalyzer},
        graph::{
            BasicBlock, BinaryOperator, CompareOperator, Function, Immediate,
            Instruction, Operand, Signature, Terminator, ValueType,
        },
        target::Target,
    };

    fn empty_function() -> Function {
        let mut function = Function::new("empty", Signature::default());
        function
            .blocks
            .push(BasicBlock::new(vec![], Terminator::Return(vec![])));
        function
    }

    #[test]
    fn emits_secondary_targets() {
        let function = empty_function();
        #[cfg(feature = "cranelift")]
        assert!(
            CudaEmitter
                .emit(&function)
                .unwrap()
                .contains("define ptx_kernel void @polyasm_cuda_kernel")
        );
        assert!(DpaEmitter.emit(&function).unwrap().contains("DPA_GLOBAL"));
        assert!(
            PtxEmitter
                .emit(&function)
                .unwrap()
                .contains(".target sm_70")
        );
        assert!(
            P4Emitter
                .emit(&function)
                .unwrap()
                .contains("control PolyasmCompute")
        );
    }

    #[test]
    fn emits_wrapping_c_and_valid_ptx_opcodes() {
        let function = integer_binary(BinaryOperator::Add);
        let report = FunctionAnalyzer
            .analyze(&function, AnalysisHints::default())
            .unwrap();
        for target in [Target::Cuda, Target::Dpa, Target::Ptx, Target::P4] {
            assert!(report.supports_target(&target));
        }
        let dpa = DpaEmitter.emit(&function).unwrap();
        assert!(dpa.contains("uint32_t r0"));
        assert!(!dpa.contains("    int32_t r0"));
        validate_dpa_c(&dpa);

        #[cfg(feature = "cranelift")]
        {
            let cuda = CudaEmitter.emit(&function).unwrap();
            assert!(cuda.contains("nvptx64-nvidia-cuda"));
            assert!(cuda.contains("verified Cranelift"));
        }
        let ptx = PtxEmitter.emit(&function).unwrap();
        assert!(ptx.contains("add.u32"));
        assert!(!ptx.contains("add32"));
    }

    #[test]
    fn p4_uses_signed_casts_and_width_qualified_literals() {
        let mut function = Function::new(
            "compare",
            Signature {
                params: vec![ValueType::I64, ValueType::I64],
                returns: vec![ValueType::I32],
            },
        );
        function.registers.push(ValueType::I32);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Compare {
                operator: CompareOperator::LessSigned,
                ty: ValueType::I64,
                dst: 2,
                lhs: Operand::Register(0),
                rhs: Operand::Register(1),
            }],
            Terminator::Return(vec![2]),
        ));
        let p4 = P4Emitter.emit(&function).unwrap();
        assert!(p4.contains("int<64>(meta.r0) < int<64>(meta.r1)"));
        assert!(p4.contains("? 32w1 : 32w0"));
        assert!(!p4.contains("LL"));
    }

    #[test]
    fn wide_select_compares_its_condition_at_its_own_width() {
        let mut function = Function::new(
            "pick",
            Signature {
                params: vec![ValueType::U64, ValueType::U64],
                returns: vec![ValueType::U64],
            },
        );
        function.registers.push(ValueType::U64);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Select {
                ty: ValueType::U64,
                dst: 2,
                condition: 0,
                when_true: 0,
                when_false: 1,
            }],
            Terminator::Return(vec![2]),
        ));
        let ptx = PtxEmitter.emit(&function).unwrap();
        assert!(ptx.contains("setp.ne.u64 %p2, %r0, 0;"), "{ptx}");
        assert!(ptx.contains("selp.b64 %r2, %r0, %r1, %p2;"), "{ptx}");
        let p4 = P4Emitter.emit(&function).unwrap();
        assert!(
            p4.contains("meta.r2 = ((meta.r0 != 0) ? meta.r0 : meta.r1);"),
            "{p4}"
        );
    }

    #[test]
    fn rejects_dynamic_division_without_an_error_abi() {
        let function = integer_binary(BinaryOperator::DivUnsigned);
        let report = FunctionAnalyzer
            .analyze(&function, AnalysisHints::default())
            .unwrap();
        assert!(report.proves(Capability::Accelerator));
        for target in [Target::Cuda, Target::Dpa, Target::Ptx, Target::P4] {
            assert!(!report.supports_target(&target));
        }
        assert!(CudaEmitter.emit(&function).is_err());
        assert!(DpaEmitter.emit(&function).is_err());
        assert!(PtxEmitter.emit(&function).is_err());
        assert!(P4Emitter.emit(&function).is_err());
    }

    fn float_constant(ty: ValueType, value: Immediate) -> Function {
        let mut function = Function::new(
            "constant",
            Signature {
                params: vec![],
                returns: vec![ty],
            },
        );
        function.registers.push(ty);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Const { dst: 0, value }],
            Terminator::Return(vec![0]),
        ));
        function
    }

    #[test]
    fn dpa_writes_exact_hexadecimal_float_literals_p4_writes_none() {
        for (ty, value, literal) in [
            (
                ValueType::F32,
                Immediate::F32(0x3f80_0000),
                "0x1.000000p+0f",
            ),
            (
                ValueType::F32,
                Immediate::F32(0xc0c0_0000),
                "-0x1.800000p+2f",
            ),
            (ValueType::F32, Immediate::F32(0), "0x0.000000p-126f"),
            (ValueType::F32, Immediate::F32(1), "0x0.000002p-126f"),
            (
                ValueType::F64,
                Immediate::F64(0x3fe0_0000_0000_0000),
                "0x1.0000000000000p-1",
            ),
        ] {
            let function = float_constant(ty, value);
            let source = DpaEmitter.emit(&function).unwrap();
            assert!(source.contains(literal), "{literal}: {source}");
            validate_dpa_c(&source);
            assert!(P4Emitter.emit(&function).is_err(), "{literal}");
        }
        assert!(
            DpaEmitter
                .emit(&float_constant(
                    ValueType::F32,
                    Immediate::F32(0x7f80_0000)
                ))
                .is_err()
        );
    }

    fn integer_binary(operator: BinaryOperator) -> Function {
        let mut function = Function::new(
            "binary",
            Signature {
                params: vec![ValueType::I32, ValueType::I32],
                returns: vec![ValueType::I32],
            },
        );
        function.registers.push(ValueType::I32);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Binary {
                operator,
                ty: ValueType::I32,
                dst: 2,
                lhs: Operand::Register(0),
                rhs: Operand::Register(1),
            }],
            Terminator::Return(vec![2]),
        ));
        function
    }

    fn validate_dpa_c(source: &str) {
        let Ok(mut child) = Command::new("clang")
            .args([
                "-DPOLYASM_DPA_GLOBAL=",
                "-std=c11",
                "-x",
                "c",
                "-fsyntax-only",
                "-",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
        else {
            return;
        };
        child
            .stdin
            .take()
            .unwrap()
            .write_all(source.as_bytes())
            .unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}
