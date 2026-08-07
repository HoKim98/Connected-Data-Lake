extern crate alloc;

use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;

use crate::{
    capability::{
        AnalysisHints, FunctionAnalyzer, validate_module_call_types,
        validate_store_types, validate_syscall_types,
    },
    error::{Error, ErrorKind, Result},
    graph::{
        AtomicOperator, BinaryOperator, CompareOperator, DebugSource, Function,
        Immediate, Instruction, MemoryAddress, MemoryWidth, Module, Operand,
        Terminator, UnaryOperator, ValueType,
    },
};

/// Reverse Rust emission mode.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum RustEmitMode {
    /// Returns the byte-exact embedded Rust source from a debug profile.
    ExactDebug,
    /// Reconstructs deterministic, structural Rust from executable data.
    Structural,
}

/// Emits exact-debug or structural no-std Rust source.
#[derive(Copy, Clone, Debug, Default)]
pub struct RustEmitter;

impl RustEmitter {
    /// Emits Rust source in the requested reverse-compilation mode.
    pub fn emit(&self, module: &Module, mode: RustEmitMode) -> Result<String> {
        match mode {
            RustEmitMode::ExactDebug => emit_exact(module),
            RustEmitMode::Structural => emit_structural(module),
        }
    }
}

fn emit_exact(module: &Module) -> Result<String> {
    let debug = module
        .debug
        .as_ref()
        .ok_or(Error::new(ErrorKind::InvalidEntry))?;
    validate_debug(module, debug)?;
    String::from_utf8(debug.rust.clone())
        .map_err(|_| Error::new(ErrorKind::Utf8))
}

fn validate_debug(module: &Module, debug: &DebugSource) -> Result<()> {
    for mapping in &debug.mappings {
        let function = module
            .functions
            .get(mapping.function as usize)
            .ok_or(Error::new(ErrorKind::InvalidEntry))?;
        let block = function
            .blocks
            .get(mapping.block as usize)
            .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
        if mapping.instruction as usize > block.instructions.len()
            || mapping.source_start > mapping.source_end
            || mapping.source_end as usize > debug.rust.len()
        {
            return Err(Error::new(ErrorKind::InvalidEntry));
        }
    }
    Ok(())
}

fn emit_structural(module: &Module) -> Result<String> {
    if module.functions.is_empty() {
        return Err(Error::new(ErrorKind::EmptyModule));
    }
    let memory_len = (module.memory_pages as usize)
        .checked_mul(65_536)
        .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
    let mut output = format!(
        "#![no_std]\n\nuse core::convert::TryFrom;\n\nconst __POLYASM_MEMORY_LEN: usize = {memory_len};\n\n"
    );
    output.push_str(
        "#[inline]\nfn __polyasm_address(base: u64, offset: i64) -> usize {\n    let address = if offset >= 0 { base.checked_add(offset as u64) } else { base.checked_sub(offset.unsigned_abs()) }.expect(\"PolyASM address overflow\");\n    usize::try_from(address).expect(\"PolyASM address exceeds usize\")\n}\n\n#[inline]\nfn __polyasm_range(memory: &[u8], address: usize, width: usize) -> core::ops::Range<usize> {\n    assert_eq!(memory.len(), __POLYASM_MEMORY_LEN, \"invalid fixed PolyASM memory\");\n    let end = address.checked_add(width).expect(\"PolyASM address overflow\");\n    assert!(end <= memory.len(), \"PolyASM memory access out of bounds\");\n    address..end\n}\n\n#[inline]\nfn __polyasm_load(memory: &[u8], address: usize, width: usize) -> u64 {\n    let range = __polyasm_range(memory, address, width);\n    let mut value = 0_u64;\n    for (shift, byte) in memory[range].iter().enumerate() { value |= u64::from(*byte) << (shift * 8); }\n    value\n}\n\n#[inline]\nfn __polyasm_store(memory: &mut [u8], address: usize, width: usize, value: u64) {\n    let range = __polyasm_range(memory, address, width);\n    memory[range].copy_from_slice(&value.to_le_bytes()[..width]);\n}\n\n#[inline]\nfn __polyasm_atomic(memory: &mut [u8], address: usize, width: usize, value: u64, expected: Option<u64>, operator: u8) -> u64 {\n    assert!(matches!(width, 4 | 8) && address % width == 0, \"unaligned PolyASM atomic\");\n    let previous = __polyasm_load(memory, address, width);\n    let next = match operator { 0 => previous.wrapping_add(value), 1 => previous & value, 2 => previous | value, 3 => previous ^ value, 4 | 5 => value, _ => core::unreachable!() };\n    if !matches!(expected, Some(expected) if expected != previous) { __polyasm_store(memory, address, width, next); }\n    previous\n}\n\n",
    );
    let host_functions = host_functions(module)?;
    if host_functions.iter().any(|&required| required) {
        output.push_str(
            "pub trait PolyasmHost {\n    fn edma_read(&mut self, endpoint: u64, remote_offset: u64, memory: &mut [u8]) -> u64;\n    fn edma_write(&mut self, endpoint: u64, remote_offset: u64, memory: &[u8]) -> u64;\n    fn epipe_receive(&mut self, pipe: u64, memory: &mut [u8]) -> u64;\n    fn epipe_send(&mut self, pipe: u64, memory: &[u8]) -> u64;\n}\n\n",
        );
    }
    for (function_index, function) in module.functions.iter().enumerate() {
        FunctionAnalyzer
            .analyze(function, AnalysisHints::default())
            .map_err(|error| error.at_function(function_index as u32))?;
        emit_function(
            module,
            &host_functions,
            function_index,
            function,
            &mut output,
        )?;
    }
    Ok(output)
}

fn host_functions(module: &Module) -> Result<Vec<bool>> {
    let mut required = module
        .functions
        .iter()
        .map(|function| {
            function.blocks.iter().any(|block| {
                block.instructions.iter().any(|instruction| {
                    matches!(instruction, Instruction::Syscall { .. })
                })
            })
        })
        .collect::<Vec<_>>();
    loop {
        let mut changed = false;
        for (function_index, function) in module.functions.iter().enumerate() {
            if required[function_index] {
                continue;
            }
            for instruction in
                function.blocks.iter().flat_map(|block| &block.instructions)
            {
                let Instruction::Call { function, .. } = instruction else {
                    continue;
                };
                let callee = required
                    .get(*function as usize)
                    .copied()
                    .ok_or(Error::new(ErrorKind::InvalidSignature))?;
                if callee {
                    required[function_index] = true;
                    changed = true;
                    break;
                }
            }
        }
        if !changed {
            return Ok(required);
        }
    }
}

fn emit_function(
    module: &Module,
    host_functions: &[bool],
    function_index: usize,
    function: &Function,
    output: &mut String,
) -> Result<()> {
    writeln!(
        output,
        "// Original symbol: {}",
        function.name.escape_debug()
    )
    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    write!(
        output,
        "pub fn polyasm_fn_{function_index}{}__memory: &mut [u8]",
        if host_functions[function_index] {
            "<H: PolyasmHost + ?Sized>(__host: &mut H, "
        } else {
            "("
        }
    )
    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    for (index, &ty) in function.signature.params.iter().enumerate() {
        write!(
            output,
            ", {}r{index}: {}",
            if register_is_written(function, index as u16) {
                "mut "
            } else {
                ""
            },
            rust_type(ty)
        )
        .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    }
    write!(output, ")")
        .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    emit_return_type(&function.signature.returns, output)?;
    output.push_str(" {\n");
    output.push_str(
        "    assert_eq!(__memory.len(), __POLYASM_MEMORY_LEN, \"invalid fixed PolyASM memory\");\n",
    );
    for (register, &ty) in function
        .registers
        .iter()
        .enumerate()
        .skip(function.signature.params.len())
    {
        writeln!(
            output,
            "    let mut r{register}: {} = {};",
            rust_type(ty),
            rust_zero(ty)
        )
        .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    }
    writeln!(output, "    let mut __pc: u32 = {};", function.entry)
        .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    output.push_str("    loop {\n        match __pc {\n");
    for (block_index, block) in function.blocks.iter().enumerate() {
        writeln!(output, "            {block_index} => {{")
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        for (instruction_index, instruction) in
            block.instructions.iter().enumerate()
        {
            emit_instruction(
                module,
                host_functions,
                function,
                instruction,
                output,
            )
            .map_err(|error| {
                error
                    .at_function(function_index as u32)
                    .at_block(block_index as u32)
                    .at_instruction(instruction_index as u32)
            })?;
        }
        emit_terminator(&block.terminator, output)?;
        output.push_str("            }\n");
    }
    output.push_str(
        "            _ => core::unreachable!(),\n        }\n    }\n}\n\n",
    );
    Ok(())
}

fn register_is_written(function: &Function, register: u16) -> bool {
    function.blocks.iter().any(|block| {
        block.instructions.iter().any(|instruction| {
            let mut written = false;
            instruction.visit_outputs(|output| written |= output == register);
            written
        })
    })
}

fn emit_return_type(types: &[ValueType], output: &mut String) -> Result<()> {
    match types {
        [] => {}
        [ty] => write!(output, " -> {}", rust_type(*ty))
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?,
        types => {
            output.push_str(" -> (");
            for (index, &ty) in types.iter().enumerate() {
                if index != 0 {
                    output.push_str(", ");
                }
                output.push_str(rust_type(ty));
            }
            output.push(')');
        }
    }
    Ok(())
}

fn emit_instruction(
    module: &Module,
    host_functions: &[bool],
    function: &Function,
    instruction: &Instruction,
    output: &mut String,
) -> Result<()> {
    match instruction {
        Instruction::Nop => output.push_str("                // nop\n"),
        Instruction::Const { dst, value } => {
            writeln!(
                output,
                "                r{dst} = {};",
                rust_immediate(*value)
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        Instruction::Move { dst, src } => {
            writeln!(output, "                r{dst} = r{src};")
                .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        Instruction::Unary {
            operator,
            ty,
            dst,
            src,
        } => {
            if ty.is_float() && *operator == UnaryOperator::Not {
                return Err(Error::new(ErrorKind::UnsupportedOpcode));
            }
            let expression = match operator {
                UnaryOperator::Not => format!("!r{src}"),
                UnaryOperator::Neg if ty.is_float() => format!("-r{src}"),
                UnaryOperator::Neg => format!("r{src}.wrapping_neg()"),
            };
            writeln!(output, "                r{dst} = {expression};")
                .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        Instruction::Binary {
            operator,
            ty,
            dst,
            lhs,
            rhs,
        } => {
            let expression = rust_binary(*operator, *ty, *lhs, *rhs)?;
            writeln!(output, "                r{dst} = {expression};")
                .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        Instruction::Compare {
            operator,
            ty,
            dst,
            lhs,
            rhs,
        } => {
            let expression = rust_compare(*operator, *ty, *lhs, *rhs)?;
            writeln!(
                output,
                "                r{dst} = u32::from({expression}) as {};",
                rust_type(function.registers[*dst as usize])
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        Instruction::Select {
            dst,
            condition,
            when_true,
            when_false,
            ..
        } => {
            writeln!(
                output,
                "                r{dst} = if r{condition} != 0 {{ r{when_true} }} else {{ r{when_false} }};"
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        Instruction::Load {
            ty,
            width,
            dst,
            address,
        } => {
            let address = rust_address(*address)?;
            let value = rust_load(*ty, &address, width.bytes());
            writeln!(output, "                r{dst} = {value};")
                .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        Instruction::Store {
            width,
            address,
            src,
        } => {
            let ty = validate_store_types(function, *width, *src)?;
            let address = rust_address(*address)?;
            let value = rust_register_bits(*src, ty);
            writeln!(
                output,
                "                __polyasm_store(__memory, {address}, {}, {value});",
                width.bytes(),
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        Instruction::Atomic {
            operator,
            width,
            dst,
            address,
            src,
            expected,
        } => emit_atomic(
            *operator, *width, *dst, *address, *src, *expected, output,
        )?,
        Instruction::Call {
            function: callee,
            args,
            results,
        } => {
            validate_module_call_types(
                module, function, *callee, args, results,
            )?;
            let callee_index = *callee as usize;
            output.push_str("                ");
            match results.as_slice() {
                [] => {}
                [result] => write!(output, "r{result} = ")
                    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?,
                results => {
                    output.push('(');
                    for (index, result) in results.iter().enumerate() {
                        if index != 0 {
                            output.push_str(", ");
                        }
                        write!(output, "r{result}").map_err(|_| {
                            Error::new(ErrorKind::ArithmeticOverflow)
                        })?;
                    }
                    output.push_str(") = ");
                }
            }
            write!(
                output,
                "polyasm_fn_{callee}({}__memory",
                if host_functions[callee_index] {
                    "__host, "
                } else {
                    ""
                }
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
            for arg in args {
                write!(output, ", r{arg}")
                    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
            }
            output.push_str(");\n");
        }
        Instruction::MemorySize { dst } => {
            writeln!(
                output,
                "                r{dst} = {} as {};",
                module.memory_pages,
                rust_type(function.registers[*dst as usize])
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        Instruction::Syscall {
            number,
            args,
            results,
        } => emit_syscall(function, *number, args, results, output)?,
        Instruction::MemoryGrow { .. } | Instruction::HeapAlloc { .. } => {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
    }
    let _ = function;
    Ok(())
}

fn emit_syscall(
    function: &Function,
    number: u16,
    args: &[u16],
    results: &[u16],
    output: &mut String,
) -> Result<()> {
    let (syscall, result) =
        validate_syscall_types(function, number, args, results)?;
    let (memory, length) = syscall.memory_parameters();
    writeln!(output, "                {{")
        .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    writeln!(
        output,
        "                    let __address = usize::try_from(r{}).expect(\"PolyASM address exceeds usize\");",
        args[memory],
    )
    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    writeln!(
        output,
        "                    let __length = usize::try_from(r{}).expect(\"PolyASM length exceeds usize\");",
        args[length],
    )
    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    output.push_str(
        "                    let __range = __polyasm_range(__memory, __address, __length);\n",
    );
    let call = match syscall {
        polyasm::Syscall::EdmaRead => format!(
            "__host.edma_read(r{}, r{}, &mut __memory[__range])",
            args[0], args[1]
        ),
        polyasm::Syscall::EdmaWrite => format!(
            "__host.edma_write(r{}, r{}, &__memory[__range])",
            args[0], args[1]
        ),
        polyasm::Syscall::EpipeReceive => format!(
            "__host.epipe_receive(r{}, &mut __memory[__range])",
            args[0]
        ),
        polyasm::Syscall::EpipeSend => {
            format!("__host.epipe_send(r{}, &__memory[__range])", args[0])
        }
    };
    writeln!(
        output,
        "                    let __transferred = {call};\n                    assert!(__transferred <= r{}, \"host transferred too many bytes\");\n                    r{result} = __transferred;\n                }}",
        args[length],
    )
    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))
}

fn emit_atomic(
    operator: AtomicOperator,
    width: MemoryWidth,
    dst: u16,
    address: MemoryAddress,
    src: u16,
    expected: Option<u16>,
    output: &mut String,
) -> Result<()> {
    match width {
        MemoryWidth::U32 | MemoryWidth::U64 => {}
        MemoryWidth::U8 | MemoryWidth::U16 => {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
    }
    let address = rust_address(address)?;
    let (operator, expected) = match operator {
        AtomicOperator::Add => (0, String::from("None")),
        AtomicOperator::And => (1, String::from("None")),
        AtomicOperator::Or => (2, String::from("None")),
        AtomicOperator::Xor => (3, String::from("None")),
        AtomicOperator::Exchange => (4, String::from("None")),
        AtomicOperator::CompareExchange => {
            let expected =
                expected.ok_or(Error::new(ErrorKind::InvalidSignature))?;
            (5, format!("Some(r{expected} as u64)"))
        }
    };
    writeln!(
        output,
        "                r{dst} = __polyasm_atomic(__memory, {address}, {}, r{src} as u64, {expected}, {operator}) as _;",
        width.bytes(),
    )
    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    Ok(())
}

fn emit_terminator(terminator: &Terminator, output: &mut String) -> Result<()> {
    match terminator {
        Terminator::Return(registers) => match registers.as_slice() {
            [] => output.push_str("                return;\n"),
            [register] => {
                writeln!(output, "                return r{register};")
                    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?
            }
            registers => {
                output.push_str("                return (");
                for (index, register) in registers.iter().enumerate() {
                    if index != 0 {
                        output.push_str(", ");
                    }
                    write!(output, "r{register}").map_err(|_| {
                        Error::new(ErrorKind::ArithmeticOverflow)
                    })?;
                }
                output.push_str(");\n");
            }
        },
        Terminator::Jump(target) => {
            writeln!(output, "                __pc = {target};")
                .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
            output.push_str("                continue;\n");
        }
        Terminator::Branch {
            condition,
            when_true,
            when_false,
        } => {
            writeln!(
                output,
                "                __pc = if r{condition} != 0 {{ {when_true} }} else {{ {when_false} }};"
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
            output.push_str("                continue;\n");
        }
        Terminator::Unreachable => {
            output.push_str("                core::unreachable!();\n");
        }
    }
    Ok(())
}

fn rust_binary(
    operator: BinaryOperator,
    ty: ValueType,
    lhs: Operand,
    rhs: Operand,
) -> Result<String> {
    let lhs = rust_operand(lhs);
    let rhs = rust_operand(rhs);
    if ty.is_float() {
        let operator = match operator {
            BinaryOperator::Add => "+",
            BinaryOperator::Sub => "-",
            BinaryOperator::Mul => "*",
            BinaryOperator::DivSigned => "/",
            _ => return Err(Error::new(ErrorKind::UnsupportedOpcode)),
        };
        return Ok(format!("({lhs} {operator} {rhs})"));
    }
    let expression = match operator {
        BinaryOperator::Add => format!("({lhs}).wrapping_add({rhs})"),
        BinaryOperator::Sub => format!("({lhs}).wrapping_sub({rhs})"),
        BinaryOperator::Mul => format!("({lhs}).wrapping_mul({rhs})"),
        BinaryOperator::DivSigned => format!("({lhs} / {rhs})"),
        BinaryOperator::DivUnsigned => {
            let unsigned = rust_unsigned(ty)?;
            format!(
                "((({lhs}) as {unsigned}).wrapping_div(({rhs}) as {unsigned})) as {})",
                rust_type(ty)
            )
        }
        BinaryOperator::RemSigned => format!("({lhs}).wrapping_rem({rhs})"),
        BinaryOperator::RemUnsigned => {
            let unsigned = rust_unsigned(ty)?;
            format!(
                "((({lhs}) as {unsigned}).wrapping_rem(({rhs}) as {unsigned})) as {})",
                rust_type(ty)
            )
        }
        BinaryOperator::And => format!("({lhs} & {rhs})"),
        BinaryOperator::Or => format!("({lhs} | {rhs})"),
        BinaryOperator::Xor => format!("({lhs} ^ {rhs})"),
        BinaryOperator::ShiftLeft => {
            format!("({lhs}).wrapping_shl(({rhs}) as u32)")
        }
        BinaryOperator::ShiftRightSigned => {
            format!("({lhs}).wrapping_shr(({rhs}) as u32)")
        }
        BinaryOperator::ShiftRightUnsigned => {
            let unsigned = rust_unsigned(ty)?;
            format!(
                "((({lhs}) as {unsigned}).wrapping_shr(({rhs}) as u32)) as {})",
                rust_type(ty)
            )
        }
    };
    Ok(expression)
}

fn rust_compare(
    operator: CompareOperator,
    ty: ValueType,
    lhs: Operand,
    rhs: Operand,
) -> Result<String> {
    let mut lhs = rust_operand(lhs);
    let mut rhs = rust_operand(rhs);
    if matches!(
        operator,
        CompareOperator::LessUnsigned
            | CompareOperator::LessOrEqualUnsigned
            | CompareOperator::GreaterUnsigned
            | CompareOperator::GreaterOrEqualUnsigned
    ) && !ty.is_float()
    {
        let unsigned = rust_unsigned(ty)?;
        lhs = format!("({lhs} as {unsigned})");
        rhs = format!("({rhs} as {unsigned})");
    }
    let operator = match operator {
        CompareOperator::Equal => "==",
        CompareOperator::NotEqual => "!=",
        CompareOperator::LessSigned | CompareOperator::LessUnsigned => "<",
        CompareOperator::LessOrEqualSigned
        | CompareOperator::LessOrEqualUnsigned => "<=",
        CompareOperator::GreaterSigned | CompareOperator::GreaterUnsigned => {
            ">"
        }
        CompareOperator::GreaterOrEqualSigned
        | CompareOperator::GreaterOrEqualUnsigned => ">=",
    };
    Ok(format!("({lhs} {operator} {rhs})"))
}

fn rust_operand(operand: Operand) -> String {
    match operand {
        Operand::Register(register) => format!("r{register}"),
        Operand::Immediate(value) => rust_immediate(value),
    }
}

fn rust_immediate(value: Immediate) -> String {
    match value {
        Immediate::I32(value) => format!("{value}_i32"),
        Immediate::I64(value) => format!("{value}_i64"),
        Immediate::U32(value) => format!("{value}_u32"),
        Immediate::U64(value) => format!("{value}_u64"),
        Immediate::F32(value) => format!("f32::from_bits(0x{value:08x})"),
        Immediate::F64(value) => format!("f64::from_bits(0x{value:016x})"),
    }
}

fn rust_address(address: MemoryAddress) -> Result<String> {
    match address {
        MemoryAddress::Fixed(offset) => Ok(format!("{offset}_usize")),
        MemoryAddress::Register { base, offset, .. } => {
            Ok(format!("__polyasm_address(r{base} as u64, {offset}_i64)"))
        }
        MemoryAddress::Stack(_) => Err(Error::new(ErrorKind::InvalidMemory)),
    }
}

fn rust_load(ty: ValueType, address: &str, width: u8) -> String {
    let load = format!("__polyasm_load(__memory, {address}, {width})");
    match ty {
        ValueType::F32 => format!("f32::from_bits({load} as u32)"),
        ValueType::F64 => format!("f64::from_bits({load})"),
        _ => format!("{load} as {}", rust_type(ty)),
    }
}

fn rust_register_bits(register: u16, ty: ValueType) -> String {
    match ty {
        ValueType::F32 | ValueType::F64 => {
            format!("r{register}.to_bits() as u64")
        }
        _ => format!("r{register} as u64"),
    }
}

fn rust_type(ty: ValueType) -> &'static str {
    match ty {
        ValueType::I32 => "i32",
        ValueType::I64 => "i64",
        ValueType::U32 => "u32",
        ValueType::U64 => "u64",
        ValueType::F32 => "f32",
        ValueType::F64 => "f64",
    }
}

fn rust_unsigned(ty: ValueType) -> Result<&'static str> {
    match ty {
        ValueType::I32 | ValueType::U32 => Ok("u32"),
        ValueType::I64 | ValueType::U64 => Ok("u64"),
        ValueType::F32 | ValueType::F64 => {
            Err(Error::new(ErrorKind::UnsupportedOpcode))
        }
    }
}

fn rust_zero(ty: ValueType) -> &'static str {
    match ty {
        ValueType::I32 => "0_i32",
        ValueType::I64 => "0_i64",
        ValueType::U32 => "0_u32",
        ValueType::U64 => "0_u64",
        ValueType::F32 => "0.0_f32",
        ValueType::F64 => "0.0_f64",
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "std")]
    use alloc::format;
    use alloc::{string::String, vec, vec::Vec};

    use super::{RustEmitMode, RustEmitter};
    use crate::graph::{
        BasicBlock, BinaryOperator, CompareOperator, DebugSource, Function,
        Instruction, Module, Operand, Signature, Terminator, ValueType,
    };
    #[cfg(feature = "std")]
    use crate::graph::{Immediate, MemoryAddress, MemoryWidth};

    #[test]
    fn exact_mode_preserves_source_bytes() {
        let source = b"#![no_std]\npub fn main() {}\n".to_vec();
        let module = Module {
            functions: Vec::new(),
            entry: None,
            memory_pages: 1,
            debug: Some(DebugSource {
                rust: source.clone(),
                mappings: vec![],
            }),
        };
        assert_eq!(
            RustEmitter.emit(&module, RustEmitMode::ExactDebug).unwrap(),
            String::from_utf8(source).unwrap()
        );
    }

    #[test]
    fn structural_mode_emits_no_std_function() {
        let mut function = Function::new("entry", Signature::default());
        function
            .blocks
            .push(BasicBlock::new(vec![], Terminator::Return(vec![])));
        let module = Module {
            functions: vec![function],
            entry: Some(0),
            memory_pages: 1,
            debug: None,
        };
        let source =
            RustEmitter.emit(&module, RustEmitMode::Structural).unwrap();
        assert!(source.starts_with("#![no_std]"));
        assert!(source.contains("use core::convert::TryFrom;"));
        assert!(source.contains("pub fn polyasm_fn_0"));
    }

    #[cfg(feature = "std")]
    #[test]
    fn structural_reassigned_parameter_and_symbol_comment_compile() {
        let mut function = Function::new(
            "entry\ncompile_error!(\"injected symbol\");",
            Signature {
                params: vec![ValueType::I32],
                returns: vec![ValueType::I32],
            },
        );
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Const {
                dst: 0,
                value: Immediate::I32(7),
            }],
            Terminator::Return(vec![0]),
        ));
        let source = RustEmitter
            .emit(
                &Module {
                    functions: vec![function],
                    entry: Some(0),
                    memory_pages: 1,
                    debug: None,
                },
                RustEmitMode::Structural,
            )
            .unwrap();
        assert!(source.contains(
            "// Original symbol: entry\\ncompile_error!(\\\"injected symbol\\\");"
        ));
        assert!(source.contains("mut r0: i32"));
        assert!(!source.contains("\ncompile_error!"));
        assert_rustc_accepts(&source, "reassigned-parameter");
    }

    #[test]
    fn structural_signed_division_preserves_overflow_traps() {
        let mut function = Function::new(
            "divide",
            Signature {
                params: vec![ValueType::I64, ValueType::I64],
                returns: vec![ValueType::I64],
            },
        );
        function.registers.push(ValueType::I64);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Binary {
                operator: BinaryOperator::DivSigned,
                ty: ValueType::I64,
                dst: 2,
                lhs: Operand::Register(0),
                rhs: Operand::Register(1),
            }],
            Terminator::Return(vec![2]),
        ));
        let source = RustEmitter
            .emit(
                &Module {
                    functions: vec![function],
                    entry: Some(0),
                    memory_pages: 1,
                    debug: None,
                },
                RustEmitMode::Structural,
            )
            .unwrap();
        assert!(source.contains("r2 = (r0 / r1);"));
        assert!(!source.contains("wrapping_div"));
    }

    #[test]
    fn structural_float_comparison_uses_float_ordering() {
        let mut function = Function::new(
            "less",
            Signature {
                params: vec![ValueType::F32, ValueType::F32],
                returns: vec![ValueType::I32],
            },
        );
        function.registers.push(ValueType::I32);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Compare {
                operator: CompareOperator::LessUnsigned,
                ty: ValueType::F32,
                dst: 2,
                lhs: Operand::Register(0),
                rhs: Operand::Register(1),
            }],
            Terminator::Return(vec![2]),
        ));
        let source = RustEmitter
            .emit(
                &Module {
                    functions: vec![function],
                    entry: Some(0),
                    memory_pages: 1,
                    debug: None,
                },
                RustEmitMode::Structural,
            )
            .unwrap();
        assert!(source.contains("u32::from((r0 < r1))"));
    }

    #[test]
    fn structural_syscall_uses_a_directional_host_trait() {
        let mut function = Function::new(
            "read",
            Signature {
                params: vec![ValueType::U64; 4],
                returns: vec![ValueType::U64],
            },
        );
        function.registers.push(ValueType::U64);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Syscall {
                number: polyasm::Syscall::EdmaRead as u16,
                args: vec![0, 1, 2, 3],
                results: vec![4],
            }],
            Terminator::Return(vec![4]),
        ));
        let source = RustEmitter
            .emit(
                &Module {
                    functions: vec![function],
                    entry: Some(0),
                    memory_pages: 1,
                    debug: None,
                },
                RustEmitMode::Structural,
            )
            .unwrap();
        assert!(source.contains("pub trait PolyasmHost"));
        assert!(source.contains("memory: &mut [u8]"));
        assert!(source.contains("__host.edma_read(r0, r1"));
        assert!(source.contains("assert!(__transferred <= r3"));
    }

    #[cfg(feature = "std")]
    #[test]
    fn structural_memory_is_safe_and_compiles() {
        let mut function = Function::new(
            "memory",
            Signature {
                params: vec![ValueType::U64, ValueType::U32],
                returns: vec![ValueType::U32],
            },
        );
        function.registers.push(ValueType::U32);
        function.blocks.push(BasicBlock::new(
            vec![
                Instruction::Store {
                    width: MemoryWidth::U32,
                    address: MemoryAddress::Register {
                        base: 0,
                        offset: 4,
                        upper_bound: None,
                    },
                    src: 1,
                },
                Instruction::Load {
                    ty: ValueType::U32,
                    width: MemoryWidth::U32,
                    dst: 2,
                    address: MemoryAddress::Register {
                        base: 0,
                        offset: 4,
                        upper_bound: None,
                    },
                },
            ],
            Terminator::Return(vec![2]),
        ));
        let module = Module {
            functions: vec![function],
            entry: Some(0),
            memory_pages: 1,
            debug: None,
        };
        let source =
            RustEmitter.emit(&module, RustEmitMode::Structural).unwrap();
        assert!(!source.contains("unsafe"));

        assert_rustc_accepts(&source, "memory");
    }

    #[cfg(feature = "std")]
    fn assert_rustc_accepts(source: &str, name: &str) {
        use std::{fs, process::Command};

        let directory = std::env::temp_dir().join(format!(
            "polyasm-rust-emitter-{}-{name}",
            std::process::id()
        ));
        fs::create_dir_all(&directory).unwrap();
        let input = directory.join("lib.rs");
        let output = directory.join("lib.rlib");
        fs::write(&input, source).unwrap();
        let result = Command::new("rustc")
            .arg("--crate-type=lib")
            .arg(&input)
            .arg("-o")
            .arg(&output)
            .output()
            .unwrap();
        let _ = fs::remove_dir_all(&directory);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}
