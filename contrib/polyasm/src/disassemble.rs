extern crate alloc;

use alloc::string::String;
use core::fmt::Write;

use crate::{
    ByteOrder, Module, Opcode, SectionKind, UNUSED_REGISTER, ValueType,
};

/// Produces a deterministic, AI-readable PolyASM disassembly.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "disassemble_module",
    level = tracing::Level::INFO,
    skip(module),
))]
/// How a byte order is spelled in a disassembly, including its absence.
///
/// [`Opcode::byte_order`] answers an `Option`, and an opcode that names no
/// order is a real answer about a module this is being asked to describe. A
/// disassembly that unwrapped it would abort on the module instead of
/// describing it, which is the opposite of what a dump is for.
struct Ordered(Option<ByteOrder>);

impl ::core::fmt::Display for Ordered {
    fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
        match self.0 {
            None => f.write_str("none"),
            Some(order) => write!(f, "{order:?}"),
        }
    }
}

/// How an absent entry is spelled in a disassembly.
///
/// A disassembly is read by a person, so absence needs a word rather than the
/// reserved ordinal the container carries: printing `4294967295` asks the
/// reader to know what that number means, and it is the number this tree is
/// removing everywhere else.
struct Named(Option<u32>);

impl ::core::fmt::Display for Named {
    fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
        match self.0 {
            None => f.write_str("none"),
            Some(entry) => write!(f, "{entry}"),
        }
    }
}

pub fn disassemble(module: &Module) -> String {
    let mut output = String::new();
    let _ = writeln!(
        output,
        "poly.module memory={} entry={} functions={} sources={}",
        module.memory_pages(),
        Named(module.entry()),
        module.functions().len(),
        module.sources().len(),
    );

    for section in module.sections() {
        match section.standardized_kind() {
            Some(SectionKind::PolytimeExecutable) => {
                if let Ok(image) = crate::executable::decode(section) {
                    let _ = writeln!(
                        output,
                        "poly.executable version={} isa={} abi={} relocations={} entry={} functions={} data={}",
                        crate::executable::EXECUTABLE_VERSION,
                        crate::executable::ISA_VERSION,
                        crate::executable::ABI_VERSION,
                        crate::executable::RELOCATION_VERSION,
                        Named(image.entry()),
                        image.functions().len(),
                        image.data().len(),
                    );
                    executable_image(&mut output, &image);
                } else {
                    output.push_str("poly.executable invalid\n");
                }
            }
            Some(SectionKind::ReservedLegacyExecutable1) => {
                output
                    .push_str("poly.executable rejected-legacy-interchange\n");
            }
            _ => {}
        }
    }

    for (index, source) in module.sources().iter().enumerate() {
        let _ = writeln!(
            output,
            "source {index} {:?} path={:?} bytes={}",
            source.language(),
            source.path(),
            source.contents().len(),
        );
    }
    for (index, function) in module.functions().iter().enumerate() {
        let _ = write!(output, "fn {index} {}(", function.name());
        for (param, ty) in function.params().iter().enumerate() {
            if param > 0 {
                output.push_str(", ");
            }
            let _ = write!(output, "r{param}:{}", type_name(*ty));
        }
        match function.result() {
            Some(result) => {
                let _ = writeln!(output, ") -> {} {{", type_name(result));
            }
            None => output.push_str(
                ") {
",
            ),
        }

        for (register, ty) in function.registers().iter().enumerate() {
            if register >= function.params().len() {
                let _ = writeln!(
                    output,
                    "  .register r{register}:{}",
                    type_name(*ty),
                );
            }
        }
        if let Some(source) = function.source() {
            let _ = writeln!(output, "  .source {source}");
        }
        for hint in function.hints() {
            let _ = writeln!(
                output,
                "  .hint {:?} {}..{} value={}",
                hint.kind, hint.start, hint.end, hint.value,
            );
        }
        let mut locations = function.locations().iter().peekable();
        for (pc, instruction) in function.code().iter().enumerate() {
            while locations
                .peek()
                .is_some_and(|location| location.pc < pc as u32)
            {
                locations.next();
            }
            while let Some(location) = locations
                .next_if(|location| location.pc == pc as u32)
            {
                let _ = writeln!(
                    output,
                    "  .loc source={} line={} column={}",
                    location.source, location.line, location.column,
                );
            }
            let _ = write!(output, "  {pc:04}: {:?}", instruction.opcode);
            match instruction.opcode {
                Opcode::Nop | Opcode::Trap => {}
                Opcode::VectorSplat8
                | Opcode::VectorLoad
                | Opcode::VectorStore
                | Opcode::VectorCompareEq8
                | Opcode::VectorAnd
                | Opcode::VectorOr
                | Opcode::VectorBitmask8 => {
                    register(&mut output, instruction.dst);
                    register(&mut output, instruction.src0);
                    register(&mut output, instruction.src1);
                }
                Opcode::PortableFallback => {
                    let _ =
                        write!(output, " function={}", instruction.immediate);
                }
                Opcode::Const | Opcode::MemorySize => {
                    register(&mut output, instruction.dst);
                    let _ = write!(
                        output,
                        " {} 0x{:016x}",
                        type_name(instruction.ty),
                        instruction.immediate as u64,
                    );
                }
                Opcode::Move | Opcode::Neg | Opcode::Not => {
                    register(&mut output, instruction.dst);
                    register(&mut output, instruction.src0);
                    let _ = write!(output, " {}", type_name(instruction.ty));
                }
                Opcode::ReinterpretLittle | Opcode::ReinterpretBig => {
                    register(&mut output, instruction.dst);
                    register(&mut output, instruction.src0);
                    let _ = write!(
                        output,
                        " {} order={}",
                        type_name(instruction.ty),
                        Ordered(instruction.opcode.byte_order()),
                    );
                }
                Opcode::Add
                | Opcode::And
                | Opcode::AtomicAddLittle
                | Opcode::AtomicAddBig
                | Opcode::AtomicAndLittle
                | Opcode::AtomicAndBig
                | Opcode::AtomicExchangeLittle
                | Opcode::AtomicExchangeBig
                | Opcode::AtomicOrLittle
                | Opcode::AtomicOrBig
                | Opcode::AtomicXorLittle
                | Opcode::AtomicXorBig
                | Opcode::CompareEq
                | Opcode::CompareGe
                | Opcode::CompareGt
                | Opcode::CompareLe
                | Opcode::CompareLt
                | Opcode::CompareNe
                | Opcode::Div
                | Opcode::Mul
                | Opcode::Or
                | Opcode::Rem
                | Opcode::ShiftLeft
                | Opcode::ShiftRight
                | Opcode::Sub
                | Opcode::Xor => {
                    register(&mut output, instruction.dst);
                    register(&mut output, instruction.src0);
                    register(&mut output, instruction.src1);
                    let _ = write!(output, " {}", type_name(instruction.ty));
                    if instruction.immediate != 0 {
                        let _ = write!(output, " +{}", instruction.immediate);
                    }
                }
                Opcode::Select => {
                    register(&mut output, instruction.dst);
                    register(&mut output, instruction.src0);
                    register(&mut output, instruction.src1);
                    register(&mut output, instruction.immediate as u16);
                    let _ = write!(output, " {}", type_name(instruction.ty));
                }
                Opcode::AtomicLoadLittle
                | Opcode::AtomicLoadBig
                | Opcode::LoadLittle
                | Opcode::LoadBig => {
                    register(&mut output, instruction.dst);
                    register(&mut output, instruction.src0);
                    let _ = write!(
                        output,
                        " {:+} {}",
                        instruction.immediate,
                        type_name(instruction.ty),
                    );
                }
                Opcode::MemoryGrow => {
                    register(&mut output, instruction.dst);
                    register(&mut output, instruction.src0);
                }
                Opcode::AtomicStoreLittle
                | Opcode::AtomicStoreBig
                | Opcode::StoreLittle
                | Opcode::StoreBig => {
                    register(&mut output, instruction.src0);
                    register(&mut output, instruction.src1);
                    let _ = write!(
                        output,
                        " {:+} {}",
                        instruction.immediate,
                        type_name(instruction.ty),
                    );
                }
                Opcode::Branch => {
                    let _ = write!(output, " ->{}", instruction.immediate);
                }
                Opcode::BranchIf => {
                    register(&mut output, instruction.src0);
                    let _ = write!(output, " ->{}", instruction.immediate);
                }
                Opcode::Call | Opcode::Syscall => {
                    register(&mut output, instruction.dst);
                    let _ = write!(
                        output,
                        " args=r{}..+{} id={}",
                        instruction.src0,
                        instruction.src1,
                        instruction.immediate,
                    );
                }
                Opcode::Return => register(&mut output, instruction.src0),
            }
            output.push('\n');
        }
        output.push_str("}\n");
    }
    output
}

/// Writes the executable image's own instruction stream.
///
/// The graph a Rust guest carries is one `PortableFallback` per function, so
/// the module disassembly above says nothing about what such a guest actually
/// executes. The image body is that program, and a reader who cannot see it
/// cannot tell an offloaded region from an interpreted one.
fn executable_image(output: &mut String, image: &crate::executable::Image) {
    for (index, function) in image.functions().iter().enumerate() {
        let _ = write!(
            output,
            "image {index} {} linkage={:?} conv={:?} params={} returns={}",
            function.name(),
            function.linkage(),
            function.call_conv(),
            function.params().len(),
            function.returns().len(),
        );
        match function.syscall_id() {
            Some(syscall) => {
                let _ = writeln!(output, " syscall={syscall}");
                continue;
            }
            None => {
                let _ = writeln!(output, " bytes={}", function.code_size());
            }
        }
        let mut pc = 0_u32;
        for instruction in function.instructions() {
            let _ = write!(output, "  {pc:04}: {:?}", instruction.opcode());
            for operand in instruction.operands() {
                let _ = write!(output, " {operand:02x}");
            }
            output.push('\n');
            pc += u32::from(instruction.advance());
        }
    }
}

/// Writes one register operand, spelling the unused sentinel as `_`.
///
/// Printing `r65535` instead would read as a real register that happens to be
/// out of range, and a reader comparing two disassemblies would not see that
/// the slot is empty by design.
fn register(output: &mut String, register: u16) {
    if register == UNUSED_REGISTER {
        output.push_str(" _");
    } else {
        let _ = write!(output, " r{register}");
    }
}

/// Spells a value type the way the textual form does.
///
/// Written out rather than derived from the `Debug` name, so that renaming a
/// variant does not silently change the disassembly text that tests and tools
/// compare against.
const fn type_name(ty: ValueType) -> &'static str {
    match ty {
        ValueType::F32 => "f32",
        ValueType::F64 => "f64",
        ValueType::I32 => "i32",
        ValueType::I64 => "i64",
        ValueType::U32 => "u32",
        ValueType::U64 => "u64",
        ValueType::V128 => "v128",
        ValueType::V256 => "v256",
        ValueType::V512 => "v512",
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec;

    use super::*;
    use crate::{Function, Instruction};

    /// Pins the two things a reader orients by -- which function is the entry
    /// and which registers an instruction touches -- because a disassembly
    /// that gets either wrong is worse than none.
    #[test]
    fn disassembly_names_registers_and_entry() {
        let mut module = Module::new(1);
        module.push_function(Function::new(
            "add",
            vec![ValueType::I64, ValueType::I64],
            Some(ValueType::I64),
            vec![ValueType::I64, ValueType::I64, ValueType::I64],
            vec![
                Instruction::binary(Opcode::Add, ValueType::I64, 2, 0, 1),
                Instruction::return_(ValueType::I64, 2),
            ],
        ));

        let text = disassemble(&module);
        assert!(text.contains("entry=0"));
        assert!(text.contains("Add r2 r0 r1 i64"));
    }

    /// The debug information is only useful if the program counter it names is
    /// the one the instruction actually has. This pins that correspondence,
    /// which no amount of well-formed output would otherwise demonstrate.
    #[test]
    fn disassembly_correlates_program_counters_with_source_locations() {
        let mut module = Module::new(1);
        let source = module.push_source(crate::Source::new(
            crate::SourceLanguage::Rust,
            "main.rs",
            b"fn answer() -> i64 { 42 }".as_slice(),
        ));
        let mut function = Function::new(
            "answer",
            vec![],
            Some(ValueType::I64),
            vec![ValueType::I64],
            vec![
                Instruction::constant(ValueType::I64, 0, 42),
                Instruction::return_(ValueType::I64, 0),
            ],
        );
        function.set_source(Some(source));
        function.push_location(crate::DebugLocation::new(0, source, 1, 22));
        module.push_function(function);

        let text = disassemble(&module);
        assert!(text.contains(".loc source=0 line=1 column=22\n  0000: Const"));
    }
}
