extern crate alloc;

use alloc::string::String;
use core::fmt::Write;

use crate::{ByteOrder, Module, Opcode, Register, SectionKind, ValueType};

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

/// A disassembly under construction, whose writes answer no error.
///
/// [`core::fmt::Write`] for [`String`] answers a `Result` whose error arm a
/// growable buffer leaves empty, so a discarded value at every call site
/// carries no fact about the dump. The one failure that reaches a sink is a
/// [`core::fmt::Display`] implementation refusing to format, and that refusal
/// belongs in the text where the reader of the dump sees it, because the
/// bytes it would have produced are missing from the line either way.
struct Dump(String);

impl Dump {
    /// Appends formatted text, spelling a formatting refusal in place.
    fn part(&mut self, args: ::core::fmt::Arguments<'_>) {
        match self.0.write_fmt(args) {
            Ok(()) => (),
            Err(::core::fmt::Error) => self.0.push_str("unformattable"),
        }
    }

    /// Appends formatted text and closes the line.
    fn line(&mut self, args: ::core::fmt::Arguments<'_>) {
        self.part(args);
        self.0.push('\n');
    }

    /// Appends text that carries no formatting arguments.
    fn text(&mut self, value: &str) {
        self.0.push_str(value);
    }

    /// Answers the accumulated disassembly.
    fn into_string(self) -> String {
        self.0
    }
}

/// Produces a deterministic, AI-readable PolyASM disassembly.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "disassemble_module",
    level = tracing::Level::INFO,
    skip(module),
))]
pub fn disassemble(module: &Module) -> String {
    let mut output = Dump(String::new());
    output.line(format_args!(
        "poly.module memory={} entry={} functions={} sources={}",
        module.memory_bytes,
        Named(module.entry),
        module.functions.len(),
        module.sources.len(),
    ));

    for section in &module.sections {
        if section.standardized_kind() != SectionKind::PolytimeExecutable {
            continue;
        }
        if let Ok(image) = crate::executable::decode(section) {
            output.line(format_args!(
                "poly.executable entry={} functions={} data={}",
                Named(image.entry()),
                image.functions().len(),
                image.data().len(),
            ));
            executable_image(&mut output, &image);
        } else {
            output.text("poly.executable invalid\n");
        }
    }

    for (index, source) in module.sources.iter().enumerate() {
        output.line(format_args!(
            "source {index} {:?} path={:?} bytes={}",
            source.language,
            source.path,
            source.contents.len(),
        ));
    }
    for (index, function) in module.functions.iter().enumerate() {
        output.part(format_args!("fn {index} {}(", function.name()));
        for (param, ty) in function.params().iter().enumerate() {
            if param > 0 {
                output.text(", ");
            }
            output.part(format_args!("r{param}:{}", type_name(*ty)));
        }
        match function.result() {
            Some(result) => {
                output.line(format_args!(") -> {} {{", type_name(result)));
            }
            None => output.text(
                ") {
",
            ),
        }

        for (register, ty) in function.registers().iter().enumerate() {
            if register >= function.params().len() {
                output.line(format_args!(
                    "  .register r{register}:{}",
                    type_name(*ty),
                ));
            }
        }
        if let Some(source) = function.source() {
            output.line(format_args!("  .source {source}"));
        }
        for hint in function.hints() {
            output.line(format_args!(
                "  .hint {:?} {}..{} value={}",
                hint.kind, hint.start, hint.end, hint.value,
            ));
        }
        let mut locations = function.locations().iter().peekable();
        for (pc, instruction) in function.code().iter().enumerate() {
            let counter = u32::try_from(pc).ok();
            while locations.peek().is_some_and(|location| {
                counter.is_some_and(|pc| location.pc < pc)
            }) {
                locations.next();
            }
            while let Some(location) =
                locations.next_if(|location| counter == Some(location.pc))
            {
                output.line(format_args!(
                    "  .loc source={} line={} column={}",
                    location.source, location.line, location.column,
                ));
            }
            output.part(format_args!("  {pc:04}: {:?}", instruction.opcode));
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
                    output.part(format_args!(
                        " function={}",
                        instruction.immediate
                    ));
                }
                Opcode::Const => {
                    register(&mut output, instruction.dst);
                    output.part(format_args!(
                        " {} 0x{:016x}",
                        type_name(instruction.ty),
                        instruction.immediate.cast_unsigned(),
                    ));
                }
                Opcode::Move | Opcode::Neg | Opcode::Not => {
                    register(&mut output, instruction.dst);
                    register(&mut output, instruction.src0);
                    output.part(format_args!(" {}", type_name(instruction.ty)));
                }
                Opcode::ReinterpretLittle | Opcode::ReinterpretBig => {
                    register(&mut output, instruction.dst);
                    register(&mut output, instruction.src0);
                    output.part(format_args!(
                        " {} order={}",
                        type_name(instruction.ty),
                        Ordered(instruction.opcode.byte_order()),
                    ));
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
                    output.part(format_args!(" {}", type_name(instruction.ty)));
                    if instruction.immediate != 0 {
                        output
                            .part(format_args!(" +{}", instruction.immediate));
                    }
                }
                Opcode::AtomicLoadLittle
                | Opcode::AtomicLoadBig
                | Opcode::LoadLittle
                | Opcode::LoadBig => {
                    register(&mut output, instruction.dst);
                    register(&mut output, instruction.src0);
                    output.part(format_args!(
                        " {:+} {}",
                        instruction.immediate,
                        type_name(instruction.ty),
                    ));
                }
                Opcode::AtomicStoreLittle
                | Opcode::AtomicStoreBig
                | Opcode::StoreLittle
                | Opcode::StoreBig => {
                    register(&mut output, instruction.src0);
                    register(&mut output, instruction.src1);
                    output.part(format_args!(
                        " {:+} {}",
                        instruction.immediate,
                        type_name(instruction.ty),
                    ));
                }
                Opcode::Branch => {
                    output.part(format_args!(" ->{}", instruction.immediate));
                }
                Opcode::BranchIf => {
                    register(&mut output, instruction.src0);
                    output.part(format_args!(" ->{}", instruction.immediate));
                }
                Opcode::Call | Opcode::Syscall => {
                    register(&mut output, instruction.dst);
                    register(&mut output, instruction.src0);
                    output.part(format_args!(" id={}", instruction.immediate,));
                }
                Opcode::Return => register(&mut output, instruction.src0),
            }
            output.text("\n");
        }
        output.text("}\n");
    }
    output.into_string()
}

/// Writes the executable image's own instruction stream.
///
/// The graph a Rust guest carries is one `PortableFallback` per function, so
/// the module disassembly above says nothing about what such a guest actually
/// executes. The image body is that program, and a reader who cannot see it
/// cannot tell an offloaded region from an interpreted one.
fn executable_image(output: &mut Dump, image: &crate::executable::Image) {
    for (index, function) in image.functions().iter().enumerate() {
        output.part(format_args!(
            "image {index} {} linkage={:?} conv={:?} params={} returns={}",
            function.name(),
            function.linkage(),
            function.call_conv(),
            function.params().len(),
            function.returns().len(),
        ));
        match function.syscall_id() {
            Some(syscall) => {
                output.line(format_args!(" syscall={syscall}"));
                continue;
            }
            None => {
                output.line(format_args!(" bytes={}", function.code_size()));
            }
        }
        let mut pc = 0_u32;
        for instruction in function.instructions() {
            output.part(format_args!("  {pc:04}: {:?}", instruction.opcode()));
            for operand in instruction.operands() {
                output.part(format_args!(" {operand:02x}"));
            }
            output.text("\n");
            pc += u32::from(instruction.advance());
        }
    }
}

/// Writes one register operand, spelling an empty slot as `_`.
///
/// Printing `r65535` instead would read as a real register that happens to be
/// out of range, and a reader comparing two disassemblies would not see that
/// the slot is empty by design. The empty case is now [`None`] rather than a
/// number compared against a sentinel, so the branch is over the operand's own
/// shape and there is nowhere left for a reserved number to be printed as a
/// register.
fn register(output: &mut Dump, operand: Option<Register>) {
    match operand {
        Some(register) => {
            output.part(format_args!(" r{}", register.number()));
        }
        None => output.text(" _"),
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

    use alloc::{string::String, vec, vec::Vec};

    use super::*;
    use crate::{Definition, Function, Instruction};

    /// Pins the two things a reader orients by (which function is the entry and
    /// which registers an instruction touches), because a disassembly that gets
    /// either wrong is worse than none.
    #[test]
    fn disassembly_names_registers_and_entry() {
        let mut module = Module {
            entry: Some(0),
            functions: Vec::new(),
            memory_bytes: 1,
            sections: Vec::new(),
            sources: Vec::new(),
        };
        let index = module
            .push_function(Function::defined(Definition {
                code: vec![
                    Instruction {
                        opcode: Opcode::Add,
                        ty: ValueType::I64,
                        dst: Register::named(2),
                        src0: Register::named(0),
                        src1: Register::named(1),
                        immediate: 0,
                    },
                    Instruction {
                        opcode: Opcode::Return,
                        ty: ValueType::I64,
                        dst: None,
                        src0: Register::named(2),
                        src1: None,
                        immediate: 0,
                    },
                ],
                name: String::from("add"),
                params: vec![ValueType::I64, ValueType::I64],
                registers: vec![ValueType::I64, ValueType::I64, ValueType::I64],
                result: Some(ValueType::I64),
            }))
            .expect("a fresh module has room for one function");
        assert_eq!(index, 0);

        let text = disassemble(&module);
        assert!(text.contains("entry=0"));
        assert!(text.contains("Add r2 r0 r1 i64"));
    }

    /// The debug information is only useful if the program counter it names is
    /// the one the instruction actually has. This pins that correspondence,
    /// which no amount of well-formed output would otherwise demonstrate.
    #[test]
    fn disassembly_correlates_program_counters_with_source_locations() {
        let mut module = Module {
            entry: Some(0),
            functions: Vec::new(),
            memory_bytes: 1,
            sections: Vec::new(),
            sources: Vec::new(),
        };
        let source = module
            .push_source(crate::Source {
                contents: b"fn answer() -> i64 { 42 }".to_vec(),
                language: crate::SourceLanguage::Rust,
                path: String::from("main.rs"),
            })
            .expect("a fresh module has room for one source");
        let mut function = Function::defined(Definition {
            code: vec![
                Instruction {
                    opcode: Opcode::Const,
                    ty: ValueType::I64,
                    dst: Register::named(0),
                    src0: None,
                    src1: None,
                    immediate: 42,
                },
                Instruction {
                    opcode: Opcode::Return,
                    ty: ValueType::I64,
                    dst: None,
                    src0: Register::named(0),
                    src1: None,
                    immediate: 0,
                },
            ],
            name: String::from("answer"),
            params: vec![],
            registers: vec![ValueType::I64],
            result: Some(ValueType::I64),
        });
        function.set_source(Some(source));
        function.push_location(crate::DebugLocation {
            column: 22,
            line: 1,
            pc: 0,
            source,
        });
        let index = module
            .push_function(function)
            .expect("a fresh module has room for one function");
        assert_eq!(index, 0);

        let text = disassemble(&module);
        assert!(text.contains(".loc source=0 line=1 column=22\n  0000: Const"));
    }

    /// A [`core::fmt::Display`] implementation that refuses leaves the line
    /// short, and the dump says so where the bytes stop. Dropping the `Result`
    /// instead would let a truncated disassembly read as a whole one, which is
    /// the failure a reader of a dump has no other way to see.
    #[test]
    fn dump_spells_a_formatting_refusal() {
        struct Refuses;

        impl ::core::fmt::Display for Refuses {
            fn fmt(
                &self,
                _: &mut ::core::fmt::Formatter<'_>,
            ) -> ::core::fmt::Result {
                Err(::core::fmt::Error)
            }
        }

        let refuses = Refuses;
        let mut dump = Dump(String::new());
        dump.line(format_args!("value={refuses}"));
        assert_eq!(dump.into_string(), "value=unformattable\n");
    }
}
