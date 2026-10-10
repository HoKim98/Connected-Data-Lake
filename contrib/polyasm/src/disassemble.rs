//! The deterministic textual form of a PolyASM module.

use alloc::string::String;
use core::fmt::{self, Debug, Display, Write};

use crate::{Module, Opcode, Register, SectionKind, ValueType};

/// How an optional value is spelled in a disassembly, `none` for an absent
/// value.
///
/// A disassembly is read by a person, so absence takes a word: an opcode with
/// zero byte order and a module with zero entries each print `none`, in place
/// of a reserved ordinal such as `4294967295` the reader would have to decode.
struct OrNone<T>(Option<T>);

impl<T: Debug> Display for OrNone<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            None => f.write_str("none"),
            Some(value) => write!(f, "{value:?}"),
        }
    }
}

/// A disassembly under construction, whose writes always succeed.
///
/// [`Write`] for [`String`] answers a `Result` whose error arm a
/// growable buffer leaves empty, so a discarded value at every call site
/// carries zero facts about the dump. The one failure that reaches a sink is a
/// [`Display`] implementation failing to format, and that failure
/// belongs in the text where the reader of the dump sees it, because the
/// bytes it would have produced are missing from the line either way.
struct Dump(String);

impl Dump {
    /// Appends formatted text, spelling a formatting failure in place.
    fn part(&mut self, args: fmt::Arguments<'_>) {
        if self.0.write_fmt(args).is_err() {
            self.0.push_str("unformattable");
        }
    }

    /// Appends formatted text and closes the line.
    fn line(&mut self, args: fmt::Arguments<'_>) {
        self.part(args);
        self.0.push('\n');
    }

    /// Appends text that carries zero formatting arguments.
    fn text(&mut self, value: &str) {
        self.0.push_str(value);
    }

    /// Answers the accumulated disassembly.
    fn into_string(self) -> String {
        self.0
    }
}

/// Produces a deterministic, AI-readable PolyASM disassembly.
#[cfg_attr(feature = "tracing", ::wasm_direct_core::tracing::instrument(
    name = "disassemble_module",
    level = Level::INFO,
    skip(module),
))]
pub fn disassemble(module: &Module) -> String {
    let mut output = Dump(String::new());
    output.line(format_args!(
        "poly.module memory={} entry={} functions={} sources={}",
        module.memory_bytes,
        OrNone(module.entry),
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
                OrNone(image.entry()),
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
            None => output.text(") {\n"),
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
                        OrNone(instruction.opcode.byte_order()),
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
                    output.part(format_args!(" id={}", instruction.immediate));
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
/// the module disassembly above stays silent about what such a guest actually
/// executes. The image body is that program, and a reader tells an offloaded
/// region from an interpreted one by reading it.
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
/// The empty case is [`None`], so the branch is over the operand's own shape
/// and every printed register is a real one.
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
/// Written out in full, so the disassembly text stays fixed across variant
/// renames for the tools that read it.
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
