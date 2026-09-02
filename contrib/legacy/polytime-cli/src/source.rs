use alloc::{borrow::ToOwned, format, string::String, vec::Vec};
use core::fmt::Write;

use polyasm::Module;
use polytime_compiler::{
    emit::{RustEmitMode, RustEmitter},
    lower_module,
};
use polytime_frontend::{CompileOptions, Include, IncludeResolver};

use crate::{
    args::Language,
    error::{Error, Result},
};

/// The frontend's only filesystem `#include` resolver.
///
/// A quoted spelling searches the including unit's own directory first, then
/// every `-I` directory in order; an angled spelling searches only the `-I`
/// directories, so a freestanding `<stdint.h>` stays trivia. The spelling, not
/// the opened path, becomes the retained unit's identity, so recovery restores
/// the source tree the directive named.
pub struct Includes {
    directories: Vec<String>,
}

impl Includes {
    /// Builds the search path from one input file and every `-I` directory.
    pub fn new(input: &str, directories: &[String]) -> Self {
        let mut all = Vec::new();
        all.push(match input.rfind('/') {
            Some(cut) => input[..cut].to_owned(),
            None => String::from("."),
        });
        all.extend(directories.iter().cloned());
        Self { directories: all }
    }
}

impl IncludeResolver for Includes {
    fn resolve(&self, path: &str, angled: bool) -> Option<Include> {
        if path.is_empty() || path.starts_with('/') || path.contains("..") {
            return None;
        }
        let skip = usize::from(angled);
        for directory in self.directories.iter().skip(skip) {
            let opened = format!("{directory}/{path}");
            if let Ok(contents) =
                ::polytime_runtime::linux::read_to_string(&opened)
            {
                return Some(Include {
                    contents,
                    path: path.to_owned(),
                });
            }
        }
        None
    }
}

#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "cli_compile",
    level = tracing::Level::INFO,
    skip(source, resolver),
    err(Display),
))]
pub fn compile<R: IncludeResolver + ?Sized>(
    source: &str,
    language: Language,
    release: bool,
    resolver: &R,
) -> Result<Vec<u8>> {
    let options = if release {
        CompileOptions::release()
    } else {
        CompileOptions::debug()
    };

    macro_rules! compile_language {
        ($($variant:ident => $compiler:path),+ $(,)?) => {
            match language {
                $(Language::$variant => $compiler(source, options, resolver),)+
                // Rust names no preprocessor, so it opens no second unit.
                Language::Rust => {
                    ::polytime_frontend::compile_rust(source, options)
                }
            }
        };
    }

    let mut module = compile_language!(
        C => ::polytime_frontend::compile_c_with_includes,
        Cpp => ::polytime_frontend::compile_cpp_with_includes,
    )?;
    crate::always::derive_and_preserve(&mut module)?;
    Ok(::polyasm::encode(&module)?)
}

pub fn recover_rust(module: &Module) -> Result<String> {
    let graph = lower_module(module)?;
    let rust_sources = module
        .sources()
        .iter()
        .filter(|source| source.language() == ::polyasm::SourceLanguage::Rust)
        .count();
    let fallback = module.functions().iter().any(|function| {
        function.code().iter().any(|instruction| {
            instruction.opcode == ::polyasm::Opcode::PortableFallback
        })
    });
    let mut has_portable = false;
    let mut initialized_data = false;
    for section in module.sections().iter().filter(|section| {
        section.standardized_kind()
            == Some(::polyasm::SectionKind::PolytimeExecutable)
    }) {
        has_portable = true;
        let image = ::polyasm::executable::decode(section)
            .map_err(::polyasm::Error::from)?;
        initialized_data |=
            image.data().iter().any(|data| !data.bytes().is_empty());
    }

    let mut recovered = if rust_sources != 0 {
        RustEmitter.emit(&graph, RustEmitMode::ExactDebug)?
    } else if fallback || initialized_data {
        recover_portable_rust(module)?
    } else {
        match RustEmitter.emit(&graph, RustEmitMode::Structural) {
            Ok(recovered) => recovered,
            Err(_) if has_portable => recover_portable_rust(module)?,
            Err(error) => return Err(error.into()),
        }
    };
    if graph.debug.is_some() {
        append_debug_archive(module, &mut recovered)?;
    }
    Ok(recovered)
}

fn recover_portable_rust(module: &Module) -> Result<String> {
    let encoded = ::polyasm::encode(module)?;
    let _ = ::polytime_runtime::PortableArtifact::decode(&encoded)?;
    let mut recovered = String::from(
        "#![no_std]\n\n//! Executable structural recovery of a PolyASM artifact.\n//!\n//! This is the sole recovered source file. It deliberately reuses the\n//! authoritative no-std polytime-runtime portable engine instead of copying a\n//! second interpreter. Add polytime-runtime with default-features = false\n//! from this workspace (or the matching published version) to the consuming\n//! Cargo package.\n\nextern crate polytime_runtime;\n\n/// Exact canonical executable bytes from which this source was recovered.\npub const POLYASM_ARTIFACT: &[u8] = &[",
    );
    append_byte_values(&encoded, &mut recovered)?;
    recovered.push_str(
        "];\n\n/// Fixed linear-memory page count required by the recovered artifact.\n",
    );
    writeln!(
        recovered,
        "pub const POLYASM_MEMORY_PAGES: u32 = {};",
        module.memory_pages()
    )
    .map_err(|_| Error::message("recovered Rust output is too large"))?;
    writeln!(
        recovered,
        "/// Public module entry record.\npub const POLYASM_ENTRY: u32 = {};\n",
        module.entry()
    )
    .map_err(|_| Error::message("recovered Rust output is too large"))?;
    recovered.push_str(
        "/// Executes the embedded artifact using raw ABI bit patterns.\n\
         ///\n\
         /// memory must contain exactly POLYASM_MEMORY_PAGES 64-KiB pages.\n\
         /// host supplies only the artifact's declared numeric eDMA and ePipe\n\
         /// operations.\n\
         pub fn polyasm_invoke_entry<M, H>(\n\
             memory: M,\n\
             host: H,\n\
             args: &[u64],\n\
             limits: polytime_runtime::Limits,\n\
         ) -> polytime_runtime::Result<u64>\n\
         where\n\
             M: polytime_runtime::FixedMemory,\n\
             H: polytime_runtime::PortableHost,\n\
         {\n\
             let artifact =\n\
                 polytime_runtime::PortableArtifact::decode(POLYASM_ARTIFACT)?;\n\
             let mut instance = artifact.instantiate(memory, host)?;\n\
             instance.invoke_entry(args, limits)\n\
         }\n\n",
    );
    append_typed_portable_entry(module, &mut recovered)?;
    recovered.push_str(
        "/// (function record, executable record) pairs retained by the domain\n\
         /// graph as authoritative portable fallbacks.\n\
         pub const POLYASM_PORTABLE_FALLBACKS: &[(u32, u32)] = &[\n",
    );
    for (function, source) in module.functions().iter().enumerate() {
        for instruction in source.code() {
            if instruction.opcode == ::polyasm::Opcode::PortableFallback {
                let record =
                    u32::try_from(instruction.immediate).map_err(|_| {
                        Error::message("invalid portable fallback record")
                    })?;
                writeln!(recovered, "    ({function}, {record}),").map_err(
                    |_| Error::message("recovered Rust output is too large"),
                )?;
            }
        }
    }
    recovered.push_str(
        "];\n\n/// (record, symbol) inventory recovered from executable data.\n\
         pub const POLYASM_FUNCTIONS: &[(u32, &str)] = &[\n",
    );
    for (function, source) in module.functions().iter().enumerate() {
        writeln!(recovered, "    ({function}, {:?}),", source.name()).map_err(
            |_| Error::message("recovered Rust output is too large"),
        )?;
    }
    recovered.push_str("];\n");
    Ok(recovered)
}

fn append_typed_portable_entry(
    module: &Module,
    recovered: &mut String,
) -> Result<()> {
    let entry = module
        .functions()
        .get(module.entry() as usize)
        .ok_or_else(|| Error::message("module entry is missing"))?;
    recovered.push_str(
        "/// Executes the embedded artifact through its recovered typed entry.\n\
         pub fn polyasm_entry<M, H>(\n\
             memory: M,\n\
             host: H,\n",
    );
    for (index, ty) in entry.params().iter().enumerate() {
        writeln!(recovered, "    r{index}: {},", recovered_rust_type(*ty))
            .map_err(|_| {
                Error::message("recovered Rust output is too large")
            })?;
    }
    recovered.push_str("    limits: polytime_runtime::Limits,\n)");
    match entry.result() {
        Some(ty) => write!(
            recovered,
            " -> polytime_runtime::Result<{}>",
            recovered_rust_type(ty)
        ),
        None => recovered.write_str(" -> polytime_runtime::Result<()>"),
    }
    .map_err(|_| Error::message("recovered Rust output is too large"))?;
    recovered.push_str(
        "\nwhere\n\
             M: polytime_runtime::FixedMemory,\n\
             H: polytime_runtime::PortableHost,\n\
         {\n\
             let result = polyasm_invoke_entry(memory, host, &[\n",
    );
    for (index, ty) in entry.params().iter().enumerate() {
        writeln!(recovered, "        {},", recovered_argument(index, *ty))
            .map_err(|_| {
                Error::message("recovered Rust output is too large")
            })?;
    }
    recovered.push_str("    ], limits)?;\n    Ok(");
    recovered.push_str(match entry.result() {
        Some(::polyasm::ValueType::F32) => "f32::from_bits(result as u32)",
        Some(::polyasm::ValueType::F64) => "f64::from_bits(result)",
        Some(::polyasm::ValueType::I32) => "result as u32 as i32",
        Some(::polyasm::ValueType::I64) => "result as i64",
        Some(::polyasm::ValueType::U32) => "result as u32",
        Some(::polyasm::ValueType::U64) => "result",
        None => "()",
    });
    recovered.push_str(")\n}\n\n");
    Ok(())
}

fn recovered_argument(index: usize, ty: ::polyasm::ValueType) -> String {
    match ty {
        ::polyasm::ValueType::F32 => {
            ::alloc::format!("u64::from(r{index}.to_bits())")
        }
        ::polyasm::ValueType::F64 => ::alloc::format!("r{index}.to_bits()"),
        ::polyasm::ValueType::I32 => {
            ::alloc::format!("u64::from(r{index} as u32)")
        }
        ::polyasm::ValueType::I64 => ::alloc::format!("r{index} as u64"),
        ::polyasm::ValueType::U32 => ::alloc::format!("u64::from(r{index})"),
        ::polyasm::ValueType::U64 => ::alloc::format!("r{index}"),
    }
}

const fn recovered_rust_type(ty: ::polyasm::ValueType) -> &'static str {
    match ty {
        ::polyasm::ValueType::F32 => "f32",
        ::polyasm::ValueType::F64 => "f64",
        ::polyasm::ValueType::I32 => "i32",
        ::polyasm::ValueType::I64 => "i64",
        ::polyasm::ValueType::U32 => "u32",
        ::polyasm::ValueType::U64 => "u64",
    }
}

fn append_debug_archive(module: &Module, recovered: &mut String) -> Result<()> {
    recovered.push_str(
        "\n/// Byte-exact local Rust sources retained by this debug artifact.\n\
         /// The first tuple field is the original PolyASM source record.\n\
         /// Call str::as_bytes on the third field to recover the original\n\
         /// BOM, CRLF, UTF-8 identifiers, and all other source bytes.\n\
         pub const POLYASM_DEBUG_SOURCES: &[(u32, &str, &str)] = &[\n",
    );
    for (index, source) in module.sources().iter().enumerate() {
        if source.language() != ::polyasm::SourceLanguage::Rust {
            continue;
        }
        let rust = ::core::str::from_utf8(source.contents()).map_err(|_| {
            Error::message("recoverable Rust source is not valid UTF-8")
        })?;
        writeln!(recovered, "    ({index}, {:?}, {rust:?}),", source.path())
            .map_err(|_| {
                Error::message("recovered Rust output is too large")
            })?;
    }
    recovered.push_str(
        "];\n\n/// (function, bytecode_pc, source, line, column) identity table.\n\
         pub const POLYASM_DEBUG_LOCATIONS: &[(u32, u32, u32, u32, u32)] = &[\n",
    );
    for (function, source) in module.functions().iter().enumerate() {
        for location in source.locations() {
            let Some(debug_source) =
                module.sources().get(location.source as usize)
            else {
                return Err(Error::message(
                    "debug location refers to a missing source",
                ));
            };
            if debug_source.language() != ::polyasm::SourceLanguage::Rust {
                continue;
            }
            writeln!(
                recovered,
                "    ({function}, {}, {}, {}, {}),",
                location.pc, location.source, location.line, location.column
            )
            .map_err(|_| {
                Error::message("recovered Rust output is too large")
            })?;
        }
    }
    recovered.push_str("];\n");
    Ok(())
}

fn append_byte_values(bytes: &[u8], output: &mut String) -> Result<()> {
    for (index, byte) in bytes.iter().enumerate() {
        if index != 0 {
            output.push_str(", ");
        }
        write!(output, "{byte}").map_err(|_| {
            Error::message("recovered Rust output is too large")
        })?;
    }
    Ok(())
}

/// Recovers every retained unit as `(recorded path, exact bytes)`.
///
/// The primary translation unit comes first, then every unit a `#include`
/// opened, in the order the preprocessor opened them, so a C or C++ artifact
/// restores the `#include` lines and the files they named alike.
pub fn recover_units(module: &Module) -> Result<Vec<(String, String)>> {
    ::polyasm::verify(module)?;
    let primary = module
        .functions()
        .get(module.entry() as usize)
        .and_then(::polyasm::Function::source)
        .or_else(|| (!module.sources().is_empty()).then_some(0))
        .ok_or_else(|| {
            Error::message("module contains no recoverable source")
        })?;
    let mut units = Vec::new();
    for index in ::core::iter::once(primary).chain(
        (0..module.sources().len() as u32).filter(|index| *index != primary),
    ) {
        let source = module.sources().get(index as usize).ok_or_else(|| {
            Error::message("module contains no recoverable source")
        })?;
        let contents =
            ::core::str::from_utf8(source.contents()).map_err(|_| {
                Error::message("recoverable source is not valid UTF-8")
            })?;
        units.push((String::from(source.path()), String::from(contents)));
    }
    Ok(units)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use polytime_compiler::capability::ScopeKind;
    use polytime_frontend::NoIncludes;

    use super::*;

    fn assert_always_scope_roundtrip(language: Language, source: &str) {
        let bytes = compile(source, language, true, &NoIncludes).unwrap();
        let module = ::polyasm::decode(&bytes).unwrap();
        let reports = crate::always::derive(&module).unwrap();

        assert_eq!(reports.len(), module.functions().len());
        for (function, report) in module.functions().iter().zip(&reports) {
            assert!(report.scopes().len() >= 2);
            assert!(function.always_scopes().len() >= report.scopes().len());
            for (preserved, derived) in
                function.always_scopes().iter().zip(report.scopes())
            {
                assert_eq!(preserved.capabilities(), derived.capabilities());
                match derived.kind() {
                    ScopeKind::Closure => unreachable!(),
                    ScopeKind::Function => {
                        assert_eq!(
                            preserved.kind(),
                            ::polyasm::AlwaysScopeKind::Function
                        );
                        assert_eq!(preserved.block(), u32::MAX);
                        assert_eq!(preserved.instruction(), u32::MAX);
                    }
                    ScopeKind::Statement { block, instruction } => {
                        assert_eq!(
                            preserved.kind(),
                            ::polyasm::AlwaysScopeKind::Statement
                        );
                        assert_eq!(preserved.block(), block);
                        assert_eq!(preserved.instruction(), instruction);
                    }
                }
            }
        }
        assert_eq!(::polyasm::encode(&module).unwrap(), bytes);
    }

    #[test]
    fn compiles_c_and_cpp_source_languages() {
        for (language, source) in [
            (Language::C, "long add(long a, long b) { return a + b; }"),
            (Language::Cpp, "long add(long a, long b) { return a + b; }"),
        ] {
            let bytes = compile(source, language, true, &NoIncludes).unwrap();
            assert!(::polyasm::decode(&bytes).is_ok());
        }
    }

    #[test]
    fn c_frontend_preserves_always_scopes_roundtrip() {
        assert_always_scope_roundtrip(
            Language::C,
            "long add(long a, long b) { return a + b; }",
        );
    }

    #[test]
    fn cpp_frontend_preserves_always_scopes_roundtrip() {
        assert_always_scope_roundtrip(
            Language::Cpp,
            "long add(long a, long b) { return a + b; }",
        );
    }

    #[test]
    fn recovers_c_includes_and_cpp_source_exactly() {
        for (language, source) in [
            (
                Language::C,
                "#include <stdint.h>\nuint32_t answer(void) { return 42; }\n",
            ),
            (
                Language::Cpp,
                "#include <stdint.h>\nconstexpr uint32_t answer() noexcept { return 42; }\n",
            ),
        ] {
            let module = ::polyasm::decode(
                &compile(source, language, false, &NoIncludes).unwrap(),
            )
            .unwrap();
            let units = recover_units(&module).unwrap();
            assert_eq!(units.len(), 1);
            assert_eq!(units[0].1, source);
        }
    }

    /// One retained header restores byte-exactly beside its own unit.
    #[test]
    fn recovers_every_included_unit_byte_exactly() {
        struct OneHeader;

        const HEADER: &str =
            "#ifndef LANE_H\n#define LANE_H\n#define LANES 3\n#endif\n";
        const PRIMARY: &str = "#include <stdint.h>\n#include \"lane.h\"\n#include \"lane.h\"\nuint32_t blend(uint32_t a) { return a * LANES; }\n";

        impl IncludeResolver for OneHeader {
            fn resolve(
                &self,
                path: &str,
                angled: bool,
            ) -> Option<::polytime_frontend::Include> {
                (!angled && path == "lane.h").then(|| {
                    ::polytime_frontend::Include {
                        contents: String::from(HEADER),
                        path: String::from(path),
                    }
                })
            }
        }

        let bytes = compile(PRIMARY, Language::C, false, &OneHeader).unwrap();
        let module = ::polyasm::decode(&bytes).unwrap();
        let units = recover_units(&module).unwrap();

        assert_eq!(units.len(), 2);
        assert_eq!(units[0].0, "module.c");
        assert_eq!(units[0].1, PRIMARY);
        assert_eq!(units[1].0, "lane.h");
        assert_eq!(units[1].1, HEADER);

        // `lane_t` came from the header, and `LANES` folded to its literal.
        let function = &module.functions()[0];
        assert_eq!(function.params(), [::polyasm::ValueType::U32]);
        assert!(function.code().iter().any(|instruction| {
            instruction.opcode == ::polyasm::Opcode::Const
                && instruction.immediate == 3
        }));

        // The include guard kept the second `#include "lane.h"` from
        // redefining anything, and every location names a retained unit.
        assert_eq!(module.functions().len(), 1);
        assert!(function.locations().iter().all(|location| (location.source
            as usize)
            < module.sources().len()));
    }

    #[test]
    fn recovers_typed_structural_debug_and_release_rust() {
        let source = "pub fn identity(value: u64) -> u64 {\r\n    let restored_name: u64 = value;\r\n    restored_name\r\n}\r\n";
        let debug =
            ::polyasm::decode(&compile_test_rust(source, false)).unwrap();
        let recovered_debug = recover_rust(&debug).unwrap();
        assert!(recovered_debug.starts_with("#![no_std]"));
        assert!(recovered_debug.contains("polyasm_fn_0"));
        assert_ne!(recovered_debug, source);
        assert_eq!(debug.sources()[0].contents(), source.as_bytes());
        assert!(debug.functions().iter().all(|function| {
            function.locations().len() == function.code().len()
        }));

        let release =
            ::polyasm::decode(&compile_test_rust(source, true)).unwrap();
        assert!(release.sources().is_empty());
        assert!(
            release
                .functions()
                .iter()
                .all(|function| function.locations().is_empty())
        );
        let recovered = recover_rust(&release).unwrap();
        assert!(recovered.starts_with("#![no_std]"));
        assert!(recovered.contains("polyasm_fn_0"));
        assert!(recovered.contains("pub const POLYASM_ENTRY: u32 = 0;"));
        assert!(recovered.contains("pub fn polyasm_entry("));
    }

    #[test]
    fn release_portable_recovery_embeds_one_canonical_executable() {
        use polyasm::executable::{
            AbiParam, CallingConvention, Function as ExecutableFunction, Image,
            InstructionRecord, InstructionStream, Linkage, Opcode, ScalarType,
        };

        let mut module = Module::new(1);
        let mut function = ::polyasm::Function::new(
            "polyasm_entry",
            vec![::polyasm::ValueType::U64],
            Some(::polyasm::ValueType::U32),
            vec![::polyasm::ValueType::U64],
            vec![::polyasm::Instruction::portable_fallback(0)],
        );
        function.push_always_scope(::polyasm::AlwaysScope::new(
            ::polyasm::AlwaysScopeKind::Function,
            u32::MAX,
            u32::MAX,
            0,
        ));
        module.push_function(function);
        let mut image = Image::new(0);
        image.push_function(ExecutableFunction::defined(
            "polyasm_entry",
            Linkage::Export,
            CallingConvention::Fast,
            vec![AbiParam::normal(ScalarType::I64)],
            vec![AbiParam::normal(ScalarType::I32)],
            1,
            InstructionStream::new(&[
                InstructionRecord::new(Opcode::Xconst8, 3, 1, vec![0, 42])
                    .unwrap(),
                InstructionRecord::new(Opcode::Ret, 1, 1, vec![]).unwrap(),
            ])
            .unwrap(),
            vec![],
        ));
        module.push_section(::polyasm::executable::encode(&image).unwrap());

        let canonical = ::polyasm::encode(&module).unwrap();
        let recovered = recover_rust(&module).unwrap();
        let bytes = canonical
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(", ");

        assert!(recovered.starts_with("#![no_std]"));
        assert!(recovered.contains("PortableArtifact::decode"));
        assert_eq!(
            recovered.matches("extern crate polytime_runtime;").count(),
            1
        );
        assert!(recovered.contains("pub fn polyasm_invoke_entry<M, H>"));
        assert!(recovered.contains("pub fn polyasm_entry<M, H>"));
        assert!(recovered.contains("r0: u64"));
        assert!(recovered.contains("        r0,"));
        assert!(
            recovered.contains(") -> polytime_runtime::Result<u32>\nwhere")
        );
        assert!(recovered.contains("pub const POLYASM_PORTABLE_FALLBACKS"));
        assert!(recovered.contains("(0, 0)"));
        assert!(recovered.contains(&::alloc::format!(
            "pub const POLYASM_ARTIFACT: &[u8] = &[{bytes}]"
        )));
    }

    #[test]
    fn invalid_exact_debug_never_silently_downgrades() {
        let mut module = Module::new(1);
        let source = module.push_source(::polyasm::Source::new(
            ::polyasm::SourceLanguage::Rust,
            "invalid.rs",
            vec![0xff],
        ));
        let mut function = ::polyasm::Function::new(
            "value",
            vec![],
            Some(::polyasm::ValueType::I32),
            vec![::polyasm::ValueType::I32],
            vec![
                ::polyasm::Instruction::constant(
                    ::polyasm::ValueType::I32,
                    0,
                    2,
                ),
                ::polyasm::Instruction::return_(::polyasm::ValueType::I32, 0),
            ],
        );
        function.set_source(Some(source));
        let entry = module.push_function(function);
        module.set_entry(entry);

        assert!(recover_rust(&module).is_err());
    }

    fn compile_test_rust(source: &str, release: bool) -> Vec<u8> {
        let options = if release {
            CompileOptions::release()
        } else {
            CompileOptions::debug()
        };
        let mut module =
            ::polytime_frontend::compile_rust(source, options).unwrap();
        crate::always::derive_and_preserve(&mut module).unwrap();
        ::polyasm::encode(&module).unwrap()
    }
}
