use alloc::{string::String, vec::Vec};

use polyasm::Module;
use polyasm_compiler::{
    emit::{RustEmitMode, RustEmitter},
    lower_module,
};
use polyasm_frontend::CompileOptions;

use crate::{
    args::Language,
    error::{Error, Result},
};

pub fn compile(
    source: &str,
    language: Language,
    release: bool,
) -> Result<Vec<u8>> {
    let options = if release {
        CompileOptions::release()
    } else {
        CompileOptions::debug()
    };

    macro_rules! compile_language {
        ($language:expr; $($variant:ident => $compiler:path),+ $(,)?) => {
            match $language {
                $(Language::$variant => $compiler(source, options),)+
            }
        };
    }

    let module = compile_language!(language;
        C => polyasm_frontend::compile_c,
        Cpp => polyasm_frontend::compile_cpp,
        Rust => polyasm_frontend::compile_rust,
    )?;
    Ok(polyasm::encode(&module)?)
}

pub fn recover_rust(module: &Module) -> Result<String> {
    let graph = lower_module(module)?;
    let mode = if graph.debug.is_some() {
        RustEmitMode::ExactDebug
    } else {
        RustEmitMode::Structural
    };
    Ok(RustEmitter.emit(&graph, mode)?)
}

/// Recovers the exact debug-profile source for Rust, C, or C++.
pub fn recover_source(module: &Module) -> Result<String> {
    polyasm::verify(module)?;
    let source = module
        .functions()
        .get(module.entry() as usize)
        .and_then(polyasm::Function::source)
        .or_else(|| (!module.sources().is_empty()).then_some(0))
        .and_then(|index| module.sources().get(index as usize))
        .ok_or_else(|| {
            Error::message("module contains no recoverable source")
        })?;
    core::str::from_utf8(source.contents())
        .map(String::from)
        .map_err(|_| Error::message("recoverable source is not valid UTF-8"))
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn compiles_all_source_languages() {
        for (language, source) in [
            (Language::C, "long add(long a, long b) { return a + b; }"),
            (Language::Cpp, "long add(long a, long b) { return a + b; }"),
            (
                Language::Rust,
                "pub fn add(a: i64, b: i64) -> i64 { a + b }",
            ),
        ] {
            let bytes = compile(source, language, true).unwrap();
            assert!(polyasm::decode(&bytes).is_ok());
        }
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
            let module =
                polyasm::decode(&compile(source, language, false).unwrap())
                    .unwrap();
            assert_eq!(recover_source(&module).unwrap(), source);
        }
    }

    #[test]
    fn recovers_exact_debug_and_structural_release_rust() {
        let source = "pub fn identity(value: u64) -> u64 {\r\n    let restored_name: u64 = value;\r\n    restored_name\r\n}\r\n";
        let debug =
            polyasm::decode(&compile(source, Language::Rust, false).unwrap())
                .unwrap();
        assert_eq!(recover_rust(&debug).unwrap(), source);
        assert_eq!(debug.sources()[0].contents(), source.as_bytes());
        assert!(debug.functions().iter().all(|function| {
            function.locations().len() == function.code().len()
        }));

        let release =
            polyasm::decode(&compile(source, Language::Rust, true).unwrap())
                .unwrap();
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
    }

    #[test]
    fn invalid_exact_debug_never_silently_downgrades() {
        let mut module = Module::new(1);
        let source = module.push_source(polyasm::Source::new(
            polyasm::SourceLanguage::Rust,
            "invalid.rs",
            vec![0xff],
        ));
        let mut function = polyasm::Function::new(
            "value",
            vec![],
            Some(polyasm::ValueType::I32),
            vec![polyasm::ValueType::I32],
            vec![
                polyasm::Instruction::constant(polyasm::ValueType::I32, 0, 2),
                polyasm::Instruction::return_(polyasm::ValueType::I32, 0),
            ],
        );
        function.set_source(Some(source));
        let entry = module.push_function(function);
        module.set_entry(entry);

        assert!(recover_rust(&module).is_err());
    }
}
