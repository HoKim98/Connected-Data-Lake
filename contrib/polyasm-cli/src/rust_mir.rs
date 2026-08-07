//! Authoritative rustc MIR input for the PolyASM Rust target.

mod emitter;
mod model;
mod parser;
mod syntax;

use polyasm::{DebugLocation, Module, Source, SourceLanguage};

use crate::error::{Error, Result};

/// Lowers rustc textual MIR and optionally attaches original-source metadata.
///
/// `source` is deliberately consumed only after MIR parsing and graph
/// emission. It can therefore improve debug recovery but cannot alter the
/// executable graph.
pub(crate) fn compile(mir: &str, source: Option<&str>) -> Result<Module> {
    let program = parser::parse(mir)?;
    let mut module = emitter::emit(&program)?;
    if let Some(source) = source {
        attach_debug_source(&mut module, source);
        polyasm::verify(&module).map_err(|error| {
            Error::message(alloc::format!(
                "invalid Rust debug metadata: {error}"
            ))
        })?;
    }
    Ok(module)
}

fn attach_debug_source(module: &mut Module, source: &str) {
    let source_index = module.push_source(Source::new(
        SourceLanguage::Rust,
        "module.rs",
        source.as_bytes().to_vec(),
    ));
    for function in module.functions_mut() {
        let line = source_line(source, function.name());
        function.set_source(Some(source_index));
        for pc in 0..function.code().len() as u32 {
            function.push_location(DebugLocation::new(
                pc,
                source_index,
                line,
                1,
            ));
        }
    }
}

fn source_line(source: &str, name: &str) -> u32 {
    let name = name.rsplit("::").next().unwrap_or(name);
    let needle = alloc::format!("fn {name}");
    source
        .lines()
        .position(|line| line.contains(&needle))
        .and_then(|line| u32::try_from(line + 1).ok())
        .unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use polyasm::Opcode;

    use super::*;

    const MIR: &str = r#"fn polyasm_entry() -> u32 {
    let mut _0: u32;

    bb0: {
        _0 = const 42_u32;
        return;
    }
}
"#;

    #[test]
    fn source_is_debug_metadata_and_never_the_executable_authority() {
        let source = "pub fn polyasm_entry() -> u32 { 7 }";
        let module = compile(MIR, Some(source)).unwrap();
        assert_eq!(module.sources()[0].contents(), source.as_bytes());
        let constant = module.functions()[0]
            .code()
            .iter()
            .find(|instruction| instruction.opcode == Opcode::Const)
            .unwrap();
        assert_eq!(constant.immediate, 42);
        assert_eq!(module.functions()[0].locations().len(), 2);
    }

    #[test]
    fn release_mir_contains_no_source_metadata() {
        let module = compile(MIR, None).unwrap();
        assert!(module.sources().is_empty());
        assert!(module.functions()[0].locations().is_empty());
    }
}
