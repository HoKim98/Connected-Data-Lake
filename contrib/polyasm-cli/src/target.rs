use alloc::vec::Vec;

use crate::{error::Result, rust_mir};

/// Compiles Cargo Rust from rustc's authoritative MIR output.
pub fn compile_rust_with_mir(
    source: &str,
    mir: &str,
    release: bool,
) -> Result<Vec<u8>> {
    let module = rust_mir::compile(mir, (!release).then_some(source))?;
    Ok(polyasm::encode(&module)?)
}

#[cfg(test)]
mod tests {
    use std::{fs, path::PathBuf, process::Command, string::String};

    use polyasm::Opcode;
    use polyasm_runtime::{Interpreter, PAGE_SIZE, UnsupportedHost};

    use super::*;

    const MIR: &str = r#"fn polyasm_entry() -> u32 {
    let mut _0: u32;
    let mut _1: (u32, bool);

    bb0: {
        _1 = MulWithOverflow(const 6_u32, const 7_u32);
        assert(!move (_1.1: bool), "overflow") -> [success: bb1, unwind unreachable];
    }

    bb1: {
        _0 = move (_1.0: u32);
        return;
    }
}
"#;

    fn invoke_entry(module: &polyasm::Module) -> u32 {
        assert_eq!(module.memory_pages(), 1);
        let mut memory = [0_u8; PAGE_SIZE];
        Interpreter::with_parts(module, &mut memory, UnsupportedHost)
            .unwrap()
            .invoke_entry(&[])
            .unwrap()
            .unwrap()
            .as_u32(0, 0)
            .unwrap()
    }

    #[test]
    fn cargo_entry_is_lowered_from_checked_rustc_mir() {
        let source = "pub fn polyasm_entry() -> u32 { 999 }";
        let module = polyasm::decode(
            &compile_rust_with_mir(source, MIR, false).unwrap(),
        )
        .unwrap();
        assert_eq!(
            module.functions()[module.entry() as usize].name(),
            "polyasm_entry"
        );
        assert_eq!(module.sources()[0].contents(), source.as_bytes());
        assert!(
            module.functions()[0]
                .code()
                .iter()
                .any(|instruction| instruction.opcode == Opcode::Const
                    && instruction.immediate == 42)
        );
        assert_eq!(invoke_entry(&module), 42);
    }

    #[test]
    fn release_target_omits_debug_source_but_keeps_mir_semantics() {
        let module = polyasm::decode(
            &compile_rust_with_mir(
                "pub fn polyasm_entry() -> u32 { 1 }",
                MIR,
                true,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(module.sources().is_empty());
        assert_eq!(module.functions()[0].name(), "polyasm_entry");
    }

    #[test]
    fn actual_rustc_mir_drives_control_flow_and_arithmetic() {
        let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rust_mir_control.rs");
        for release in [false, true] {
            let profile = if release { "release" } else { "debug" };
            let mir = std::env::temp_dir().join(alloc::format!(
                "polyasm-rustc-mir-{}-{profile}.mir",
                std::process::id(),
            ));
            let mut rustc = Command::new("rustc");
            rustc
                .args([
                    "--crate-name=polyasm_rust_mir_control",
                    "--crate-type=bin",
                    "--target=wasm32-unknown-unknown",
                    "-Cpanic=abort",
                ])
                .arg(alloc::format!("--emit=mir={}", mir.display()));
            if release {
                rustc.arg("-O");
            }
            let output = rustc.arg(&source).output().unwrap();
            assert!(
                output.status.success(),
                "rustc MIR generation failed: {}",
                String::from_utf8_lossy(&output.stderr),
            );
            let mir_source = fs::read_to_string(&mir).unwrap();
            let rust_source = fs::read_to_string(&source).unwrap();
            let bytecode =
                compile_rust_with_mir(&rust_source, &mir_source, release)
                    .unwrap();
            let module = polyasm::decode(&bytecode).unwrap();
            assert_eq!(module.sources().is_empty(), release);
            if !release {
                assert!(
                    module.functions()[0]
                        .code()
                        .iter()
                        .any(|instruction| instruction.opcode
                            == Opcode::BranchIf)
                );
                assert!(
                    module.functions()[0]
                        .code()
                        .iter()
                        .any(|instruction| instruction.opcode == Opcode::Add)
                );
            }
            assert_eq!(invoke_entry(&module), 42);
            fs::remove_file(&mir).unwrap();
        }
    }
}
