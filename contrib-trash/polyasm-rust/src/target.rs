use std::path::{Path, PathBuf};

use rustc_session::EarlyDiagCtxt;
use rustc_target::json::ToJson;
use rustc_target::spec::{Arch, CfgAbi, Target};

pub const POLYASM_TARGET_TUPLES: &[&str] = &[
    "polyasm-unknown-unknown",
    "polyasm32-unknown-unknown",
    "polyasm64-unknown-unknown",
];
pub const POLYASM_UNFIXED_TUPLE: &str = "polyasm-unknown-unknown";
pub const POLYASM_PORT_TUPLE: &str = "polyasm64-unknown-unknown";

pub fn print_info(sess: &rustc_session::Session, request: &rustc_session::config::PrintRequest, output: &mut String) {
    use rustc_session::config::PrintKind;
    match request.kind {
        PrintKind::TargetList => {
            let mut names: Vec<_> = output.lines().chain(POLYASM_TARGET_TUPLES.iter().copied()).collect();
            names.sort_unstable();
            names.dedup();
            *output = names.join("\n") + "\n";
        }
        PrintKind::AllTargetSpecsJson => {
            let mut targets: serde_json::Value = serde_json::from_str(output).unwrap();
            let early = EarlyDiagCtxt::new(sess.opts.error_format);
            for &name in POLYASM_TARGET_TUPLES {
                targets[name] = serde_json::from_str(&load(&assets(), name, &early).to_json().to_string()).unwrap();
            }
            *output = serde_json::to_string_pretty(&targets).unwrap() + "\n";
        }
        _ => {}
    }
}

pub fn assets() -> PathBuf {
    if let Some(path) = std::env::var_os("POLYASM_RUST_ROOT") {
        return path.into();
    }
    if let Ok(executable) = std::env::current_exe()
        && let Some(directory) = executable.parent()
    {
        let installed = directory.join("../lib/polyasm-rust");
        if installed.join("targets").is_dir() {
            return installed;
        }
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

pub fn load(root: &Path, name: &str, early: &EarlyDiagCtxt) -> Target {
    let path = root.join("targets").join(format!("{name}.json"));
    let source = std::fs::read_to_string(&path).unwrap_or_else(|error| {
        early.early_fatal(format!("reading target {}: {error}", path.display()))
    });
    let mut source: serde_json::Value = serde_json::from_str(&source).unwrap_or_else(|error| {
        early.early_fatal(format!("reading target {}: {error}", path.display()))
    });
    source["arch"] = if name == POLYASM_PORT_TUPLE { "wasm64" } else { "wasm32" }.into();
    source["abi"] = "".into();
    let (mut target, _) = Target::from_json(&source.to_string()).unwrap_or_else(|error| {
        early.early_fatal(format!("loading target {}: {error}", path.display()))
    });
    target.arch = Arch::Other("polyasm".into());
    target.cfg_abi = CfgAbi::Other("polyasm".into());
    target.obj_is_bitcode = true;
    target
}
