use std::{env, path::Path};

use wasm_direct_core::dylib::native::NativeWorkModule;

#[test]
fn emits_shared_object() {
    let (Ok(input), Ok(output)) =
        (env::var("POLY_AOT_INPUT"), env::var("POLY_AOT_OUTPUT"))
    else {
        return;
    };
    let stem = stem_of(&input);
    let exported: Vec<String> = wasm_direct_dylib_polytime::Work::roles()
        .iter()
        .map(|role| {
            ::wasm_direct_core::dylib::get_symbol(
                &stem,
                &stem,
                wasm_direct_dylib_polytime::Work::kind(*role),
            )
        })
        .collect();
    wasm_direct_dylib_polytime::compile_shared_object(
        Path::new(&input),
        Path::new(&output),
        &exported,
        emitter(),
        ::polytime_runtime::JitLoweringOptions::default(),
    )
    .unwrap();
}

#[test]
fn opens_through_the_native_dylib_contract() {
    let (Ok(input), Ok(output)) =
        (env::var("POLY_AOT_INPUT"), env::var("POLY_AOT_OUTPUT"))
    else {
        return;
    };
    let stem = stem_of(&input);
    let path: wasm_direct_core::path::PathBuf =
        output.as_str().try_into().unwrap();
    let module =
        unsafe { NativeWorkModule::new(&path) }.expect("dlopen failed");
    let template = unsafe { module.get(stem.clone(), stem) }
        .expect("vtable resolution failed");
    println!("resolved: {template:?}");
}

/// Answers which lowering this run emits the shared object through.
///
/// Read from the same environment variable the engine's own flag reads, so a
/// test and a run select the route the same way and neither has a spelling of
/// its own.
fn emitter() -> wasm_direct_dylib_polytime::Emitter {
    match env::var("POLYTIME_EMITTER").as_deref() {
        Ok("machine-host") => wasm_direct_dylib_polytime::Emitter::MachineHost,
        _ => wasm_direct_dylib_polytime::Emitter::Jit,
    }
}

/// Answers the namespace and name a guest's symbols were emitted under.
///
/// The emitter derives both from the artifact's own file stem with
/// underscores spelled as dashes, so a test that wants to resolve a symbol
/// has to spell it the same way rather than naming a guest it happens to
/// know.
fn stem_of(input: &str) -> String {
    Path::new(input)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .expect("the input names a file")
        .replace('_', "-")
}
