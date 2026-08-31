use std::{env, path::Path};

use wasm_direct_core::dylib::native::NativeWorkModule;

#[test]
fn emits_shared_object() {
    let (Ok(input), Ok(output)) =
        (env::var("POLY_AOT_INPUT"), env::var("POLY_AOT_OUTPUT"))
    else {
        return;
    };
    wasm_direct_dylib_polytime::compile_shared_object(
        Path::new(&input),
        Path::new(&output),
        "epipe",
        "fs",
        ::polytime_runtime::Limits::unmetered(8192),
    )
    .unwrap();
}

#[test]
fn opens_through_the_native_dylib_contract() {
    let Ok(output) = env::var("POLY_AOT_OUTPUT") else {
        return;
    };
    let path: wasm_direct_core::path::PathBuf =
        output.as_str().try_into().unwrap();
    let module =
        unsafe { NativeWorkModule::new(&path) }.expect("dlopen failed");
    let template = unsafe {
        module.get("epipe".to_string(), "fs".to_string())
    }
    .expect("vtable resolution failed");
    println!("resolved: {template:?}");
}
