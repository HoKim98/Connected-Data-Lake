use std::mem;

use criterion::{Criterion, criterion_group, criterion_main};
use wasm_direct_core::{
    default::TryDefault,
    dylib::handle::{GuestWorkHandleExt, TypedGuestWork},
    edma::tokio::LocalTokio,
    path::PathBuf,
    runtime::LocalRuntime,
};

#[inline(always)]
fn block_on_rt(f: impl FnOnce()) {
    let mut rt = LocalRuntime::try_default().unwrap();

    // Start a `tokio` module
    let module = LocalTokio::try_default().unwrap();
    rt.spawn_local_module(module).unwrap();

    let guard = rt.enter();
    f();
    drop(guard);
    drop(rt);
}

unsafe fn erase_lifetime_mut<'a, T>(x: &mut T) -> &'a mut T {
    unsafe { mem::transmute::<&mut T, &'a mut T>(x) }
}

fn bench_dylib(c: &mut Criterion) {
    // Native+dylib binary
    #[cfg(feature = "dylib-native")]
    c.bench_function("bench_dylib/native-dylib/empty", |b| unsafe {
        use wasm_direct_core::dylib::native::NativeWorkModule;

        let file = "../../target/release/libhello_world.so";
        let module = NativeWorkModule::new(file).unwrap();
        let template = module.get("env".into(), "bench-empty".into()).unwrap();
        let mut pool = template.create_pool();
        let mut instance: TypedGuestWork<(), u32, _> =
            pool.instantiate().typed().unwrap();

        block_on_rt(move || {
            b.iter(move || {
                let instance = erase_lifetime_mut(&mut instance);
                let future = instance();
                let output = LocalRuntime::block_on_over_guard(future).unwrap();
                assert_eq!(output, 42)
            })
        })
    });

    // Wasmer+wasm32 binary
    #[cfg(feature = "dylib-wasm-wasmer")]
    c.bench_function("bench_dylib/wasmer-wasm32/empty", |b| unsafe {
        use wasm_direct_core::dylib::wasmer::WasmerEngine;

        let file =
            "../../target/wasm32-unknown-unknown/release/hello_world.wasm";
        let engine = WasmerEngine::try_default().unwrap();
        let module = engine.load(file).unwrap();
        let template = module.get("env".into(), "bench-empty".into()).unwrap();
        let mut pool = template.create_pool_wasm32();
        let mut instance: TypedGuestWork<(), u32, _> =
            ::wasm_direct_core::block_on(async move {
                pool.instantiate().await.map_err(Into::into)
            })
            .typed()
            .unwrap();

        block_on_rt(move || {
            b.iter(move || {
                let instance = erase_lifetime_mut(&mut instance);
                let future = instance();
                let output = LocalRuntime::block_on_over_guard(future).unwrap();
                assert_eq!(output, 42)
            })
        })
    });

    // Wasmtime+wasm32 binary
    #[cfg(feature = "dylib-wasm-wasmtime")]
    c.bench_function("bench_dylib/wasmtime-wasm32/empty", |b| unsafe {
        use wasm_direct_core::dylib::wasmtime::WasmtimeEngine;

        let file: PathBuf =
            "../../target/wasm32-unknown-unknown/release/hello_world.wasm"
                .try_into()
                .unwrap();
        let engine = WasmtimeEngine::try_default().unwrap();
        let module = engine.load(file).unwrap();
        let template = module.get("env".into(), "bench-empty".into()).unwrap();
        let mut pool = template.create_pool_wasm32();
        let mut instance: TypedGuestWork<(), u32, _> =
            ::wasm_direct_core::block_on(async move {
                pool.instantiate().await.map_err(Into::into)
            })
            .typed()
            .unwrap();

        block_on_rt(move || {
            b.iter(move || {
                let instance = erase_lifetime_mut(&mut instance);
                let future = instance();
                let output = LocalRuntime::block_on_over_guard(future).unwrap();
                assert_eq!(output, 42)
            })
        })
    });
}

criterion_group!(benches, bench_dylib);
criterion_main!(benches);
