use wasm_direct_core::{
    default::TryDefault,
    dylib::{
        handle::{GuestWorkHandleExt, TypedGuestWork},
        native::NativeWorkModule,
        wasmer::WasmerEngine,
        wasmtime::WasmtimeEngine,
    },
    main,
    path::PathBuf,
    result::Result,
};

#[main]
async fn main() -> Result<()> {
    // Host call
    unsafe {
        let file = "target/debug/libhello_world.so";
        let module = NativeWorkModule::new(file).unwrap();
        let template = module.get("env".into(), "foo".into()).unwrap();
        let mut pool = template.create_pool();

        // Call
        let mut instance: TypedGuestWork<(), u32, _> =
            pool.instantiate().typed().unwrap();
        let instance = &mut instance;
        let output = instance().await.unwrap();
        assert_eq!(output, 42);

        // Call once more
        let output = instance().await.unwrap();
        assert_eq!(output, 42);
    }

    // Wasmer+wasm32 call
    {
        let file = "target/wasm32-unknown-unknown/debug/hello_world.wasm";
        let engine = WasmerEngine::try_default().unwrap();
        let module = engine.load(file).unwrap();
        let template = module.get("env".into(), "foo".into()).unwrap();
        let mut pool = template.create_pool_wasm32();

        // Call
        let mut instance: TypedGuestWork<(), u32, _> =
            pool.instantiate().await.unwrap().typed().unwrap();
        let instance = &mut instance;
        let output = instance().await.unwrap();
        assert_eq!(output, 42);

        // Call once more
        let output = instance().await.unwrap();
        assert_eq!(output, 42);
    }

    // Wasmtime+wasm32 call
    {
        let file: PathBuf =
            "target/wasm32-unknown-unknown/debug/hello_world.wasm"
                .try_into()
                .unwrap();
        let engine = WasmtimeEngine::try_default().unwrap();
        let module = engine.load(&file).unwrap();
        let template = module.get("env".into(), "foo".into()).unwrap();
        let mut pool = template.create_pool_wasm32();

        // Call
        let mut instance: TypedGuestWork<(), u32, _> =
            pool.instantiate().unwrap().typed().unwrap();
        let instance = &mut instance;
        let output = instance().await.unwrap();
        assert_eq!(output, 42);

        // Call once more
        let output = instance().await.unwrap();
        assert_eq!(output, 42);
    }
    Ok(())
}
