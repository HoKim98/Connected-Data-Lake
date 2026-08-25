cfg_select! {
    feature = "dylib-wasm-wasmer" => {
        mod wasm;
        pub use self::wasm::{
            WasmWork, WasmWorkInstance, WasmWorkModule, WasmWorkPool,
            WasmWorkTemplate,
        };
    },
    _ => {},
}

mod linker;
pub use self::linker::WasmLinker;

use core::{fmt, marker::PhantomData};

use wasmer::Engine;

use crate::{result::Result, runtime};

/// An enumeration for supported [`WasmerEngine`] backends.
pub enum WasmerBackend {
    /// A `Cranelift` compiler backend.
    #[cfg(feature = "wasmer-compiler-cranelift")]
    Cranelift,
    /// An `LLVM` compiler backend.
    #[cfg(feature = "wasmer-compiler-llvm")]
    LLVM,
    /// A `WAMR` runtime backend.
    #[cfg(feature = "wasmer-runtime-wamr")]
    Wamr,
}

/// A global Wasmer work engine.
#[derive(Clone)]
pub struct WasmerEngine {
    engine: Engine,
    linker: runtime::GenericLinker,
}

impl fmt::Debug for WasmerEngine {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.engine.fmt(f)
    }
}

impl WasmerEngine {
    /// Builds a [`WasmerEngine`] using the given [`WasmerBackend`].
    pub fn new(backend: WasmerBackend) -> Self {
        let engine = match backend {
            #[cfg(feature = "wasmer-compiler-cranelift")]
            WasmerBackend::Cranelift => {
                ::wasmer::sys::Cranelift::default().into()
            }
            #[cfg(feature = "wasmer-compiler-llvm")]
            WasmerBackend::LLVM => ::wasmer::sys::LLVM::default().into(),
            #[cfg(feature = "wasmer-runtime-wamr")]
            WasmerBackend::Wamr => ::wasmer::wamr::Wamr::default().into(),
        };
        Self {
            engine,
            linker: runtime::GenericLinker::default(),
        }
    }

    /// Creates a new [`self::wasm::WasmWorkModule`] with given file.
    #[cfg(feature = "dylib-wasm-wasmer")]
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Debug, level = tracing::Level::WARN),
    ))]
    pub fn load<T>(&self, filename: &str) -> Result<WasmWorkModule<T>>
    where
        T: runtime::PointerWidth,
    {
        let Self { engine, linker } = self;
        let module = ::wasmer::Module::from_file(engine, filename)?;
        Ok(WasmWorkModule {
            engine: self.clone(),
            module,
            linker: linker.clone(),
            pointer_width: PhantomData,
        })
    }
}
