extern crate alloc;
#[cfg(feature = "dylib-wasm-wasmtime")]
extern crate std;

cfg_select! {
    feature = "dylib-wasm-wasmtime" => {
        mod wasm;
        pub use self::wasm::{
            WasmWork, WasmWorkInstance, WasmWorkModule, WasmWorkPool,
            WasmWorkTemplate,
        };
    }
    _ => {}
}

mod linker;

#[cfg(feature = "clap")]
use alloc::string::String;
use alloc::sync::Arc;
use core::fmt;
#[cfg(feature = "dylib-wasm-wasmtime")]
use std::{fs, path::Path};

use byte_unit::Byte;
use wasmtime::{
    Collector, Config, Engine, Inlining, InstanceAllocationStrategy, OptLevel,
    RRConfig,
};

use crate::{default::TryDefault, result::Result, runtime};

pub use self::linker::WasmLinker;

/// A global Wasmtime work engine builder.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub struct WasmtimeEngineBuilder {
    /// Wasmtime engine memory size
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "wasmtime-memory-size",
            env = "WASMTIME_MEMORY_SIZE",
            default_value_t = Self::default_memory_size(),
        )
    )]
    memory_size: Byte,
}

impl WasmtimeEngineBuilder {
    #[inline]
    const fn default_memory_size() -> Byte {
        Byte::from_u64(64 * 1024 * 1024) // 64MiB
    }
}

const impl Default for WasmtimeEngineBuilder {
    #[inline]
    fn default() -> Self {
        Self {
            memory_size: Self::default_memory_size(),
        }
    }
}

impl WasmtimeEngineBuilder {
    /// Reserves stable linear-memory addresses for a guest's mapped pools.
    pub fn with_memory_size(mut self, bytes: u64) -> Self {
        self.memory_size = Byte::from_u64(bytes);
        self
    }

    /// Creates a new [`WasmtimeEngine`].
    pub fn build(&self) -> Result<WasmtimeEngine> {
        let &Self { memory_size } = self;
        let memory_size = memory_size.as_u64();

        let mut config = Config::new();

        // performance tuning
        config.allocation_strategy(InstanceAllocationStrategy::OnDemand);
        config.collector(Collector::Null);
        config.compiler_inlining(Inlining::Yes);
        config.cranelift_debug_verifier(false);
        config.cranelift_opt_level(OptLevel::Speed);
        config.cranelift_wasmtime_debug_checks(false);
        config.gc_support(false);
        config.parallel_compilation(true);
        config.relaxed_simd_deterministic(false);
        config.rr(RRConfig::None);
        config.signals_based_traps(true);
        config.table_lazy_init(false);
        config.wasm_bulk_memory(true);
        config.wasm_simd(true);
        config.wasm_threads(true);
        config.wmemcheck(false);

        // timeout
        config.consume_fuel(false);
        config.epoch_interruption(false);

        // use a fixed-sized memory to enable a permanent base pointer
        config.guard_before_linear_memory(true);
        config.memory_guard_size(4 * 1024 * 1024 * 1024); // 4GiB
        config.memory_init_cow(false);
        config.memory_may_move(false);
        config.memory_reservation(memory_size);
        config.memory_reservation_for_growth(memory_size);

        let engine = Engine::new(&config)?;
        let linker = Default::default();
        Ok(WasmtimeEngine { engine, linker })
    }
}

/// A global Wasmtime work engine.
#[derive(Clone)]
pub struct WasmtimeEngine {
    engine: Engine,
    linker: runtime::GenericLinker,
}

impl fmt::Debug for WasmtimeEngine {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.engine.fmt(f)
    }
}

impl TryDefault for WasmtimeEngine {
    #[inline]
    fn try_default() -> Result<Self> {
        WasmtimeEngineBuilder::default().build()
    }
}

impl WasmtimeEngine {
    /// Compiles one WebAssembly module with this exact engine configuration and
    /// writes the resulting native artifact to `destination`.
    #[cfg(feature = "dylib-wasm-wasmtime")]
    #[inline]
    pub fn precompile_module_file(
        &self,
        source: impl AsRef<Path> + fmt::Debug,
        destination: impl AsRef<Path> + fmt::Debug,
    ) -> Result<()> {
        let bytes = fs::read(source)?;
        let artifact = self.engine.precompile_module(&bytes)?;
        fs::write(destination, artifact)?;
        Ok(())
    }

    /// Creates a new [`self::wasm::WasmWorkModule`] with given file.
    #[cfg(feature = "dylib-wasm-wasmtime")]
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Debug, level = tracing::Level::WARN),
    ))]
    #[inline]
    pub fn load<T>(
        &self,
        filename: impl AsRef<Path> + fmt::Debug,
    ) -> Result<WasmWorkModule<T>>
    where
        T: runtime::PointerWidth,
    {
        let bytes = fs::read(filename)?;
        self.load_bytes(&bytes)
    }

    /// Creates a new [`self::wasm::WasmWorkModule`] from exact loaded bytes.
    #[cfg(feature = "dylib-wasm-wasmtime")]
    pub fn load_bytes<T>(&self, bytes: &[u8]) -> Result<WasmWorkModule<T>>
    where
        T: runtime::PointerWidth,
    {
        let Self { engine, linker } = self;
        let module = ::wasmtime::Module::new(engine, bytes)?;
        Ok(WasmWorkModule {
            engine: self.clone(),
            module,
            linker: Arc::new(linker.to_wasmtime(engine)?),
        })
    }

    /// Loads a trusted artifact created by [`Self::precompile_module_file`]
    /// under a compatible engine configuration.
    ///
    /// # Safety
    ///
    /// Wasmtime precompiled modules contain executable native code.  The caller
    /// must establish the artifact's provenance and integrity before loading
    /// it.
    #[cfg(feature = "dylib-wasm-wasmtime")]
    pub unsafe fn load_precompiled<T>(
        &self,
        filename: impl AsRef<Path> + fmt::Debug,
    ) -> Result<WasmWorkModule<T>>
    where
        T: runtime::PointerWidth,
    {
        let Self { engine, linker } = self;
        let module =
            unsafe { ::wasmtime::Module::deserialize_file(engine, filename)? };
        Ok(WasmWorkModule {
            engine: self.clone(),
            module,
            linker: Arc::new(linker.to_wasmtime(engine)?),
        })
    }
}
