extern crate alloc;

// cfg_select! {
//     feature = "dylib-wasm-wasmtime" => {
//         mod wasm;
//         pub use self::wasm::*;
//     },
//     _ => {},
// }

mod linker;

use alloc::sync::Arc;
use core::{fmt, marker::PhantomData};

use wamr::runtime::Runtime;

use crate::{default::TryDefault, result::Result, runtime};

pub use self::linker::WasmLinker;

/// A global WebAssembly Micro Runtime (WAMR) work engine builder.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub struct WamrRuntimeBuilder {}

const impl Default for WamrRuntimeBuilder {
    #[inline]
    fn default() -> Self {
        Self {}
    }
}

impl WamrRuntimeBuilder {
    /// Creates a new [`WamrRuntime`].
    #[cfg(feature = "dylib-wasm-wamr")]
    pub fn build<P>(&self) -> Result<WamrRuntime<P>>
    where
        P: runtime::PointerWidth,
    {
        let &Self {} = self;

        // link
        let linker = runtime::GenericLinker::default().to_wamr::<P>()?;
        let builder = linker.into_inner();

        let rt = builder.build()?;
        Ok(WamrRuntime {
            pointer_width: PhantomData,
            rt: Arc::new(rt),
        })
    }
}

/// A global Wasmtime work engine.
#[derive(Clone)]
pub struct WamrRuntime<P> {
    pointer_width: PhantomData<P>,
    rt: Arc<Runtime>,
}

impl<P> fmt::Debug for WamrRuntime<P> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.rt.fmt(f)
    }
}

impl<P> TryDefault for WamrRuntime<P>
where
    P: runtime::PointerWidth,
{
    #[inline]
    fn try_default() -> Result<Self> {
        WamrRuntimeBuilder::default().build()
    }
}

// impl<P> WamrRuntime<P> {
//     /// Creates a new [`self::wasm::WasmWorkModule`] with given file.
//     #[cfg(feature = "dylib-wasm-wamr")]
//     #[cfg_attr(feature = "tracing", ::tracing::instrument(
//         level = tracing::Level::INFO,
//         skip(),
//         err(Debug, level = tracing::Level::WARN),
//     ))]
//     pub fn load<T>(
//         &self,
//         filename: impl AsRef<Path> + fmt::Debug,
//     ) -> Result<WasmWorkModule<T>>
//     where
//         T: runtime::PointerWidth,
//     {
//         let Self { engine, linker } = self;
//         let module = ::wasmtime::Module::from_file(engine, filename)?;
//         Ok(WasmWorkModule {
//             engine: self.clone(),
//             module,
//             linker: Arc::new(linker.to_wasmtime(engine)?),
//         })
//     }
// }
