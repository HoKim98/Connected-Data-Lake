use std::{io, sync::Arc};

use wasm_direct_async_runtime::dma::{
    DefaultDMABuilder, pool::PoolBuilder, rt::Runtime as AsyncRuntime,
};
use wasm_direct_bindgen_abi_wasmtime::bindings::{AbiPre, proto};
use wasm_direct_otel::Args as OtelBuilder;
use wasm_direct_plugin_sdk::{Plugin, PluginBuilder};
use wasmtime::{
    Config, Store,
    component::{Component, Linker},
};

use crate::{
    route::HttpRoutePattern,
    service::{Service, ServiceProtocol, ServiceStore},
    state::{State, StateBuilder},
};

#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub struct AsyncRuntimeBuilder {
    #[cfg_attr(feature = "clap", command(flatten))]
    pub dma: DefaultDMABuilder,

    #[cfg_attr(feature = "clap", command(flatten))]
    otel: OtelBuilder,

    #[cfg_attr(feature = "clap", command(flatten))]
    pub pool: PoolBuilder,
}

impl AsyncRuntimeBuilder {
    /// Create a new [Engine] instance.
    ///
    pub fn build(self) -> io::Result<AsyncRuntime> {
        let Self { dma, otel, pool } = self;

        // Initialize the opentelemetry feature
        otel.init_once();

        #[cfg(feature = "tracing")]
        ::tracing::debug!("Welcome to {}!", env!("CARGO_CRATE_NAME"));

        #[cfg(feature = "tracing")]
        ::tracing::debug!("Booting an async runtime");

        // Build an async runtime
        let dma = dma.build()?;
        Ok(AsyncRuntime::new(dma, pool))
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub struct EngineBuilder<P>
where
    P: PluginBuilder,
    P::Target: Plugin,
{
    #[cfg_attr(feature = "clap", command(flatten))]
    pub async_rt: AsyncRuntimeBuilder,

    #[cfg_attr(feature = "clap", arg(long, env = "PARALLEL_COMPILATION"))]
    parallel_compilation: bool,

    #[cfg_attr(feature = "clap", command(flatten))]
    plugin: P,

    #[cfg_attr(feature = "clap", command(flatten))]
    state: StateBuilder,
}

impl<P> EngineBuilder<P>
where
    P: PluginBuilder,
    P::Target: Plugin,
{
    /// Create a new [Engine] instance.
    ///
    pub fn build(self) -> io::Result<(Engine<P::Target>, AsyncRuntime)> {
        let Self {
            async_rt,
            parallel_compilation,
            plugin,
            state,
        } = self;

        // Build an async runtime
        let async_rt = async_rt.build()?;

        #[cfg(feature = "tracing")]
        ::tracing::debug!("Building a wasmtime engine");

        // Build a config
        let mut config = Config::new();
        {
            config.async_support(true);
            // config.compiler_inlining(true);
            // config.consume_fuel(true);
            config.parallel_compilation(parallel_compilation);
            config.wasm_simd(true);
            // config.wasm_threads(false);
            config.wasm_component_model_async(true);
        }

        // Build an engine
        let engine = match ::wasmtime::Engine::new(&config) {
            Ok(engine) => engine,
            Err(error) => {
                let kind = io::ErrorKind::InvalidInput;
                let error = format!("Failed to create an wasmtime engine: {error}");
                return Err(io::Error::new(kind, error));
            }
        };

        #[cfg(feature = "tracing")]
        ::tracing::debug!("Linking adapters");

        // Link adapters
        let mut linker = Linker::new(&engine);
        if let Err(error) = crate::linker::add_to_linker(&mut linker) {
            let kind = io::ErrorKind::InvalidInput;
            let error = format!("Failed to link adapters: {error}");
            return Err(io::Error::new(kind, error));
        }

        // Build a plugin
        let plugin = async_rt.block_on(plugin.build())?;

        // Create a new engine
        let engine = Engine {
            engine,
            linker,
            plugin: Arc::new(plugin),
            state: Arc::new(state),
        };

        #[cfg(feature = "tracing")]
        ::tracing::debug!("Booted");

        Ok((engine, async_rt))
    }
}

pub struct Engine<P>
where
    P: Plugin,
{
    engine: ::wasmtime::Engine,
    linker: Linker<State<P>>,
    plugin: Arc<P>,
    state: Arc<StateBuilder>,
}

impl<P> Engine<P>
where
    P: Plugin,
{
    /// Compile a new [Service] with given component binary.
    ///
    pub async fn compile_component_from_bytes(
        &self,
        binary: &[u8],
    ) -> io::Result<(Service<P>, ServiceStore<P>)> {
        // TODO: wasip2 std 없이 빌드하기:
        // cargo build -Zbuild-std=std,panic_abort -Zbuild-std-features=panic_immediate_abort --target wasm32-unknown-unknown
        // wasm-tools component new ./target/wasm32-unknown-unknown/debug/wasm_direct_service_echo.wasm -o ./target/wasm32-wasip2/debug/wasm_direct_service_echo.wasm

        // Compile the component
        let engine = &self.engine;
        let component = match Component::from_binary(engine, binary) {
            Ok(component) => component,
            Err(error) => {
                let kind = io::ErrorKind::InvalidData;
                let error = format!("Failed to compile the component: {error}");
                return Err(io::Error::new(kind, error));
            }
        };

        // Build a state data
        let data = StateBuilder::clone(&*self.state).build(&self.plugin);

        // Create a store
        let engine = &self.engine;
        let mut store = Store::new(engine, data);

        // Instantiate the service ABI-pre
        let linker = &self.linker;
        let abi_pre = match linker.instantiate_pre(&component).and_then(AbiPre::new) {
            Ok(pre) => pre,
            Err(error) => {
                let kind = io::ErrorKind::InvalidInput;
                let error = format!("Incompatible service component: {error}");
                return Err(io::Error::new(kind, error));
            }
        };

        // Instantiate the service ABI
        // SAFETY: Instantiation is succeeded once in the engine.
        let abi = abi_pre.instantiate_async(&mut store).await.unwrap();

        // TODO: Validate the metadata type

        // Parse the metadata
        // let metadata = {
        //     let entrypoint = abi.wasm_direct_core_metadata();
        //     match entrypoint.call_get_metadata(&mut store).await {
        //         Ok(metadata) => metadata,
        //         Err(error) => {
        //             let kind = io::ErrorKind::InvalidData;
        //             return Err(io::Error::new(kind, error));
        //         }
        //     }
        // };

        // Parse the protocol-specific metadata
        let proto = {
            let entrypoint = abi.wasm_direct_proto_http_entrypoint();
            match entrypoint.call_get_metadata(&mut store).await {
                Ok(metadata) => ServiceProtocol::Http(metadata),
                Err(error) => {
                    let kind = io::ErrorKind::InvalidData;
                    return Err(io::Error::new(kind, error));
                }
            }
        };

        // Parse the HTTP route
        let route = match proto {
            ServiceProtocol::Http(metadata) => {
                let proto::http_metadata::Metadata { methods, route } = metadata;
                let route = HttpRoutePattern::new(methods, route)?;
                Some(route)
            }
        };

        // Package the service
        let service = Service {
            abi: abi_pre,
            // metadata,
            // proto,
            route,
        };
        let store = ServiceStore::new(abi, store);
        Ok((service, store))
    }

    #[inline]
    pub const fn plugin(&self) -> &Arc<P> {
        &self.plugin
    }

    #[inline]
    pub(super) const fn state(&self) -> &Arc<StateBuilder> {
        &self.state
    }
}
