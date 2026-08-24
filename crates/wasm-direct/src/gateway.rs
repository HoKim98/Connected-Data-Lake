#[cfg(feature = "polyasm-engine")]
mod evidence;
#[cfg(feature = "polyasm-engine")]
mod polyasm;

use std::{mem, pin::Pin};

use clap::Parser;
#[cfg(feature = "gateway-wasmtime")]
use wasm_direct_core::dylib::wasmtime::{
    WasmtimeEngine, WasmtimeEngineBuilder,
};
#[cfg(not(all(
    feature = "gateway-wasmtime",
    feature = "polyasm-engine"
)))]
use wasm_direct_core::error::bail;
use wasm_direct_core::{
    RuntimeBuilder,
    dylib::{
        handle::{GuestWorkHandleExt, TypedGuestWork, TypedGuestWorkCall},
        native::NativeWorkModule,
    },
    futures::{FutureExt, select},
    path::PathBuf,
    result::Result,
    signal::SignalFd,
};
#[cfg(feature = "gateway-wasmtime")]
use wasm_direct_http::LazyHttpHandle;
use wasm_direct_http::{
    HttpHandle, HttpRoutePatternOwned, HttpServerPool, HttpServerPoolBuilder,
    StaticHttpRouter,
};

use crate::watcher::{ModuleType, WatchEvent};

type HttpRouter = StaticHttpRouter<PathBuf>;

const NAMESPACE: &str = "rpc";
const NAME: &str = "http";

#[inline]
const unsafe fn erase_lifetime<'a, Params, Results, H>(
    call: TypedGuestWorkCall<Params, Results, &mut H>,
) -> TypedGuestWorkCall<Params, Results, &'a mut H> {
    unsafe {
        mem::transmute::<
            TypedGuestWorkCall<Params, Results, &mut H>,
            TypedGuestWorkCall<Params, Results, &'a mut H>,
        >(call)
    }
}

#[derive(Debug, Parser)]
#[group(skip)]
struct EngineSetBuilder {
    #[cfg(feature = "polyasm-engine")]
    #[command(flatten)]
    polyasm: self::polyasm::EngineBuilder,

    #[cfg(feature = "gateway-wasmtime")]
    #[command(flatten)]
    wasmtime: WasmtimeEngineBuilder,
}

impl EngineSetBuilder {
    /// Creates an [`EngineSet`].
    fn build(self) -> Result<EngineSet> {
        let Self {
            #[cfg(feature = "polyasm-engine")]
            polyasm,
            #[cfg(feature = "gateway-wasmtime")]
            wasmtime,
        } = self;
        Ok(EngineSet {
            #[cfg(feature = "polyasm-engine")]
            polyasm: polyasm.build()?,
            #[cfg(feature = "gateway-wasmtime")]
            wasmtime: wasmtime.build()?,
        })
    }
}

struct EngineSet {
    #[cfg(feature = "polyasm-engine")]
    polyasm: self::polyasm::Engine,

    #[cfg(feature = "gateway-wasmtime")]
    wasmtime: WasmtimeEngine,
}

impl EngineSet {
    async fn build_http_handle_native(
        &self,
        server: &HttpServerPool<HttpRouter>,
        filename: PathBuf,
    ) -> Result<()> {
        // load
        let module = unsafe { NativeWorkModule::new(&filename)? };

        // get a module
        let namespace = NAMESPACE.into(); // static
        let name = NAME.into(); // static
        let template = unsafe { module.get(namespace, name)? };

        // parse the manifest
        let mut work = template.instantiate();
        let route: HttpRoutePatternOwned = work.manifest()?;

        // create a handler
        #[cfg(feature = "tracing")]
        let key = filename.to_string();
        let handler = move || {
            // cast
            let mut work: TypedGuestWork<(HttpHandle,), (), _> =
                template.instantiate().typed().ok()?;

            #[cfg(feature = "tracing")]
            ::tracing::debug!("Created a new handler instance: {key}");

            // delegate
            Some(move |handle: HttpHandle| {
                // SAFETY: The work must be captured in this closure.
                unsafe { erase_lifetime(work(handle)) }
            })
        };

        // register
        let key = filename.clone();
        if let Err(error) = server.register(key, route, handler).await {
            #[cfg(feature = "tracing")]
            ::tracing::error!("Failed to register an HTTP handler: {error}");
            let _ = error;
        }

        // complete
        #[cfg(feature = "tracing")]
        ::tracing::info!(
            "Loaded an HTTP handler: {}",
            filename.to_std().display()
        );
        Ok(())
    }

    #[cfg(feature = "gateway-wasmtime")]
    async fn build_http_handle_wasmtime(
        &self,
        server: &HttpServerPool<HttpRouter>,
        filename: PathBuf,
    ) -> Result<()> {
        type Arch = u32;

        // load
        let module = self.wasmtime.load::<Arch>(&**filename)?;

        // get a module
        let namespace = NAMESPACE.into(); // static
        let name = NAME.into(); // static
        let template = module.get(namespace, name)?;

        // parse the manifest
        let mut work = template.instantiate()?;
        let route: HttpRoutePatternOwned = work.manifest()?;

        // create a handler
        #[cfg(feature = "tracing")]
        let key = filename.to_string();
        let handler = move || {
            // cast
            let mut work: TypedGuestWork<(Arch,), (), _> =
                template.instantiate().ok()?.typed().ok()?;

            // allocate
            let (virt, phy) =
                work.alloc_uninit::<LazyHttpHandle<Arch>>().ok()?;

            #[cfg(feature = "tracing")]
            ::tracing::debug!("Created a new handler instance: {key}");

            // delegate
            Some(move |mut handle: HttpHandle| {
                // Clone
                unsafe { phy.as_mut_unchecked().clone_from(&mut handle) };

                // SAFETY: The work must be captured in this closure.
                unsafe { erase_lifetime(work(virt)) }
            })
        };

        // register
        let key = filename.clone();
        if let Err(error) = server.register(key, route, handler).await {
            #[cfg(feature = "tracing")]
            ::tracing::error!("Failed to register an HTTP handler: {error}");
            let _ = error;
        }

        // complete
        #[cfg(feature = "tracing")]
        ::tracing::info!(
            "Loaded an HTTP handler: {}",
            filename.to_std().display()
        );
        Ok(())
    }

    #[inline]
    async fn build_http_handle(
        &self,
        server: &HttpServerPool<HttpRouter>,
        filename: PathBuf,
        ty: ModuleType,
    ) -> Result<()> {
        match ty {
            ModuleType::Native => {
                self.build_http_handle_native(server, filename).await
            }
            #[cfg(feature = "polyasm-engine")]
            ModuleType::Polyasm => {
                self.polyasm.build_http_handle(server, filename).await
            }
            #[cfg(not(feature = "polyasm-engine"))]
            ModuleType::Polyasm => unsupported(&filename),
            #[cfg(feature = "gateway-wasmtime")]
            ModuleType::Wasm => {
                self.build_http_handle_wasmtime(server, filename).await
            }
            #[cfg(not(feature = "gateway-wasmtime"))]
            ModuleType::Wasm => unsupported(&filename),
        }
    }
}

/// Refuses a module kind this build carries no execution engine for.
#[cfg(not(all(feature = "gateway-wasmtime", feature = "polyasm-engine")))]
fn unsupported(filename: &PathBuf) -> Result<()> {
    bail!(
        Unsupported,
        "this build has no engine for the module: {}",
        filename.to_std().display()
    )
}

async fn handle_event(
    engine: &EngineSet,
    server: &HttpServerPool<HttpRouter>,
    event: WatchEvent,
) {
    match event {
        WatchEvent::Create(path, ty) => {
            let path = match path.try_into() {
                Ok(path) => path,
                Err(_) => return,
            };
            if let Err(error) = engine.build_http_handle(server, path, ty).await
            {
                #[cfg(feature = "tracing")]
                ::tracing::error!("Failed to create an HTTP handler: {error}");
                let _ = error;
            }
        }
        WatchEvent::Delete(path) => {
            let path = match path.try_into() {
                Ok(path) => path,
                Err(_) => return,
            };
            if let Err(error) = server.unregister(path).await {
                #[cfg(feature = "tracing")]
                ::tracing::error!("Failed to delete an HTTP handler: {error}");
                let _ = error;
            }
        }
    }
}

/// Execute a standalone HTTP gateway service.
#[derive(Debug, Parser)]
#[group(skip)]
pub(super) struct Builder {
    #[command(flatten)]
    engine: EngineSetBuilder,

    #[command(flatten)]
    server: HttpServerPoolBuilder,

    #[command(flatten)]
    watcher: crate::watcher::Builder,
}

impl Builder {
    pub(super) fn handle(self, rt: RuntimeBuilder) -> Result<()> {
        let Self {
            engine,
            server,
            watcher,
        } = self;

        // start an event loop
        rt.try_block_on(async move {
            // start catching signals
            // NOTE: It should be created before spawning worker threads!
            let signalfd = SignalFd::new()?;

            // create engines
            let engine = engine.build()?;

            // launch a watcher
            let (watcher_rx, watcher_handle) = watcher.build().spawn().await?;

            // bind
            let server = server.build().await?;

            // define a server future
            let mut server_loop = server.loop_forever().fuse();

            // start
            let mut signal_next = signalfd.next().fuse();
            let mut watcher_next = watcher_rx.next().fuse();
            loop {
                select! {
                    // stop
                    _ = unsafe { Pin::new_unchecked(&mut server_loop) } => {
                        #[cfg(feature = "tracing")]
                        ::tracing::error!("Closed server");
                        break;
                    },
                    _ = unsafe { Pin::new_unchecked(&mut signal_next) } => {
                        #[cfg(feature = "tracing")]
                        ::tracing::info!("Caught Ctrl+C");
                        break;
                    },
                    // handle sidecars
                    result = unsafe { Pin::new_unchecked(&mut watcher_next) } => {
                        if let Ok(event) = result {
                            handle_event(&engine, &server, event).await;

                            // requeue
                            watcher_next = watcher_rx.next().fuse();
                        }
                    },
                }
            }
            drop(server_loop);
            drop(signal_next);
            drop(watcher_next);

            // terminate
            let _ = watcher_rx.close().await;
            watcher_handle.thread().unpark();
            let _ = watcher_handle.join();
            let _ = server.close().await;
            let _ = signalfd.close().await;

            // complete
            Ok(())
        })
    }
}
