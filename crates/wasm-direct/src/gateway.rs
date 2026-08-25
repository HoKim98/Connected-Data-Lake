use std::{mem, pin::Pin};

use clap::Parser;
use wasm_direct_core::{
    RuntimeBuilder,
    dylib::{
        self,
        handle::{GuestWorkHandleExt, TypedGuestWork, TypedGuestWorkCall},
    },
    error::bail,
    futures::{FutureExt, select},
    path::PathBuf,
    result::Result,
    signal::SignalFd,
};
#[cfg(any(feature = "dylib-polytime", feature = "dylib-wasm-wasmtime"))]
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
    #[cfg(feature = "dylib-wasm-wasmtime")]
    #[command(flatten)]
    wasmtime: dylib::wasmtime::WasmtimeEngineBuilder,
}

impl EngineSetBuilder {
    /// Creates an [`EngineSet`].
    fn build(self) -> Result<EngineSet> {
        let Self {
            #[cfg(feature = "dylib-wasm-wasmtime")]
            wasmtime,
        } = self;

        Ok(EngineSet {
            #[cfg(feature = "dylib-wasm-wasmtime")]
            wasmtime: wasmtime.build()?,
        })
    }
}

struct EngineSet {
    #[cfg(feature = "dylib-wasm-wasmtime")]
    wasmtime: dylib::wasmtime::WasmtimeEngine,
}

impl EngineSet {
    async fn build_http_handle_native(
        &self,
        server: &HttpServerPool<HttpRouter>,
        filename: PathBuf,
    ) -> Result<()> {
        // load
        let module =
            unsafe { dylib::native::NativeWorkModule::new(&filename)? };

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

    #[cfg(feature = "dylib-polytime")]
    async fn build_http_handle_polytime(
        &self,
        server: &HttpServerPool<HttpRouter>,
        filename: PathBuf,
    ) -> Result<()> {
        type Arch = u32;

        // load
        let bytes = ::std::fs::read(filename.to_std())?;
        let module = polyasm_map_result(PolytimeWorkModule::decode(&bytes))?;
        let environment = polyasm_map_result(local_host_bound_environment(
            Workload::queries(1),
        ))?;

        // The host provider is fail-closed: PolyASM carries its own runtime,
        // so the guest reaches the core ABI only through the link stage, and
        // never through this gateway's asynchronous runtime.
        let module = polyasm_map_result(
            module
                .with_placement_environment(environment)
                .with_host(CorePortableHost::new()?),
        )?;

        // get a module
        //
        // The work table is addressed by numeric identity alone, and a gateway
        // artifact publishes exactly one work, so the identity to serve is the
        // one the artifact carries rather than a symbol resolved here.
        let template = {
            let mut ids = module.ids();
            match ids.next().filter(|_| ids.len() == 0) {
                Some(id) => polyasm_map_result(module.get(id))?,
                None => bail!(
                    InvalidData,
                    "PolyASM module publishes no single work"
                ),
            }
        };

        // parse the manifest
        let mut work = polyasm_map_result(
            template.instantiate_with_workload(Workload::queries(1)),
        )?;
        let route: HttpRoutePatternOwned = work.manifest()?;

        // create a handler
        #[cfg(feature = "tracing")]
        let key = filename.to_string();
        let handler = move || {
            // cast
            let mut work: TypedGuestWork<(Arch,), (), _> = template
                .instantiate_with_workload(Workload::queries(1))
                .ok()?
                .typed()
                .ok()?;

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

    #[cfg(feature = "dylib-wasm-wasmtime")]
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
            ModuleType::Polyasm => cfg_select! {
                feature = "dylib-polytime" => {
                    self.build_http_handle_polytime(server, filename).await
                },
                _ => unsupported(&filename),
            },
            ModuleType::Wasm => cfg_select! {
                feature = "dylib-wasm-wasmtime" => {
                    self.build_http_handle_wasmtime(server, filename).await
                },
                _ => unsupported(&filename),
            },
        }
    }
}

/// Refuses a module kind this build carries no execution engine for.
#[cfg(not(all(feature = "dylib-wasm-wasmtime", feature = "dylib-polytime")))]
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
