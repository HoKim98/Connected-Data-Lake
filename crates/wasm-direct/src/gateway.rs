use std::{mem, pin::Pin};

use clap::Parser;
use wasm_direct_core::{
    RuntimeBuilder,
    dylib::{
        self,
        handle::{GuestWorkHandleExt, TypedGuestWork, TypedGuestWorkCall},
    },
    futures::{FutureExt, select},
    path::PathBuf,
    result::Result,
    signal::SignalFd,
};
#[cfg(feature = "dylib-polytime")]
use wasm_direct_dylib_polytime as polytime;
#[cfg(any(feature = "dylib-polytime", feature = "dylib-wasm-wasmtime"))]
use wasm_direct_http::LazyHttpHandle;
use wasm_direct_http::{
    HttpHandle, HttpRoutePatternOwned, HttpServerPool, HttpServerPoolBuilder,
    StaticHttpRouter,
};

use crate::{
    consts::gateway::{NAME, NAMESPACE},
    guest::dispatch,
    watcher::{ModuleType, WatchEvent},
};

/// The router of the gateway, keyed by the module path each route came from.
type HttpRouter = StaticHttpRouter<PathBuf>;

/// Extends the borrow of one guest work call to the handler's lifetime.
///
/// # Safety
///
/// The handler closure owns the work the call borrows, so the work outlives
/// every call the closure returns.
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

/// The engine options of the gateway.
#[derive(Debug, Parser)]
#[group(skip)]
struct EngineSetBuilder {
    #[cfg(feature = "dylib-polytime")]
    #[command(flatten)]
    polytime: polytime::PolytimeLaneBuilder,

    #[cfg(feature = "dylib-wasm-wasmtime")]
    #[command(flatten)]
    wasmtime: dylib::wasmtime::WasmtimeEngineBuilder,
}

impl EngineSetBuilder {
    /// Creates an [`EngineSet`].
    fn build(self) -> Result<EngineSet> {
        let Self {
            #[cfg(feature = "dylib-polytime")]
            polytime,
            #[cfg(feature = "dylib-wasm-wasmtime")]
            wasmtime,
        } = self;

        Ok(EngineSet {
            #[cfg(feature = "dylib-polytime")]
            polytime: polytime.build()?,
            #[cfg(feature = "dylib-wasm-wasmtime")]
            wasmtime: wasmtime.build()?,
        })
    }
}

/// The engines the gateway opens modules with.
struct EngineSet {
    #[cfg(feature = "dylib-polytime")]
    polytime: polytime::PolytimeLane,

    #[cfg(feature = "dylib-wasm-wasmtime")]
    wasmtime: dylib::wasmtime::WasmtimeEngine,
}

impl EngineSet {
    /// Registers the HTTP work a native shared object publishes.
    async fn build_http_handle_native(
        &self,
        server: &HttpServerPool<HttpRouter>,
        filename: PathBuf,
        key: PathBuf,
    ) -> Result<()> {
        // load
        //
        // SAFETY: the library is one the watcher saw appear in the directory
        // this gateway was pointed at, and the open answers an error for an
        // object outside this process's reach before it is mapped.
        let module = unsafe { crate::guest::open_native(filename.to_std()) }?;

        // get a module
        let namespace = NAMESPACE.into(); // static
        let name = NAME.into(); // static
        let template = unsafe { module.get(namespace, name)? };

        // parse the manifest
        let mut work = template.instantiate()?;
        let route: HttpRoutePatternOwned = work.manifest()?;

        // create a handler
        let span = ::wasm_direct_core::tracing::debug_span!(
            "handler",
            instance = %filename,
        );
        let handler = move || {
            // cast
            let mut work: TypedGuestWork<(HttpHandle,), (), _> =
                template.instantiate().ok()?.typed().ok()?;

            span.in_scope(|| {
                ::wasm_direct_core::tracing::debug!(
                    "Created a new handler instance"
                );
            });

            // delegate
            Some(move |handle: HttpHandle| {
                // SAFETY: The work must be captured in this closure.
                unsafe { erase_lifetime(work(handle)) }
            })
        };

        // register
        self::register(server, &filename, key, route, handler).await;
        Ok(())
    }

    /// Registers the HTTP work `#[offload]` publishes from a PolyASM
    /// container, using the configured [`polytime::PolytimeLane`].
    #[cfg(feature = "dylib-polytime")]
    async fn build_http_handle_polytime(
        &self,
        server: &HttpServerPool<HttpRouter>,
        filename: PathBuf,
        key: PathBuf,
    ) -> Result<()> {
        use wasm_direct_core::{
            dylib::{Symbol, handle::GuestWorkHandle},
            edma::result::Return,
            futures::future::Either,
        };

        // load
        let module = self.polytime.open(filename.to_std())?;

        // get the work
        let template = module.get(&Symbol {
            namespace: NAMESPACE.into(), // static
            name: NAME.into(),           // static
        })?;

        // parse the manifest
        let route: HttpRoutePatternOwned = template.manifest()?;

        // create a handler
        let span = ::wasm_direct_core::tracing::debug_span!(
            "handler",
            instance = %filename,
        );
        let handler = move || {
            // Instantiate on the serving thread that owns the guest mapping.
            let work = template.instantiate().ok()?;
            macro_rules! delegate {
                ($arch:ty) => {{
                    let mut work: TypedGuestWork<($arch,), (), _> =
                        work.typed().ok()?;
                    let (virt, phy) =
                        work.alloc_uninit::<LazyHttpHandle<$arch>>().ok()?;
                    let virt = <$arch>::try_from(virt).ok()?;
                    // SAFETY: initialize the allocated handle before cloning
                    // reads its buffer state.
                    unsafe { phy.write(LazyHttpHandle::default()) };
                    move |mut handle: HttpHandle| {
                        // SAFETY: the allocation belongs to the captured work.
                        unsafe {
                            phy.as_mut_unchecked().clone_from(&mut handle)
                        };
                        // SAFETY: the closure retains the work for this call.
                        unsafe { erase_lifetime(work(virt)) }
                    }
                }};
            }
            let mut delegate =
                if work.layout().validate_typed::<(u32,), Return<()>>().is_ok()
                {
                    Either::Left(delegate!(u32))
                } else if work
                    .layout()
                    .validate_typed::<(u64,), Return<()>>()
                    .is_ok()
                {
                    Either::Right(delegate!(u64))
                } else {
                    return None;
                };

            span.in_scope(|| {
                ::wasm_direct_core::tracing::debug!(
                    "Created a new handler instance"
                );
            });

            // delegate
            Some(move |handle: HttpHandle| {
                let call = match &mut delegate {
                    Either::Left(delegate) => Either::Left(delegate(handle)),
                    Either::Right(delegate) => Either::Right(delegate(handle)),
                };
                call
            })
        };

        // register
        self::register(server, &filename, key, route, handler).await;
        Ok(())
    }

    /// Registers the HTTP work a WebAssembly module publishes.
    #[cfg(feature = "dylib-wasm-wasmtime")]
    async fn build_http_handle_wasmtime(
        &self,
        server: &HttpServerPool<HttpRouter>,
        filename: PathBuf,
        key: PathBuf,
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
        let span = ::wasm_direct_core::tracing::debug_span!(
            "handler",
            instance = %filename,
        );
        let handler = move || {
            // cast
            let mut work: TypedGuestWork<(Arch,), (), _> =
                template.instantiate().ok()?.typed().ok()?;

            // allocate
            let (virt, phy) =
                work.alloc_uninit::<LazyHttpHandle<Arch>>().ok()?;

            span.in_scope(|| {
                ::wasm_direct_core::tracing::debug!(
                    "Created a new handler instance"
                );
            });

            // delegate
            Some(move |mut handle: HttpHandle| {
                // Clone
                unsafe { phy.as_mut_unchecked().clone_from(&mut handle) };

                // SAFETY: The work must be captured in this closure.
                unsafe { erase_lifetime(work(virt)) }
            })
        };

        // register
        self::register(server, &filename, key, route, handler).await;
        Ok(())
    }

    /// Registers the HTTP work of one module through the engine its kind
    /// names.
    #[inline]
    async fn build_http_handle(
        &self,
        server: &HttpServerPool<HttpRouter>,
        filename: PathBuf,
        key: PathBuf,
        ty: ModuleType,
    ) -> Result<()> {
        dispatch!(
            ty,
            self.build_http_handle_native(server, filename, key).await,
            self.build_http_handle_polytime(server, filename, key).await,
            self.build_http_handle_wasmtime(server, filename, key).await,
        )
    }
}

/// Registers one handler under `key` and records what became of it.
async fn register<F, FH, Fut>(
    server: &HttpServerPool<HttpRouter>,
    filename: &PathBuf,
    key: PathBuf,
    route: HttpRoutePatternOwned,
    handler: F,
) where
    F: Fn() -> Option<FH> + Send + Sync + 'static,
    FH: FnMut(HttpHandle) -> Fut + 'static,
    Fut: Future<Output = Result<()>> + 'static,
{
    if let Err(error) = server.register(key, route, handler).await {
        ::wasm_direct_core::tracing::error!(
            "Failed to register an HTTP handler: {error}"
        );
    }
    ::wasm_direct_core::tracing::info!(
        "Loaded an HTTP handler: {}",
        filename.to_std().display()
    );
}

/// Registers or withdraws the handler of one watched module file.
async fn handle_event(
    engine: &EngineSet,
    server: &HttpServerPool<HttpRouter>,
    event: WatchEvent,
) {
    match event {
        WatchEvent::Create(path, ty) => {
            let path: PathBuf = match path.try_into() {
                Ok(path) => path,
                Err(_) => return,
            };
            let key = path.clone();
            if let Err(error) =
                engine.build_http_handle(server, path, key, ty).await
            {
                ::wasm_direct_core::tracing::error!(
                    "Failed to create an HTTP handler: {error}"
                );
            }
        }
        WatchEvent::Delete(path) => {
            let path = match path.try_into() {
                Ok(path) => path,
                Err(_) => return,
            };
            if let Err(error) = server.unregister(path).await {
                ::wasm_direct_core::tracing::error!(
                    "Failed to delete an HTTP handler: {error}"
                );
            }
        }
    }
}

/// Execute a standalone HTTP gateway service
#[derive(Debug, Parser)]
#[group(skip)]
pub(super) struct Builder {
    #[command(flatten)]
    deploy: crate::deploy::Builder,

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
            deploy,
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

            // enter the fs root and watch its deployment records
            let address = server.addr;
            let (mut deployer, deploy_channel) = match deploy
                .spawn(address)
                .await?
            {
                Some((deployer, channel)) => (Some(deployer), Some(channel)),
                None => (None, None),
            };
            let deploy_rx = deploy_channel.as_ref().map(|(rx, _)| rx);
            let next_deployment = || async {
                match deploy_rx {
                    Some(rx) => rx.next().await,
                    None => {
                        ::wasm_direct_core::futures::future::pending().await
                    }
                }
            };

            // bind
            let server = server.build().await?;

            // define a server future
            let mut server_loop = server.loop_forever().fuse();

            // start
            let mut signal_next = signalfd.next().fuse();
            let mut watcher_next = watcher_rx.next().fuse();
            let mut deployment_next = next_deployment().boxed_local().fuse();
            loop {
                select! {
                    // stop
                    _ = unsafe { Pin::new_unchecked(&mut server_loop) } => {
                        ::wasm_direct_core::tracing::error!("Closed server");
                        break;
                    },
                    _ = unsafe { Pin::new_unchecked(&mut signal_next) } => {
                        ::wasm_direct_core::tracing::info!("Caught Ctrl+C");
                        break;
                    },
                    // handle sidecars
                    result = unsafe {
                        Pin::new_unchecked(&mut watcher_next)
                    } => {
                        if let Ok(event) = result {
                            handle_event(&engine, &server, event).await;

                            // requeue
                            watcher_next = watcher_rx.next().fuse();
                        }
                    },
                    // handle deployment records
                    result = &mut deployment_next => {
                        if result.is_ok()
                            && let Some(deployer) = deployer.as_mut()
                        {
                            let (engine, server) = (&engine, &server);
                            deployer
                                .rescan(
                                    move |path, key, ty| async move {
                                        let path = PathBuf::try_from(path)?;
                                        engine
                                            .build_http_handle(
                                                server, path, key, ty,
                                            )
                                            .await
                                    },
                                    async |key| {
                                        let unregistered =
                                            server.unregister(key).await;
                                        if let Err(error) = unregistered {
                                            ::wasm_direct_core::tracing::error!(
                                                "Failed to withdraw a \
                                                 deployment: {error}"
                                            );
                                        }
                                    },
                                )
                                .await;
                        }
                        // A closed channel ends the deployment events.
                        deployment_next = if result.is_ok() {
                            next_deployment().boxed_local().fuse()
                        } else {
                            ::wasm_direct_core::futures::future::pending()
                                .boxed_local()
                                .fuse()
                        };
                    },
                }
            }
            drop(server_loop);
            drop(signal_next);
            drop(watcher_next);
            drop(deployment_next);
            if let Some((deploy_rx, deploy_handle)) = deploy_channel {
                if let Err(error) = deploy_rx.close().await {
                    ::wasm_direct_core::tracing::error!(
                        "Failed to close the deployment channel: {error}"
                    );
                }
                deploy_handle.thread().unpark();
                if deploy_handle.join().is_err() {
                    ::wasm_direct_core::tracing::error!(
                        "The deployment watcher panicked"
                    );
                }
            }

            // terminate
            if let Err(error) = watcher_rx.close().await {
                ::wasm_direct_core::tracing::error!(
                    "Failed to close the watcher channel: {error}"
                );
            }
            watcher_handle.thread().unpark();
            if watcher_handle.join().is_err() {
                ::wasm_direct_core::tracing::error!(
                    "The filesystem watcher panicked"
                );
            }
            if let Err(error) = server.close().await {
                ::wasm_direct_core::tracing::error!(
                    "Failed to close the HTTP server: {error}"
                );
            }
            if let Err(error) = signalfd.close().await {
                ::wasm_direct_core::tracing::error!(
                    "Failed to close the signal descriptor: {error}"
                );
            }

            // complete
            Ok(())
        })
    }
}
