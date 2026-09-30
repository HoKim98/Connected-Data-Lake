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
#[cfg(feature = "dylib-polytime")]
use wasm_direct_dylib_polytime as polytime;
#[cfg(any(feature = "dylib-polytime", feature = "dylib-wasm-wasmtime"))]
use wasm_direct_http::LazyHttpHandle;
use wasm_direct_http::{
    HttpHandle, HttpRoutePatternOwned, HttpServerPool, HttpServerPoolBuilder,
    StaticHttpRouter,
};

use crate::{
    guest::dispatch,
    say::failed,
    watcher::{ModuleType, WatchEvent},
};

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

struct EngineSet {
    #[cfg(feature = "dylib-polytime")]
    polytime: polytime::PolytimeLane,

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
        //
        // SAFETY: the library is one the watcher saw appear in the directory
        // this gateway was pointed at, and what it may refuse to open is
        // answered before it is mapped.
        let module = unsafe { crate::guest::open_native(filename.to_std()) }?;

        // get a module
        let namespace = NAMESPACE.into(); // static
        let name = NAME.into(); // static
        let template = unsafe { module.get(namespace, name)? };

        // parse the manifest
        let mut work = template.instantiate()?;
        let route: HttpRoutePatternOwned = work.manifest()?;

        // create a handler
        #[cfg(feature = "tracing")]
        let key = filename.to_string();
        let handler = move || {
            // cast
            let mut work: TypedGuestWork<(HttpHandle,), (), _> =
                template.instantiate().ok()?.typed().ok()?;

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
            failed!("Failed to register an HTTP handler: {error}");
        }

        // complete
        #[cfg(feature = "tracing")]
        ::tracing::info!(
            "Loaded an HTTP handler: {}",
            filename.to_std().display()
        );
        Ok(())
    }

    /// Registers the first work with an HTTP route manifest from a PolyASM
    /// container, using the configured [`polytime::PolytimeLane`].
    #[cfg(feature = "dylib-polytime")]
    async fn build_http_handle_polytime(
        &self,
        server: &HttpServerPool<HttpRouter>,
        filename: PathBuf,
    ) -> Result<()> {
        use wasm_direct_core::{
            dylib::handle::GuestWorkHandle, edma::result::Return,
            futures::future::Either,
        };

        // load
        let module = self.polytime.open(filename.to_std())?;

        // get a work
        let mut served = None;
        for id in module.ids() {
            let template = module.get_id(id)?;
            if let Ok(route) = template.manifest::<HttpRoutePatternOwned>() {
                served = Some((template, route));
                break;
            }
        }
        let Some((template, route)) = served else {
            bail!(InvalidData, "PolyASM module publishes no HTTP work")
        };

        // create a handler
        #[cfg(feature = "tracing")]
        let key = filename.to_string();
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

            #[cfg(feature = "tracing")]
            ::tracing::debug!("Created a new handler instance: {key}");

            // delegate
            Some(move |handle: HttpHandle| {
                let call = match &mut delegate {
                    Either::Left(delegate) => Either::Left(delegate(handle)),
                    Either::Right(delegate) => Either::Right(delegate(handle)),
                };
                async move {
                    let result = call.await;
                    result
                }
            })
        };

        // register
        let key = filename.clone();
        if let Err(error) = server.register(key, route, handler).await {
            failed!("Failed to register an HTTP handler: {error}");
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
            failed!("Failed to register an HTTP handler: {error}");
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
        dispatch!(
            ty,
            self.build_http_handle_native(server, filename).await,
            self.build_http_handle_polytime(server, filename).await,
            self.build_http_handle_wasmtime(server, filename).await,
        )
    }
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
                failed!("Failed to create an HTTP handler: {error}");
            }
        }
        WatchEvent::Delete(path) => {
            let path = match path.try_into() {
                Ok(path) => path,
                Err(_) => return,
            };
            if let Err(error) = server.unregister(path).await {
                failed!("Failed to delete an HTTP handler: {error}");
            }
        }
    }
}

/// Execute a standalone HTTP gateway service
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
            if let Err(error) = watcher_rx.close().await {
                failed!("Failed to close the watcher channel: {error}");
            }
            watcher_handle.thread().unpark();
            if watcher_handle.join().is_err() {
                failed!("The filesystem watcher panicked");
            }
            if let Err(error) = server.close().await {
                failed!("Failed to close the HTTP server: {error}");
            }
            if let Err(error) = signalfd.close().await {
                failed!("Failed to close the signal descriptor: {error}");
            }

            // complete
            Ok(())
        })
    }
}
