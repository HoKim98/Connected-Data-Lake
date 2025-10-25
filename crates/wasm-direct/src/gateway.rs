use std::{io, mem, pin::pin, process::exit};

use clap::Parser;
use futures::{StreamExt, select};
use wasm_direct_async_runtime::{fd::AsAnyFd, net, ops, signal::SignalFd};
use wasm_direct_runtime_wasmtime::{GlobalRuntime, GlobalRuntimeBuilder};

use crate::{
    plugin::{Plugin, PluginBuilder},
    proto::http::{HttpEvent, HttpHandler},
    watcher::WatcherBuilder,
    worker::WorkerPool,
};

#[derive(Debug, Parser)]
#[group(skip)]
struct HttpServiceArgs {
    #[arg(long, env = "BACKLOG", default_value_t = 1024)]
    backlog: i32,

    #[arg(long, env = "BIND_ADDR")]
    #[cfg_attr(debug_assertions, arg(default_value = "127.0.0.1:9000"))]
    #[cfg_attr(not(debug_assertions), arg(default_value = "0.0.0.0:9000"))]
    bind_addr: net::SocketAddr,
}

/// Execute multiple services.
///
#[derive(Debug, Parser)]
#[group(skip)]
pub(super) struct Args {
    #[command(flatten)]
    http_service: HttpServiceArgs,

    #[command(flatten)]
    rt: GlobalRuntimeBuilder<PluginBuilder>,

    #[command(flatten)]
    watcher: WatcherBuilder,
}

impl Args {
    pub(super) fn handle(self) {
        // Parse command-line arguments
        let Args {
            http_service: args,
            mut rt,
            watcher,
        } = self;

        // Start catching signals
        // NOTE: It should be created before spawning worker threads!
        // SAFETY: It's an unique SIGINT handler.
        let signalfd = unsafe { SignalFd::new() };

        // Infer the number of available workers
        let mut num_workers = rt.engine.async_rt.pool.get_max_local_threads();
        if rt.engine.async_rt.pool.get_schedule_current_thread() {
            num_workers += 1;
        }

        // Build a new runtime
        let (rt, async_rt) = rt.build().expect("Failed to build a runtime");

        // Start handling events
        let result = async_rt.local().block_on(async move {
            // Start a service
            let event_loop = EventLoop {
                args,
                num_workers,
                rt,
                signalfd,
                watcher,
            };
            event_loop.handle().await
        });

        // Shutdown
        match result {
            Ok(()) => (),
            Err(error) => {
                #[cfg(feature = "tracing")]
                ::tracing::error!("{error}");
                let _ = error;
                exit(1)
            }
        }
    }
}

struct EventLoop {
    args: HttpServiceArgs,
    num_workers: usize,
    rt: GlobalRuntime<Plugin>,
    signalfd: SignalFd,
    watcher: WatcherBuilder,
}

impl EventLoop {
    async fn handle(self) -> io::Result<()> {
        let Self {
            args: HttpServiceArgs { backlog, bind_addr },
            mut rt,
            num_workers,
            signalfd,
            watcher,
        } = self;

        // Spawn workers
        let handler = |rt, state| HttpHandler::new(rt, state);
        let mut pool = WorkerPool::new(num_workers, handler, &mut rt);

        // Build a new watcher
        let watcher = watcher.build(rt)?;

        // Start accepting new connections
        let stream = net::TcpStream::bind(bind_addr).await?;
        let listener = stream.listen(backlog).await?;

        // Get the listener fd
        let fd = listener.as_any_fd();

        // Start handling events
        {
            // Start subscribing handler events
            let mut accepts = listener.to_stream();

            // Start subscribing watcher events
            let watches = watcher.to_stream();
            let mut watches = pin!(watches);

            // Poll all
            let mut accept = accepts.next();
            let mut signal = signalfd.next();
            let mut watch = watches.next();
            loop {
                select! {
                    // Delegate a handler event
                    result = accept => match result {
                        Some(Ok(event)) => {
                            let event = HttpEvent::Accept(event);
                            pool.send(event).await;
                            accept = accepts.next();
                        },
                        Some(Err(error)) => {
                            #[cfg(feature = "tracing")]
                            ::tracing::error!("Failed to listen new connections: {error}");
                            let _ = error;
                            break;
                        }
                        None => break,
                    },
                    // Handle a signal
                    result = signal => match result {
                        Ok(_) => {
                            #[cfg(feature = "tracing")]
                            ::tracing::info!("Catched Ctrl+C");
                            break;
                        }
                        Err(error) => {
                            #[cfg(feature = "tracing")]
                            ::tracing::error!("Failed to receive a signal: {error}");
                            let _ = error;
                            break;
                        },
                    },
                    // Broadcast a watcher event
                    result = watch => match result {
                        Some(Ok(event)) => {
                            pool.broadcast(event).await;
                            watch = watches.next();
                        },
                        Some(Err(error)) => {
                            #[cfg(feature = "tracing")]
                            ::tracing::error!("Failed to receive a watcher events: {error}");
                            let _ = error;
                            break;
                        }
                        None => break,
                    },
                }
            }
        }

        #[cfg(feature = "tracing")]
        ::tracing::info!("Terminating");

        // Close the signalfd
        drop(signalfd);

        // Close the watchers
        drop(watcher);

        // Close the handler
        let how = net::Shutdown::Both;
        ops::socket_shutdown(fd, how).await.ok();
        ops::close(fd).await.ok();
        mem::forget(listener);

        // Close the pool
        pool.terminate().await;

        Ok(())
    }
}
