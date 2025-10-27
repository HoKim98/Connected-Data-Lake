use std::{fs, path::PathBuf, time::Instant};

use clap::Parser;
use wasm_direct_async_runtime::{
    fd::{self, IntoAnyFd},
    ops,
};
use wasm_direct_plugin::sdk::{
    broker::{Broker, ConnectOptions, models::UniqueAddr},
    fs::PersistentFd,
};
use wasm_direct_runtime_wasmtime::EngineBuilder;

use crate::plugin::PluginBuilder;

/// Execute a single service.
///
#[derive(Debug, Parser)]
#[group(skip)]
pub(super) struct Args {
    #[command(flatten)]
    engine: EngineBuilder<PluginBuilder>,

    #[arg(value_name = "PATH")]
    service_path: PathBuf,

    /// Replace the stdout with this address
    #[arg(long, value_name = "ADDR")]
    sink: Option<UniqueAddr>,

    /// Replace the stdin with this address
    #[arg(long, value_name = "ADDR")]
    src: Option<UniqueAddr>,
}

impl Args {
    pub(super) fn handle(self) {
        type File<B> = ::wasm_direct_plugin::fs::File<B>;

        // Parse command-line arguments
        let Args {
            engine,
            service_path,
            sink,
            src,
        } = self;

        // Build a new runtime
        let (engine, async_rt) = engine.build().expect("Failed to build a runtime");
        async_rt.block_on(async {
            #[cfg(feature = "tracing")]
            ::tracing::debug!("Connecting to the broker");

            // Fetch a plugin
            let plugin = engine.plugin();

            // Connect to the source
            let src = match src {
                Some(uaddr) => plugin
                    .connect(uaddr, &ConnectOptions::with_src())
                    .await
                    .expect("Failed to connect to a broker src")
                    .src()
                    .expect("Missing broker src"),
                None => {
                    #[cfg(feature = "tracing")]
                    ::tracing::debug!("Using stdin as source");

                    fd::STDIN_FILENO.into_any_fd()
                }
            };

            // Connect to the sink
            let sink = match sink {
                Some(uaddr) => plugin
                    .connect(uaddr, &ConnectOptions::with_sink())
                    .await
                    .expect("Failed to connect to a broker sink")
                    .sink()
                    .expect("Missing broker sink"),
                None => {
                    #[cfg(feature = "tracing")]
                    ::tracing::debug!("Using stdout as sink");

                    fd::STDOUT_FILENO.into_any_fd()
                }
            };

            #[cfg(feature = "tracing")]
            ::tracing::debug!("Loading a new component: {}", service_path.display());

            // Load a new component
            let binary = fs::read(service_path).expect("Failed to read a service file");
            let (_, mut store) = engine
                .compile_component_from_bytes(&binary)
                .await
                .expect("Failed to register the service");

            #[cfg(feature = "tracing")]
            ::tracing::debug!("Calling the loaded component");

            #[cfg(feature = "tracing")]
            let instant = Instant::now();

            // Call a function
            {
                let request = PersistentFd(src);
                let response = PersistentFd(sink);
                store
                    .http::<File<_>, _, _>(request, response)
                    .await
                    .expect("Unexpected EOF")
                    .expect("Failed to parse a HTTP request");
            }

            // Estimate the elapsed time
            #[cfg(feature = "tracing")]
            {
                let elapsed = instant.elapsed();
                ::tracing::debug!("Elapsed time: {elapsed:?}");
            }

            // Disconnect the channel
            ops::close(src).await.ok();
            ops::close(sink).await.ok();

            // Completed
            #[cfg(feature = "tracing")]
            ::tracing::debug!("Cleaning up");
        })
    }
}
