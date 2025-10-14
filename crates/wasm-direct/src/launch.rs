use std::{
    fs,
    io::{self, Write},
    path::PathBuf,
    time::Instant,
};

use clap::Parser;
use wasm_direct_async_runtime::fd::{self, IntoAnyFd};
use wasm_direct_runtime_wasmtime::{EngineBuilder, PersistentFd};

/// Execute a single service.
///
#[derive(Debug, Parser)]
#[group(skip)]
pub(super) struct Args {
    #[command(flatten)]
    rt: EngineBuilder,

    #[arg(value_name = "PATH")]
    service_path: PathBuf,

    #[arg(long, value_name = "PATH")]
    src: Option<PathBuf>,
}

impl Args {
    pub(super) fn handle(self) {
        // Parse command-line arguments
        let Args {
            rt,
            service_path,
            src,
        } = self;

        // Build a new runtime
        let (engine, async_rt) = rt.build().expect("Failed to build a runtime");
        async_rt.block_on(async {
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
            let response = Vec::with_capacity(1024);
            let response = match src {
                Some(src) => {
                    let request = fs::read(&src).expect("Failed to open the source file");
                    store.http(request, response).await
                }
                None => {
                    let request = PersistentFd(fd::STDIN_FILENO.into_any_fd());
                    store.http(request, response).await
                }
            }
            .expect("Unexpected EOF")
            .expect("Failed to parse a HTTP request");

            // Estimate the elapsed time
            #[cfg(feature = "tracing")]
            {
                let elapsed = instant.elapsed();
                ::tracing::debug!("Elapsed time: {elapsed:?}");
            }

            // Print the output
            {
                let mut dst = io::stdout();
                dst.write_all(&response).ok();
                drop(response);
            }

            // Completed
            #[cfg(feature = "tracing")]
            ::tracing::debug!("Cleaning up");
        })
    }
}
