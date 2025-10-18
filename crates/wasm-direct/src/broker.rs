use clap::Parser;
use wasm_direct_async_runtime::{
    fd::{self, IntoAnyFd},
    ops,
};
use wasm_direct_broker::sdk::{
    models::UniqueAddr,
    runtime::{Broker, BrokerBuilder, ConnectOptions},
};
use wasm_direct_runtime_wasmtime::AsyncRuntimeBuilder;

/// Connect to the broker services.
///
#[derive(Debug, Parser)]
#[group(skip)]
pub(super) struct Args {
    #[command(flatten)]
    async_rt: AsyncRuntimeBuilder,

    #[command(flatten)]
    broker: ::wasm_direct_broker::Builder,

    /// Replace the stdout with this address
    #[arg(long, value_name = "ADDR")]
    sink: Option<UniqueAddr>,

    /// Replace the stdin with this address
    #[arg(long, value_name = "ADDR")]
    src: Option<UniqueAddr>,
}

impl Args {
    pub(super) fn handle(self) {
        // Parse command-line arguments
        let Args {
            broker,
            async_rt,
            sink,
            src,
        } = self;

        // Build an async runtime
        let async_rt = async_rt.build().expect("Failed to build a runtime");

        // Build a new runtime
        async_rt.block_on(async {
            #[cfg(feature = "tracing")]
            ::tracing::debug!("Creating a new broker agent");

            // Create a new broker agent
            let broker = broker
                .build()
                .await
                .expect("Failed to create a broker agent");

            // Connect to the source
            let src = match src {
                Some(uaddr) => broker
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
                Some(uaddr) => broker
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

            // Send all messages
            if let Err(error) = ops::copy_stream(src, sink).await {
                #[cfg(feature = "tracing")]
                ::tracing::error!("{error}");

                let _ = error;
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
