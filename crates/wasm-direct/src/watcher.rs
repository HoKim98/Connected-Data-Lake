use std::{fs, io, sync::Arc};

use clap::Parser;
use futures::{TryStreamExt, stream::FusedStream};
use wasm_direct_async_runtime::pipe;
use wasm_direct_plugin::sdk::Plugin;
use wasm_direct_runtime_wasmtime::{GlobalRuntime, RuntimeEvent};
use wasm_direct_watcher_fs::WatchEvent as FsEvent;

const WATCHER_CAPACITY: u16 = 64;

/// Execute multiple services.
///
#[derive(Debug, Parser)]
#[group(skip)]
pub(crate) struct WatcherBuilder {
    #[command(flatten)]
    fs: ::wasm_direct_watcher_fs::FilesystemWatcherBuilder,
}

impl WatcherBuilder {
    pub(crate) fn build<P>(self, rt: GlobalRuntime<P>) -> io::Result<Watcher<P>>
    where
        P: Plugin,
    {
        // Create a new pipe
        let size = None;
        let (tx, rx) = pipe::typed_pipe2(size);
        let tx = Arc::new(tx);

        // Unpack arguments
        let Self { fs } = self;

        // Spawn handles
        fs.spawn(tx).map_err(|error| {
            let kind = error.kind();
            let error = format!("Failed to build a filesystem watcher: {error}");
            io::Error::new(kind, error)
        })?;

        Ok(Watcher { fs: rx, rt })
    }
}

pub(crate) struct Watcher<P>
where
    P: Plugin,
{
    fs: pipe::TypedRx<FsEvent>,
    rt: GlobalRuntime<P>,
}

impl<P> Watcher<P>
where
    P: Plugin,
{
    pub(crate) fn to_stream(
        &self,
    ) -> impl FusedStream<Item = io::Result<RuntimeEvent<P>>> + use<'_, P> {
        let Self { fs, rt } = self;

        fs.to_stream(WATCHER_CAPACITY)
            .try_filter_map(async |event| match event {
                // Load a new component
                FsEvent::Create(path) => match fs::read(&path) {
                    Ok(binary) => match rt.register_component_from_bytes(&path, &binary).await {
                        Ok(event) => {
                            #[cfg(feature = "tracing")]
                            {
                                ::tracing::info!("Registered a component: {}", path.display());
                            }
                            Ok(Some(event))
                        }
                        Err(error) => {
                            #[cfg(feature = "tracing")]
                            {
                                ::tracing::warn!(
                                    "Invalid component file: {}: {error}",
                                    path.display(),
                                );
                            }
                            let _ = error;
                            Ok(None)
                        }
                    },
                    Err(error) => {
                        #[cfg(feature = "tracing")]
                        {
                            ::tracing::warn!("Invalid component file: {}: {error}", path.display());
                        }
                        let _ = error;
                        Ok(None)
                    }
                },
                // Remove an old component
                FsEvent::Delete(path) => {
                    let event = rt.unregister_component(&path).await;
                    #[cfg(feature = "tracing")]
                    {
                        ::tracing::info!("Unregistered a component: {}", path.display());
                    }
                    Ok(event)
                }
            })
    }
}
