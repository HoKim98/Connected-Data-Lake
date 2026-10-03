use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
};

use clap::Parser;
use notify::{
    EventHandler as NotifyEventHandler, EventKind, RecursiveMode,
    Result as NotifyResult, Watcher as _, event,
};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd,
    pipe::{self, Pipe2},
    result::Result,
};

use crate::say::failed;

#[inline]
pub(crate) fn validate_filename(path: &Path) -> Option<ModuleType> {
    match path.extension()?.to_str()? {
        "poly" => Some(ModuleType::Polyasm),
        "so" => Some(ModuleType::Native),
        "wasm" => Some(ModuleType::Wasm),
        _ => None,
    }
}

#[derive(Copy, Clone, Debug)]
pub(crate) enum ModuleType {
    Native,
    Polyasm,
    Wasm,
}

#[derive(Debug)]
pub(crate) enum WatchEvent {
    /// Load a new component
    Create(PathBuf, ModuleType),
    /// Remove an old component
    Delete(PathBuf),
}

struct EventHandler(Arc<pipe::TypedTx<WatchEvent, fd::RawFd>>);

impl EventHandler {
    /// Each message from the notify thread goes out through one eDMA
    /// runtime built on that thread for it.
    fn send(&self, event: WatchEvent) {
        let tx = &self.0;
        if let Err(error) = ::wasm_direct_core::try_block_on(async move { tx.send(event).await }) {
            failed!("Failed to write a watcher message: {error}");
        }
    }
}

impl NotifyEventHandler for EventHandler {
    fn handle_event(&mut self, result: NotifyResult<event::Event>) {
        if let Ok(event) = result {
            match event.kind {
                EventKind::Create(event::CreateKind::File) => {
                    for path in event.paths {
                        if let Some(ty) = validate_filename(&path) {
                            self.send(WatchEvent::Create(path, ty));
                        }
                    }
                }
                EventKind::Remove(event::RemoveKind::File) => {
                    for path in event.paths {
                        if validate_filename(&path).is_some() {
                            self.send(WatchEvent::Delete(path));
                        }
                    }
                }
                _ => (),
            }
        }
    }
}

#[derive(Debug, Parser)]
pub(crate) struct Builder {
    #[arg(long, env = "WATCHER_FS_DIR", default_value = "./target/debug")]
    watcher_dir: PathBuf,
}

impl Builder {
    /// Creates a new [`Watcher`].
    #[inline]
    pub(crate) const fn build(self) -> Watcher {
        Watcher { args: self }
    }
}

/// A general module watcher.
#[derive(Debug)]
pub(crate) struct Watcher {
    args: Builder,
}

impl Watcher {
    /// Spawns a watcher to a new thread.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
    pub async fn spawn(
        self,
    ) -> Result<(pipe::TypedRx<WatchEvent>, thread::JoinHandle<()>)> {
        let Self {
            args: Builder { watcher_dir },
        } = self;

        // Canonicalize the path
        // NOTE: The watcher may canonicalize the path
        let watcher_dir = watcher_dir.canonicalize()?;

        // Create a pipe pair
        let size = 64;
        // The watcher thread owns the write end until it terminates; the
        // event handler writes through a copy of its descriptor.
        let Pipe2 { rx, tx } = builtins::pipe::pipe2(size).await?;
        let sender = Arc::new(tx.detach());

        // List all files
        {
            for entry in fs::read_dir(&watcher_dir)? {
                let entry = entry?;
                if entry.file_type()?.is_file() {
                    let path = entry.path();
                    if let Some(ty) = validate_filename(&path) {
                        let event = WatchEvent::Create(entry.path(), ty);
                        sender.send(event).await?
                    }
                }
            }
        }
        let event_handler = EventHandler(sender);

        #[cfg(feature = "tracing")]
        ::tracing::debug!(
            "Starting filesystem watcher: {}",
            watcher_dir.display()
        );

        // Use recommended_watcher() to automatically select the best
        // implementation for your platform. The `EventHandler` passed
        // to this constructor can be a closure, a
        // `std::sync::mpsc::Sender`, a `crossbeam_channel::Sender`, or
        // another type the trait is implemented for.
        let mut watcher = match ::notify::recommended_watcher(event_handler) {
            Ok(watcher) => watcher,
            Err(error) => {
                let kind = match error.kind {
                    notify::ErrorKind::Io(error) => return Err(error.into()),
                    notify::ErrorKind::Generic(_) => ErrorKind::InvalidData,
                    notify::ErrorKind::PathNotFound
                    | notify::ErrorKind::WatchNotFound => ErrorKind::NotFound,
                    notify::ErrorKind::InvalidConfig(_)
                    | notify::ErrorKind::MaxFilesWatch => {
                        ErrorKind::InvalidInput
                    }
                };
                return Err(kind.into());
            }
        };

        let entrypoint = async move {
            #[cfg(feature = "tracing")]
            ::tracing::debug!("Watching filesystem: {}", watcher_dir.display());

            let recursive_mode = RecursiveMode::NonRecursive;
            if let Err(error) = watcher.watch(&watcher_dir, recursive_mode) {
                failed!("Crashed filesystem watcher: {error}");
                return Ok(());
            }

            // Park
            #[cfg(feature = "tracing")]
            ::tracing::info!("Filesystem watcher is running");
            thread::park();

            // Terminate
            #[cfg(feature = "tracing")]
            ::tracing::info!("Terminating filesystem watcher...");
            if let Err(error) = tx.close().await {
                failed!("Failed to close the watcher channel: {error}");
            }

            // Complete
            #[cfg(feature = "tracing")]
            ::tracing::info!("Terminated filesystem watcher");
            Ok(())
        };

        // Append a runtime
        let entrypoint = move || ::wasm_direct_core::block_on(entrypoint);

        // Spawn
        let name = "watcher-fs".into();
        let handle = thread::Builder::new().name(name).spawn(entrypoint)?;

        // Return
        Ok((rx, handle))
    }
}
