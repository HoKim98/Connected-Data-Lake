use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
};

pub use notify::{
    Error as NotifyError, EventHandler as NotifyEventHandler, Result as NotifyResult, event,
};
use notify::{EventKind, RecursiveMode, Watcher as _};
use wasm_direct_async_runtime::pipe::{self, TypedTx};

fn validate_filename(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext == "wasm")
}

#[derive(Debug)]
pub enum WatchEvent {
    /// Load a new component
    Create(PathBuf),
    /// Remove an old component
    Delete(PathBuf),
}

struct EventHandler(Arc<TypedTx<WatchEvent>>);

impl NotifyEventHandler for EventHandler {
    fn handle_event(&mut self, result: NotifyResult<event::Event>) {
        if let Ok(event) = result {
            match event.kind {
                EventKind::Create(event::CreateKind::File) => {
                    for path in event.paths {
                        if validate_filename(&path) {
                            let event = WatchEvent::Create(path);
                            self.0
                                .send_blocking(event)
                                .expect("Failed to write a CREATE message")
                        }
                    }
                }
                EventKind::Remove(event::RemoveKind::File) => {
                    for path in event.paths {
                        if validate_filename(&path) {
                            let event = WatchEvent::Delete(path);
                            self.0
                                .send_blocking(event)
                                .expect("Failed to write a REMOVE message")
                        }
                    }
                }
                _ => (),
            }
        }
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub struct FilesystemWatcherBuilder {
    #[cfg_attr(feature = "clap", arg(long, env = "WATCHER_FS_DIR"))]
    #[cfg_attr(
        all(feature = "clap", debug_assertions),
        arg(default_value = "./target/wasm32-wasip2/debug")
    )]
    #[cfg_attr(
        all(feature = "clap", not(debug_assertions)),
        arg(default_value = "./target/wasm32-wasip2/release")
    )]
    watcher_dir: PathBuf,
}

impl FilesystemWatcherBuilder {
    pub fn spawn(self, tx: Arc<pipe::TypedTx<WatchEvent>>) -> io::Result<thread::JoinHandle<()>> {
        let Self { watcher_dir } = self;

        // Canonicalize the path
        // NOTE: The watcher may canonicalize the path
        let watcher_dir = watcher_dir.canonicalize()?;

        // List all files
        {
            for entry in fs::read_dir(&watcher_dir)? {
                let entry = entry?;
                if entry.file_type()?.is_file() {
                    let path = entry.path();
                    if validate_filename(&path) {
                        let event = WatchEvent::Create(entry.path());
                        tx.send_blocking(event)?
                    }
                }
            }
        }
        let event_handler = EventHandler(tx);

        #[cfg(feature = "tracing")]
        ::tracing::debug!("Starting filesystem watcher: {}", watcher_dir.display());

        // Use recommended_watcher() to automatically select the best implementation
        // for your platform. The `EventHandler` passed to this constructor can be a
        // closure, a `std::sync::mpsc::Sender`, a `crossbeam_channel::Sender`, or
        // another type the trait is implemented for.
        let mut watcher = match ::notify::recommended_watcher(event_handler) {
            Ok(watcher) => watcher,
            Err(error) => {
                let kind = match error.kind {
                    notify::ErrorKind::Io(error) => return Err(error),
                    notify::ErrorKind::Generic(_) => io::ErrorKind::InvalidData,
                    notify::ErrorKind::PathNotFound | notify::ErrorKind::WatchNotFound => {
                        io::ErrorKind::NotFound
                    }
                    notify::ErrorKind::InvalidConfig(_) | notify::ErrorKind::MaxFilesWatch => {
                        io::ErrorKind::InvalidInput
                    }
                };
                return Err(io::Error::new(kind, error));
            }
        };

        let entrypoint = move || {
            #[cfg(feature = "tracing")]
            ::tracing::debug!("Watching filesystem: {}", watcher_dir.display());

            let recursive_mode = RecursiveMode::NonRecursive;
            if let Err(error) = watcher.watch(&watcher_dir, recursive_mode) {
                #[cfg(feature = "tracing")]
                ::tracing::error!("Crashed filesystem watcher: {error}");
                let _ = error;
                return;
            }
            thread::park() // nothing to do
        };

        let name = "watcher-fs".into();
        let handle = thread::Builder::new().name(name).spawn(entrypoint)?;
        Ok(handle)
    }
}
