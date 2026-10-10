//! Deployments from a wasm-direct-fs root.
//!
//! With `--fs-root` the gateway runs inside that root, so every guest names
//! its files in it, and serves the records under `--deployments`
//! (`deployments/` by default). A record is a JSON file:
//!
//! ```json
//! {
//!     "module": "guests/<name>.poly",
//!     "files": {"tokenizer": "models/…"},
//!     "replay": 8
//! }
//! ```
//!
//! The record's name is the deployment's name. The gateway opens the module
//! from its object under `objects/`, registers the route the module's
//! `rpc/http` work declares, and replays the request envelopes its guests
//! recorded under `requests/<deployment>/` through its own listener, so a
//! deployment warms up with zero manual requests. Records are table rows,
//! and a row is published by one rename, so a change of the record's table
//! directory triggers a rescan that deploys new and changed records and
//! withdraws removed ones.

use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use clap::Parser;
use notify::{
    EventHandler as NotifyEventHandler, EventKind, RecursiveMode,
    Result as NotifyResult, Watcher as _, event,
};
use serde_json::Value;
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd,
    pipe::{self, Pipe2},
    result::Result,
};
use wasm_direct_fs::Filesystem;

use crate::watcher::module_type;

/// Where deployments come from.
#[derive(Debug, Parser)]
#[group(skip)]
pub(crate) struct Builder {
    /// The wasm-direct-fs root the gateway serves deployments from and runs in
    #[arg(long, env = "WASM_DIRECT_FS_ROOT")]
    fs_root: Option<PathBuf>,

    /// The fs directory of deployment records
    #[arg(
        long,
        env = "WASM_DIRECT_DEPLOYMENTS",
        default_value = "deployments"
    )]
    deployments: String,
}

/// A change below the record directory. One byte wide: a pipe read of a
/// zero-sized message completes at once, so the deployment loop waits on
/// it only while it carries a byte.
#[derive(Debug)]
pub(crate) struct Rescan(#[allow(dead_code)] u8);

struct EventHandler(Arc<pipe::TypedTx<Rescan, fd::RawFd>>);

impl NotifyEventHandler for EventHandler {
    fn handle_event(&mut self, result: NotifyResult<event::Event>) {
        let Ok(event) = result else { return };
        // Rows appear, change and leave through creates, renames and
        // removals; opens, reads and metadata of the rescan itself pass by.
        let entries = matches!(
            event.kind,
            EventKind::Create(_)
                | EventKind::Remove(_)
                | EventKind::Modify(
                    event::ModifyKind::Name(_) | event::ModifyKind::Data(_)
                )
        );
        if !entries {
            return;
        }
        let tx = &self.0;
        if let Err(error) =
            ::wasm_direct_core::try_block_on(
                async move { tx.send(Rescan(1)).await },
            )
        {
            ::wasm_direct_core::tracing::error!(
                "Failed to write a deployment message: {error}"
            );
        }
    }
}

/// One served deployment.
struct Served {
    record: String,
    key: wasm_direct_core::path::PathBuf,
}

/// The deployments one gateway serves.
pub(crate) struct Deployer {
    fs: Filesystem,
    directory: String,
    address: SocketAddr,
    served: BTreeMap<String, Served>,
}

/// The deployments' message channel and watcher thread.
pub(crate) type Channel = (pipe::TypedRx<Rescan>, thread::JoinHandle<()>);

impl Builder {
    /// Starts watching the record directory, enters the root and answers the
    /// deployer; `None` without `--fs-root`.
    pub(crate) async fn spawn(
        self,
        address: SocketAddr,
    ) -> Result<Option<(Deployer, Channel)>> {
        let Self {
            fs_root,
            deployments,
        } = self;
        let Some(root) = fs_root else { return Ok(None) };
        std::fs::create_dir_all(&root)?;
        let root = root.canonicalize()?;
        // The runtime, the compiler and the AOT lane of this process keep
        // their artifacts, telemetry and tuning in this root as well.
        let store = ::wasm_direct_fs::store::attach(
            root.to_str().ok_or(ErrorKind::InvalidInput)?,
        );
        let table = PathBuf::from(store.filesystem().table_path(&deployments));
        std::fs::create_dir_all(&table)?;

        let Pipe2 { rx, tx } = builtins::pipe::pipe2(64).await?;
        let sender = Arc::new(tx.detach());
        sender.send(Rescan(1)).await?;
        let mut watcher = ::notify::recommended_watcher(EventHandler(sender))
            .map_err(|error| match error.kind {
            notify::ErrorKind::Io(error) => error.into(),
            _ => wasm_direct_core::error::Error::from(ErrorKind::InvalidInput),
        })?;
        let watched = table.clone();
        let entrypoint = async move {
            if let Err(error) =
                watcher.watch(&watched, RecursiveMode::Recursive)
            {
                ::wasm_direct_core::tracing::error!(
                    "Crashed deployment watcher: {error}"
                );
                return Ok(());
            }
            thread::park();
            if let Err(error) = tx.close().await {
                ::wasm_direct_core::tracing::error!(
                    "Failed to close the deployment channel: {error}"
                );
            }
            Ok(())
        };
        let handle = thread::Builder::new()
            .name("watcher-deployments".into())
            .spawn(move || ::wasm_direct_core::block_on(entrypoint))?;

        // Guests name their files relative to the root they run in.
        std::env::set_current_dir(&root)?;
        let address = match address {
            SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
                SocketAddr::from(([127, 0, 0, 1], v4.port()))
            }
            SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
                SocketAddr::from(([0u16, 0, 0, 0, 0, 0, 0, 1], v6.port()))
            }
            other => other,
        };
        let deployer = Deployer {
            fs: store.filesystem(),
            directory: deployments,
            address,
            served: BTreeMap::new(),
        };
        Ok(Some((deployer, (rx, handle))))
    }
}

/// Every record name below `directory`, depth first.
async fn names(
    fs: &Filesystem,
    directory: &str,
    prefix: &str,
    out: &mut Vec<String>,
) {
    let Ok(entries) = fs.list(directory).await else {
        return;
    };
    for entry in entries {
        let Some(name) = entry.get("name").and_then(Value::as_str) else {
            continue;
        };
        let leaf = name.rsplit('/').next().unwrap_or(name);
        let relative = if prefix.is_empty() {
            String::from(leaf)
        } else {
            format!("{prefix}/{leaf}")
        };
        if entry.get("directory").and_then(Value::as_bool) == Some(true) {
            Box::pin(names(fs, &format!("{directory}/{leaf}"), &relative, out))
                .await;
        } else {
            out.push(relative);
        }
    }
}

/// Reads one HTTP/1.1 response to its end.
fn drain(stream: &mut TcpStream) -> std::io::Result<u16> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 65536];
    let header_end = loop {
        let count = stream.read(&mut chunk)?;
        if count == 0 {
            return Ok(0);
        }
        buffer.extend_from_slice(&chunk[..count]);
        if let Some(at) =
            buffer.windows(4).position(|window| window == b"\r\n\r\n")
        {
            break at + 4;
        }
    };
    let head =
        String::from_utf8_lossy(&buffer[..header_end]).to_ascii_lowercase();
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|value| value.trim().parse::<usize>().ok());
    let chunked = head.contains("transfer-encoding: chunked");
    let mut body = buffer[header_end..].to_vec();
    loop {
        let done = match length {
            Some(length) => body.len() >= length,
            None if chunked => body.ends_with(b"0\r\n\r\n"),
            None => true,
        };
        if done {
            return Ok(status);
        }
        let count = stream.read(&mut chunk)?;
        if count == 0 {
            return Ok(status);
        }
        body.extend_from_slice(&chunk[..count]);
    }
}

/// Sends the recorded envelopes to `address` one after another.
fn replay(
    name: &str,
    address: SocketAddr,
    envelopes: Vec<(String, String, Vec<u8>)>,
) {
    let began = Instant::now();
    let mut answered = 0usize;
    for (method, path, body) in &envelopes {
        let sent = (|| -> std::io::Result<u16> {
            let mut stream =
                TcpStream::connect_timeout(&address, Duration::from_secs(30))?;
            let head = format!(
                "{method} {path} HTTP/1.1\r\nHost: {address}\r\nContent-Type: \
                 application/json\r\nContent-Length: {}\r\nX-Replay: 1\r\n\r\n",
                body.len(),
            );
            stream.write_all(head.as_bytes())?;
            stream.write_all(body)?;
            drain(&mut stream)
        })();
        match sent {
            Ok(200) => answered += 1,
            Ok(status) => ::wasm_direct_core::tracing::warn!(
                "Deployment {name}: replay {path} answered {status}"
            ),
            Err(error) => ::wasm_direct_core::tracing::warn!(
                "Deployment {name}: replay {path}: {error}"
            ),
        }
    }
    ::wasm_direct_core::tracing::info!(
        "Deployment {name} serving: replayed {answered}/{} recorded requests \
         in {} ms",
        envelopes.len(),
        began.elapsed().as_millis(),
    );
}

impl Deployer {
    /// The host path of the object behind the fs file `name`.
    async fn object(&self, name: &str) -> Result<PathBuf> {
        let stat = self.fs.stat(name).await?;
        match self.fs.object_path(&stat.object) {
            Some(path) => Ok(PathBuf::from(path)),
            None => ::wasm_direct_core::error::bail!(
                NotFound,
                "{name} lives in its table row, apart from objects",
            ),
        }
    }

    /// The request envelopes recorded for `name`.
    async fn recorded(&self, name: &str) -> Vec<(String, String, Vec<u8>)> {
        let mut found = Vec::new();
        names(&self.fs, &format!("requests/{name}"), "", &mut found).await;
        found.sort();
        let mut envelopes = Vec::new();
        for file in found {
            let Ok(bytes) =
                self.fs.read(&format!("requests/{name}/{file}")).await
            else {
                continue;
            };
            let Ok(envelope) = serde_json::from_slice::<Value>(&bytes) else {
                continue;
            };
            let method = envelope
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("POST");
            let path =
                envelope.get("path").and_then(Value::as_str).unwrap_or("/");
            let body =
                envelope.get("body").and_then(Value::as_str).unwrap_or("");
            envelopes.push((
                String::from(method),
                String::from(path),
                body.as_bytes().to_vec(),
            ));
        }
        envelopes
    }

    /// Deploys new and changed records and withdraws removed ones.
    pub(crate) async fn rescan<F, Fut>(
        &mut self,
        mut register: F,
        mut withdraw: impl AsyncFnMut(wasm_direct_core::path::PathBuf),
    ) where
        F: FnMut(
            PathBuf,
            wasm_direct_core::path::PathBuf,
            crate::watcher::ModuleType,
        ) -> Fut,
        Fut: Future<Output = Result<()>>,
    {
        let mut current = Vec::new();
        names(&self.fs, &self.directory, "", &mut current).await;
        let gone: Vec<String> = self
            .served
            .keys()
            .filter(|name| !current.contains(name))
            .cloned()
            .collect();
        for name in gone {
            if let Some(served) = self.served.remove(&name) {
                withdraw(served.key).await;
                ::wasm_direct_core::tracing::info!(
                    "Deployment {name} withdrawn"
                );
            }
        }
        for name in current {
            let file = format!("{}/{name}", self.directory);
            let Ok(stat) = self.fs.stat(&file).await else {
                continue;
            };
            if self
                .served
                .get(&name)
                .is_some_and(|served| served.record == stat.object)
            {
                continue;
            }
            if let Some(served) = self.served.remove(&name) {
                withdraw(served.key).await;
            }
            match self.deploy(&name, &file, &mut register).await {
                Ok(key) => {
                    self.served.insert(
                        name.clone(),
                        Served {
                            record: stat.object,
                            key,
                        },
                    );
                    let envelopes = self.recorded(&name).await;
                    let address = self.address;
                    ::wasm_direct_core::tracing::info!(
                        "Deployment {name} registered; replaying {} recorded \
                         requests",
                        envelopes.len(),
                    );
                    let spawned = thread::Builder::new()
                        .name("replay".into())
                        .spawn(move || replay(&name, address, envelopes));
                    if let Err(error) = spawned {
                        ::wasm_direct_core::tracing::error!(
                            "Failed to start a replay: {error}"
                        );
                    }
                }
                Err(error) => ::wasm_direct_core::tracing::error!(
                    "Deployment {name}: {error}"
                ),
            }
        }
    }

    async fn deploy<F, Fut>(
        &self,
        name: &str,
        file: &str,
        register: &mut F,
    ) -> Result<wasm_direct_core::path::PathBuf>
    where
        F: FnMut(
            PathBuf,
            wasm_direct_core::path::PathBuf,
            crate::watcher::ModuleType,
        ) -> Fut,
        Fut: Future<Output = Result<()>>,
    {
        let record: Value = serde_json::from_slice(&self.fs.read(file).await?)?;
        let module = record
            .get("module")
            .and_then(Value::as_str)
            .ok_or(ErrorKind::InvalidData)?;
        let ty =
            module_type(Path::new(module)).ok_or(ErrorKind::InvalidData)?;
        let path = self.object(module).await?;
        let key = wasm_direct_core::path::PathBuf::try_from(format!(
            "{}/{name}",
            self.directory
        ))?;
        register(path, key.clone(), ty).await?;
        Ok(key)
    }
}
