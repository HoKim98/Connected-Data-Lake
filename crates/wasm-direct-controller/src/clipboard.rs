//! Account-scoped clipboard offers. Contents travel through filesystem queues;
//! desktop control messages contain only an expiring reference and file names.
mod consts;

use crate::{Settings, desktop::input::Clipboard, platform::native_path};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec::Vec,
};
use consts::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wasm_direct_console::{control, model::tenant, storage};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::RawFd,
    fs::FileType,
    future::{LocalJoinHandle, spawn_local},
    futures::TryStreamExt,
    path::PathBuf,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};
use wasm_direct_fs::Filesystem;

type Reply<T> = TypedTx<Result<T>>;

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
#[derive(Clone)]
pub struct Owner {
    commands: TypedTx<Command, RawFd>,
}

enum Command {
    Snapshot(Box<Settings>, Reply<Snapshot>),
    Lease(Box<Settings>, String, String, String, Reply<()>),
    Poll(Box<Settings>, String, Option<String>, Reply<Value>),
    Set(
        Box<Settings>,
        String,
        Option<String>,
        Clipboard,
        Reply<Option<String>>,
    ),
    Collect(Box<Settings>, Reply<()>),
    Close(Reply<()>),
}

#[derive(Default)]
struct State {
    watch: Option<Watcher>,
    offers: BTreeMap<String, Offers>,
}

impl Owner {
    pub(crate) async fn open() -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let commands = builtins::pipe::pipe2(COMMANDS).await?;
        let owner = Self {
            commands: commands.tx.detach(),
        };
        let work = spawn_local(run(commands));
        Ok((owner, work))
    }

    async fn request<T: Send + Unpin>(
        &self,
        command: impl FnOnce(Reply<T>) -> Command,
    ) -> Result<T> {
        let reply = builtins::pipe::pipe2(REPLIES).await?;
        let answer = match self.commands.send(command(reply.tx)).await {
            Ok(()) => reply.rx.next().await,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        let answer = answer??;
        closed?;
        Ok(answer)
    }

    pub(crate) async fn close(&self) -> Result<()> {
        self.request(Command::Close).await
    }
}

async fn complete<T: Send + Unpin>(reply: Reply<T>, value: Result<T>) {
    let _ = reply.send(value).await;
    let _ = reply.close().await;
}

async fn run(commands: TypedPipe2<Command>) -> Result<()> {
    let mut state = State::default();
    let (answer, closing) = loop {
        match commands.rx.next().await {
            Ok(Command::Snapshot(settings, reply)) => {
                complete(reply, state.snapshot(&settings).await).await
            }
            Ok(Command::Lease(settings, owner, kind, id, reply)) => {
                complete(
                    reply,
                    write_lease(&settings, &owner, &kind, &id).await,
                )
                .await
            }
            Ok(Command::Poll(settings, owner, previous, reply)) => {
                complete(
                    reply,
                    state.poll(&settings, &owner, previous.as_deref()).await,
                )
                .await
            }
            Ok(Command::Set(settings, owner, previous, value, reply)) => {
                complete(
                    reply,
                    state
                        .set(&settings, &owner, previous.as_deref(), value)
                        .await,
                )
                .await
            }
            Ok(Command::Collect(settings, reply)) => {
                complete(reply, collect_owned(&settings).await).await
            }
            Ok(Command::Close(reply)) => break (Ok(()), Some(reply)),
            Err(error) => break (Err(error), None),
        }
    };
    let cleaned = match state.watch.take() {
        Some(watch) => watch.native.close().await,
        None => Ok(()),
    };
    state.offers.clear();
    if let Some(reply) = closing {
        complete(reply, cleaned).await;
    } else {
        cleaned?;
    }
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    answer.and(read).and(write)
}

fn owner(settings: &Settings) -> Result<&Owner> {
    settings
        .clipboard
        .as_ref()
        .ok_or_else(|| ErrorKind::NotFound.into())
}

pub(crate) async fn snapshot(settings: &Settings) -> Result<Snapshot> {
    owner(settings)?
        .request(|reply| Command::Snapshot(Box::new(settings.clone()), reply))
        .await
}

pub(crate) async fn lease(
    settings: &Settings,
    subject: &str,
    kind: &str,
    id: &str,
) -> Result<()> {
    owner(settings)?
        .request(|reply| {
            Command::Lease(
                Box::new(settings.clone()),
                subject.into(),
                kind.into(),
                id.into(),
                reply,
            )
        })
        .await
}

pub(crate) async fn poll(
    settings: &Settings,
    subject: &str,
    previous: Option<&str>,
) -> Result<Value> {
    owner(settings)?
        .request(|reply| {
            Command::Poll(
                Box::new(settings.clone()),
                subject.into(),
                previous.map(String::from),
                reply,
            )
        })
        .await
}

// 교시: "원격 데스크톱에서 클립보드는 항상 동기화되어야 하므로"
// The same owner reads the revision, applies the selection and publishes its
// receipt. A second request cannot interleave those native clipboard steps.
pub(crate) async fn set(
    settings: &Settings,
    subject: &str,
    previous: Option<&str>,
    value: Clipboard,
) -> Result<Option<String>> {
    owner(settings)?
        .request(|reply| {
            Command::Set(
                Box::new(settings.clone()),
                subject.into(),
                previous.map(String::from),
                value,
                reply,
            )
        })
        .await
}

pub(crate) async fn collect(settings: &Settings) -> Result<()> {
    owner(settings)?
        .request(|reply| Command::Collect(Box::new(settings.clone()), reply))
        .await
}

struct Watcher {
    native: crate::desktop::input::ClipboardWatch,
    nonce: String,
}
pub(crate) struct Snapshot {
    pub value: Option<Clipboard>,
    pub version: String,
    pub sequence: u64,
}

#[derive(Deserialize, Serialize)]
struct Offer {
    paths: Vec<String>,
    names: Vec<String>,
    expires: i64,
}

#[derive(Deserialize, Serialize)]
struct Lease {
    expires: i64,
}

fn row(owner: &str, kind: &str, id: &str) -> Result<String> {
    if !control::valid_id(id) {
        bail!(InvalidInput, "invalid clipboard reference");
    }
    Ok(format!("clipboard/{}/{kind}/{id}.json", tenant(owner)))
}

pub(crate) async fn token() -> Result<String> {
    let mut bytes = [0; TOKEN_BYTES];
    builtins::clock::fill_random(&mut bytes).await?;
    Ok(wasm_direct_fs::hex(&bytes))
}

fn source(path: &str) -> Result<PathBuf> {
    #[cfg(windows)]
    let path = path.replace('\\', "/");
    #[cfg(windows)]
    let path = if let Some(path) = path.strip_prefix("//?/UNC/") {
        format!("//{path}")
    } else {
        path.strip_prefix("//?/").unwrap_or(&path).to_string()
    };
    PathBuf::try_from(&*path)
}

/// Cache only the current clipboard offer, never file contents on the KVM work.
#[derive(Default)]
pub(crate) struct Offers {
    current: Option<(Vec<String>, Value, i64, String)>,
}

impl Offers {
    pub(crate) fn clear(&mut self) {
        self.current = None;
    }

    pub(crate) async fn publish(
        &mut self,
        settings: &Settings,
        owner: &str,
        paths: Vec<String>,
        version: &str,
    ) -> Result<Value> {
        let now = builtins::clock::wall_clock_now().await?.as_second();
        if let Some((previous, value, expires, revision)) = &mut self.current
            && previous == &paths
            && revision == version
        {
            if *expires <= now + OFFER_SECONDS / 2 {
                let id = value["id"].as_str().ok_or(ErrorKind::InvalidData)?;
                let path = row(owner, "offers", id)?;
                let (offer, key) =
                    storage::read::<Offer>(settings.filesystem, &path).await?;
                let mut offer = offer.unwrap_or(Offer {
                    paths: previous.clone(),
                    names: serde_json::from_value(value["names"].clone())?,
                    expires: now,
                });
                offer.expires = now + OFFER_SECONDS;
                storage::write(
                    settings.filesystem,
                    &path,
                    &offer,
                    key.as_deref(),
                )
                .await?;
                *expires = offer.expires;
                value["expires"] = offer.expires.into();
            }
            return Ok(value.clone());
        }
        if paths.is_empty()
            || paths.len() > FILES_MAX
            || paths.iter().map(String::len).sum::<usize>() > PATHS_BYTES
        {
            bail!(InvalidInput, "invalid clipboard file list");
        }
        let (receipt, _) = storage::read::<String>(
            settings.filesystem,
            &format!("clipboard/{}/current.json", tenant(owner)),
        )
        .await?;
        let incoming = receipt.as_deref() == Some(version);
        let mut names = Vec::new();
        let mut used = BTreeSet::new();
        for path in &paths {
            let path = source(path)?;
            let name = path
                .file_name()
                .filter(|name| {
                    !matches!(*name, "" | "." | "..")
                        && !name.contains([':', '\\'])
                })
                .ok_or(ErrorKind::InvalidInput)?;
            let mut candidate = name.to_string();
            let mut index = 1;
            while !used.insert(candidate.clone()) {
                index += 1;
                candidate = format!("{name} ({index})");
            }
            names.push(candidate);
        }
        let id = token().await?;
        let expires = now + OFFER_SECONDS;
        storage::write(
            settings.filesystem,
            &row(owner, "offers", &id)?,
            &Offer {
                paths: paths.clone(),
                names: names.clone(),
                expires,
            },
            None,
        )
        .await?;
        let value = json!({"id":id,"names":names,"expires":expires,"incoming":incoming});
        self.current = Some((paths, value.clone(), expires, version.into()));
        Ok(value)
    }
}

async fn write_lease(
    settings: &Settings,
    owner: &str,
    kind: &str,
    id: &str,
) -> Result<()> {
    let path = row(owner, kind, id)?;
    let (_, key) = storage::read::<Lease>(settings.filesystem, &path).await?;
    let expires =
        builtins::clock::wall_clock_now().await?.as_second() + RETAIN_SECONDS;
    storage::write(
        settings.filesystem,
        &path,
        &Lease { expires },
        key.as_deref(),
    )
    .await
}

/// Read a coherent selection. Deferred clipboard rendering can advance the
/// native revision while data is read; retry before publishing that snapshot.
impl State {
    async fn snapshot(&mut self, settings: &Settings) -> Result<Snapshot> {
        if self.watch.is_none() {
            self.watch = Some(Watcher {
                native: crate::desktop::input::ClipboardWatch::new(settings)
                    .await?,
                nonce: token().await?,
            });
        }
        let current = self.watch.as_mut().ok_or(ErrorKind::NotFound)?;
        let result = async {
            for _ in 0..SNAPSHOT_ATTEMPTS {
                let before = current.native.revision().await?;
                let value =
                    match crate::desktop::input::clipboard_read(settings).await
                    {
                        Ok(value) => Some(value),
                        Err(error) if *error.kind() == ErrorKind::NotFound => {
                            None
                        }
                        Err(error) => return Err(error),
                    };
                let sequence = current.native.revision().await?;
                if sequence != before {
                    continue;
                }
                let contents = match &value {
                    Some(Clipboard::Text(text)) => json!(["text", text]),
                    Some(Clipboard::Files(paths)) => json!(["files", paths]),
                    None => json!(["empty"]),
                };
                let version = control::digest(&serde_json::to_vec(&json!([
                    current.nonce,
                    sequence,
                    contents
                ]))?);
                return Ok(Snapshot {
                    value,
                    version,
                    sequence,
                });
            }
            bail!(WouldBlock, "clipboard changed while it was being read")
        }
        .await;
        if result.as_ref().is_err_and(|error| {
            matches!(
                error.kind(),
                ErrorKind::BrokenPipe | ErrorKind::ResourceBusy
            )
        }) {
            if let Some(current) = self.watch.take() {
                let _ = current.native.close().await;
            }
        }
        result
    }

    async fn set(
        &mut self,
        settings: &Settings,
        owner: &str,
        previous: Option<&str>,
        expected: Clipboard,
    ) -> Result<Option<String>> {
        let before = self.snapshot(settings).await?;
        if previous.is_some_and(|version| version != before.version) {
            bail!(AlreadyExists, "local clipboard changed during the transfer");
        }
        let sequence = match &expected {
            Clipboard::Text(text) => {
                crate::desktop::input::clipboard_set(settings, text).await?
            }
            Clipboard::Files(paths) => {
                crate::desktop::input::clipboard_files(settings, paths).await?
            }
        }
        .unwrap_or_else(|| before.sequence.wrapping_add(1));
        self.offers.remove(owner);
        self.committed(settings, owner, &expected, sequence).await
    }

    async fn committed(
        &mut self,
        settings: &Settings,
        owner: &str,
        expected: &Clipboard,
        sequence: u64,
    ) -> Result<Option<String>> {
        // 교시: "원격 데스크톱에서 클립보드는 항상 동기화되어야 하므로"
        // Windows can briefly retain the selection after the native write.
        // Keep its receipt in this owner task without applying the write again.
        #[cfg(windows)]
        let snapshot = loop {
            match self.snapshot(settings).await {
                Ok(snapshot) => break snapshot,
                Err(error) if *error.kind() == ErrorKind::WouldBlock => {
                    builtins::time::sleep(core::time::Duration::from_millis(
                        COMMIT_TICK_MS,
                    ))
                    .await?;
                }
                Err(error) => return Err(error),
            }
        };
        #[cfg(not(windows))]
        let snapshot = self.snapshot(settings).await?;
        // A user can copy again while the native write finishes. Never
        // acknowledge that newer selection as our write, or the viewer
        // would skip its update.
        let matches = match (&snapshot.value, expected) {
            (Some(Clipboard::Text(actual)), Clipboard::Text(expected)) => {
                actual == expected
            }
            (Some(Clipboard::Files(actual)), Clipboard::Files(expected)) => {
                actual
                    .iter()
                    .map(|path| source(path))
                    .collect::<Result<Vec<_>>>()?
                    == expected
                        .iter()
                        .map(|path| source(path))
                        .collect::<Result<Vec<_>>>()?
            }
            _ => false,
        };
        if !matches || snapshot.sequence != sequence {
            return Ok(None);
        }
        let version = snapshot.version;
        let path = format!("clipboard/{}/current.json", tenant(owner));
        let (_, key) =
            storage::read::<String>(settings.filesystem, &path).await?;
        storage::write(settings.filesystem, &path, &version, key.as_deref())
            .await?;
        Ok(Some(version))
    }

    async fn poll(
        &mut self,
        settings: &Settings,
        owner: &str,
        previous: Option<&str>,
    ) -> Result<Value> {
        let snapshot = self.snapshot(settings).await?;
        if previous == Some(&snapshot.version) {
            return Ok(
                json!({"version":snapshot.version,"sequence":snapshot.sequence}),
            );
        }
        if self.offers.len() >= ACCOUNT_LIMIT
            && !self.offers.contains_key(owner)
        {
            bail!(WouldBlock, "too many clipboard accounts");
        }
        let offers = self.offers.entry(owner.into()).or_default();
        match snapshot.value {
            Some(Clipboard::Files(paths)) => {
                let offer = offers
                    .publish(settings, owner, paths, &snapshot.version)
                    .await?;
                Ok(
                    json!({"version":snapshot.version,"sequence":snapshot.sequence,"offer":offer}),
                )
            }
            Some(Clipboard::Text(text)) => {
                offers.clear();
                Ok(
                    json!({"version":snapshot.version,"sequence":snapshot.sequence,"text":text}),
                )
            }
            None => {
                offers.clear();
                Ok(
                    json!({"version":snapshot.version,"sequence":snapshot.sequence,"text":null}),
                )
            }
        }
    }
}

/// Materialize a snapshot in a private wasm-direct-fs store. No native path is
/// accepted from the browser, and no source file is modified or deleted.
pub(crate) async fn export(
    settings: &Settings,
    owner: &str,
    id: &str,
    destination: Filesystem,
) -> Result<String> {
    let (offer, _) =
        storage::read::<Offer>(settings.filesystem, &row(owner, "offers", id)?)
            .await?;
    let offer = offer.ok_or(ErrorKind::NotFound)?;
    if offer.expires <= builtins::clock::wall_clock_now().await?.as_second() {
        bail!(TimedOut, "clipboard reference has expired");
    }
    let directory = token().await?;
    lease(settings, owner, "exports", &directory).await?;
    let result = async {
        let mut pending = offer
            .paths
            .iter()
            .zip(&offer.names)
            .map(|(path, name)| {
                Ok((source(path)?, format!("{directory}/{name}")))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut count = 0usize;
        while let Some((path, name)) = pending.pop() {
            count += 1;
            if count > ENTRIES_MAX || name.len() > PATH_BYTES {
                bail!(
                    InvalidInput,
                    "clipboard directory exceeds transfer limits"
                );
            }
            match builtins::fs::statx(&path).await?.ty() {
                FileType::File => {
                    destination.import(&path, &name, &[], false).await?;
                }
                FileType::Directory => {
                    builtins::fs::mkdir(
                        &PathBuf::try_from(
                            destination.table_path(&name).as_str(),
                        )?,
                        DIRECTORY_MODE,
                        true,
                    )
                    .await?;
                    let mut entries =
                        builtins::fs_stream::listdir(&path).await?;
                    while let Some(entry) = entries.try_next().await? {
                        let child = entry
                            .name()
                            .map_err(|_| ErrorKind::InvalidData)?
                            .to_str()
                            .map_err(|_| ErrorKind::InvalidData)?;
                        if matches!(child, "." | "..") {
                            continue;
                        }
                        if child.contains(['/', '\\', ':'])
                            || pending.len() + count >= ENTRIES_MAX
                        {
                            bail!(
                                InvalidInput,
                                "clipboard directory contains an invalid entry"
                            );
                        }
                        pending.push((
                            path.join(child),
                            format!("{name}/{child}"),
                        ));
                    }
                }
                _ => bail!(
                    InvalidInput,
                    "clipboard supports regular files and directories"
                ),
            }
        }
        destination.flush().await?;
        lease(settings, owner, "exports", &directory).await?;
        Ok(())
    }
    .await;
    if let Err(error) = result {
        let _ = destination.delete(&directory).await;
        return Err(error);
    }
    Ok(directory)
}

/// Delete only owned temporary records after their grace period. A clipboard
/// that cannot be read leaves native staging untouched; active file references
/// are retained even after a restart.
async fn collect_owned(settings: &Settings) -> Result<()> {
    let fs = settings.filesystem;
    let now = builtins::clock::wall_clock_now().await?.as_second();
    let mut clipboard = None;
    for account in listing(fs, "clipboard").await? {
        let owner = account["name"]
            .as_str()
            .filter(|id| control::valid_id(id))
            .ok_or(ErrorKind::InvalidData)?;
        for kind in ["offers", "stages", "exports"] {
            let parent = format!("clipboard/{owner}/{kind}");
            for entry in listing(fs, &parent).await? {
                let name =
                    entry["name"].as_str().ok_or(ErrorKind::InvalidData)?;
                let Some(id) = name
                    .strip_suffix(".json")
                    .filter(|id| control::valid_id(id))
                else {
                    continue;
                };
                let path = format!("{parent}/{name}");
                let (lease, key) = storage::read::<Lease>(fs, &path).await?;
                let Some(lease) = lease else {
                    continue;
                };
                if lease.expires > now {
                    continue;
                }
                if kind == "stages" {
                    if clipboard.is_none() {
                        clipboard = Some(
                            crate::desktop::input::clipboard_read(settings)
                                .await,
                        );
                    }
                    let root = native_path(
                        &settings
                            .state
                            .join("runtime")
                            .join("clipboard")
                            .join(owner)
                            .join(id),
                    )?;
                    match clipboard.as_ref() {
                        Some(Ok(Clipboard::Text(_))) => (),
                        Some(Ok(Clipboard::Files(paths)))
                            if !paths.iter().any(|path| {
                                source(path).is_ok_and(|path| {
                                    path == root
                                        || path.starts_with(&format!(
                                            "{}/",
                                            root.to_string()
                                        ))
                                })
                            }) =>
                        {
                            ()
                        }
                        _ => continue,
                    }
                    if let Err(error) = crate::files::remove_tree(root).await
                        && *error.kind() != ErrorKind::NotFound
                    {
                        return Err(error);
                    }
                } else if kind == "exports" {
                    let store =
                        crate::files::clipboard_store(settings, owner).await?;
                    if let Err(error) = store.delete(id).await
                        && *error.kind() != ErrorKind::NotFound
                    {
                        return Err(error);
                    }
                    store.flush().await?;
                    store.collect().await?;
                }
                if let Some(key) = key {
                    fs.delete_if(&path, &key).await?;
                }
            }
        }
    }
    fs.flush().await
}

async fn listing(fs: Filesystem, path: &str) -> Result<Vec<Value>> {
    match fs.list(path).await {
        Err(error) if *error.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        result => result,
    }
}

pub(crate) async fn maintain(settings: &Settings) -> Result<()> {
    let mut elapsed = 0;
    while !settings.shutdown.stopped().await? {
        if elapsed == 0 {
            let result = collect(settings).await;
            let path = "controller/clipboard-maintenance.json";
            let (_, key) =
                storage::read::<Value>(settings.filesystem, path).await?;
            storage::write(settings.filesystem, path, &json!({"time":builtins::clock::wall_clock_now().await?.as_second(),"error":result.err().map(|error| error.to_string())}), key.as_deref()).await?;
        }
        let waited = builtins::time::sleep(core::time::Duration::from_secs(
            MAINTAIN_TICK_SECONDS,
        ))
        .await;
        if settings.shutdown.stopped().await? {
            return Ok(());
        }
        waited?;
        elapsed = (elapsed + 1) % MAINTAIN_SECONDS;
    }
    Ok(())
}
