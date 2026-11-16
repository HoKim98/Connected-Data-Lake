//! Account-scoped clipboard offers. Contents travel through filesystem queues;
//! desktop control messages contain only an expiring reference and file names.
mod consts;

use crate::task::LocalJoinHandle;
use crate::{Settings, desktop::input::Clipboard, platform::native_path};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec::Vec,
};
use consts::*;
use serde_json::{Value, json};
use wasm_direct_console::{control, model::tenant};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::RawFd,
    fs::FileType,
    futures::{self, FutureExt, TryStreamExt},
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
    Lease(String, String, String, Reply<()>),
    Publish(String, Vec<String>, String, Reply<Value>),
    Resolve(String, String, Reply<Offer>),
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
    accounts: BTreeMap<String, Account>,
}

#[derive(Default)]
struct Account {
    current: Option<(String, String)>,
    offers: BTreeMap<String, Offer>,
    leases: BTreeMap<(String, String), Lease>,
    receipt: Option<String>,
}

impl Owner {
    pub(crate) async fn open() -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let (commands, work) = crate::task::owner(COMMANDS, run).await?;
        Ok((Self { commands }, work))
    }

    async fn request<T: Send + Unpin>(
        &self,
        command: impl FnOnce(Reply<T>) -> Command,
    ) -> Result<T> {
        let reply = builtins::pipe::pipe2(REPLIES).await?;
        let answer = match self.commands.send(command(reply.tx)).await {
            Ok(()) => crate::task::receive(&reply.rx).await,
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
        let command = cfg_select! {
            target_os = "linux" => {{
                // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
                // A served selection answers other clients from its X11
                // receive beside the command queue, with zero ticks.
                let received = commands.rx.next().fuse();
                futures::pin_mut!(received);
                loop {
                    let Some(watch) = state
                        .watch
                        .as_mut()
                        .filter(|watch| watch.native.serving())
                    else {
                        break received.as_mut().await;
                    };
                    match watch.native.wait(&mut received).await {
                        Ok(Some(command)) => break command,
                        Ok(None) => {
                            if let Err(error) = watch.native.dispatch().await {
                                break Err(error);
                            }
                        }
                        Err(error) => break Err(error),
                    }
                }
            }},
            _ => commands.rx.next().await,
        };
        match command {
            Ok(Command::Snapshot(settings, reply)) => {
                complete(reply, state.snapshot(&settings).await).await
            }
            Ok(Command::Lease(owner, kind, id, reply)) => {
                complete(reply, state.lease(&owner, &kind, &id).await).await
            }
            Ok(Command::Publish(owner, paths, version, reply)) => {
                complete(reply, state.publish(&owner, paths, &version).await)
                    .await
            }
            Ok(Command::Resolve(owner, id, reply)) => {
                complete(reply, state.resolve(&owner, &id).await).await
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
                complete(reply, state.collect(&settings).await).await
            }
            Ok(Command::Close(reply)) => break (Ok(()), Some(reply)),
            Err(error) => break (Err(error), None),
        }
    };
    let cleaned = match state.watch.take() {
        Some(watch) => watch.native.close().await,
        None => Ok(()),
    };
    state.accounts.clear();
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
    #[cfg(all(windows, feature = "lifecycle"))]
    if let Some(native) = &settings.native {
        return native
            .call(crate::implementation::Operation::Snapshot)
            .await;
    }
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
    #[cfg(all(windows, feature = "lifecycle"))]
    if let Some(native) = &settings.native {
        return native
            .call(crate::implementation::Operation::Lease {
                subject: subject.into(),
                kind: kind.into(),
                id: id.into(),
            })
            .await;
    }
    owner(settings)?
        .request(|reply| {
            Command::Lease(subject.into(), kind.into(), id.into(), reply)
        })
        .await
}

pub(crate) async fn publish(
    settings: &Settings,
    subject: &str,
    paths: Vec<String>,
    version: &str,
) -> Result<Value> {
    owner(settings)?
        .request(|reply| {
            Command::Publish(subject.into(), paths, version.into(), reply)
        })
        .await
}

pub(crate) async fn poll(
    settings: &Settings,
    subject: &str,
    previous: Option<&str>,
) -> Result<Value> {
    #[cfg(all(windows, feature = "lifecycle"))]
    if let Some(native) = &settings.native {
        return native
            .call(crate::implementation::Operation::Poll {
                subject: subject.into(),
                previous: previous.map(String::from),
            })
            .await;
    }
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

// The same owner reads the revision, applies the selection and publishes its
// receipt. A second request cannot interleave those native clipboard steps.
pub(crate) async fn set(
    settings: &Settings,
    subject: &str,
    previous: Option<&str>,
    value: Clipboard,
) -> Result<Option<String>> {
    #[cfg(all(windows, feature = "lifecycle"))]
    if let Some(native) = &settings.native {
        return native
            .call(crate::implementation::Operation::Set {
                subject: subject.into(),
                previous: previous.map(String::from),
                value,
            })
            .await;
    }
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
#[derive(serde::Deserialize, serde::Serialize)]
pub(crate) struct Snapshot {
    pub value: Option<Clipboard>,
    pub version: String,
    pub sequence: u64,
}

#[derive(Clone)]
struct Offer {
    paths: Vec<String>,
    names: Vec<String>,
    expires: i64,
}

struct Lease {
    expires: i64,
}

fn reference(id: &str) -> Result<()> {
    if !control::valid_id(id) {
        bail!(InvalidInput, "invalid clipboard reference");
    }
    Ok(())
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

impl State {
    fn account(&mut self, owner: &str) -> Result<&mut Account> {
        if self.accounts.len() >= ACCOUNT_LIMIT
            && !self.accounts.contains_key(owner)
        {
            bail!(WouldBlock, "too many clipboard accounts");
        }
        Ok(self.accounts.entry(owner.into()).or_default())
    }

    async fn publish(
        &mut self,
        owner: &str,
        paths: Vec<String>,
        version: &str,
    ) -> Result<Value> {
        let size = paths.iter().map(String::len).sum::<usize>();
        if paths.is_empty() || paths.len() > FILES_MAX || size > PATHS_BYTES {
            bail!(InvalidInput, "invalid clipboard file list");
        }
        let now = builtins::clock::wall_clock_now().await?.as_second();
        let account = self.account(owner)?;
        account.offers.retain(|_, offer| offer.expires > now);
        let incoming = account.receipt.as_deref() == Some(version);
        if let Some((id, revision)) = &account.current
            && revision == version
            && let Some(offer) = account.offers.get_mut(id)
            && offer.paths == paths
        {
            if offer.expires <= now + OFFER_SECONDS / 2 {
                offer.expires = now + OFFER_SECONDS;
            }
            return Ok(json!({
                "id":id,"names":offer.names,"expires":offer.expires,
                "incoming":incoming,
            }));
        }
        let retained = account
            .offers
            .values()
            .flat_map(|offer| &offer.paths)
            .map(String::len)
            .sum::<usize>();
        if account.offers.len() >= OFFER_LIMIT
            || retained.saturating_add(size) > OFFERS_BYTES
        {
            bail!(WouldBlock, "clipboard offer capacity reached");
        }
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
        let value = json!({"id":id,"names":names,"expires":expires,"incoming":incoming});
        account.offers.insert(
            id.clone(),
            Offer {
                paths,
                names,
                expires,
            },
        );
        account.current = Some((id, version.into()));
        Ok(value)
    }

    async fn resolve(&self, owner: &str, id: &str) -> Result<Offer> {
        reference(id)?;
        let offer = self
            .accounts
            .get(owner)
            .and_then(|account| account.offers.get(id))
            .ok_or(ErrorKind::NotFound)?;
        if offer.expires <= builtins::clock::wall_clock_now().await?.as_second()
        {
            bail!(TimedOut, "clipboard reference has expired");
        }
        Ok(offer.clone())
    }

    async fn lease(&mut self, owner: &str, kind: &str, id: &str) -> Result<()> {
        reference(id)?;
        if !matches!(kind, "stages" | "exports") {
            bail!(InvalidInput, "invalid clipboard lease kind");
        }
        let key = (kind.into(), id.into());
        let account = self.account(owner)?;
        if account.leases.len() >= LEASE_LIMIT
            && !account.leases.contains_key(&key)
        {
            bail!(WouldBlock, "clipboard lease capacity reached");
        }
        let expires = builtins::clock::wall_clock_now().await?.as_second()
            + RETAIN_SECONDS;
        account.leases.insert(key, Lease { expires });
        Ok(())
    }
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
                let read = cfg_select! {
                    target_os = "linux" => current.native.read().await,
                    _ => crate::desktop::input::clipboard_read(settings).await,
                };
                let value = match read {
                    Ok(value) => Some(value),
                    Err(error) if *error.kind() == ErrorKind::NotFound => None,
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
        self.account(owner)?;
        let before = self.snapshot(settings).await?;
        if previous.is_some_and(|version| version != before.version) {
            bail!(AlreadyExists, "local clipboard changed during the transfer");
        }
        let sequence = cfg_select! {
            target_os = "linux" => self
                .watch
                .as_mut()
                .ok_or(ErrorKind::NotFound)?
                .native
                .set(&expected)
                .await?,
            _ => match &expected {
                Clipboard::Text(text) => {
                    crate::desktop::input::clipboard_set(settings, text).await?
                }
                Clipboard::Files(paths) => {
                    crate::desktop::input::clipboard_files(settings, paths)
                        .await?
                }
            },
        };
        let sequence =
            sequence.unwrap_or_else(|| before.sequence.wrapping_add(1));
        self.account(owner)?.current = None;
        self.committed(settings, owner, &expected, sequence).await
    }

    async fn committed(
        &mut self,
        settings: &Settings,
        owner: &str,
        expected: &Clipboard,
        sequence: u64,
    ) -> Result<Option<String>> {
        // Windows can briefly retain the selection after the native write.
        // Keep its receipt in this owner task without applying the write again.
        let snapshot = cfg_select! {
            windows => loop {
                match self.snapshot(settings).await {
                    Ok(snapshot) => break snapshot,
                    Err(error) if *error.kind() == ErrorKind::WouldBlock => {
                        crate::time::delay(core::time::Duration::from_millis(
                            COMMIT_TICK_MS,
                        ))
                        .await?;
                    }
                    Err(error) => return Err(error),
                }
            },
            _ => self.snapshot(settings).await?,
        };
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
        self.account(owner)?.receipt = Some(version.clone());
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
        self.account(owner)?;
        match snapshot.value {
            Some(Clipboard::Files(paths)) => {
                let offer =
                    self.publish(owner, paths, &snapshot.version).await?;
                Ok(
                    json!({"version":snapshot.version,"sequence":snapshot.sequence,"offer":offer}),
                )
            }
            Some(Clipboard::Text(text)) => {
                self.account(owner)?.current = None;
                Ok(
                    json!({"version":snapshot.version,"sequence":snapshot.sequence,"text":text}),
                )
            }
            None => {
                self.account(owner)?.current = None;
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
    #[cfg(all(windows, feature = "lifecycle"))]
    if let Some(native) = &settings.native {
        return native
            .call(crate::implementation::Operation::Export {
                subject: owner.into(),
                id: id.into(),
                root: destination.root().into(),
            })
            .await;
    }
    let offer = self::owner(settings)?
        .request(|reply| Command::Resolve(owner.into(), id.into(), reply))
        .await?;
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
                    // 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과
                    // 작은 로그 파일밖에 없어야 한다."
                    destination.mkdir(&name).await?;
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

impl State {
    async fn collect(&mut self, settings: &Settings) -> Result<()> {
        let now = builtins::clock::wall_clock_now().await?.as_second();
        let mut clipboard = None;
        for (owner, account) in &mut self.accounts {
            account.offers.retain(|_, offer| offer.expires > now);
            if account
                .current
                .as_ref()
                .is_some_and(|(id, _)| !account.offers.contains_key(id))
            {
                account.current = None;
            }
            let expired = account
                .leases
                .iter()
                .filter(|(_, lease)| lease.expires <= now)
                .map(|(key, _)| key.clone())
                .collect::<Vec<_>>();
            let owner = tenant(owner);
            for (kind, id) in expired {
                if kind == "stages" {
                    if clipboard.is_none() {
                        let read = cfg_select! {
                            target_os = "linux" => if let Some(watch) = &mut self.watch {
                                watch.native.read().await
                            } else {
                                crate::desktop::input::clipboard_read(settings)
                                    .await
                            },
                            _ => crate::desktop::input::clipboard_read(settings)
                                .await,
                        };
                        clipboard = Some(read);
                    }
                    let root = native_path(
                        &crate::files::clipboard_directory(settings, &owner)?
                            .join(&id),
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
                        crate::files::clipboard_store(settings, &owner).await?;
                    if let Err(error) = store.delete(&id).await
                        && *error.kind() != ErrorKind::NotFound
                    {
                        return Err(error);
                    }
                    store.flush().await?;
                    store.collect().await?;
                } else {
                    bail!(InvalidData, "invalid clipboard lease kind");
                }
                account.leases.remove(&(kind, id));
            }
        }
        Ok(())
    }
}

pub(crate) async fn maintain(settings: &Settings) -> Result<()> {
    // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
    // The maintenance delay and the stop watch share one wait, so the
    // resident wakes once per maintenance pass and at its stop.
    let stop = settings.shutdown.watch().await?;
    let answer: Result<()> = async {
        let requested = stop.wait().fuse();
        futures::pin_mut!(requested);
        loop {
            if let Err(error) = collect(settings).await
                && let Some(diagnostics) = &settings.diagnostics
            {
                let _ = diagnostics
                    .write(
                        crate::platform::DiagnosticLevel::Warn,
                        format!("clipboard maintenance: {error}"),
                    )
                    .await;
            }
            let waited = crate::time::delay(core::time::Duration::from_secs(
                MAINTAIN_SECONDS,
            ))
            .fuse();
            futures::pin_mut!(waited);
            let waited = futures::select! {
                stopped = requested => return stopped,
                waited = waited => waited,
            };
            // 교시: "모든 기능, 분기, 예외 처리는 항상 '작동이 되어야 하는
            // 상황'을 원칙으로 하며"
            // A signal that interrupts the wait ends this pass alone, so the
            // owner runs its next pass and waits again.
            match waited {
                Ok(()) => (),
                Err(error) if *error.kind() == ErrorKind::Interrupted => {
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
    }
    .await;
    let unwatched = stop.close().await;
    answer.and(unwatched)
}
