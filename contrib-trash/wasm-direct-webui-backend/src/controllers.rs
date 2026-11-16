//! Durable controller reports, credentials and ordered command completion.
mod stream;
pub use stream::serve as stream;

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json, value::RawValue};
use wasm_direct_console::{Config, User, control::*, model::tenant, storage};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::AsRawFd,
    futures::{StreamExt, TryStreamExt},
    path::PathBuf,
    result::Result,
};
use wasm_direct_fs::Filesystem;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Channel {
    user: User,
    credential_hash: String,
    revoked: bool,
    next_sequence: u64,
    commands: Vec<Command>,
}

#[derive(Deserialize)]
struct RawReport<'a> {
    #[serde(default)]
    telemetry: Option<wasm_direct_console::telemetry::Sample>,
    info: ControllerInfo,
    #[serde(borrow)]
    snapshot: Option<&'a RawValue>,
    #[serde(borrow)]
    outcomes: Vec<RawOutcome<'a>>,
}

#[derive(Serialize, Deserialize)]
struct RawOutcome<'a> {
    id: String,
    state: CommandState,
    #[serde(borrow)]
    result: &'a RawValue,
    error: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IncomingSnapshot<'a> {
    revision: u64,
    captured_at: i64,
    #[serde(borrow)]
    graph: RawGraph<'a>,
    #[serde(borrow)]
    resources: BTreeMap<String, &'a RawValue>,
    clusters: Vec<wasm_direct_console::model::Cluster>,
    mounts: BTreeMap<String, wasm_direct_console::model::Mount>,
}

#[derive(Deserialize)]
struct RawGraph<'a> {
    #[serde(borrow)]
    vertices: Vec<&'a RawValue>,
    #[serde(borrow)]
    edges: Vec<&'a RawValue>,
}

#[derive(Deserialize)]
struct ResourceHead {
    id: String,
    namespace: String,
    kind: wasm_direct_console::ResourceKind,
}

fn snapshot_head(raw: &RawValue) -> Result<SnapshotHead> {
    let snapshot: IncomingSnapshot<'_> = serde_json::from_str(raw.get())?;
    if snapshot.resources.len() > 100_000
        || snapshot.clusters.len() > 64
        || snapshot.graph.vertices.len() > 100_000
        || snapshot.graph.edges.len() > 1_000_000
        || snapshot.mounts.len() > 100_000
    {
        return Err(ErrorKind::InvalidInput.into());
    }
    for (id, resource) in snapshot.resources {
        let resource: ResourceHead = serde_json::from_str(resource.get())?;
        let _ = resource.kind;
        if id != resource.id
            || id.is_empty()
            || id.len() > 1024
            || !wasm_direct_console::model::valid_namespace(&resource.namespace)
        {
            return Err(ErrorKind::InvalidInput.into());
        }
    }
    for cluster in snapshot.clusters {
        if cluster.context.is_empty()
            || !wasm_direct_console::model::valid_namespace(&cluster.namespace)
        {
            return Err(ErrorKind::InvalidInput.into());
        }
    }
    Ok(SnapshotHead {
        revision: snapshot.revision,
        captured_at: snapshot.captured_at,
    })
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct SnapshotHead {
    revision: u64,
    captured_at: i64,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct RecordHead {
    info: ControllerInfo,
    last_seen: i64,
    stopped: bool,
    snapshot: SnapshotHead,
    history: Vec<SnapshotRef>,
}

async fn read_record(
    fs: Filesystem,
    path: &str,
) -> Result<(Option<Controller>, Option<String>)> {
    let (head, key) = storage::read::<RecordHead>(fs, path).await?;
    Ok((
        head.map(|head| Controller {
            info: head.info,
            last_seen: head.last_seen,
            stopped: head.stopped,
            snapshot: Snapshot {
                revision: head.snapshot.revision,
                captured_at: head.snapshot.captured_at,
                ..Snapshot::default()
            },
            history: head.history,
            ..Controller::default()
        }),
        key,
    ))
}

fn channel_path(owner: &str, id: &str) -> String {
    format!("users/{owner}/controllers/{id}/channel.json")
}
fn outcome_path(owner: &str, id: &str, command: &str) -> String {
    format!("users/{owner}/controllers/{id}/results/{command}.json")
}
fn history_path(owner: &str, id: &str, revision: u64) -> String {
    format!("users/{owner}/controllers/{id}/history/{revision}.yaml")
}
pub(super) fn retry(error: &wasm_direct_core::error::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::AlreadyExists
            | ErrorKind::ResourceBusy
            | ErrorKind::WouldBlock
    )
}

async fn read_channel(
    fs: Filesystem,
    owner: &str,
    id: &str,
) -> Result<(Channel, Option<String>)> {
    let (channel, key) = storage::read(fs, &channel_path(owner, id)).await?;
    Ok((channel.ok_or(ErrorKind::NotFound)?, key))
}

fn event_directory(fs: Filesystem, owner: &str, id: &str) -> Result<PathBuf> {
    PathBuf::try_from(format!(
        "/tmp/wdc-{}",
        digest(format!("{}/{owner}/{id}", fs.root()).as_bytes())
    ))
}

async fn announce(fs: Filesystem, owner: &str, id: &str) {
    let result = async {
        let directory = event_directory(fs, owner, id)?;
        let directory_text: &str = &directory;
        let mut listing = builtins::fs_stream::listdir(&directory).await?;
        while let Some(entry) = listing.try_next().await? {
            let name = entry.name().map_err(|_| ErrorKind::InvalidData)?;
            let name = name.to_str().map_err(|_| ErrorKind::InvalidData)?;
            if name.len() != 32
                || !name.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                continue;
            }
            let path = PathBuf::try_from(format!("{directory_text}/{name}"))?;
            match builtins::socket::connect_unix(&path).await {
                Ok(socket) => {
                    let _ = socket.close().await;
                }
                Err(error) if *error.kind() == ErrorKind::ConnectionRefused => {
                    // A process can exit before unlinking its socket. Each
                    // listener owns a random name; cleanup cannot remove a
                    // replacement's address. A freshly bound socket remains
                    // available while its listen operation is submitted.
                    if let Ok(metadata) = builtins::fs::statx(&path).await {
                        let now = builtins::clock::wall_clock_now()
                            .await?
                            .as_second();
                        if metadata.mtime.secs.saturating_add(30) < now {
                            let _ = builtins::fs::unlink(&path).await;
                        }
                    }
                }
                Err(_) => (),
            }
        }
        Ok::<(), wasm_direct_core::error::Error>(())
    }
    .await;
    if let Err(error) = result {
        if *error.kind() != ErrorKind::NotFound {
            wasm_direct_core::tracing::debug!(
                "controller notification: {error}"
            );
        }
    }
}

async fn events(
    fs: Filesystem,
    owner: &str,
    id: &str,
    secret: &str,
    sequence: u64,
    bound: Channel,
) -> Result<Value> {
    if bound.next_sequence != sequence {
        return Ok(json!({"sequence":bound.next_sequence}));
    }
    let directory = event_directory(fs, owner, id)?;
    builtins::fs::mkdir(&directory, 0o700, true).await?;
    let directory_text: &str = &directory;
    let mut random = [0u8; 16];
    builtins::clock::fill_random(&mut random).await?;
    let path = PathBuf::try_from(format!(
        "{directory_text}/{}",
        wasm_direct_fs::hex(&random)
    ))?;
    let listener = builtins::socket::bind_unix(&path).await?;
    let result = async {
        builtins::socket::listen(
            listener.as_raw_fd(),
            crate::consts::EVENT_BACKLOG,
        )
        .await?;
        // Publish the address before rereading the durable sequence: a
        // command published during setup cannot lose its wakeup. Overlapping
        // connections each keep their own socket and observe the same sequence.
        let (current, _) = read_channel(fs, owner, id).await?;
        if current.next_sequence == sequence && !current.revoked {
            // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를
            // 가지는 서브시스템이기도 하다."
            // HTTP owns its input; notifications own only this listener.
            // Reading the HTTP descriptor here can consume the next request.
            match super::stream::bounded(
                crate::consts::EVENT_WAIT,
                builtins::socket::accept(listener.as_raw_fd()),
            )
            .await
            {
                Ok(socket) => socket.close().await?,
                Err(error) if *error.kind() == ErrorKind::TimedOut => (),
                Err(error) => return Err(error),
            }
        }
        let (current, _) = read_channel(fs, owner, id).await?;
        if current.revoked || tenant(&current.user.sub) != owner {
            return Err(ErrorKind::PermissionDenied.into());
        }
        verify_credential(secret, &current.credential_hash)?;
        Ok(json!({"sequence":current.next_sequence}))
    }
    .await;
    let removed = builtins::fs::unlink(&path).await;
    let closed = listener.close().await;
    let value = result?;
    removed?;
    closed?;
    Ok(value)
}

struct CommandReply {
    encoded: Vec<u8>,
    complete: bool,
    revoked: bool,
}

async fn command_reply(
    fs: Filesystem,
    owner: &str,
    id: &str,
    command_id: &str,
) -> Result<CommandReply> {
    let (channel, _) = read_channel(fs, owner, id).await?;
    let command = channel
        .commands
        .iter()
        .find(|command| command.id == command_id)
        .ok_or(ErrorKind::NotFound)?;
    let mut complete = command.state.terminal();
    let mut encoded = serde_json::to_vec(&json!({"command":command}))?;
    encoded.pop();
    encoded.extend_from_slice(b",\"outcome\":");
    match fs.read(&outcome_path(owner, id, command_id)).await {
        Ok(outcome) => {
            encoded.extend_from_slice(&outcome);
            complete = true;
        }
        Err(error) if *error.kind() == ErrorKind::NotFound => {
            encoded.extend_from_slice(b"null");
        }
        Err(error) => return Err(error),
    }
    encoded.push(b'}');
    Ok(CommandReply {
        encoded,
        complete,
        revoked: channel.revoked,
    })
}

pub async fn completion(
    config: &'static Config,
    user: &User,
    path: &str,
) -> Result<Vec<u8>> {
    let parts: Vec<_> = path.trim_start_matches('/').split('/').collect();
    if parts.len() != 6
        || parts[0] != "api"
        || parts[1] != "controllers"
        || !valid_id(parts[2])
        || parts[3] != "commands"
        || !valid_id(parts[4])
        || parts[5] != "result"
    {
        return Err(ErrorKind::NotFound.into());
    }
    let fs = Filesystem::new(&config.data_root);
    let owner = tenant(&user.sub);
    let id = parts[2];
    let command = parts[4];
    let (document, _) = storage::load_document(fs, &user.sub).await?;
    if !document.controllers.contains_key(id) {
        return Err(ErrorKind::NotFound.into());
    }
    let reply = command_reply(fs, &owner, id, command).await?;
    if reply.complete {
        return Ok(reply.encoded);
    }
    if reply.revoked {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let directory = event_directory(fs, &owner, &format!("{id}/{command}"))?;
    builtins::fs::mkdir(&directory, 0o700, true).await?;
    let directory_text: &str = &directory;
    let mut random = [0u8; 16];
    builtins::clock::fill_random(&mut random).await?;
    let path = PathBuf::try_from(format!(
        "{directory_text}/{}",
        wasm_direct_fs::hex(&random)
    ))?;
    let listener = builtins::socket::bind_unix(&path).await?;
    let result = async {
        builtins::socket::listen(
            listener.as_raw_fd(),
            crate::consts::EVENT_BACKLOG,
        )
        .await?;
        loop {
            // Publish this reader before rereading the committed result.
            // A report arriving during setup cannot lose its notification.
            let reply = command_reply(fs, &owner, id, command).await?;
            if reply.complete {
                return Ok(reply.encoded);
            }
            if reply.revoked {
                return Err(ErrorKind::PermissionDenied.into());
            }
            // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를
            // 가지는 서브시스템이기도 하다."
            // Completion waits on its own descriptor, never HTTP input.
            match super::stream::bounded(
                crate::consts::EVENT_WAIT,
                builtins::socket::accept(listener.as_raw_fd()),
            )
            .await
            {
                Ok(socket) => socket.close().await?,
                Err(error) if *error.kind() == ErrorKind::TimedOut => {
                    return Ok(reply.encoded);
                }
                Err(error) => return Err(error),
            }
        }
    }
    .await;
    let removed = builtins::fs::unlink(&path).await;
    let closed = listener.close().await;
    let reply = result?;
    removed?;
    closed?;
    Ok(reply)
}

pub async fn register(
    config: &'static Config,
    user: &User,
    registration: Registration,
) -> Result<Value> {
    registration.info.validate()?;
    if !valid_id(&registration.credential_hash) {
        return Err(ErrorKind::InvalidInput.into());
    }
    let fs = Filesystem::new(&config.data_root);
    let owner = tenant(&user.sub);
    let id = &registration.info.id;
    let path = channel_path(&owner, id);
    let (existing, key) = storage::read::<Channel>(fs, &path).await?;
    let channel = match existing {
        Some(mut channel) => {
            if channel.user.sub != user.sub {
                return Err(ErrorKind::PermissionDenied.into());
            }
            // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에
            // 등록된다."
            // The account token names the owner, so the controller of this
            // id binds the channel to the credential it registers now.
            channel.credential_hash = registration.credential_hash;
            channel.revoked = false;
            channel.user = user.clone();
            channel
        }
        None => Channel {
            user: user.clone(),
            credential_hash: registration.credential_hash,
            revoked: false,
            next_sequence: 1,
            commands: Vec::new(),
        },
    };
    storage::write(fs, &path, &channel, key.as_deref()).await?;
    for _ in 0..8 {
        let (mut document, key) = storage::load_document(fs, &user.sub).await?;
        let controller = document.controllers.entry(id.clone()).or_default();
        controller.info = registration.info.clone();
        controller.revoked = false;
        controller.stopped = false;
        match storage::save_document(fs, &mut document, key.as_deref()).await {
            Ok(()) => return Ok(json!({"id":id})),
            Err(error) if retry(&error) => {
                wasm_direct_core::future::yield_now().await
            }
            Err(error) => return Err(error),
        }
    }
    Err(ErrorKind::WouldBlock.into())
}

pub async fn agent(
    config: &'static Config,
    path: &str,
    authorization: &str,
    body: &[u8],
) -> Result<Value> {
    let parts: Vec<_> = path.split('/').collect();
    if parts.len() != 6
        || parts[1] != "api"
        || parts[2] != "agents"
        || !matches!(parts[5], "sync" | "events")
        || !valid_id(parts[3])
        || !valid_id(parts[4])
    {
        return Err(ErrorKind::NotFound.into());
    }
    let owner = parts[3];
    let id = parts[4];
    let secret = authorization
        .strip_prefix("Controller ")
        .ok_or(ErrorKind::PermissionDenied)?;
    let fs = Filesystem::new(&config.data_root);
    let (bound, _) = read_channel(fs, owner, id).await?;
    if bound.revoked || tenant(&bound.user.sub) != owner {
        return Err(ErrorKind::PermissionDenied.into());
    }
    verify_credential(secret, &bound.credential_hash)?;
    if parts[5] == "events" {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Cursor {
            sequence: u64,
        }
        let cursor: Cursor = serde_json::from_slice(body)?;
        return events(fs, owner, id, secret, cursor.sequence, bound).await;
    }
    let report: RawReport<'_> = serde_json::from_slice(body)?;
    report.info.validate()?;
    if report.info.id != id || report.outcomes.len() > 16 {
        return Err(ErrorKind::InvalidInput.into());
    }
    let now = builtins::clock::wall_clock_now().await?.as_second();
    let snapshot_head = if let Some(snapshot) = report.snapshot {
        let head = snapshot_head(snapshot)?;
        let path = history_path(owner, id, head.revision);
        // A report is authenticated to this user/controller before reaching
        // its data plane. Keep the validated JSON bytes in the filesystem;
        // expanding every hardware label into Guest objects stalls eDMA work.
        // 교시: "모든 기능은 즉각적으로, 막힘없이, 무제한의 권한으로,
        // 최고의 성능으로, 최고의 디자인으로 동작해야 한다."
        // A repeated report only needs the stored revision's existence.
        // Its immutable snapshot body belongs to resource and history reads.
        match fs.stat(&path).await {
            Ok(_) => (),
            Err(error) if *error.kind() == ErrorKind::NotFound => {
                storage::write_encoded(
                    fs,
                    &path,
                    snapshot.get().as_bytes(),
                    None,
                )
                .await?;
            }
            Err(error) => return Err(error),
        }
        Some(head)
    } else {
        None
    };
    let mut accepted = Vec::new();
    let mut next = None;
    let mut user = None;
    let mut stopped = false;
    for _ in 0..8 {
        let (mut channel, key) = read_channel(fs, owner, id).await?;
        if channel.revoked {
            return Err(ErrorKind::PermissionDenied.into());
        }
        verify_credential(secret, &channel.credential_hash)?;
        if tenant(&channel.user.sub) != owner {
            return Err(ErrorKind::PermissionDenied.into());
        }
        accepted.clear();
        for outcome in &report.outcomes {
            if !valid_id(&outcome.id) || !outcome.state.terminal() {
                return Err(ErrorKind::InvalidInput.into());
            }
            let command = channel
                .commands
                .iter_mut()
                .find(|command| command.id == outcome.id)
                .ok_or(ErrorKind::NotFound)?;
            if command.state == CommandState::Queued {
                bail!(InvalidInput, "command was not dispatched");
            }
            let result_path = outcome_path(owner, id, &outcome.id);
            let old = match fs.read_keyed(&result_path).await {
                Ok((bytes, _)) => Some(bytes),
                Err(error) if *error.kind() == ErrorKind::NotFound => None,
                Err(error) => return Err(error),
            };
            command.state = if let Some(bytes) = old {
                serde_json::from_slice::<RawOutcome<'_>>(&bytes)?.state
            } else {
                storage::write_encoded(
                    fs,
                    &result_path,
                    &serde_json::to_vec(outcome)?,
                    None,
                )
                .await?;
                outcome.state
            };
            if command.request.operation == Operation::Shutdown
                && command.state == CommandState::Succeeded
            {
                stopped = serde_json::from_str::<Value>(outcome.result.get())?
                    ["shutdown"]
                    .as_bool()
                    == Some(true);
            }
            command.updated_at = now;
            accepted.push(outcome.id.clone());
        }
        let dirty = !report.outcomes.is_empty()
            || channel
                .commands
                .iter()
                .any(|command| command.state == CommandState::Queued);
        next = channel
            .commands
            .iter_mut()
            .find(|command| !command.state.terminal())
            .map(|command| {
                if command.state == CommandState::Queued {
                    command.state = CommandState::Running;
                    command.updated_at = now;
                }
                command.clone()
            });
        user = Some(channel.user.clone());
        if !dirty {
            break;
        }
        match storage::write(
            fs,
            &channel_path(owner, id),
            &channel,
            key.as_deref(),
        )
        .await
        {
            Ok(()) => break,
            Err(error) if retry(&error) => {
                user = None;
                wasm_direct_core::future::yield_now().await;
            }
            Err(error) => return Err(error),
        }
    }
    let user = user.ok_or(ErrorKind::WouldBlock)?;
    for command in &accepted {
        announce(fs, owner, &format!("{id}/{command}")).await;
    }
    let record_path = format!("users/{owner}/controllers/{id}/report.yaml");
    let (index, _) = storage::load_document(fs, &user.sub).await?;
    let indexed = index.controllers.get(id).ok_or(ErrorKind::NotFound)?;
    if indexed.revoked {
        return Err(ErrorKind::PermissionDenied.into());
    }
    if report.snapshot.is_some() || stopped {
        for attempt in 0..8 {
            let (record, key) = read_record(fs, &record_path).await?;
            let mut controller = record.unwrap_or_else(|| indexed.clone());
            controller.info = report.info.clone();
            controller.last_seen = now;
            controller.stopped = stopped;
            if let Some(snapshot) = &snapshot_head {
                if controller.history.is_empty()
                    || snapshot.revision > controller.snapshot.revision
                {
                    controller.snapshot = Snapshot {
                        revision: snapshot.revision,
                        captured_at: now,
                        ..Snapshot::default()
                    };
                    controller.history.push(SnapshotRef {
                        revision: snapshot.revision,
                        captured_at: now,
                    });
                    if controller.history.len() > HISTORY_LIMIT {
                        controller.history.remove(0);
                    }
                }
            }
            match storage::write(fs, &record_path, &controller, key.as_deref())
                .await
            {
                Ok(()) => break,
                Err(error) if retry(&error) && attempt < 7 => {
                    wasm_direct_core::future::yield_now().await
                }
                Err(error) => return Err(error),
            }
        }
    }
    let heartbeat_path =
        format!("users/{owner}/controllers/{id}/heartbeat.json");
    let (_, key) = storage::read::<Value>(fs, &heartbeat_path).await?;
    storage::write(
        fs,
        &heartbeat_path,
        &json!({"lastSeen":now,"stopped":stopped,"telemetry":report.telemetry}),
        key.as_deref(),
    )
    .await?;
    Ok(serde_json::to_value(Reply {
        command: next,
        acknowledged: accepted,
        drivers: config.drivers.clone(),
    })?)
}

pub async fn user(
    config: &'static Config,
    user: &User,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<Value> {
    let fs = Filesystem::new(&config.data_root);
    let owner = tenant(&user.sub);
    let parts: Vec<_> = path.trim_start_matches('/').split('/').collect();
    let now = builtins::clock::wall_clock_now().await?.as_second();
    if parts.len() == 2 {
        if method == "POST" {
            return register(config, user, serde_json::from_slice(body)?).await;
        }
        if method == "GET" {
            let (mut document, _) =
                storage::load_document(fs, &user.sub).await?;
            hydrate(fs, &mut document).await?;
            return Ok(json!({"controllers":document.controllers,"now":now}));
        }
        return Err(ErrorKind::NotFound.into());
    }
    let id = parts[2];
    if !valid_id(id) {
        return Err(ErrorKind::NotFound.into());
    }
    let (mut document, _) = storage::load_document(fs, &user.sub).await?;
    document.controllers.retain(|key, _| key == id);
    if method == "GET" && parts.len() == 4 && parts[3] == "status" {
        hydrate_summary(fs, &mut document).await?;
        let controller =
            document.controllers.get(id).ok_or(ErrorKind::NotFound)?;
        return Ok(json!({
            "id":id,
            "lastSeen":controller.last_seen,
            "stopped":controller.stopped,
            "revoked":controller.revoked,
        }));
    }
    hydrate_summary(fs, &mut document).await?;
    let controller = document.controllers.get(id).ok_or(ErrorKind::NotFound)?;
    if parts.len() == 3 && matches!(method, "PUT" | "DELETE") {
        if method == "DELETE" {
            for _ in 0..8 {
                let (mut channel, key) = read_channel(fs, &owner, id).await?;
                channel.revoked = true;
                for command in &mut channel.commands {
                    if command.state == CommandState::Queued {
                        command.state = CommandState::Cancelled;
                        command.updated_at = now;
                    }
                }
                match storage::write(
                    fs,
                    &channel_path(&owner, id),
                    &channel,
                    key.as_deref(),
                )
                .await
                {
                    Ok(()) => {
                        announce(fs, &owner, id).await;
                        for command in &channel.commands {
                            announce(
                                fs,
                                &owner,
                                &format!("{id}/{}", command.id),
                            )
                            .await;
                        }
                        break;
                    }
                    Err(error) if retry(&error) => continue,
                    Err(error) => return Err(error),
                }
            }
        }
        let label: Option<String> = if method == "PUT" {
            let value: Value = serde_json::from_slice(body)?;
            Some(
                value["label"]
                    .as_str()
                    .filter(|name| !name.is_empty() && name.len() <= 256)
                    .ok_or(ErrorKind::InvalidInput)?
                    .to_string(),
            )
        } else {
            None
        };
        for _ in 0..8 {
            let (mut document, key) =
                storage::load_document(fs, &user.sub).await?;
            let controller = document
                .controllers
                .get_mut(id)
                .ok_or(ErrorKind::NotFound)?;
            if let Some(label) = &label {
                controller.label = label.clone();
            } else {
                controller.revoked = true;
            }
            match storage::save_document(fs, &mut document, key.as_deref())
                .await
            {
                Ok(()) => return Ok(json!({"ok":true})),
                Err(error) if retry(&error) => continue,
                Err(error) => return Err(error),
            }
        }
        return Err(ErrorKind::WouldBlock.into());
    }
    if parts.len() == 4 && parts[3] == "history" && method == "GET" {
        return Ok(serde_json::to_value(&controller.history)?);
    }
    if parts.len() == 5 && parts[3] == "history" && method == "GET" {
        let revision = parts[4]
            .parse::<u64>()
            .map_err(|_| ErrorKind::InvalidInput)?;
        let (snapshot, _) =
            storage::read::<Snapshot>(fs, &history_path(&owner, id, revision))
                .await?;
        return Ok(serde_json::to_value(snapshot.ok_or(ErrorKind::NotFound)?)?);
    }
    if parts.len() == 5 && parts[3] == "commands" && method == "GET" {
        let command_id = parts[4];
        if !valid_id(command_id) {
            return Err(ErrorKind::NotFound.into());
        }
        let (channel, _) = read_channel(fs, &owner, id).await?;
        let command = channel
            .commands
            .iter()
            .find(|command| command.id == command_id)
            .ok_or(ErrorKind::NotFound)?;
        let (outcome, _) =
            storage::read::<Outcome>(fs, &outcome_path(&owner, id, command_id))
                .await?;
        return Ok(json!({"command":command,"outcome":outcome}));
    }
    if parts.len() == 4 && parts[3] == "commands" && method == "POST" {
        // The heartbeat may advance while its filesystem rows are read.
        // Compare the completed read with the current server clock.
        let now = builtins::clock::wall_clock_now().await?.as_second();
        let mut input: Value = serde_json::from_slice(body)?;
        let request_id = input
            .as_object_mut()
            .ok_or(ErrorKind::InvalidInput)?
            .remove("requestId");
        let request: CommandRequest = serde_json::from_value(input)?;
        // 교시: "VPN 홀펀칭 외 목적의 중계란 없다."
        if !matches!(request.operation, Operation::PeerInfo | Operation::Vpn) {
            return Err(ErrorKind::InvalidInput.into());
        }
        let mut random = [0u8; 32];
        builtins::clock::fill_random(&mut random).await?;
        let command_id = match request_id {
            Some(Value::String(id)) if valid_id(&id) => id,
            Some(_) => return Err(ErrorKind::InvalidInput.into()),
            None => wasm_direct_fs::hex(&random),
        };
        for _ in 0..8 {
            let (mut channel, key) = read_channel(fs, &owner, id).await?;
            if channel.revoked {
                return Err(ErrorKind::PermissionDenied.into());
            }
            if let Some(command) = channel
                .commands
                .iter()
                .find(|command| command.id == command_id)
            {
                if command.request.operation != request.operation
                    || command.request.body != request.body
                {
                    bail!(
                        InvalidInput,
                        "command request identifier was reused"
                    );
                }
                return Ok(serde_json::to_value(command)?);
            }
            if !controller.online(now) {
                bail!(
                    WouldBlock,
                    "controller is offline; its last report remains available"
                );
            }
            if channel
                .commands
                .iter()
                .filter(|command| !command.state.terminal())
                .count()
                >= 16
            {
                bail!(WouldBlock, "controller command queue is full");
            }
            if channel.commands.len() >= 128 {
                if let Some(index) = channel
                    .commands
                    .iter()
                    .position(|command| command.state.terminal())
                {
                    channel.commands.remove(index);
                }
            }
            let command = Command {
                id: command_id.clone(),
                sequence: channel.next_sequence,
                request: request.clone(),
                state: CommandState::Queued,
                created_at: now,
                updated_at: now,
            };
            channel.next_sequence = channel
                .next_sequence
                .checked_add(1)
                .ok_or(ErrorKind::InvalidData)?;
            channel.commands.push(command.clone());
            match storage::write(
                fs,
                &channel_path(&owner, id),
                &channel,
                key.as_deref(),
            )
            .await
            {
                Ok(()) => {
                    announce(fs, &owner, id).await;
                    return Ok(serde_json::to_value(command)?);
                }
                Err(error) if retry(&error) => {
                    wasm_direct_core::future::yield_now().await
                }
                Err(error) => return Err(error),
            }
        }
        return Err(ErrorKind::WouldBlock.into());
    }
    Err(ErrorKind::NotFound.into())
}

/// Reports are separate filesystem rows. A heartbeat never rewrites every
/// machine's graph; readers compose the user's one logical Polylogy document.
pub async fn hydrate_summary(
    fs: Filesystem,
    document: &mut wasm_direct_console::Document,
) -> Result<()> {
    let owner = tenant(&document.owner);
    let reads = document.controllers.iter_mut().map(|(id, controller)| {
        let owner = &owner;
        async move {
            let (report, _) = read_record(
                fs,
                &format!("users/{owner}/controllers/{id}/report.yaml"),
            )
            .await?;
            if let Some(report) = report {
                controller.info = report.info;
                controller.last_seen = report.last_seen;
                controller.snapshot = report.snapshot;
                controller.history = report.history;
                controller.stopped = report.stopped;
            }
            let (heartbeat, _) = storage::read::<Value>(
                fs,
                &format!("users/{owner}/controllers/{id}/heartbeat.json"),
            )
            .await?;
            if let Some(heartbeat) = heartbeat {
                controller.telemetry = heartbeat
                    .get("telemetry")
                    .filter(|sample| !sample.is_null())
                    .map(|sample| serde_json::from_value(sample.clone()))
                    .transpose()?;
                controller.last_seen = heartbeat["lastSeen"]
                    .as_i64()
                    .unwrap_or(controller.last_seen);
                controller.stopped = heartbeat["stopped"]
                    .as_bool()
                    .unwrap_or(controller.stopped);
            }
            Ok(())
        }
    });
    // Keep each read on the caller's eDMA work and consume every completion.
    let results: Vec<Result<()>> =
        Filesystem::side_by_side(reads, 8).collect().await;
    for result in results {
        result?;
    }
    Ok(())
}

/// Typed consumers can explicitly expand a snapshot. HTTP readers use the
/// encoded path, letting filesystem eDMA copy its data without reparsing it.
pub async fn hydrate(
    fs: Filesystem,
    document: &mut wasm_direct_console::Document,
) -> Result<()> {
    hydrate_summary(fs, document).await?;
    let owner = tenant(&document.owner);
    for (id, controller) in &mut document.controllers {
        if !controller.history.is_empty() {
            let (snapshot, _) = storage::read::<Snapshot>(
                fs,
                &history_path(&owner, id, controller.snapshot.revision),
            )
            .await?;
            controller.snapshot = snapshot.ok_or(ErrorKind::NotFound)?;
        }
    }
    Ok(())
}

pub async fn document_encoded(
    config: &'static Config,
    user: &User,
) -> Result<Vec<u8>> {
    let fs = Filesystem::new(&config.data_root);
    let (document, _) = storage::load_document(fs, &user.sub).await?;
    encode_document(fs, document).await
}

async fn encode_document(
    fs: Filesystem,
    mut document: wasm_direct_console::Document,
) -> Result<Vec<u8>> {
    hydrate_summary(fs, &mut document).await?;
    let controllers = core::mem::take(&mut document.controllers);
    let mut value = serde_json::to_value(&document)?;
    value
        .as_object_mut()
        .ok_or(ErrorKind::InvalidData)?
        .remove("controllers");
    let mut bytes = serde_json::to_vec(&value)?;
    bytes.pop();
    bytes.extend_from_slice(b",\"controllers\":{");
    let owner = tenant(&document.owner);
    let reads = controllers
        .into_iter()
        .map(|(id, controller)| encode_controller(fs, &owner, id, controller));
    let mut rows = core::pin::pin!(Filesystem::side_by_side(reads, 8));
    let mut first = true;
    let mut failure = None;
    while let Some(row) = rows.next().await {
        let row = match row {
            Ok(row) => row,
            Err(error) => {
                failure.get_or_insert(error);
                continue;
            }
        };
        if !first {
            bytes.push(b',');
        }
        first = false;
        bytes.extend_from_slice(&row);
    }
    // Complete every started read before returning a filesystem error.
    if let Some(error) = failure {
        return Err(error);
    }
    bytes.extend_from_slice(b"}}");
    Ok(bytes)
}

async fn encode_controller(
    fs: Filesystem,
    owner: &str,
    id: String,
    controller: Controller,
) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(&id)?;
    bytes.push(b':');
    let mut meta = serde_json::to_value(&controller)?;
    meta.as_object_mut()
        .ok_or(ErrorKind::InvalidData)?
        .remove("snapshot");
    let mut encoded = serde_json::to_vec(&meta)?;
    encoded.pop();
    bytes.extend_from_slice(&encoded);
    bytes.extend_from_slice(b",\"snapshot\":");
    if controller.history.is_empty() {
        bytes.extend_from_slice(&serde_json::to_vec(&controller.snapshot)?);
    } else {
        bytes.extend_from_slice(
            &fs.read(&history_path(owner, &id, controller.snapshot.revision))
                .await?,
        );
    }
    bytes.push(b'}');
    Ok(bytes)
}

pub async fn workspace_encoded(
    config: &'static Config,
    user: &User,
) -> Result<Vec<u8>> {
    let fs = Filesystem::new(&config.data_root);
    let (document, _) = storage::load_document(fs, &user.sub).await?;
    let mut bytes =
        serde_json::to_vec(&json!({"user":user,"profile":document.profile}))?;
    bytes.pop();
    bytes.extend_from_slice(b",\"document\":");
    bytes.extend_from_slice(&encode_document(fs, document).await?);
    bytes.push(b'}');
    Ok(bytes)
}

pub async fn user_encoded(
    config: &'static Config,
    user_info: &User,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<Vec<u8>> {
    let parts: Vec<_> = path.trim_start_matches('/').split('/').collect();
    if method == "GET" && parts.len() == 5 && valid_id(parts[2]) {
        let fs = Filesystem::new(&config.data_root);
        let owner = tenant(&user_info.sub);
        let (document, _) = storage::load_document(fs, &user_info.sub).await?;
        if !document.controllers.contains_key(parts[2]) {
            return Err(ErrorKind::NotFound.into());
        }
        if parts[3] == "history" {
            let revision = parts[4]
                .parse::<u64>()
                .map_err(|_| ErrorKind::InvalidInput)?;
            return fs.read(&history_path(&owner, parts[2], revision)).await;
        }
        if parts[3] == "commands" && valid_id(parts[4]) {
            return Ok(command_reply(fs, &owner, parts[2], parts[4])
                .await?
                .encoded);
        }
    }
    serde_json::to_vec(&user(config, user_info, method, path, body).await?)
        .map_err(Into::into)
}
