//! Desktop handoff resolves the user's catalog and reuses the filesystem
//! driver for remote or virtual entries. Native file managers read on demand.
use super::consts::*;
use crate::{Settings, files, mount};
use alloc::{
    boxed::Box,
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::time::Duration;
use serde::Deserialize;
use serde_json::{Value, json};
use wasm_direct_console::{
    Document, Resource, ResourceKind, User, control, storage,
};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    future::{LocalJoinHandle, spawn_local},
    path::PathBuf,
    pipe::{TypedRx, TypedTx},
    result::Result,
};
use wasm_direct_fs_websocket::{Parameters, host::Connection};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    controller: String,
    location: String,
    paths: Vec<String>,
    x: i32,
    y: i32,
}

struct Projection {
    live: mount::Live,
    expires: i64,
    directory: PathBuf,
}

struct Worker {
    process: u64,
    record: String,
    completion: String,
    output: [String; 2],
    started: i64,
    observed: bool,
}

pub(crate) struct Exports {
    commands: TypedTx<Command>,
}

struct Copy {
    user: User,
    document: Document,
    local: String,
    token: String,
    request: Request,
}

enum Command {
    Available(TypedTx<bool>),
    Idle(TypedTx<bool>),
    Copy(Box<Copy>, TypedTx<Result<Value>>),
    Clean(TypedTx<bool>),
    Stop(TypedTx<bool>),
}

struct State {
    gesture: Option<super::input::Gesture>,
    projections: BTreeMap<(String, String, String), Projection>,
    workers: Vec<Worker>,
}

impl State {
    fn new(_settings: &Settings) -> Self {
        #[cfg(target_os = "linux")]
        let gesture = _settings
            .environment
            .display
            .as_ref()
            .and_then(|_| super::input::Gesture::new().ok());
        #[cfg(windows)]
        let gesture = super::input::Gesture::new().ok();
        Self {
            gesture,
            projections: BTreeMap::new(),
            workers: Vec::new(),
        }
    }
}

impl Exports {
    // 교시: "wasm-direct-core task spawn + pipe2"
    // One task owns the gesture, projections and child processes. Requests
    // move through its pipe; each reply has its own receiving endpoint.
    pub(crate) async fn open(
        settings: Settings,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let commands = builtins::pipe::pipe2(EXPORT_REQUESTS).await?;
        let work = spawn_local(run(settings, commands.rx));
        Ok((
            Self {
                commands: commands.tx,
            },
            work,
        ))
    }

    async fn request<T: Send + Unpin>(
        &self,
        command: impl FnOnce(TypedTx<T>) -> Command,
    ) -> Result<T> {
        let response = builtins::pipe::pipe2(REPLY_MESSAGES).await?;
        let answer = match self.commands.send(command(response.tx)).await {
            Ok(()) => response.rx.next().await,
            Err(error) => Err(error),
        };
        let closed = response.rx.close().await;
        let answer = answer?;
        closed?;
        Ok(answer)
    }

    pub(crate) async fn available(&self) -> Result<bool> {
        self.request(Command::Available).await
    }

    pub(crate) async fn is_idle(&self) -> Result<bool> {
        self.request(Command::Idle).await
    }

    pub(crate) async fn copy(
        &self,
        user: &User,
        document: &Document,
        local: &str,
        token: &str,
        request: Request,
    ) -> Result<Value> {
        let request = Box::new(Copy {
            user: user.clone(),
            document: document.clone(),
            local: local.into(),
            token: token.into(),
            request,
        });
        self.request(|reply| Command::Copy(request, reply)).await?
    }

    pub(crate) async fn clean(&self) -> Result<()> {
        self.request(Command::Clean).await.map(|_| ())
    }

    pub(crate) async fn close(&self) -> Result<()> {
        self.request(Command::Stop).await.map(|_| ())
    }
}

async fn complete<T: Send + Unpin>(reply: TypedTx<T>, value: T) -> Result<()> {
    let answer = reply.send(value).await;
    let closed = reply.close().await;
    answer.and(closed)
}

async fn run(settings: Settings, commands: TypedRx<Command>) -> Result<()> {
    let mut state = State::new(&settings);
    let answer = loop {
        let command = match commands.next().await {
            Ok(command) => command,
            Err(error) => break Err(error),
        };
        match command {
            Command::Available(reply) => {
                let _ = complete(reply, state.available()).await;
            }
            Command::Idle(reply) => {
                let idle =
                    state.projections.is_empty() && state.workers.is_empty();
                let _ = complete(reply, idle).await;
            }
            Command::Copy(request, reply) => {
                let Copy {
                    user,
                    document,
                    local,
                    token,
                    request,
                } = *request;
                let answer = state
                    .copy(&settings, &user, &document, &local, &token, request)
                    .await;
                let _ = complete(reply, answer).await;
            }
            Command::Clean(reply) => {
                state.close(&settings, false).await;
                let _ = complete(reply, true).await;
            }
            Command::Stop(reply) => {
                state.close(&settings, true).await;
                break complete(reply, true).await;
            }
        }
    };
    state.close(&settings, true).await;
    let closed = commands.close().await;
    answer.and(closed)
}

impl State {
    fn available(&mut self) -> bool {
        if self
            .gesture
            .as_mut()
            .is_some_and(|watch| watch.update().is_err())
        {
            self.gesture = None;
        }
        self.gesture.is_some()
    }

    async fn copy(
        &mut self,
        settings: &Settings,
        user: &User,
        document: &Document,
        local: &str,
        token: &str,
        request: Request,
    ) -> Result<Value> {
        if !self.available()
            || !control::valid_id(&request.controller)
            || request.location.is_empty()
            || request.location.len() > EXPORT_LOCATION_BYTES
            || request.location.contains('\0')
            || request.paths.is_empty()
            || request.paths.len() > EXPORT_PATHS
            || request.paths.iter().map(String::len).sum::<usize>()
                > EXPORT_PATHS_BYTES
            || !(-EXPORT_COORDINATE_MAX..=EXPORT_COORDINATE_MAX)
                .contains(&request.x)
            || !(-EXPORT_COORDINATE_MAX..=EXPORT_COORDINATE_MAX)
                .contains(&request.y)
        {
            bail!(InvalidInput, "invalid desktop file export");
        }
        for path in &request.paths {
            if path.is_empty()
                || path.starts_with('/')
                || path.contains(['\0', '\\', ':'])
                || path.len() > EXPORT_PATH_BYTES
                || path.split('/').any(|part| matches!(part, "" | "." | ".."))
            {
                bail!(PermissionDenied, "file path escapes its location");
            }
        }
        let gesture = {
            let watch = self.gesture.as_mut().ok_or(ErrorKind::NotFound)?;
            let value = watch.take()?;
            #[cfg(all(windows, feature = "desktop-trace"))]
            {
                let message = watch.diagnostic();
                let _ = builtins::pipe::write(
                    message.as_bytes(),
                    2,
                    message.len() as u64,
                    false,
                )
                .await;
            }
            value
        };
        let Some(gesture) = gesture else {
            return Ok(json!({"accepted":false,"cancelled":true}));
        };
        #[cfg(windows)]
        let (x, y) =
            self.gesture.as_ref().ok_or(ErrorKind::NotFound)?.position();
        #[cfg(target_os = "linux")]
        let (x, y) = (request.x, request.y);
        let source = if request.controller == local {
            Some(
                files::export_source(
                    settings,
                    user,
                    document,
                    &request.location,
                    &request.paths,
                )
                .await?,
            )
        } else {
            None
        };
        let root = match source {
            Some((root, false)) => root,
            source => {
                self.project(
                    settings,
                    user,
                    token,
                    &request,
                    source.map(|value| value.0),
                )
                .await?
            }
        };
        let paths = request
            .paths
            .iter()
            .map(|path| format!("{}/{path}", root.trim_end_matches('/')))
            .collect::<Vec<_>>();
        let mut random = [0; SESSION_SECRET_BYTES];
        builtins::clock::fill_random(&mut random).await?;
        let id = wasm_direct_fs::hex(&random);
        let record = format!("desktop/drag/{id}");
        let completion = format!("desktop/drag-results/{id}");
        let expires = builtins::clock::wall_clock_now().await?.as_second()
            + EXPORT_LIFETIME_SECONDS;
        storage::write(
            settings.filesystem,
            &record,
            &json!({"paths":paths,"x":x,"y":y,"expires":expires}),
            None,
        )
        .await?;
        let result = async {
            let executable = crate::platform::executable().await?;
            // A projection may take time to mount. A new click or Escape
            // during that work invalidates the original drop.
            if !self
                .gesture
                .as_mut()
                .ok_or(ErrorKind::NotFound)?
                .current(gesture)?
            {
                return Ok(json!({"accepted":false,"cancelled":true}));
            }
            self.start(settings, &executable, &record, &completion, paths.len())
                .await
        }
        .await;
        if !self.workers.iter().any(|worker| worker.record == record) {
            let _ = settings.filesystem.delete(&record).await;
            let _ = settings.filesystem.delete(&completion).await;
        }
        result
    }

    async fn start(
        &mut self,
        settings: &Settings,
        executable: &str,
        record: &str,
        completion: &str,
        count: usize,
    ) -> Result<Value> {
        let scratch = settings.tools().scratch;
        builtins::fs::mkdir(
            &PathBuf::try_from(scratch.as_str())?,
            PRIVATE_DIRECTORY_MODE,
            true,
        )
        .await?;
        let id = record
            .strip_prefix("desktop/drag/")
            .ok_or(ErrorKind::InvalidInput)?;
        let output = [
            format!("{scratch}/drag-{id}.out"),
            format!("{scratch}/drag-{id}.err"),
        ];
        let started = builtins::clock::wall_clock_now().await?.as_second();
        let process = builtins::process::spawn(
            executable,
            &[
                "native-drag",
                "--root",
                settings.filesystem.root(),
                "--request",
                record,
            ],
            &scratch,
            &output[0],
            &output[1],
        )
        .await?;
        self.workers.push(Worker {
            process,
            record: record.into(),
            completion: completion.into(),
            output,
            started,
            observed: false,
        });
        // The acknowledgement ends the browser request. The child and its
        // data object remain alive while the native target extracts files.
        let result = async {
            loop {
                let (value, _) =
                    storage::read::<Value>(settings.filesystem, completion)
                        .await?;
                if let Some(value) = value {
                    if value["cancelled"] == true {
                        return Ok(json!({"accepted":false,"cancelled":true}));
                    }
                    if value["accepted"] == true {
                        return Ok(json!({"accepted":true,"count":count}));
                    }
                    if value["done"] == true {
                        bail!(
                            Other,
                            "the file manager did not accept the files"
                        );
                    }
                }
                if builtins::process::status(process).await? != -1 {
                    bail!(
                        Other,
                        "the desktop file export ended before its handoff"
                    );
                }
                if builtins::clock::wall_clock_now()
                    .await?
                    .as_second()
                    .saturating_sub(started)
                    >= EXPORT_HANDOFF_SECONDS
                {
                    bail!(TimedOut, "the file manager did not answer the drop");
                }
                builtins::time::sleep(Duration::from_millis(EXPORT_POLL_MS))
                    .await?;
            }
        }
        .await;
        if result.is_err() {
            let _ = builtins::process::terminate(process).await;
        }
        if let Some(worker) = self
            .workers
            .iter_mut()
            .find(|worker| worker.process == process)
        {
            worker.observed = true;
        }
        result
    }

    async fn project(
        &mut self,
        settings: &Settings,
        user: &User,
        token: &str,
        request: &Request,
        _root: Option<String>,
    ) -> Result<String> {
        let projections = &mut self.projections;
        let key = (
            user.sub.clone(),
            request.controller.clone(),
            request.location.clone(),
        );
        let now = builtins::clock::wall_clock_now().await?.as_second();
        if let Some(projection) = projections.get_mut(&key) {
            if projection.expires > now + PROJECTION_RENEW_SECONDS
                && mount::mounted(settings, &projection.live.record.target)
                    .await?
            {
                return Ok(projection.live.record.target.clone());
            }
            close(settings, projection).await?;
            projections.remove(&key);
        }
        let mut random = [0; SESSION_SECRET_BYTES];
        builtins::clock::fill_random(&mut random).await?;
        let id = wasm_direct_fs::hex(&random);
        let directory = crate::platform::native_path(&settings.state)?
            .join(&format!("runtime/file-exports/{id}"));
        builtins::fs::mkdir(&directory, PRIVATE_DIRECTORY_MODE, true).await?;
        let target = directory.join("files").to_string();
        let row = format!("desktop/projections/{id}");
        let mut expires = now + PROJECTION_LIFETIME_SECONDS;
        let mut connection_file = None;
        let result = async {
            // 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고, 예외는 없다."
            let root = {
                    let url = format!("http://{}/v1/files/sessions", settings.listen);
                    let authorization = format!("Bearer {token}");
                    let body = serde_json::to_vec(&json!({"controller":request.controller,"location":request.location,"queues":PROJECTION_QUEUES,"depth":PROJECTION_DEPTH,"bytes":PROJECTION_BYTES}))?;
                    let response = wasm_direct_tls::request(wasm_direct_tls::Request {
                        method: "POST",
                        url: &url,
                        headers: &[("Authorization", &authorization),("Content-Type", "application/json")],
                        body: &body,
                    }).await?;
                    if response.status != 200 {
                        bail!(PermissionDenied, "the remote filesystem did not authorize this export");
                    }
                    let session: Value = serde_json::from_slice(&response.body)?;
                    let relay = session["url"].as_str().ok_or(ErrorKind::InvalidData)?.to_string();
                    let session_id = session["session"].as_str().filter(|id| control::valid_id(id)).ok_or(ErrorKind::InvalidData)?;
                    expires = session["expires"].as_i64().ok_or(ErrorKind::InvalidData)?;
                    crate::relay::validate_session_expiration(expires, now)?;
                    if !relay.starts_with(&format!("ws://{}/v1/files/stream/", settings.listen)) || session["queues"] != PROJECTION_QUEUES || session["depth"] != PROJECTION_DEPTH || session["bytes"] != PROJECTION_BYTES {
                        bail!(InvalidData, "filesystem queue parameters differ from the export request");
                    }
                    let connections = (1..=PROJECTION_QUEUES).map(|id| Connection {
                        namespace: None,
                        url: relay.clone(),
                        authentication: json!({"role":"viewer","session":session_id,"queue":id,"token":token}),
                        parameters: Parameters {id, depth:PROJECTION_DEPTH, bytes:PROJECTION_BYTES},
                    }).collect::<Vec<_>>();
                    storage::write(settings.filesystem, &row, &connections, None).await?;
                    let path = directory.join("connections.json").to_string();
                    settings.filesystem.export(&row, &path).await?;
                    connection_file = Some(path);
                    directory.join("cache").to_string()
            };
            let resource: Resource = serde_json::from_value(json!({
                "id":id,"uuid":wasm_direct_console::identity::hardware("desktop-projection", &[&id]),"kind":"wasm-direct-fs","name":"Desktop files","group":"Storage","namespace":"default","machine":"","labels":{},"details":{"root":root}
            }))?;
            // A projection loads the same pinned releases as an explicit
            // mount, including updates published after the daemon started.
            let updated = crate::driver::refresh(settings)
                .await
                .unwrap_or_else(|_| settings.clone());
            mount::project(&updated, &resource, &mount::Request {
                resource: id.clone(),
                path: String::new(),
                target: target.clone(),
                read_only: true,
                source: None,
                connections: Vec::new(),
            }, connection_file.as_deref()).await
        }
        .await;
        if let Some(path) = connection_file {
            let _ =
                builtins::fs::unlink(&PathBuf::try_from(path.as_str())?).await;
        }
        let _ = settings.filesystem.delete(&row).await;
        match result {
            Ok(live) => {
                projections.insert(
                    key,
                    Projection {
                        live,
                        expires,
                        directory,
                    },
                );
                Ok(target)
            }
            Err(error) => {
                let _ = files::remove_tree(directory).await;
                Err(error)
            }
        }
    }

    async fn close(&mut self, settings: &Settings, all: bool) {
        let now = builtins::clock::wall_clock_now()
            .await
            .map_or(0, |time| time.as_second());
        let workers = &mut self.workers;
        let mut index = 0;
        while index < workers.len() {
            let worker = &workers[index];
            let age = now.saturating_sub(worker.started);
            if !all && !worker.observed && age < EXPORT_LIFETIME_SECONDS {
                index += 1;
                continue;
            }
            let status = builtins::process::status(worker.process).await;
            if !all
                && status.as_ref().is_ok_and(|code| *code == -1)
                && age < PROJECTION_LIFETIME_SECONDS
            {
                index += 1;
                continue;
            }
            if status.as_ref().is_ok_and(|code| *code == -1) {
                let _ = builtins::process::terminate(worker.process).await;
            }
            let _ = builtins::process::release(worker.process).await;
            let _ = settings.filesystem.delete(&worker.record).await;
            let _ = settings.filesystem.delete(&worker.completion).await;
            for path in &worker.output {
                if let Ok(path) = PathBuf::try_from(path.as_str()) {
                    let _ = builtins::fs::unlink(&path).await;
                }
            }
            workers.swap_remove(index);
        }
        let projections = &mut self.projections;
        let mut removed = Vec::new();
        for (key, projection) in projections.iter_mut() {
            if (all || projection.expires <= now)
                && close(settings, projection).await.is_ok()
            {
                removed.push(key.clone());
            }
        }
        for key in removed {
            projections.remove(&key);
        }
    }
}

async fn close(settings: &Settings, projection: &mut Projection) -> Result<()> {
    mount::stop(settings, &mut projection.live, &ResourceKind::WasmDirectFs)
        .await?;
    files::remove_tree(projection.directory.clone()).await
}
