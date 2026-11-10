//! Desktop handoff resolves the user's catalog and reuses the filesystem
//! driver for remote or virtual entries. Native file managers read on demand.
use super::consts::*;
use crate::task::{LocalJoinHandle, spawn_local};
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
    fd::RawFd,
    futures::future::FusedFuture,
    path::PathBuf,
    pipe::{TypedPipe2, TypedTx},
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
    task: LocalJoinHandle<Result<()>>,
    record: String,
    completion: String,
    started: i64,
    observed: bool,
}

pub(crate) struct Exports {
    commands: TypedTx<Command, RawFd>,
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
    async fn new(_settings: &Settings) -> Self {
        let gesture = cfg_select! {
            target_os = "linux" => {
                if _settings.environment.display.is_some() {
                    super::input::Gesture::new(_settings).await.ok()
                } else {
                    None
                }
            }
            windows => super::input::Gesture::new().ok(),
        };
        Self {
            gesture,
            projections: BTreeMap::new(),
            workers: Vec::new(),
        }
    }
}

impl Exports {
    // 교시: "wasm-direct-core task spawn + pipe2"
    // One task owns the gesture, projections and transfer tasks. Requests
    // move through its pipe; each reply has its own receiving endpoint.
    pub(crate) async fn open(
        settings: Settings,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let (commands, work) =
            crate::task::owner(EXPORT_REQUESTS, move |commands| {
                run(settings, commands)
            })
            .await?;
        Ok((Self { commands }, work))
    }

    async fn request<T: Send + Unpin>(
        &self,
        command: impl FnOnce(TypedTx<T>) -> Command,
    ) -> Result<T> {
        let response = builtins::pipe::pipe2(REPLY_MESSAGES).await?;
        let answer = match self.commands.send(command(response.tx)).await {
            Ok(()) => crate::task::receive(&response.rx).await,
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

async fn run(settings: Settings, commands: TypedPipe2<Command>) -> Result<()> {
    let mut state = State::new(&settings).await;
    let mut retiring = crate::task::Retiring::new();
    let answer = loop {
        retiring.reap().await;
        let command = match commands.rx.next().await {
            Ok(command) => command,
            Err(error) => break Err(error),
        };
        match command {
            Command::Available(reply) => {
                // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를
                // 구성해 처리해야 한다."
                retiring.complete(reply, state.available().await);
            }
            Command::Idle(reply) => {
                let idle =
                    state.projections.is_empty() && state.workers.is_empty();
                retiring.complete(reply, idle);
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
                retiring.complete(reply, answer);
            }
            Command::Clean(reply) => {
                state.close(&settings, false).await;
                retiring.complete(reply, true);
            }
            Command::Stop(reply) => {
                state.close(&settings, true).await;
                break complete(reply, true).await;
            }
        }
    };
    state.close(&settings, true).await;
    #[cfg(target_os = "linux")]
    if let Some(gesture) = state.gesture.take() {
        gesture.close().await;
    }
    let retired = retiring.close().await;
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    answer.and(retired).and(read).and(write)
}

impl State {
    async fn available(&mut self) -> bool {
        if let Some(watch) = self.gesture.as_mut() {
            let answer = cfg_select! {
                target_os = "linux" => watch.update().await,
                windows => watch.update(),
            };
            if answer.is_err() {
                cfg_select! {
                    target_os = "linux" => {
                        if let Some(watch) = self.gesture.take() {
                            watch.close().await;
                        }
                    }
                    windows => {
                        self.gesture = None;
                    }
                }
            }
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
        if !self.available().await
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
            let value = cfg_select! {
                target_os = "linux" => watch.take().await?,
                windows => watch.take()?,
            };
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
        let (x, y) = cfg_select! {
            windows => {
                self.gesture.as_ref().ok_or(ErrorKind::NotFound)?.position()
            }
            target_os = "linux" => (request.x, request.y),
        };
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
            // A projection may take time to mount. A new click or Escape
            // during that work invalidates the original drop.
            let current = self.gesture.as_mut().ok_or(ErrorKind::NotFound)?;
            let current = cfg_select! {
                target_os = "linux" => current.current(gesture).await?,
                windows => current.current(gesture)?,
            };
            if !current {
                return Ok(json!({"accepted":false,"cancelled":true}));
            }
            self.start(settings, &record, &completion, paths.len())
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
        record: &str,
        completion: &str,
        count: usize,
    ) -> Result<Value> {
        let started = builtins::clock::wall_clock_now().await?.as_second();
        // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고"
        // 교시: "wasm-direct-core task spawn + pipe2"
        let root = settings.filesystem.root();
        let request = record.to_string();
        let environment = settings.environment.clone();
        let task = spawn_local(async move {
            super::drag_files(root, &request, environment).await
        });
        self.workers.push(Worker {
            task,
            record: record.into(),
            completion: completion.into(),
            started,
            observed: false,
        });
        // The acknowledgement ends the browser request. The task and its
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
                if self
                    .workers
                    .iter()
                    .find(|worker| worker.record == record)
                    .is_some_and(|worker| worker.task.is_terminated())
                {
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
                crate::time::delay(Duration::from_millis(EXPORT_POLL_MS))
                    .await?;
            }
        }
        .await;
        if let Some(worker) = self
            .workers
            .iter_mut()
            .find(|worker| worker.record == record)
        {
            if result.is_err() {
                worker.task.abort();
            }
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
        // 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그
        // 파일밖에 없어야 한다."
        let directory = cfg_select! {
            windows => mount::directory(settings, &id)?,
            _ => crate::platform::native_path(&settings.state)?
                .join(&format!("runtime/file-exports/{id}")),
        };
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
                        origin: None,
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
            if !all
                && !worker.task.is_terminated()
                && age < PROJECTION_LIFETIME_SECONDS
            {
                index += 1;
                continue;
            }
            if !worker.task.is_terminated() {
                worker.task.abort();
            }
            let _ = settings.filesystem.delete(&worker.record).await;
            let _ = settings.filesystem.delete(&worker.completion).await;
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
