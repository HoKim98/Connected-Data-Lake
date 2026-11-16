//! VS Code editors submit native filesystem commands to FS-over-WebSocket.

mod consts;

use alloc::collections::BTreeMap;
use napi::{
    Env, Status, Task,
    bindgen_prelude::{AsyncTask, Buffer},
    threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode},
};
use napi_derive::napi;
use serde::Deserialize;
use serde_json::{Value, json};
use wasm_direct_core::{
    RuntimeBuilder, builtins,
    default::TryDefault,
    error::{Error, ErrorKind},
    fd::RawFd,
    future::spawn_local,
    futures::{FutureExt, StreamExt, stream::FuturesUnordered},
    pipe::{TypedRx, TypedTx},
    result::Result,
};
#[cfg(unix)]
use wasm_direct_core::{future::LocalJoinHandle, futures::future::FusedFuture};
#[cfg(unix)]
use wasm_direct_fs_driver::remote::Remote;
use wasm_direct_fs_driver::{filesystem::WriteOptions, remote::Filesystem};
cfg_select! {
    windows => {
        use wasm_direct_fs_websocket::host::Session;
    }
    unix => {
        use wasm_direct_fs_websocket::host::local::Session;
    }
}
use wasm_direct_fs_websocket::{Parameters, host::Connection};

// 교시: "파일시스템 조회든, 무엇이든 로컬 컨트롤러와 HTTP 프로토콜 상에서
// 통신하는 것을 원칙으로 한다."
#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "camelCase")]
enum Operation {
    Stat {
        path: String,
    },
    List {
        path: String,
    },
    Read {
        path: String,
    },
    Write {
        path: String,
        create: bool,
        overwrite: bool,
    },
    Mkdir {
        path: String,
    },
    Remove {
        path: String,
        recursive: bool,
    },
    Rename {
        path: String,
        destination: String,
        overwrite: bool,
    },
}

#[napi(object)]
pub struct FileResult {
    pub metadata: String,
    pub contents: Buffer,
}

pub struct FileTask {
    runtime: RuntimeBuilder,
    requests: TypedTx<Option<Request>, RawFd>,
    base: String,
    token: String,
    controller: String,
    location: String,
    operation: String,
    contents: Vec<u8>,
}

struct Request {
    base: String,
    token: String,
    controller: String,
    location: String,
    operation: Operation,
    contents: Vec<u8>,
    reply: TypedTx<Result<(String, Vec<u8>)>>,
}

impl Task for FileTask {
    type JsValue = FileResult;
    type Output = (String, Vec<u8>);

    fn compute(&mut self) -> napi::Result<Self::Output> {
        // 교시: "해당 작업담당자 task 를 전용으로 만들어 작업을 비동기
        // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
        self.runtime
            .clone()
            .try_block_on(async {
                let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
                let sent = self
                    .requests
                    .send(Some(Request {
                        base: self.base.clone(),
                        token: self.token.clone(),
                        controller: self.controller.clone(),
                        location: self.location.clone(),
                        operation: serde_json::from_str(&self.operation)?,
                        contents: core::mem::take(&mut self.contents),
                        reply: reply.tx,
                    }))
                    .await;
                let result = match sent {
                    Ok(()) => reply.rx.next().await?,
                    Err(error) => Err(error),
                };
                let closed = reply.rx.close().await;
                let value = result?;
                closed?;
                Ok(value)
            })
            .map_err(js_error)
    }

    fn resolve(
        &mut self,
        _: Env,
        (metadata, contents): Self::Output,
    ) -> napi::Result<FileResult> {
        Ok(FileResult {
            metadata,
            contents: contents.into(),
        })
    }
}

#[napi]
pub struct FileService {
    runtime: RuntimeBuilder,
    requests: TypedTx<Option<Request>, RawFd>,
}

#[napi]
impl FileService {
    #[napi]
    pub fn execute(
        &self,
        base: String,
        token: String,
        controller: String,
        location: String,
        operation: String,
        contents: Buffer,
    ) -> AsyncTask<FileTask> {
        AsyncTask::new(FileTask {
            runtime: self.runtime.clone(),
            requests: self.requests.detach(),
            base,
            token,
            controller,
            location,
            operation,
            contents: contents.to_vec(),
        })
    }

    #[napi]
    pub fn close(&self) -> AsyncTask<Close> {
        AsyncTask::new(Close {
            runtime: self.runtime.clone(),
            requests: self.requests.detach(),
        })
    }
}

pub struct Close {
    runtime: RuntimeBuilder,
    requests: TypedTx<Option<Request>, RawFd>,
}

impl Task for Close {
    type JsValue = ();
    type Output = ();

    fn compute(&mut self) -> napi::Result<()> {
        self.runtime
            .clone()
            .try_block_on(self.requests.send(None))
            .map_err(js_error)
    }

    fn resolve(&mut self, _: Env, _: ()) -> napi::Result<()> {
        Ok(())
    }
}

type Ready = ThreadsafeFunction<FileService, (), FileService, Status, false>;

pub struct Owner {
    ready: Ready,
}

impl Task for Owner {
    type JsValue = ();
    type Output = ();

    fn compute(&mut self) -> napi::Result<()> {
        let runtime = RuntimeBuilder::try_default().map_err(js_error)?;
        let worker = runtime.clone();
        runtime
            .try_block_on(async {
                let requests = builtins::pipe::pipe2(consts::REQUESTS).await?;
                // 교시: "해당 작업담당자 task 를 전용으로 만들어 작업을
                // 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
                // JavaScript receives the service without waking a runtime
                // future from its own thread. Commands use the eDMA pipe.
                let status = self.ready.call(
                    FileService {
                        runtime: worker.clone(),
                        requests: requests.tx.detach(),
                    },
                    ThreadsafeFunctionCallMode::NonBlocking,
                );
                if status != Status::Ok {
                    return Err(ErrorKind::ConnectionAborted.into());
                }
                let result = spawn_local(run(worker, requests.rx)).await;
                let closed = requests.tx.close().await;
                result.and(closed)
            })
            .map_err(js_error)
    }

    fn resolve(&mut self, _: Env, _: ()) -> napi::Result<()> {
        Ok(())
    }
}

#[napi]
pub fn filesystem(ready: Ready) -> AsyncTask<Owner> {
    AsyncTask::new(Owner { ready })
}

impl Request {
    // 교시: "오직 로컬 컨트롤러 제어만 가능하다."
    // The local controller owns one session per filesystem location.
    fn key(&self) -> (String, String, String) {
        (
            self.base.clone(),
            self.controller.clone(),
            self.location.clone(),
        )
    }

    async fn open(&self, runtime: RuntimeBuilder) -> Result<Owned> {
        let session = crate::connection::request(
            &format!("{}{}", self.base, consts::SESSION),
            consts::POST,
            &self.token,
            consts::JSON,
            &serde_json::to_vec(&json!({
                "controller": self.controller,
                "location": self.location,
                "queues": consts::QUEUE,
                "depth": consts::DEPTH,
                "bytes": consts::BYTES,
            }))?,
        )
        .await?;
        let text =
            |key: &str| session[key].as_str().ok_or(ErrorKind::InvalidData);
        let connections = vec![Connection {
            url: text("url")?.into(),
            authentication: json!({
                "role": "viewer",
                "session": text("session")?,
                "queue": consts::QUEUE,
                "token": self.token,
            }),
            parameters: Parameters {
                id: consts::QUEUE,
                depth: consts::DEPTH,
                bytes: consts::BYTES,
            },
            namespace: None,
            origin: Some(crate::connection::CONSOLE_ORIGIN.into()),
        }];
        // 교시: "wasm-direct-core task spawn + pipe2 로"
        // The existing filesystem host owns its SQ, CQ and socket workers.
        cfg_select! {
            windows => Session::open(runtime, connections).await,
            unix => {{
                let _ = runtime;
                Driven::start(Session::open(connections).await?).await
            }}
        }
    }
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데, 작업이 없으면
// 스케줄러가 CPU를 할당하지 않고"
// The native session's sockets progress on this runtime in their own task.
type Owned = cfg_select! {
    windows => Session,
    unix => Driven,
};

#[cfg(unix)]
struct Driven {
    remote: Remote,
    stop: wasm_direct_core::pipe::TypedTx<bool>,
    task: LocalJoinHandle<Result<()>>,
}

#[cfg(unix)]
impl Driven {
    async fn start(mut session: Session) -> Result<Self> {
        let remote = session.remote();
        let stop = builtins::pipe::pipe2::<bool>(consts::REPLIES).await?;
        let stopped = stop.rx;
        let task = spawn_local(async move {
            let result = {
                let running = session.run().fuse();
                let ended = stopped.next().fuse();
                wasm_direct_core::futures::pin_mut!(running, ended);
                wasm_direct_core::futures::select! {
                    result = running => result,
                    result = ended => result.map(drop),
                }
            };
            let closed = session.close().await;
            let read = stopped.close().await;
            result.and(closed).and(read)
        });
        Ok(Self {
            remote,
            stop: stop.tx,
            task,
        })
    }

    fn remote(&self) -> Remote {
        self.remote.clone()
    }

    fn ended(&self) -> bool {
        self.task.is_terminated()
    }

    async fn close(self) -> Result<()> {
        let sent = self.stop.send(true).await;
        let finished = self.task.await;
        let closed = self.stop.close().await;
        finished.and(sent).and(closed)
    }
}

// 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
// 서브시스템이기도 하다."
async fn run(
    runtime: RuntimeBuilder,
    requests: TypedRx<Option<Request>>,
) -> Result<()> {
    let mut sessions = BTreeMap::<(String, String, String), Owned>::new();
    let mut active = FuturesUnordered::new();
    let mut result = async {
        loop {
            let request = {
                let incoming = requests.next().fuse();
                let completed = async {
                    if active.is_empty() {
                        core::future::pending().await
                    } else {
                        active.next().await
                    }
                }
                .fuse();
                wasm_direct_core::futures::pin_mut!(incoming, completed);
                wasm_direct_core::futures::select! {
                    value = incoming => value?,
                    result = completed => {
                        if let Some(result) = result { result?; }
                        continue;
                    },
                }
            };
            let Some(request) = request else {
                break;
            };
            let key = request.key();
            // 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
            // A session that its restarted controller closed opens again.
            let ended = cfg_select! {
                windows => false,
                unix => sessions.get(&key).is_some_and(Driven::ended),
            };
            if let Some(session) =
                ended.then(|| sessions.remove(&key)).flatten()
            {
                let _ = session.close().await;
            }
            if !sessions.contains_key(&key) {
                match request.open(runtime.clone()).await {
                    Ok(session) => {
                        sessions.insert(key.clone(), session);
                    }
                    Err(error) => {
                        request.reply.send(Err(error)).await?;
                        request.reply.close().await?;
                        continue;
                    }
                }
            }
            let filesystem = Filesystem::new(sessions[&key].remote());
            active.push(async move {
                let result =
                    execute(&filesystem, request.operation, &request.contents)
                        .await
                        .map(|(metadata, contents)| {
                            (metadata.to_string(), contents)
                        });
                let sent = request.reply.send(result).await;
                let closed = request.reply.close().await;
                sent.and(closed)
            });
        }
        Ok(())
    }
    .await;
    while let Some(completed) = active.next().await {
        result = result.and(completed);
    }
    for (_, session) in sessions {
        result = result.and(session.close().await);
    }
    result.and(requests.close().await)
}

// 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그
// 파일밖에 없어야 한다."
async fn execute(
    filesystem: &Filesystem,
    operation: Operation,
    contents: &[u8],
) -> Result<(Value, Vec<u8>)> {
    let mut bytes = Vec::new();
    let metadata = match operation {
        Operation::Stat { path } => {
            serde_json::to_value(filesystem.metadata(&path).await?)?
        }
        Operation::List { path } => {
            serde_json::to_value(filesystem.read_directory(&path).await?)?
        }
        Operation::Read { path } => {
            let metadata = filesystem.metadata(&path).await?;
            bytes = filesystem.read(&path, 0, metadata.size).await?;
            serde_json::to_value(metadata)?
        }
        Operation::Write {
            path,
            create,
            overwrite,
        } => {
            match filesystem.metadata(&path).await {
                Ok(_) if !overwrite => {
                    return Err(ErrorKind::AlreadyExists.into());
                }
                Ok(_) => {}
                Err(error)
                    if *error.kind() == ErrorKind::NotFound && create =>
                {
                    filesystem.create(&path, consts::CREATE_MODE).await?
                }
                Err(error) => return Err(error),
            }
            let result = filesystem
                .replace(
                    &path,
                    WriteOptions::default(),
                    contents,
                    Some(
                        u64::try_from(contents.len())
                            .map_err(|_| ErrorKind::InvalidInput)?,
                    ),
                )
                .await?;
            filesystem.flush().await?;
            serde_json::to_value(result.metadata)?
        }
        Operation::Mkdir { path } => {
            filesystem.mkdir(&path).await?;
            Value::Null
        }
        Operation::Remove { path, recursive } => {
            remove(filesystem, path, recursive).await?;
            Value::Null
        }
        Operation::Rename {
            path,
            destination,
            overwrite,
        } => {
            if path == destination {
                return Ok((Value::Null, bytes));
            }
            if !path.eq_ignore_ascii_case(&destination) {
                match filesystem.metadata(&destination).await {
                    Ok(_) if !overwrite => {
                        return Err(ErrorKind::AlreadyExists.into());
                    }
                    Ok(_) => {
                        remove(filesystem, destination.clone(), true).await?
                    }
                    Err(error) if *error.kind() == ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
            filesystem.rename(&path, &destination).await?;
            Value::Null
        }
    };
    Ok((metadata, bytes))
}

async fn remove(
    filesystem: &Filesystem,
    path: String,
    recursive: bool,
) -> Result<()> {
    let mut entries = vec![(path, false)];
    while let Some((path, visited)) = entries.pop() {
        let metadata = filesystem.metadata(&path).await?;
        let reparse = cfg_select! {
            windows => metadata.reparse_tag.is_some(),
            unix => false,
        };
        if recursive && !visited && metadata.directory && !reparse {
            entries.push((path.clone(), true));
            for (name, _) in filesystem.read_directory(&path).await? {
                entries.push((format!("{path}/{name}"), false));
            }
        } else {
            filesystem.remove(&path, metadata.directory).await?;
        }
    }
    Ok(())
}

fn js_error(error: Error) -> napi::Error {
    napi::Error::from_reason(
        json!({
            "kind": format!("{:?}", error.kind()),
            "message": error.to_string(),
        })
        .to_string(),
    )
}
