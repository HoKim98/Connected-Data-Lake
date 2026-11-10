//! Resident filesystem requests belong to dedicated core tasks.
mod block;
mod consts;
mod local;
#[cfg(windows)]
mod privileges;

pub(crate) use local::Adopted;

use crate::{Settings, files};
use alloc::{format, rc::Rc, string::String};
use consts::*;
use core::future::Future;
use serde_json::Value;
use wasm_direct_console::{Document, User};
use wasm_direct_core::{
    RuntimeBuilder, builtins, fd::RawFd, future::spawn_local, pipe::TypedTx,
    result::Result,
};
use wasm_direct_fs_websocket::{Command, Handler, Reply, nvme::Namespace};

pub struct Sessions {
    local: local::Sessions,
    operations: Rc<files::Operations>,
}

impl Sessions {
    // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
    // 서브시스템이기도 하다."
    pub async fn new(runtime: RuntimeBuilder) -> Result<Self> {
        #[cfg(windows)]
        privileges::enable()?;
        let operations =
            Rc::new(files::Operations::new(runtime.clone()).await?);
        Ok(Self {
            local: local::Sessions::new(operations.clone(), runtime).await?,
            operations,
        })
    }

    pub async fn execute(
        &self,
        settings: &Settings,
        user: &User,
        document: &Document,
        request: &Value,
    ) -> Result<Value> {
        self.operations
            .execute(settings, user, document, None, request, &[])
            .await
            .map(|reply| reply.metadata)
    }

    pub async fn create_local(
        &self,
        settings: &Settings,
        document: Document,
        user: &User,
        input: &Value,
    ) -> Result<Value> {
        self.local.create(settings, document, user, input).await
    }

    // 교시: "Windows/Linux 에서의 마운트 빨리 구현해라."
    #[allow(clippy::too_many_arguments)]
    pub async fn mount(
        &self,
        settings: &Settings,
        document: Document,
        user: &User,
        location: &str,
        path: &str,
        read_only: bool,
        owned: bool,
    ) -> Result<Value> {
        self.local
            .mount(settings, document, user, location, path, read_only, owned)
            .await
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
    // 끊기지 않게 하는 것을 포함한다."
    pub(crate) async fn handoff(&self) -> Result<Vec<Adopted>> {
        self.local.handoff().await
    }

    pub(crate) async fn adopt(
        &self,
        settings: &Settings,
        document: Document,
        adopted: Adopted,
    ) -> Result<Value> {
        self.local.adopt(settings, document, adopted).await
    }

    pub(crate) async fn local_stream(
        &self,
        id: &str,
        handle: wasm_direct_http::HttpHandle,
        #[cfg(feature = "accounts")] authentication: Option<
            crate::accounts::Authentication,
        >,
    ) -> Result<wasm_direct_http::HttpResponse> {
        self.local
            .stream(
                id,
                handle,
                #[cfg(feature = "accounts")]
                authentication,
            )
            .await
    }

    pub(crate) async fn is_empty(&self) -> Result<bool> {
        Ok(self.local.is_empty().await? && self.operations.is_idle().await?)
    }

    // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
    pub(crate) async fn ready(&self) -> Result<bool> {
        Ok(self.operations.is_idle().await? && self.local.ready().await?)
    }

    pub async fn drain(&self) -> Result<()> {
        self.operations.drain().await
    }

    /// Completes every submitted filesystem operation before its task exits.
    pub async fn close(&self) {
        let _ = self.local.close().await;
        let _ = self.operations.close().await;
    }
}

enum Request {
    Execute(Command, TypedTx<Result<Reply>>),
    Close(TypedTx<Result<()>>),
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이
// 해당 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
// 식으로 작업 큐를 구성해 처리해야 한다."
#[derive(Clone)]
struct Backend {
    requests: TypedTx<Request, RawFd>,
}

struct Owner {
    settings: Settings,
    document: Document,
    user: User,
    location: String,
    prefix: String,
    operations: Rc<files::Operations>,
    queue: Option<files::Queue>,
    block: Option<block::Block>,
    remote: Option<(wasm_direct_fs_websocket::host::Remote, Option<Namespace>)>,
    transport: Option<wasm_direct_fs_websocket::host::Session>,
}

impl Backend {
    async fn open(
        owner: impl Future<Output = Result<Owner>> + 'static,
    ) -> Result<(Self, Option<Namespace>)> {
        let started = builtins::pipe::pipe2(REPLY_DEPTH).await?;
        spawn_local(async move {
            // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기
            // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
            // Native roots and transport completions originate in this owner.
            let mut owner = match owner.await {
                Ok(owner) => owner,
                Err(error) => {
                    let _ = started.tx.send(Err(error)).await;
                    let _ = started.tx.close().await;
                    return;
                }
            };
            // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를
            // 가지는 서브시스템이기도 하다."
            let requests = match builtins::pipe::pipe2(REQUEST_DEPTH).await {
                Ok(requests) => requests,
                Err(error) => {
                    let _ = started.tx.send(Err(error)).await;
                    let _ = started.tx.close().await;
                    let _ = owner.close().await;
                    return;
                }
            };
            // 교시: "로컬/원격의 모든 등록된 디스크를 드라이브 문자
            // 형태로 마운트할 수 있어야 한다."
            let namespace = owner
                .block
                .as_ref()
                .map(|block| block.namespace.clone())
                .or_else(|| {
                    owner
                        .remote
                        .as_ref()
                        .and_then(|(_, namespace)| namespace.clone())
                });
            let _ =
                started.tx.send(Ok((requests.tx.detach(), namespace))).await;
            let _ = started.tx.close().await;
            // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
            let complete = loop {
                match requests.rx.next().await {
                    Ok(Request::Execute(command, complete)) => {
                        let result = owner.execute(command).await;
                        let _ = complete.send(result).await;
                        let _ = complete.close().await;
                    }
                    Ok(Request::Close(complete)) => break Some(complete),
                    Err(_) => break None,
                }
            };
            let result = owner.close().await;
            let read = requests.rx.close().await;
            let write = requests.tx.close().await;
            if let Some(complete) = complete {
                let _ = complete.send(result.and(read).and(write)).await;
                let _ = complete.close().await;
            }
        });
        let answer = crate::task::receive(&started.rx).await;
        let closed = started.rx.close().await;
        let (requests, namespace) = answer??;
        closed?;
        Ok((Self { requests }, namespace))
    }

    async fn close(&self) -> Result<()> {
        let reply = builtins::pipe::pipe2(REPLY_DEPTH).await?;
        let result = match self.requests.send(Request::Close(reply.tx)).await {
            Ok(()) => crate::task::receive(&reply.rx)
                .await
                .and_then(|result| result),
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        result.and(closed)
    }
}

impl Handler for Backend {
    async fn execute(&self, command: Command) -> Result<Reply> {
        let reply = builtins::pipe::pipe2(REPLY_DEPTH).await?;
        let submitted = self
            .requests
            .send(Request::Execute(command, reply.tx))
            .await;
        let result = match submitted {
            Ok(()) => crate::task::receive(&reply.rx)
                .await
                .and_then(|result| result),
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        let result = result?;
        closed?;
        Ok(result)
    }
}

impl Owner {
    async fn close(mut self) -> Result<()> {
        let mut result = Ok(());
        if let Some(block) = self.block.take() {
            result = result.and(block.close().await);
        }
        if let Some(queue) = self.queue.take() {
            result = result.and(queue.close().await);
        }
        if let Some(transport) = self.transport.take() {
            result = result.and(transport.close().await);
        }
        result
    }

    async fn validate(&self) -> Result<()> {
        if self.remote.is_some() || self.block.is_some() {
            return Ok(());
        }
        // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수
        // 없다."
        // The selected implementation supplies new mounted roots while this
        // resident retains the session owner and every existing connection.
        cfg_select! {
            all(windows, feature = "lifecycle") => {
                self.operations
                    .execute(
                        &self.settings,
                        &self.user,
                        &self.document,
                        Some(&self.location),
                        &serde_json::json!({
                            "operation":consts::ROOTS,"location":self.location,
                        }),
                        &[],
                    )
                    .await
                    .map(|_| ())
            }
            _ => {
                files::validate_location(
                    &self.settings,
                    &self.user,
                    &self.document,
                    &self.location,
                )
                .await
            }
        }
    }

    async fn execute(&mut self, mut command: Command) -> Result<Reply> {
        // 교시: "파일시스템에서 마운트가능한 디렉토리 및 장치는 우측 탭에
        // '열기' 뿐만 아니라 '마운트' 버튼도 추가한다."
        // A mounted directory is the root of this queue for every operation,
        // including rename destinations. The source volume remains unchanged.
        if !self.prefix.is_empty() {
            for key in ["path", "destination"] {
                if let Some(path) = command.metadata[key].as_str() {
                    command.metadata[key] = if path.is_empty() {
                        self.prefix.clone()
                    } else {
                        format!("{}/{path}", self.prefix)
                    }
                    .into();
                }
            }
        }
        if let Some(block) = &mut self.block {
            return block.execute(command).await;
        }
        if let Some((remote, namespace)) = &self.remote {
            // 교시: "마운트 드라이버는 NVMe-over-WebSocket,
            // FS-over-WebSocket 만 허용하고, 예외는 없다."
            let completion = if namespace.is_some() {
                remote.nvme(command.entry, command.data()).await?
            } else {
                remote.execute(&command.metadata, command.data()).await?
            };
            completion.result()?;
            let data = completion.data().to_vec();
            return Ok(Reply {
                metadata: completion.metadata,
                data,
            });
        }
        if command.metadata.get("command").is_some()
            && let Some(queue) = &self.queue
        {
            return queue.execute(&command.metadata, command.data()).await;
        }
        // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은
        // stateless frontend 일 뿐이다."
        self.operations
            .execute(
                &self.settings,
                &self.user,
                &self.document,
                Some(&self.location),
                &command.metadata,
                command.data(),
            )
            .await
    }
}
