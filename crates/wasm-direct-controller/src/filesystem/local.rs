//! Local filesystem streams submit to the session catalog's owner task.
use super::{Backend, Owner, Settings, consts::*};
use crate::task::{LocalJoinHandle, spawn_local};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    format,
    rc::Rc,
    string::{String, ToString},
    vec::Vec,
};
use core::{
    future::Future,
    pin::{Pin, pin},
    time::Duration,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wasm_direct_console::{Document, Resource, User, auth, control, storage};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, RawFd},
    futures::{
        self, FutureExt, StreamExt,
        future::{Either, FusedFuture, select},
    },
    pipe::{TypedPipe2, TypedRx, TypedTx},
    result::Result,
};
use wasm_direct_fs_websocket::{
    Parameters,
    nvme::Namespace,
    wire::{MAX_DATA, PROTOCOL},
};
use wasm_direct_http::{HttpHandle, HttpResponse};
use wasm_direct_tls::websocket::{Client, Message};

type Reply<T> = TypedTx<Result<T>>;

enum Command {
    Insert(Session, Reply<()>),
    Attach(String, RawFd, Reply<Access>),
    Claim(String, RawFd, u16, Reply<()>),
    End(String, RawFd, Reply<()>),
    Empty(Reply<bool>),
    Ready(Reply<bool>),
    Handoff(Reply<Vec<Adopted>>),
    Close(Reply<()>),
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
// A mount session the successor resident serves under the same identity and
// secret, so its driver's queues reconnect with their original credentials.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Adopted {
    id: String,
    secret: String,
    owner: User,
    input: Value,
    resource: Option<Resource>,
}

impl Adopted {
    pub(crate) fn owner(&self) -> &User {
        &self.owner
    }

    pub(crate) fn resource(&self) -> Option<&Resource> {
        self.resource.as_ref()
    }

    pub(crate) fn location(&self) -> &str {
        self.input["location"].as_str().unwrap_or_default()
    }
}

#[derive(Clone)]
struct Catalog {
    commands: TypedTx<Command, RawFd>,
}

pub(super) struct Sessions {
    catalog: Catalog,
    _work: LocalJoinHandle<Result<()>>,
    operations: Rc<crate::files::Operations>,
    runtime: wasm_direct_core::RuntimeBuilder,
}

struct Session {
    access: Access,
    sockets: BTreeSet<RawFd>,
    attached: BTreeSet<u16>,
    closed: bool,
    input: Value,
    resource: Option<Resource>,
    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
    // 끊기지 않게 하는 것을 포함한다."
    // Each queue of this resident's own mount consumes one handoff signal.
    handoff: Option<TypedPipe2<bool>>,
    handing: bool,
}

#[derive(Clone)]
struct Access {
    backend: Backend,
    settings: Settings,
    user: User,
    id: String,
    queues: u16,
    depth: u16,
    bytes: u32,
    mount_secret: Option<String>,
    namespace: Option<Namespace>,
    handoff: Option<TypedRx<bool, RawFd>>,
    owner: Option<u32>,
}

impl Catalog {
    async fn request<T: Send + Unpin>(
        &self,
        command: impl FnOnce(Reply<T>) -> Command,
    ) -> Result<T> {
        let reply = builtins::pipe::pipe2(REPLY_DEPTH).await?;
        let answer = match self.commands.send(command(reply.tx)).await {
            Ok(()) => crate::task::receive(&reply.rx)
                .await
                .and_then(|result| result),
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        let answer = answer?;
        closed?;
        Ok(answer)
    }
}

impl Sessions {
    // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
    // 서브시스템이기도 하다."
    pub(super) async fn new(
        operations: Rc<crate::files::Operations>,
        runtime: wasm_direct_core::RuntimeBuilder,
    ) -> Result<Self> {
        let started = builtins::pipe::pipe2(REPLY_DEPTH).await?;
        // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
        // The same owner keeps both SQ endpoints through stream completion.
        let work = spawn_local(async move {
            let commands = match builtins::pipe::pipe2(REQUEST_DEPTH).await {
                Ok(commands) => commands,
                Err(error) => {
                    complete(started.tx, Err(error)).await;
                    return Ok(());
                }
            };
            complete(started.tx, Ok(commands.tx.detach())).await;
            run(commands).await
        });
        let answer = crate::task::receive(&started.rx).await;
        let closed = started.rx.close().await;
        let commands = answer??;
        closed?;
        let catalog = Catalog { commands };
        Ok(Self {
            catalog,
            _work: work,
            operations,
            runtime,
        })
    }

    pub(super) async fn is_empty(&self) -> Result<bool> {
        self.catalog.request(Command::Empty).await
    }

    // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
    pub(super) async fn ready(&self) -> Result<bool> {
        self.catalog.request(Command::Ready).await
    }

    pub(super) async fn create(
        &self,
        settings: &Settings,
        document: Document,
        user: &User,
        input: &Value,
    ) -> Result<Value> {
        self.create_session(settings, document, user, input, false, false, None)
            .await
    }

    // 교시: "브라우저를 닫아도 컨트롤러 서버와 직접 통신하여 상태를
    // 갱신하거나 제어할 수 있어야 한다."
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn mount(
        &self,
        settings: &Settings,
        document: Document,
        user: &User,
        location: &str,
        path: &str,
        read_only: bool,
        owned: bool,
    ) -> Result<Value> {
        self.create_session(
            settings,
            document,
            user,
            &json!({"location":location,"path":path,"readOnly":read_only}),
            true,
            owned,
            None,
        )
        .await
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
    // 끊기지 않게 하는 것을 포함한다."
    // Every queue of this resident's own mounts drains and moves to the
    // successor. The reply arrives once each such queue has left this
    // resident.
    pub(super) async fn handoff(&self) -> Result<Vec<Adopted>> {
        self.catalog.request(Command::Handoff).await
    }

    pub(super) async fn adopt(
        &self,
        settings: &Settings,
        document: Document,
        adopted: Adopted,
    ) -> Result<Value> {
        let Adopted {
            id,
            secret,
            owner,
            input,
            ..
        } = adopted;
        self.create_session(
            settings,
            document,
            &owner,
            &input,
            true,
            true,
            Some((id, secret)),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_session(
        &self,
        settings: &Settings,
        document: Document,
        user: &User,
        input: &Value,
        mounted: bool,
        owned: bool,
        adopted: Option<(String, String)>,
    ) -> Result<Value> {
        let location = input["location"]
            .as_str()
            .filter(|id| {
                !id.is_empty() && id.len() <= MAX_LOCATION && !id.contains('\0')
            })
            .ok_or(ErrorKind::InvalidInput)?;
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
        // 끊기지 않게 하는 것을 포함한다."
        // A successor serves this source before its inventory scans volumes,
        // including the handed volume that waits for that successor.
        let resource = document.resources.get(location).cloned();
        let queues =
            u16::try_from(input["queues"].as_u64().unwrap_or(DEFAULT_QUEUES))
                .map_err(|_| ErrorKind::InvalidInput)?;
        let depth =
            u16::try_from(input["depth"].as_u64().unwrap_or(DEFAULT_DEPTH))
                .map_err(|_| ErrorKind::InvalidInput)?;
        let bytes =
            u32::try_from(input["bytes"].as_u64().unwrap_or(DEFAULT_BYTES))
                .map_err(|_| ErrorKind::InvalidInput)?;
        if !(1..=MAX_QUEUES).contains(&queues) {
            return Err(ErrorKind::InvalidInput.into());
        }
        Parameters {
            id: 1,
            depth,
            bytes,
        }
        .validate()?;
        // 교시: "콘솔은 리소스 취합과 컨트롤러 중계, 그리고 관련된 필수
        // 시설과 UI/UX 외엔 아무 기능도 없어야 한다."
        let connections: Vec<wasm_direct_fs_websocket::host::Connection> =
            input
                .get("connections")
                .map(|value| serde_json::from_value(value.clone()))
                .transpose()?
                .unwrap_or_default();
        // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
        // 서브시스템이기도 하다."
        let prepared = {
            let settings = settings.clone();
            let user = user.clone();
            let location = location.to_string();
            let input = input.clone();
            let runtime = self.runtime.clone();
            let operations = self.operations.clone();
            async move {
                // 교시: "로컬/원격의 모든 등록된 디스크를 드라이브 문자
                // 형태로 마운트할 수 있어야 한다."
                let namespace = connections
                    .first()
                    .and_then(|connection| connection.namespace.clone());
                let transport = if connections.is_empty() {
                    None
                } else {
                    Some(
                        wasm_direct_fs_websocket::host::Session::open(
                            runtime.clone(),
                            connections,
                        )
                        .await?,
                    )
                };
                // 교시: "여기서 성능이란 대역폭과 지연시간을 의미한다."
                // The mounted stream retains its source and pending file
                // flushes; data IO does not clone the controller inventory on
                // every command. 교시: "마운트 드라이버는 NVMe-over-WebSocket,
                // FS-over-WebSocket 만 허용하고, 예외는 없다."
                let block = if mounted && transport.is_none() {
                    let resource = document
                .resources
                .values()
                .find(|resource| {
                    (resource.id == location || resource.uuid == location)
                        && resource.kind
                            == wasm_direct_console::ResourceKind::BlockDevice
                        && resource.details["mountPoint"].as_str().is_none()
                        && resource.details["filesystemRoot"] != true
                })
                .cloned();
                    match resource {
                        Some(resource) => Some(
                            super::block::Block::open(
                                &resource,
                                input["readOnly"].as_bool().unwrap_or(false),
                            )
                            .await?,
                        ),
                        None => None,
                    }
                } else {
                    None
                };
                let queue = if mounted && transport.is_none() && block.is_none()
                {
                    Some(
                        crate::files::open_queue(
                            &settings,
                            &user,
                            &document,
                            &location,
                            runtime.clone(),
                        )
                        .await?,
                    )
                } else {
                    None
                };
                // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
                // 서브시스템이기도 하다."
                // Store mutations and browser operations use the same owner
                // task.
                let queue = match queue {
                    Some(queue) if queue.is_virtual() => {
                        queue.close().await?;
                        None
                    }
                    queue => queue,
                };
                // 교시: "파일시스템에서 마운트가능한 디렉토리 및 장치는 우측
                // 탭에 '열기' 뿐만 아니라 '마운트' 버튼도 추가한다."
                let prefix = input["path"].as_str().unwrap_or_default();
                let owner = Owner {
                    settings: settings.clone(),
                    document,
                    user: user.clone(),
                    location: location.to_string(),
                    prefix: prefix.into(),
                    operations,
                    queue,
                    block,
                    remote: transport
                        .as_ref()
                        .map(|session| (session.remote(), namespace)),
                    transport,
                };
                // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기
                // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
                // A prepared queue, block or transport leaves through its own
                // close on every answer, so its core workers retire before
                // their pools leave the resident's scheduler.
                let checked: Result<()> = async {
                    if !prefix.is_empty() {
                        let metadata = json!({"command":"stat","path":prefix});
                        let directory = match &owner.queue {
                            Some(queue) => {
                                queue.execute(&metadata, &[]).await?
                            }
                            None => {
                                owner
                                    .operations
                                    .execute(
                                        &settings,
                                        &user,
                                        &owner.document,
                                        Some(&location),
                                        &metadata,
                                        &[],
                                    )
                                    .await?
                            }
                        };
                        if directory.metadata["directory"] != true {
                            return Err(ErrorKind::NotADirectory.into());
                        }
                    }
                    owner.validate().await
                }
                .await;
                match checked {
                    Ok(()) => Ok(owner),
                    Err(error) => {
                        let _ = owner.close().await;
                        Err(error)
                    }
                }
            }
        };
        let (backend, namespace) = Backend::open(prepared).await?;
        let mut random = [0u8; SECRET_BYTES];
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
        // 끊기지 않게 하는 것을 포함한다."
        // An adopted mount keeps the identity and secret its driver holds.
        let (id, mount_secret) = match adopted {
            Some((id, secret)) => (id, Some(secret)),
            None => {
                builtins::clock::fill_random(&mut random).await?;
                let id = wasm_direct_fs::hex(&random);
                let mount_secret = if mounted {
                    builtins::clock::fill_random(&mut random).await?;
                    Some(wasm_direct_fs::hex(&random))
                } else {
                    None
                };
                (id, mount_secret)
            }
        };
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
        // 끊기지 않게 하는 것을 포함한다."
        // An attached queue belongs to its connection until that connection
        // closes. Only an unattached session has an attachment deadline.
        let expires = SESSION_EXPIRES;
        // 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로
        // 제거되도록 하라."
        storage::write(
            settings.filesystem,
            &format!("files/sessions/{id}/local.json"),
            &json!({"owner":user.sub,"location":location,"queues":queues,
                "depth":depth,"bytes":bytes,"expires":expires}),
            None,
        )
        .await?;
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
        // 끊기지 않게 하는 것을 포함한다."
        // The catalog owns this handoff queue from its insertion onward.
        let handoff = if owned {
            Some(builtins::pipe::pipe2(i32::from(queues)).await?)
        } else {
            None
        };
        let session = Session {
            access: Access {
                backend,
                settings: settings.clone(),
                user: user.clone(),
                id: id.clone(),
                queues,
                depth,
                bytes,
                mount_secret: mount_secret.clone(),
                namespace: namespace.clone(),
                handoff: handoff.as_ref().map(|handoff| handoff.rx.detach()),
                // 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시
                // 자동으로 제거되도록 하라."
                // This resident's own driver follows the process serving it.
                owner: owned.then(process),
            },
            sockets: BTreeSet::new(),
            attached: BTreeSet::new(),
            closed: false,
            input: input.clone(),
            resource,
            handoff,
            handing: false,
        };
        self.catalog
            .request(|reply| Command::Insert(session, reply))
            .await?;
        Ok(
            json!({"session":id,"url":format!("ws://{}/v1/files/stream/{id}",settings.listen),
            "protocol":if namespace.is_some() { wasm_direct_fs_websocket::nvme::PROTOCOL } else { PROTOCOL },
            "namespace":namespace,"queues":queues,"depth":depth,"bytes":bytes,
            "maxData":MAX_DATA,"expires":expires,"secret":mount_secret}),
        )
    }

    pub(super) async fn stream(
        &self,
        id: &str,
        handle: HttpHandle,
        #[cfg(feature = "accounts")] authentication: Option<
            crate::accounts::Authentication,
        >,
    ) -> Result<HttpResponse> {
        let fd = handle.as_raw_fd();
        let access = self
            .catalog
            .request(|reply| Command::Attach(id.to_string(), fd, reply))
            .await?;
        let result = async {
            let websocket = handle.upgrade_ws().await?;
            let result = access
                .exchange(
                    fd,
                    &self.catalog,
                    #[cfg(feature = "accounts")]
                    authentication.as_ref(),
                )
                .await;
            if let Err(error) = result {
                crate::relay::trace(format_args!(
                    "local filesystem queue ended: {error}"
                ));
            }
            websocket.close().await
        }
        .await;
        // 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로
        // 제거되도록 하라."
        // HTTP retains the descriptor through one End, including a failed
        // close frame after shutdown. The catalog can then finish its owner.
        let ended = self
            .catalog
            .request(|reply| Command::End(id.to_string(), fd, reply))
            .await;
        let response = result?;
        ended?;
        Ok(response)
    }

    pub(super) async fn close(&self) -> Result<()> {
        self.catalog.request(Command::Close).await
    }
}

impl Access {
    async fn exchange(
        &self,
        fd: RawFd,
        catalog: &Catalog,
        #[cfg(feature = "accounts")] authentication: Option<
            &crate::accounts::Authentication,
        >,
    ) -> Result<()> {
        let mut connection = cfg_select! {
            windows => Client::accepted(fd).await?,
            _ => Client::accepted(fd),
        };
        let answer = async {
            let (mut receiver, sender) = connection.split();
            let first = match select(
                pin!(receiver.recv_limit(HANDSHAKE_BYTES)),
                pin!(crate::time::delay(Duration::from_secs(
                    HANDSHAKE_SECONDS,
                ))),
            )
            .await
            {
                Either::Left((message, _)) => {
                    message?.ok_or(ErrorKind::UnexpectedEof)?
                }
                Either::Right((result, _)) => {
                    result?;
                    return Err(ErrorKind::TimedOut.into());
                }
            };
            self.authenticate(
                &first,
                #[cfg(feature = "accounts")]
                authentication,
            )
            .await?;
            let value: Value = serde_json::from_slice(&first.bytes)?;
            let queue = u16::try_from(
                value["queue"].as_u64().ok_or(ErrorKind::InvalidInput)?,
            )
            .map_err(|_| ErrorKind::InvalidInput)?;
            catalog
                .request(|reply| {
                    Command::Claim(self.id.clone(), fd, queue, reply)
                })
                .await?;
            sender
                .send(
                    true,
                    &serde_json::to_vec(&json!({
                        "type":"connected","queue":queue,
                        "protocol":if self.namespace.is_some() {
                            wasm_direct_fs_websocket::nvme::PROTOCOL
                        } else { PROTOCOL },
                        "depth":self.depth,"maxData":MAX_DATA,
                        "owner":self.owner,
                    }))?,
                )
                .await?;
            let parameters = Parameters {
                id: queue,
                depth: self.depth,
                bytes: self.bytes,
            };
            // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
            // 끊기지 않게 하는 것을 포함한다."
            if let Some(handoff) = &self.handoff {
                wasm_direct_fs_websocket::serve_mount(
                    &mut receiver,
                    sender,
                    parameters,
                    &self.backend,
                    self.namespace.as_ref(),
                    handoff,
                )
                .await
            } else if let Some(namespace) = &self.namespace {
                wasm_direct_fs_websocket::serve_nvme(
                    &mut receiver,
                    sender,
                    parameters,
                    &self.backend,
                    namespace,
                )
                .await
            } else {
                wasm_direct_fs_websocket::serve(
                    &mut receiver,
                    sender,
                    parameters,
                    &self.backend,
                )
                .await
            }
        }
        .await;
        let closed = connection.close().await;
        answer.and(closed)
    }

    async fn authenticate(
        &self,
        first: &Message,
        #[cfg(feature = "accounts")] authentication: Option<
            &crate::accounts::Authentication,
        >,
    ) -> Result<()> {
        if !first.text {
            return Err(ErrorKind::InvalidData.into());
        }
        let value: Value = serde_json::from_slice(&first.bytes)?;
        if value["session"] != self.id || !control::valid_id(&self.id) {
            return Err(ErrorKind::PermissionDenied.into());
        }
        if let Some(secret) = &self.mount_secret {
            if value["role"] != "mount" || value["secret"] != *secret {
                return Err(ErrorKind::PermissionDenied.into());
            }
        } else {
            let token = value["token"].as_str().unwrap_or_default();
            // 교시: "리소스에 대한 모든 접근은 로컬 컨트롤러를 통해야 한다."
            let user = cfg_select! {
                feature = "accounts" => {
                    if let Some(authentication) = authentication {
                        authentication.authenticate(token).await?
                    } else {
                        auth::authenticate(&self.settings.config, token).await?
                    }
                }
                _ => auth::authenticate(&self.settings.config, token).await?,
            };
            if value["role"] != "viewer" || user.sub != self.user.sub {
                return Err(ErrorKind::PermissionDenied.into());
            }
        }
        Ok(())
    }
}

type Deadline = Pin<Box<dyn Future<Output = String>>>;

enum Event {
    Command(Result<Command>),
    Deadline(String),
}

async fn complete<T: Send + Unpin>(reply: Reply<T>, value: Result<T>) {
    let _ = reply.send(value).await;
    let _ = reply.close().await;
}

// 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로 제거되도록
// 하라."
fn process() -> u32 {
    cfg_select! {
        windows => {
            // SAFETY: the call reads this process's identifier.
            unsafe { windows_sys::Win32::System::Threading::GetCurrentProcessId() }
        }
        unix => {
            // SAFETY: the call reads this process's identifier.
            unsafe { libc::getpid() }.cast_unsigned()
        }
    }
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이
// 해당 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
// 식으로 작업 큐를 구성해 처리해야 한다."
async fn run(commands: TypedPipe2<Command>) -> Result<()> {
    let mut sessions = BTreeMap::<String, Session>::new();
    let mut deadlines = crate::task::Pending::<Deadline>::new();
    let mut closing = None;
    let mut handing = None;
    let answer = {
        // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
        let command = commands.rx.next().fuse();
        futures::pin_mut!(command);
        loop {
            let event = {
                let deadline = async {
                    if deadlines.is_empty() {
                        core::future::pending().await
                    } else {
                        deadlines.next().await.unwrap()
                    }
                }
                .fuse();
                futures::pin_mut!(deadline);
                futures::select! {
                    value = command => Event::Command(value),
                    id = deadline => Event::Deadline(id),
                }
            };
            match event {
                Event::Command(Ok(Command::Insert(session, reply))) => {
                    let id = session.access.id.clone();
                    sessions.insert(id.clone(), session);
                    deadlines.push(Box::pin(async move {
                        let _ = crate::time::delay(Duration::from_secs(
                            ATTACH_SECONDS as u64,
                        ))
                        .await;
                        id
                    }));
                    complete(reply, Ok(())).await;
                }
                Event::Command(Ok(Command::Attach(id, fd, reply))) => {
                    let answer = sessions
                        .get_mut(&id)
                        .filter(|session| !session.closed)
                        .map(|session| {
                            session.sockets.insert(fd);
                            session.access.clone()
                        })
                        .ok_or_else(|| ErrorKind::NotFound.into());
                    complete(reply, answer).await;
                }
                Event::Command(Ok(Command::Claim(id, fd, queue, reply))) => {
                    let answer = sessions
                        .get_mut(&id)
                        .filter(|session| {
                            !session.closed
                                && (1..=session.access.queues).contains(&queue)
                        })
                        .ok_or(ErrorKind::NotFound)
                        .and_then(|session| {
                            if session.attached.insert(queue) {
                                Ok(())
                            } else {
                                Err(ErrorKind::AlreadyExists)
                            }
                        })
                        .map_err(Into::into);
                    complete(reply, answer).await;
                }
                Event::Command(Ok(Command::End(id, fd, reply))) => {
                    let result = end(&mut sessions, &id, Some(fd)).await;
                    complete(reply, result).await;
                }
                Event::Command(Ok(Command::Empty(reply))) => {
                    complete(reply, Ok(sessions.is_empty())).await;
                }
                Event::Command(Ok(Command::Ready(reply))) => {
                    let ready = sessions.values().all(|session| {
                        session.access.mount_secret.is_some()
                            && !session.closed
                            && session.attached.len()
                                == usize::from(session.access.queues)
                            && session.sockets.len() == session.attached.len()
                    });
                    complete(reply, Ok(ready)).await;
                }
                // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체
                // 연결이 끊기지 않게 하는 것을 포함한다."
                // Each served queue of an owned mount receives one handoff
                // signal; the session leaves once every queue has handed its
                // driver to the successor.
                Event::Command(Ok(Command::Handoff(reply))) => {
                    let mut adopted = Vec::new();
                    for session in sessions.values_mut() {
                        let (Some(handoff), Some(secret)) =
                            (&session.handoff, &session.access.mount_secret)
                        else {
                            continue;
                        };
                        if session.closed {
                            continue;
                        }
                        session.closed = true;
                        session.handing = true;
                        for _ in 0..session.sockets.len() {
                            let _ = handoff.tx.send(true).await;
                        }
                        adopted.push(Adopted {
                            id: session.access.id.clone(),
                            secret: secret.clone(),
                            owner: session.access.user.clone(),
                            input: session.input.clone(),
                            resource: session.resource.clone(),
                        });
                    }
                    let idle = sessions
                        .iter()
                        .filter(|(_, session)| {
                            session.handing && session.sockets.is_empty()
                        })
                        .map(|(id, _)| id.clone())
                        .collect::<Vec<_>>();
                    for id in idle {
                        let _ = end(&mut sessions, &id, None).await;
                    }
                    handing = Some((reply, adopted));
                }
                Event::Command(Ok(Command::Close(reply))) => {
                    closing = Some(reply);
                    let ids = sessions.keys().cloned().collect::<Vec<_>>();
                    for id in ids {
                        let _ = end(&mut sessions, &id, None).await;
                    }
                }
                Event::Command(Err(error)) => break Err(error),
                Event::Deadline(id) => {
                    if sessions
                        .get(&id)
                        .is_some_and(|session| session.attached.is_empty())
                    {
                        let _ = end(&mut sessions, &id, None).await;
                    }
                }
            }
            if handing.is_some()
                && sessions.values().all(|session| !session.handing)
            {
                let (reply, adopted) = handing.take().unwrap();
                complete(reply, Ok(adopted)).await;
            }
            if closing.is_some() && sessions.is_empty() {
                break Ok(());
            }
            if command.is_terminated() {
                command.set(commands.rx.next().fuse());
            }
        }
    };
    if let Some((reply, _)) = handing {
        complete(reply, Err(ErrorKind::Interrupted.into())).await;
    }
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    let closed = read.and(write);
    if let Some(reply) = closing {
        complete(reply, answer.and(closed)).await;
        Ok(())
    } else {
        answer.and(closed)
    }
}

async fn end(
    sessions: &mut BTreeMap<String, Session>,
    id: &str,
    fd: Option<RawFd>,
) -> Result<()> {
    let Some(session) = sessions.get_mut(id) else {
        return Ok(());
    };
    if let Some(fd) = fd {
        session.sockets.remove(&fd);
    }
    session.closed = true;
    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    // A handed queue leaves on its own; its sibling queues keep draining.
    if !session.handing {
        for fd in &session.sockets {
            crate::http::shutdown(*fd);
        }
    }
    if session.sockets.is_empty() {
        let session = sessions.remove(id).unwrap();
        let closed = session.access.backend.close().await;
        if let Some(handoff) = session.handoff {
            let _ = handoff.rx.close().await;
            let _ = handoff.tx.close().await;
        }
        closed?;
    }
    Ok(())
}
