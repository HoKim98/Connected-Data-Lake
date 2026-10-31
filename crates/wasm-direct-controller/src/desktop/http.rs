//! Native controller HTTP sessions own desktop streams and peer connections.

use super::consts::{
    HTTP_CONTROL_FRAME, HTTP_HANDSHAKE_FRAME, HTTP_REQUESTS, REPLY_MESSAGES,
    SESSION_SECRET_BYTES,
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
};
use core::pin::pin;
use serde_json::{Value, json};
use wasm_direct_console::{
    User, auth, control,
    desktop::{MAX_FRAME, Options, Start},
};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::{AsRawFd, RawFd},
    future::{LocalJoinHandle, spawn_local},
    futures::future::{Either, select},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};
use wasm_direct_http::{HttpHandle, HttpResponse};
use wasm_direct_tls::websocket::{Client, Message};

type Reply<T> = TypedTx<Result<T>>;

#[derive(Default)]
struct Side {
    socket: Option<RawFd>,
    message: Option<(Message, Reply<()>)>,
    waiting: Option<Reply<Option<Message>>>,
}

struct Session {
    owner: String,
    secret: String,
    viewer: Side,
    agent: Side,
    remote: Option<(String, String)>,
    sockets: BTreeSet<RawFd>,
    closed: bool,
}

struct Access {
    owner: String,
    secret: String,
    remote: Option<(String, String)>,
}

enum Command {
    Insert(String, Session, Reply<String>),
    Attach(String, RawFd, Reply<Access>),
    Claim(String, bool, RawFd, Reply<()>),
    Send(String, bool, Message, Reply<()>),
    Next(String, bool, Reply<Option<Message>>),
    End(String, Option<RawFd>, Reply<()>),
    Remove(String, String, Reply<()>),
    Empty(Reply<bool>),
    Close(Reply<()>),
    Stop(Reply<()>),
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이
// 해당 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
// 식으로 작업 큐를 구성해 처리해야 한다."
// One task owns the session catalog, socket membership and frame handoffs.
// Each stream owns its submitted buffers until both directions finish.
pub struct Sessions {
    commands: TypedTx<Command, RawFd>,
}

impl Sessions {
    pub(crate) async fn open() -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let started = builtins::pipe::pipe2(REPLY_MESSAGES).await?;
        // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기
        // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
        // The session task creates, receives and closes both SQ endpoints.
        let work = spawn_local(async move {
            let commands = match builtins::pipe::pipe2(HTTP_REQUESTS).await {
                Ok(commands) => commands,
                Err(error) => {
                    complete(started.tx, Err(error)).await?;
                    return Ok(());
                }
            };
            complete(started.tx, Ok(commands.tx.detach())).await?;
            run(commands).await
        });
        let answer = started.rx.next().await;
        let closed = started.rx.close().await;
        let commands = answer??;
        closed?;
        Ok((Self { commands }, work))
    }

    async fn request<T: Send + Unpin>(
        &self,
        command: impl FnOnce(Reply<T>) -> Command,
    ) -> Result<T> {
        let response = builtins::pipe::pipe2(REPLY_MESSAGES).await?;
        let answer = match self.commands.send(command(response.tx)).await {
            Ok(()) => response.rx.next().await,
            Err(error) => Err(error),
        };
        let closed = response.rx.close().await;
        let answer = answer??;
        closed?;
        Ok(answer)
    }

    pub(crate) async fn is_empty(&self) -> Result<bool> {
        self.request(Command::Empty).await
    }

    // 교시: "사용자가 직접 종료하거나 장소를 떠나기 전까진 반드시
    // 연결되어있어야 한다." Only explicit session or daemon shutdown calls
    // close; the owner remains alive while HTTP handlers settle their I/O.
    pub(crate) async fn close(&self) -> Result<()> {
        self.request(Command::Close).await
    }

    pub(crate) async fn stop(&self) -> Result<()> {
        self.request(Command::Stop).await
    }

    pub async fn create(
        &self,
        settings: &crate::Settings,
        user: &User,
        input: &Value,
    ) -> Result<(Start, Value)> {
        // 교시: "원격 데스크톱은 끊기는 일이 없어야 한다."
        // A retried browser request resumes its existing capture owner.
        // The browser keeps this identifier until it receives the session.
        let id = input["requestId"]
            .as_str()
            .filter(|id| control::valid_id(id))
            .ok_or(ErrorKind::InvalidInput)?
            .to_string();
        let mut random = [0; SESSION_SECRET_BYTES];
        builtins::clock::fill_random(&mut random).await?;
        let secret = wasm_direct_fs::hex(&random);
        let options: Options =
            serde_json::from_value(input["options"].clone())?;
        options.validate()?;
        let session = Session {
            owner: user.sub.clone(),
            secret: secret.clone(),
            viewer: Side::default(),
            agent: Side::default(),
            remote: None,
            sockets: BTreeSet::new(),
            closed: false,
        };
        let secret = self
            .request(|reply| Command::Insert(id.clone(), session, reply))
            .await?;
        let url = format!("ws://{}/v1/desktop/stream/{id}", settings.listen);
        let start = Start {
            session: id.clone(),
            secret: secret.clone(),
            relay: url.clone(),
            expires: i64::MAX,
            options,
            // 교시: "VPN 홀펀칭 외 목적의 중계란 없다."
            ice_servers: Vec::new(),
        };
        Ok((
            start,
            json!({"session":id,"secret":secret,"url":url,"closed":false}),
        ))
    }

    pub async fn proxy(
        &self,
        settings: &crate::Settings,
        user: &User,
        remote: &Value,
        address: &str,
    ) -> Result<Value> {
        let id = remote["session"]
            .as_str()
            .filter(|id| control::valid_id(id))
            .ok_or(ErrorKind::InvalidData)?;
        let secret = remote["secret"]
            .as_str()
            .filter(|id| control::valid_id(id))
            .ok_or(ErrorKind::InvalidData)?;
        let url = format!(
            "{}/v1/desktop/stream/{id}",
            address.replacen("http://", "ws://", 1)
        );
        let session = Session {
            owner: user.sub.clone(),
            secret: secret.into(),
            viewer: Side::default(),
            agent: Side::default(),
            remote: Some((url, secret.into())),
            sockets: BTreeSet::new(),
            closed: false,
        };
        self.request(|reply| Command::Insert(id.into(), session, reply))
            .await?;
        Ok(json!({
            "session":id,
            "url":format!("ws://{}/v1/desktop/stream/{id}",settings.listen),
            "closed":false,
        }))
    }

    pub async fn remove(&self, user: &User, id: &str) -> Result<()> {
        self.request(|reply| {
            Command::Remove(user.sub.clone(), id.into(), reply)
        })
        .await
    }

    async fn end(&self, id: &str, socket: Option<RawFd>) -> Result<()> {
        self.request(|reply| Command::End(id.into(), socket, reply))
            .await
    }

    async fn next(&self, id: &str, viewer: bool) -> Result<Option<Message>> {
        self.request(|reply| Command::Next(id.into(), viewer, reply))
            .await
    }

    async fn send(
        &self,
        id: &str,
        viewer: bool,
        message: Message,
    ) -> Result<()> {
        self.request(|reply| Command::Send(id.into(), viewer, message, reply))
            .await
    }

    // 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와
    // HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
    pub(crate) async fn stream(
        &self,
        settings: &crate::Settings,
        id: &str,
        handle: HttpHandle,
        #[cfg(feature = "accounts")] authentication: Option<
            crate::accounts::Authentication,
        >,
    ) -> Result<HttpResponse> {
        let fd = handle.as_raw_fd();
        let access = self
            .request(|reply| Command::Attach(id.into(), fd, reply))
            .await?;
        let websocket = match handle.upgrade_ws().await {
            Ok(websocket) => websocket,
            Err(error) => {
                let _ = self.end(id, Some(fd)).await;
                return Err(error);
            }
        };
        let result = self
            .exchange(
                settings,
                id,
                fd,
                access,
                #[cfg(feature = "accounts")]
                authentication.as_ref(),
            )
            .await;
        let ended = self.end(id, Some(fd)).await;
        if let Err(error) = result {
            crate::relay::trace(format_args!("desktop HTTP stream: {error}"));
        }
        let closed = websocket.close().await;
        ended?;
        closed
    }

    async fn exchange(
        &self,
        settings: &crate::Settings,
        id: &str,
        fd: RawFd,
        access: Access,
        #[cfg(feature = "accounts")] authentication: Option<
            &crate::accounts::Authentication,
        >,
    ) -> Result<()> {
        let mut connection = Client::accepted(fd);
        let (mut receiver, sender) = connection.split();
        let first = receiver
            .recv_limit(HTTP_HANDSHAKE_FRAME)
            .await?
            .ok_or(ErrorKind::UnexpectedEof)?;
        if !first.text {
            bail!(InvalidData, "desktop authentication must be JSON")
        }
        let value: Value = serde_json::from_slice(&first.bytes)?;
        if value["session"] != id {
            bail!(PermissionDenied, "desktop session mismatch")
        }
        let viewer = value["role"] == "viewer";
        if viewer && value["secret"].is_null() {
            let token = value["token"].as_str().unwrap_or_default();
            // 교시: "모든 권한과 기능이 콘솔에서 제어할 수 있어야 하며"
            #[cfg(feature = "accounts")]
            let user = if let Some(authentication) = authentication {
                authentication.authenticate(token).await?
            } else {
                auth::authenticate(&settings.config, token).await?
            };
            #[cfg(not(feature = "accounts"))]
            let user = auth::authenticate(&settings.config, token).await?;
            if user.sub != access.owner {
                bail!(PermissionDenied, "desktop owner mismatch")
            }
        } else if (viewer || value["role"] == "agent")
            && value["secret"] == access.secret
        {
        } else {
            bail!(PermissionDenied, "desktop session authentication failed")
        }
        self.request(|reply| Command::Claim(id.into(), viewer, fd, reply))
            .await?;
        sender
            .send(
                true,
                &serde_json::to_vec(&json!({
                    "type":"connected",
                    "role":if viewer {"viewer"} else {"agent"},
                }))?,
            )
            .await?;
        if let Some((url, secret)) = access.remote {
            if !viewer {
                bail!(InvalidInput, "desktop proxy requires a viewer")
            }
            let mut remote = Client::connect(&url).await?;
            let result = async {
                let (mut receive, send) = remote.split();
                send.send(
                    true,
                    &serde_json::to_vec(
                        &json!({"role":"viewer","session":id,"secret":secret}),
                    )?,
                )
                .await?;
                let transmit = async {
                    while let Some(message) =
                        receiver.recv_limit(HTTP_CONTROL_FRAME).await?
                    {
                        send.send(message.text, &message.bytes).await?
                    }
                    Ok::<_, wasm_direct_core::error::Error>(())
                };
                let receive = async {
                    while let Some(message) =
                        receive.recv_limit(MAX_FRAME).await?
                    {
                        sender.send(message.text, &message.bytes).await?
                    }
                    Ok::<_, wasm_direct_core::error::Error>(())
                };
                let mut transmit = pin!(transmit);
                let mut receive = pin!(receive);
                let completed =
                    select(transmit.as_mut(), receive.as_mut()).await;
                let _ = self.end(id, None).await;
                // The source receives the same explicit DELETE. Its client
                // remains owned until that source settles the pending read.
                match completed {
                    Either::Left((answer, receive)) => {
                        let _ = receive.await;
                        answer
                    }
                    Either::Right((answer, transmit)) => {
                        let _ = transmit.await;
                        answer
                    }
                }
            }
            .await;
            let _ = remote.close().await;
            return result;
        }
        let transmit = async {
            while let Some(message) = receiver
                .recv_limit(if viewer {
                    HTTP_CONTROL_FRAME
                } else {
                    MAX_FRAME
                })
                .await?
            {
                self.send(id, viewer, message).await?;
            }
            Ok::<_, wasm_direct_core::error::Error>(())
        };
        let receive = async {
            while let Some(message) = self.next(id, viewer).await? {
                sender.send(message.text, &message.bytes).await?;
            }
            Ok::<_, wasm_direct_core::error::Error>(())
        };
        let mut transmit = pin!(transmit);
        let mut receive = pin!(receive);
        let completed = select(transmit.as_mut(), receive.as_mut()).await;
        let _ = self.end(id, None).await;
        match completed {
            Either::Left((answer, receive)) => {
                let _ = receive.await;
                answer
            }
            Either::Right((answer, transmit)) => {
                let _ = transmit.await;
                answer
            }
        }
    }
}

impl Side {
    async fn send(&mut self, message: Message, reply: Reply<()>) {
        if let Some(waiting) = self.waiting.take() {
            let answer = complete(waiting, Ok(Some(message))).await;
            let _ = complete(reply, answer).await;
        } else if self.message.is_none() {
            self.message = Some((message, reply));
        } else {
            let _ = complete(reply, Err(ErrorKind::AlreadyExists.into())).await;
        }
    }

    async fn next(&mut self, reply: Reply<Option<Message>>) {
        if let Some((message, sent)) = self.message.take() {
            let answer = complete(reply, Ok(Some(message))).await;
            let _ = complete(sent, answer).await;
        } else if self.waiting.is_none() {
            self.waiting = Some(reply);
        } else {
            let _ = complete(reply, Err(ErrorKind::AlreadyExists.into())).await;
        }
    }

    async fn close(&mut self) {
        if let Some((_, reply)) = self.message.take() {
            let _ = complete(reply, Err(ErrorKind::BrokenPipe.into())).await;
        }
        if let Some(reply) = self.waiting.take() {
            let _ = complete(reply, Ok(None)).await;
        }
    }
}

impl Session {
    fn side(&mut self, viewer: bool) -> &mut Side {
        if viewer {
            &mut self.viewer
        } else {
            &mut self.agent
        }
    }

    async fn close(&mut self) {
        self.closed = true;
        for &socket in &self.sockets {
            crate::http::shutdown(socket);
        }
        self.viewer.close().await;
        self.agent.close().await;
    }
}

async fn complete<T: Send + Unpin>(
    reply: Reply<T>,
    value: Result<T>,
) -> Result<()> {
    let answer = reply.send(value).await;
    let closed = reply.close().await;
    answer.and(closed)
}

async fn run(commands: TypedPipe2<Command>) -> Result<()> {
    let mut active = BTreeMap::<String, Session>::new();
    let mut closing = false;
    let answer = loop {
        let command = match commands.rx.next().await {
            Ok(command) => command,
            Err(error) => break Err(error),
        };
        match command {
            Command::Insert(id, session, reply) => {
                let answer = if closing {
                    Err(ErrorKind::Interrupted.into())
                } else if let Some(current) = active.get(&id) {
                    if current.owner == session.owner {
                        Ok(current.secret.clone())
                    } else {
                        Err(ErrorKind::PermissionDenied.into())
                    }
                } else {
                    let secret = session.secret.clone();
                    active.insert(id, session);
                    Ok(secret)
                };
                let _ = complete(reply, answer).await;
            }
            Command::Attach(id, fd, reply) => {
                let answer = match active.get_mut(&id) {
                    Some(session) if !session.closed => {
                        session.sockets.insert(fd);
                        Ok(Access {
                            owner: session.owner.clone(),
                            secret: session.secret.clone(),
                            remote: session.remote.clone(),
                        })
                    }
                    _ => Err(ErrorKind::NotFound.into()),
                };
                let _ = complete(reply, answer).await;
            }
            Command::Claim(id, viewer, fd, reply) => {
                let answer = match active.get_mut(&id) {
                    Some(session) if !session.closed => {
                        let side = session.side(viewer);
                        if side.socket.is_none() {
                            side.socket = Some(fd);
                            Ok(())
                        } else {
                            Err(ErrorKind::AlreadyExists.into())
                        }
                    }
                    _ => Err(ErrorKind::NotFound.into()),
                };
                let _ = complete(reply, answer).await;
            }
            Command::Send(id, viewer, message, reply) => {
                match active.get_mut(&id) {
                    Some(session) if !session.closed => {
                        session.side(!viewer).send(message, reply).await;
                    }
                    _ => {
                        let _ =
                            complete(reply, Err(ErrorKind::BrokenPipe.into()))
                                .await;
                    }
                }
            }
            Command::Next(id, viewer, reply) => match active.get_mut(&id) {
                Some(session) if !session.closed => {
                    session.side(viewer).next(reply).await;
                }
                _ => {
                    let _ = complete(reply, Ok(None)).await;
                }
            },
            Command::End(id, fd, reply) => {
                if let Some(session) = active.get_mut(&id) {
                    if let Some(fd) = fd {
                        session.sockets.remove(&fd);
                    }
                    session.close().await;
                    if session.sockets.is_empty() {
                        active.remove(&id);
                    }
                }
                let _ = complete(reply, Ok(())).await;
            }
            Command::Remove(owner, id, reply) => {
                let answer = match active.get_mut(&id) {
                    Some(session) if session.owner != owner => {
                        Err(ErrorKind::PermissionDenied.into())
                    }
                    Some(session) => {
                        session.close().await;
                        if session.sockets.is_empty() {
                            active.remove(&id);
                        }
                        Ok(())
                    }
                    None => Ok(()),
                };
                let _ = complete(reply, answer).await;
            }
            Command::Empty(reply) => {
                let _ = complete(reply, Ok(active.is_empty())).await;
            }
            Command::Close(reply) => {
                closing = true;
                for session in active.values_mut() {
                    session.close().await;
                }
                active.retain(|_, session| !session.sockets.is_empty());
                let _ = complete(reply, Ok(())).await;
            }
            Command::Stop(reply) => {
                for session in active.values_mut() {
                    session.close().await;
                }
                break complete(reply, Ok(())).await;
            }
        }
    };
    for session in active.values_mut() {
        session.close().await;
    }
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    answer.and(read).and(write)
}
