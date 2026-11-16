//! Native controller HTTP sessions own desktop streams and peer connections.

use super::consts::{
    HTTP_CONTROL_FRAME, HTTP_HANDSHAKE_FRAME, HTTP_REQUESTS, REPLY_MESSAGES,
    SESSION_SECRET_BYTES, VIEWER_AHEAD_US, VIEWER_RESUME_US,
};
use crate::task::{LocalJoinHandle, spawn_local};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::{cell::Cell, pin::pin};
use serde_json::{Value, json};
use wasm_direct_console::{
    User, auth, control,
    desktop::{AUDIO, HEADER, Input, MAX_FRAME, Options, Start, VIDEO},
};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::{AsRawFd, RawFd},
    futures::future::{Either, select},
    pipe::{TypedPipe2, TypedRx, TypedTx},
    result::Result,
};
use wasm_direct_http::{HttpHandle, HttpResponse};
use wasm_direct_tls::websocket::{Client, Message};

type Reply<T> = TypedTx<Result<T>>;

// 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
// 식으로 작업 큐를 구성해 처리해야 한다."
// Each side owns one frame queue. The opposite side writes into it and this
// side reads it until the session owner sends None.
#[derive(Default)]
struct Side {
    queue: Option<TypedRx<Option<Message>>>,
    sender: Option<TypedTx<Option<Message>>>,
}

struct Claimed {
    queue: TypedRx<Option<Message>>,
    peer: TypedTx<Option<Message>, RawFd>,
}

// 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
// 식으로 작업 큐를 구성해 처리해야 한다."
// The capture task of this controller claims the agent side of its own
// session, so frames and viewer input cross one queue per direction.
pub(crate) struct Agent {
    relay: Sessions,
    id: String,
    queue: TypedRx<Option<Message>>,
    peer: TypedTx<Option<Message>, RawFd>,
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
    commands: TypedTx<Command, RawFd>,
}

struct Registration {
    owner: String,
    secret: String,
    relay: Sessions,
    work: LocalJoinHandle<Result<()>>,
}

enum Command {
    Insert(String, Session, Reply<String>),
    Attach(String, RawFd, Reply<Access>),
    Claim(String, bool, Reply<Claimed>),
    End(String, Option<RawFd>, Reply<()>),
    Remove(String, String, Reply<()>),
    Viewed(String, Reply<bool>),
    Empty(Reply<bool>),
    Close(Reply<()>),
    Stop(Reply<()>),
    Completed(String),
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이
// 해당 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
// 식으로 작업 큐를 구성해 처리해야 한다."
// The catalog owns registration. Each desktop session owns its frame queue
// and sockets until both directions finish.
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
        let answer = crate::task::receive(&started.rx).await;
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
            Ok(()) => crate::task::receive(&response.rx).await,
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

    pub(crate) fn detach(&self) -> Self {
        Self {
            commands: self.commands.detach(),
        }
    }

    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    pub(crate) async fn agent(&self, id: &str) -> Result<Agent> {
        let Claimed { queue, peer } = self
            .request(|reply| Command::Claim(id.into(), false, reply))
            .await?;
        Ok(Agent {
            relay: self.detach(),
            id: id.into(),
            queue,
            peer,
        })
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
        let relay = Self {
            commands: access.commands,
        };
        let mut connection = cfg_select! {
            windows => Client::accepted(fd).await?,
            _ => Client::accepted(fd),
        };
        let mut claimed = None;
        let answer = async {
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
                let user = cfg_select! {
                    feature = "accounts" => {
                        if let Some(authentication) = authentication {
                            authentication.authenticate(token).await?
                        } else {
                            auth::authenticate(&settings.config, token).await?
                        }
                    },
                    _ => auth::authenticate(&settings.config, token).await?,
                };
                if user.sub != access.owner {
                    bail!(PermissionDenied, "desktop owner mismatch")
                }
            } else if (viewer || value["role"] == "agent")
                && value["secret"] == access.secret
            {
            } else {
                bail!(PermissionDenied, "desktop session authentication failed")
            }
            let Claimed { queue, peer } = relay
                .request(|reply| Command::Claim(id.into(), viewer, reply))
                .await?;
            let queue = &*claimed.insert(queue);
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
                let remote_fd =
                    remote.socket_fd().ok_or(ErrorKind::NotConnected)?;
                let result = async {
                    let (mut receive, send) = remote.split();
                    send.send(
                        true,
                        &serde_json::to_vec(&json!({
                            "role":"viewer",
                            "session":id,
                            "secret":secret,
                        }))?,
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
                    // 교시: "VPN 설정은 컨트롤러 종료나 재부팅 혹은
                    // 컨테이너 재시작 시 휘발되도록 보장되어야 한다."
                    // The native peer socket ends with this HTTP bridge.
                    // Retain both eDMA directions until interruption completes.
                    crate::http::shutdown(remote_fd);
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
            // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기
            // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
            // Each direction writes into the queue of the opposite side with
            // zero answers per frame, so both directions stream at once.
            // The report of the video this viewer decoded stays here.
            let reported = Cell::new(None::<u64>);
            let transmit = async {
                while let Some(message) = receiver
                    .recv_limit(if viewer {
                        HTTP_CONTROL_FRAME
                    } else {
                        MAX_FRAME
                    })
                    .await?
                {
                    if viewer && let Some(time) = reported_time(&message) {
                        reported.set(Some(time));
                        continue;
                    }
                    peer.send(Some(message)).await?;
                }
                Ok::<_, wasm_direct_core::error::Error>(())
            };
            let receive = async {
                let mut pace = Pace::default();
                while let Some(message) = queue.next().await? {
                    if viewer && !pace.pass(&message, reported.get()) {
                        continue;
                    }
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
        .await;
        // The claiming side closes its queue, so a writer into it ends.
        let released = match claimed {
            Some(queue) => queue.close().await,
            None => Ok(()),
        };
        let closed = connection.close().await;
        answer.and(released).and(closed)
    }
}

// 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
// A viewer reports each video access unit it decoded. Video more than
// VIEWER_AHEAD_US past that report waits here, and the stream resumes at its
// next key access unit once the viewer stands within VIEWER_RESUME_US, so
// every answer to viewer input passes a short stream queue. Audio waits with
// the held video, so a viewer behind the stream receives a short queue. A
// viewer that reported nothing yet stands at the first key access unit sent,
// so a slow first decode receives VIEWER_AHEAD_US of video in place of the
// whole stream produced until its first report.
#[derive(Default)]
struct Pace {
    first: Option<u64>,
    sent: Option<u64>,
    holding: bool,
}

impl Pace {
    fn pass(&mut self, message: &Message, reported: Option<u64>) -> bool {
        let Some((key, time)) = video(message) else {
            return !(self.holding && audio(message));
        };
        if let Some(reported) = reported.or(self.first) {
            if self.holding {
                let ahead = self.sent.unwrap_or(time).saturating_sub(reported);
                if !key || ahead > VIEWER_RESUME_US {
                    return false;
                }
                self.holding = false;
            } else if time.saturating_sub(reported) > VIEWER_AHEAD_US {
                self.holding = true;
                return false;
            }
        }
        if key {
            self.first.get_or_insert(time);
        }
        self.sent = Some(time);
        true
    }
}

fn video(message: &Message) -> Option<(bool, u64)> {
    let bytes = &message.bytes;
    if message.text || bytes.len() < HEADER || bytes[0] != VIDEO {
        return None;
    }
    Some((
        bytes[1] != 0,
        u64::from_le_bytes(bytes[2..10].try_into().ok()?),
    ))
}

fn audio(message: &Message) -> bool {
    !message.text && message.bytes.len() >= HEADER && message.bytes[0] == AUDIO
}

fn reported_time(message: &Message) -> Option<u64> {
    if !message.text {
        return None;
    }
    match serde_json::from_slice(&message.bytes).ok()? {
        Input::Seen { time } => Some(time),
        _ => None,
    }
}

impl Side {
    async fn open(&mut self) -> Result<()> {
        let queue = builtins::pipe::pipe2(HTTP_REQUESTS).await?;
        self.queue = Some(queue.rx);
        self.sender = Some(queue.tx);
        Ok(())
    }

    fn close(&mut self, retiring: &mut crate::task::Retiring) {
        // An unclaimed queue ends here, so a writer into it ends.
        if let Some(queue) = self.queue.take() {
            retiring.push(queue.close());
        }
        if let Some(sender) = &self.sender {
            let sender = sender.detach();
            retiring.push(async move {
                let _ = sender.send(None).await;
                Ok(())
            });
        }
    }

    async fn finish(self) -> Result<()> {
        let read = match self.queue {
            Some(queue) => queue.close().await,
            None => Ok(()),
        };
        let write = match self.sender {
            Some(sender) => sender.close().await,
            None => Ok(()),
        };
        read.and(write)
    }
}

impl Agent {
    pub(crate) async fn send(&self, text: bool, bytes: &[u8]) -> Result<()> {
        self.peer
            .send(Some(Message {
                text,
                bytes: bytes.to_vec(),
            }))
            .await
    }

    pub(crate) async fn recv(&self) -> Result<Option<Message>> {
        self.queue.next().await
    }

    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야
    // 한다." The session owner answers whether a viewer claimed its side.
    pub(crate) async fn viewed(&self) -> Result<bool> {
        self.relay
            .request(|reply| Command::Viewed(self.id.clone(), reply))
            .await
    }

    // The agent side ends its session, then closes its queue so a writer
    // into it ends.
    pub(crate) async fn close(self) -> Result<()> {
        let ended = self.relay.end(&self.id, None).await;
        let closed = self.queue.close().await;
        ended.and(closed)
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

    fn claim(&mut self, viewer: bool) -> Result<Claimed> {
        let peer = self.side(!viewer).sender.as_ref().map(TypedTx::detach);
        let side = self.side(viewer);
        if let Some(peer) = peer
            && let Some(queue) = side.queue.take()
        {
            Ok(Claimed { queue, peer })
        } else {
            Err(ErrorKind::AlreadyExists.into())
        }
    }

    fn close(&mut self, retiring: &mut crate::task::Retiring) {
        for &socket in &self.sockets {
            crate::http::shutdown(socket);
        }
        if !self.closed {
            self.closed = true;
            self.viewer.close(retiring);
            self.agent.close(retiring);
        }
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
    let mut active = BTreeMap::<String, Registration>::new();
    let mut retiring = crate::task::Retiring::new();
    let mut closing = false;
    let answer = loop {
        retiring.reap().await;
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
                    let owner = session.owner.clone();
                    let completed = commands.tx.detach();
                    let finished = id.clone();
                    // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를
                    // 가지는 서브시스템이기도 하다."
                    // Frame delivery belongs to this session's SQ. Waiting
                    // for its viewer never holds the registration owner.
                    match crate::task::owner(
                        HTTP_REQUESTS,
                        move |queue| async move {
                            exchange(session, queue, completed, finished).await
                        },
                    )
                    .await
                    {
                        Ok((commands, work)) => {
                            active.insert(
                                id,
                                Registration {
                                    owner,
                                    secret: secret.clone(),
                                    relay: Sessions { commands },
                                    work,
                                },
                            );
                            Ok(secret)
                        }
                        Err(error) => Err(error),
                    }
                };
                retiring.complete(reply, answer);
            }
            Command::Completed(id) => {
                if let Some(session) = active.remove(&id) {
                    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를
                    // 구성해 처리해야 한다."
                    // The registration SQ remains receptive while this
                    // session settles its final notification and stop.
                    retiring.push(async move {
                        let stopped = session.relay.stop().await;
                        stopped.and(session.work.busy_join().await)
                    });
                }
            }
            Command::Empty(reply) => {
                retiring.complete(reply, Ok(active.is_empty()));
            }
            Command::Close(reply) => {
                closing = true;
                for session in active.values() {
                    let _ = session.relay.close().await;
                }
                let _ = complete(reply, Ok(())).await;
            }
            Command::Stop(reply) => {
                break complete(reply, Ok(())).await;
            }
            command => {
                let id = match &command {
                    Command::Attach(id, ..)
                    | Command::Claim(id, ..)
                    | Command::End(id, ..)
                    | Command::Remove(_, id, _)
                    | Command::Viewed(id, _) => id,
                    _ => unreachable!(),
                };
                if let Some(session) = active.get(id) {
                    let sender = session.relay.commands.detach();
                    retiring.push(async move {
                        let _ = sender.send(command).await;
                        Ok(())
                    });
                } else {
                    retiring.push(async move {
                        absent(command).await;
                        Ok(())
                    });
                }
            }
        }
    };
    for session in active.values() {
        let _ = session.relay.stop().await;
    }
    for session in active.into_values() {
        let _ = session.work.busy_join().await;
    }
    let retired = retiring.close().await;
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    answer.and(retired).and(read).and(write)
}

async fn absent(command: Command) {
    match command {
        Command::Attach(_, _, reply) => {
            let _ = complete(reply, Err(ErrorKind::NotFound.into())).await;
        }
        Command::Claim(_, _, reply) => {
            let _ = complete(reply, Err(ErrorKind::BrokenPipe.into())).await;
        }
        Command::End(_, _, reply) | Command::Remove(_, _, reply) => {
            let _ = complete(reply, Ok(())).await;
        }
        Command::Viewed(_, reply) => {
            let _ = complete(reply, Ok(false)).await;
        }
        _ => unreachable!(),
    }
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
async fn exchange(
    mut session: Session,
    commands: TypedPipe2<Command>,
    completed: TypedTx<Command, RawFd>,
    id: String,
) -> Result<()> {
    let mut reported = false;
    let mut retiring = crate::task::Retiring::new();
    // 교시: "원격 데스크톱은 끊기는 일이 없어야 한다."
    // A session without its frame queues ends at the first command.
    for viewer in [true, false] {
        if let Err(error) = session.side(viewer).open().await {
            crate::relay::trace(format_args!("desktop frame queue: {error}"));
            session.close(&mut retiring);
        }
    }
    let answer = loop {
        retiring.reap().await;
        let command = match commands.rx.next().await {
            Ok(command) => command,
            Err(error) => break Err(error),
        };
        match command {
            Command::Attach(_, fd, reply) => {
                let answer = if session.closed {
                    Err(ErrorKind::NotFound.into())
                } else {
                    session.sockets.insert(fd);
                    Ok(Access {
                        owner: session.owner.clone(),
                        secret: session.secret.clone(),
                        remote: session.remote.clone(),
                        commands: commands.tx.detach(),
                    })
                };
                retiring.complete(reply, answer);
            }
            Command::Claim(_, viewer, reply) => {
                let answer = if session.closed {
                    Err(ErrorKind::NotFound.into())
                } else {
                    session.claim(viewer)
                };
                retiring.complete(reply, answer);
            }
            Command::End(_, fd, reply) => {
                if let Some(fd) = fd {
                    session.sockets.remove(&fd);
                }
                session.close(&mut retiring);
                retiring.complete(reply, Ok(()));
            }
            Command::Remove(owner, _, reply) => {
                let answer = if session.owner != owner {
                    Err(ErrorKind::PermissionDenied.into())
                } else {
                    session.close(&mut retiring);
                    Ok(())
                };
                retiring.complete(reply, answer);
            }
            Command::Viewed(_, reply) => {
                retiring.complete(reply, Ok(session.viewer.queue.is_none()));
            }
            Command::Close(reply) => {
                session.close(&mut retiring);
                retiring.complete(reply, Ok(()));
            }
            Command::Stop(reply) => {
                session.close(&mut retiring);
                break complete(reply, Ok(())).await;
            }
            _ => unreachable!(),
        }
        if !reported && session.closed && session.sockets.is_empty() {
            // 교시: "작업담당자 task 를 전용으로 만들어"
            // The registry retires its borrowed endpoint before this owner
            // closes the pipe; a late socket completion keeps a live SQ.
            completed.send(Command::Completed(id.clone())).await?;
            reported = true;
        }
    };
    session.close(&mut retiring);
    let retired = retiring.close().await;
    let viewer = session.viewer.finish().await;
    let agent = session.agent.finish().await;
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    answer
        .and(retired)
        .and(viewer)
        .and(agent)
        .and(read)
        .and(write)
}
