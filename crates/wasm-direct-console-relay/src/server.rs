//! The relay keeps only the bindings whose WebSocket owner is alive.

use alloc::{collections::BTreeMap, format, rc::Rc, string::String, vec::Vec};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use core::time::Duration;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use wasm_direct_console::{Config, auth, control::ControllerInfo};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, OwnedFd, RawFd},
    future::spawn_local,
    futures::{self, StreamExt, TryStreamExt, stream::FuturesUnordered},
    pipe::TypedTx,
    result::Result,
};
use wasm_direct_tls::websocket::Client;

use crate::{
    Registered, Registration, consts,
    http::{self, Head},
    session::{Link, Session},
};

#[derive(Clone)]
struct Live {
    info: ControllerInfo,
    link: Link,
}

enum Command {
    Join(String, Live, TypedTx<u64>),
    Leave(String, String, u64),
    Find(String, Option<String>, TypedTx<Vec<Live>>),
}

#[derive(Copy, Clone)]
struct Registry(TypedTx<Command, RawFd>);

impl Registry {
    async fn open() -> Result<Self> {
        let queue = builtins::pipe::pipe2(consts::COMMANDS).await?;
        let registry = Self(queue.tx.detach());
        spawn_local(async move {
            let mut entries =
                BTreeMap::<(String, String), BTreeMap<u64, Live>>::new();
            let mut generation = 0_u64;
            while let Ok(command) = queue.rx.next().await {
                match command {
                    Command::Join(subject, live, reply) => {
                        generation += 1;
                        entries
                            .entry((subject, live.info.machine.clone()))
                            .or_default()
                            .insert(generation, live);
                        let _ = reply.send(generation).await;
                        let _ = reply.close().await;
                    }
                    Command::Leave(subject, machine, generation) => {
                        let key = (subject, machine);
                        if let Some(sessions) = entries.get_mut(&key) {
                            sessions.remove(&generation);
                            if sessions.is_empty() {
                                entries.remove(&key);
                            }
                        }
                    }
                    Command::Find(subject, machine, reply) => {
                        let live = entries
                            .iter()
                            .filter(|((owner, id), _)| {
                                owner == &subject
                                    && machine
                                        .as_ref()
                                        .is_none_or(|machine| id == machine)
                            })
                            .filter_map(|(_, sessions)| {
                                sessions
                                    .values()
                                    .rev()
                                    .find(|live| live.link.is_open())
                                    .cloned()
                            })
                            .collect();
                        let _ = reply.send(live).await;
                        let _ = reply.close().await;
                    }
                }
            }
            let _ = queue.rx.close().await;
            let _ = queue.tx.close().await;
        });
        Ok(registry)
    }

    async fn find(
        self,
        subject: String,
        machine: Option<String>,
    ) -> Result<Vec<Live>> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        self.0
            .send(Command::Find(subject, machine, reply.tx))
            .await?;
        let answer = reply.rx.next().await;
        reply.rx.close().await?;
        answer
    }
}

#[derive(Serialize, Deserialize)]
struct Claim {
    machine: String,
    subject: String,
}

fn ticket(key: &[u8], claim: &Claim) -> Result<String> {
    let bytes = serde_json::to_vec(claim)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key)
        .map_err(|_| ErrorKind::InvalidInput)?;
    mac.update(&bytes);
    Ok(format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(&bytes),
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    ))
}

fn claim(key: &[u8], ticket: &str) -> Result<Claim> {
    let (value, signature) =
        ticket.split_once('.').ok_or(ErrorKind::PermissionDenied)?;
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| ErrorKind::PermissionDenied)?;
    let signature = URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| ErrorKind::PermissionDenied)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key)
        .map_err(|_| ErrorKind::InvalidInput)?;
    mac.update(&bytes);
    mac.verify_slice(&signature)
        .map_err(|_| ErrorKind::PermissionDenied)?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn subject(token: &str) -> Result<String> {
    // This is only a routing hint. The selected controller verifies the token.
    #[cfg(feature = "accounts")]
    {
        wasm_direct_console::oidc::account_hint(token)
    }
    #[cfg(not(feature = "accounts"))]
    {
        let encoded = token.split('.').nth(1).ok_or(ErrorKind::InvalidInput)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| ErrorKind::InvalidInput)?;
        let value: serde_json::Value = serde_json::from_slice(&bytes)?;
        Ok(value["sub"].as_str().ok_or(ErrorKind::InvalidInput)?.into())
    }
}

// 교시: "당연하겠지만, 유효한 사용자 검증은 각 로컬 컨트롤러에서 한다."
// Registration proves issuer ownership before routing to that controller.
async fn authenticate(
    config: &Config,
    registration: &Registration,
) -> Result<wasm_direct_console::User> {
    #[cfg(feature = "accounts")]
    {
        let _ = config;
        let provider = registration
            .provider
            .as_ref()
            .ok_or(ErrorKind::PermissionDenied)?;
        let keys = provider.keys().await?;
        let now = builtins::clock::wall_clock_now().await?.as_second();
        provider.authenticate(&registration.token, &keys, now)
    }
    #[cfg(not(feature = "accounts"))]
    {
        auth::authenticate(config, &registration.token).await
    }
}

async fn session(
    config: &Config,
    key: &[u8],
    registry: Registry,
    connection: &mut Option<OwnedFd>,
    head: &Head,
    started: &mut bool,
) -> Result<()> {
    let fd = connection
        .as_ref()
        .ok_or(ErrorKind::NotConnected)?
        .as_raw_fd();
    let nonce = head
        .header("Sec-WebSocket-Key")
        .ok_or(ErrorKind::InvalidInput)?;
    if head.header("Sec-WebSocket-Version") != Some("13")
        || !head
            .header("Upgrade")
            .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
        || !head.header("Connection").is_some_and(|value| {
            value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("upgrade"))
        })
        || STANDARD
            .decode(nonce)
            .map_err(|_| ErrorKind::InvalidInput)?
            .len()
            != 16
        || !head.tail.is_empty()
    {
        return Err(ErrorKind::InvalidInput.into());
    }
    let accept = STANDARD.encode(
        Sha1::new()
            .chain_update(nonce)
            .chain_update(consts::WS_GUID)
            .finalize(),
    );
    let upgraded = format!(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    *started = true;
    builtins::socket::send_exact(upgraded.as_bytes(), fd).await?;
    let mut client = Client::accepted_owned(
        connection.take().ok_or(ErrorKind::NotConnected)?,
    );
    let (mut receiver, _) = client.split();
    let message = crate::session::deadline(
        receiver.recv_limit(consts::REGISTER_BYTES),
        consts::REGISTER_SECONDS,
    )
    .await?
    .ok_or(ErrorKind::UnexpectedEof)?;
    if !message.text {
        return Err(ErrorKind::InvalidData.into());
    }
    let registration: Registration = serde_json::from_slice(&message.bytes)?;
    let machine = &registration.info.machine;
    if machine.len() != 36
        || !machine.bytes().enumerate().all(|(index, value)| {
            if [8, 13, 18, 23].contains(&index) {
                value == b'-'
            } else {
                value.is_ascii_hexdigit()
            }
        })
    {
        return Err(ErrorKind::InvalidInput.into());
    }
    // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에
    // 등록된다. 이 정보는 로컬 컨트롤러에 있다."
    // Reconnect with the local ticket, or renew it with the login token.
    let binding = match claim(key, &registration.ticket) {
        Ok(binding) => binding,
        Err(error) => {
            if registration.token.is_empty() {
                diagnostic("registration binding", error.kind()).await;
                return Err(error);
            }
            let user = match crate::session::deadline(
                authenticate(config, &registration),
                consts::REGISTER_SECONDS,
            )
            .await
            {
                Ok(user) => user,
                Err(error) => {
                    diagnostic("registration token", error.kind()).await;
                    return Err(error);
                }
            };
            Claim {
                subject: user.sub,
                machine: machine.clone(),
            }
        }
    };
    if binding.machine != *machine || binding.subject != registration.subject {
        diagnostic("registration identity", &ErrorKind::PermissionDenied).await;
        return Err(ErrorKind::PermissionDenied.into());
    }
    let owner = Session::open().await?;
    let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
    registry
        .0
        .send(Command::Join(
            binding.subject.clone(),
            Live {
                info: registration.info,
                link: owner.link(),
            },
            reply.tx,
        ))
        .await?;
    let generation = reply.rx.next().await?;
    reply.rx.close().await?;
    let subject = binding.subject.clone();
    let machine = binding.machine.clone();
    let answer = async {
        client
            .split()
            .1
            .send(
                true,
                &serde_json::to_vec(&Registered {
                    ticket: ticket(key, &binding)?,
                })?,
            )
            .await?;
        owner
            .run(&mut client, None, async {
                let _ = registry
                    .0
                    .send(Command::Leave(subject, machine, generation))
                    .await;
            })
            .await
    }
    .await;
    registry
        .0
        .send(Command::Leave(binding.subject, binding.machine, generation))
        .await?;
    answer
}

// Report the failing phase and kind without account tokens or binding keys.
async fn diagnostic(phase: &str, kind: &ErrorKind) {
    let message = format!("relay {phase}: {kind:?}\n");
    let _ = builtins::pipe::write(
        message.as_bytes(),
        2,
        message.len() as u64,
        false,
    )
    .await;
}

async fn identify(live: &Live, authorization: &str) -> Result<ControllerInfo> {
    let head = format!(
        "GET {} HTTP/1.1\r\nHost: controller\r\nAuthorization: {authorization}\r\nConnection: close\r\n\r\n",
        consts::IDENTITY_PATH
    );
    let channel = live.link.open(head.into_bytes()).await?;
    let result = {
        let receive = identity_response(&channel);
        let deadline = builtins::time::sleep(Duration::from_secs(
            consts::IDENTIFY_SECONDS,
        ));
        futures::pin_mut!(receive, deadline);
        match futures::future::select(receive, deadline).await {
            futures::future::Either::Left((result, _)) => result,
            futures::future::Either::Right((result, _)) => {
                result.and(Err(ErrorKind::TimedOut.into()))
            }
        }
    };
    let _ = channel.close().await;
    result
}

async fn identity_response(
    channel: &crate::session::Channel,
) -> Result<ControllerInfo> {
    let mut bytes = Vec::new();
    while let Some(part) = channel.recv().await? {
        bytes.extend_from_slice(&part);
        if bytes.len() > consts::LIST_BYTES {
            return Err(ErrorKind::InvalidData.into());
        }
        let mut headers = [httparse::EMPTY_HEADER; consts::HEADER_COUNT];
        let mut response = httparse::Response::new(&mut headers);
        if let httparse::Status::Complete(end) =
            response.parse(&bytes).map_err(|_| ErrorKind::InvalidData)?
        {
            let length = response
                .headers
                .iter()
                .find(|header| {
                    header.name.eq_ignore_ascii_case("Content-Length")
                })
                .ok_or(ErrorKind::InvalidData)?;
            let length = core::str::from_utf8(length.value)?
                .parse::<usize>()
                .map_err(|_| ErrorKind::InvalidData)?;
            if bytes.len().saturating_sub(end) >= length {
                if response.code != Some(200) {
                    return Err(ErrorKind::PermissionDenied.into());
                }
                return Ok(serde_json::from_slice(&bytes[end..end + length])?);
            }
        }
    }
    Err(ErrorKind::UnexpectedEof.into())
}

async fn handle(
    config: &Config,
    key: &[u8],
    registry: Registry,
    connection: &mut Option<OwnedFd>,
    started: &mut bool,
) -> Result<()> {
    let fd = connection
        .as_ref()
        .ok_or(ErrorKind::NotConnected)?
        .as_raw_fd();
    let head =
        crate::session::deadline(Head::read(fd), consts::REGISTER_SECONDS)
            .await?;
    if head.path == "/healthz" {
        *started = true;
        return http::response(fd, 200, b"{}").await;
    }
    if head.path == consts::SESSION_PATH && head.method == "GET" {
        return session(config, key, registry, connection, &head, started)
            .await;
    }
    if head.path == consts::LIST_PATH && head.method == "GET" {
        let authorization = head
            .header("Authorization")
            .ok_or(ErrorKind::PermissionDenied)?;
        let owner = subject(auth::bearer(Some(authorization))?)?;
        let mut controllers = Vec::new();
        let mut failed = false;
        let mut pending = FuturesUnordered::new();
        for live in registry.find(owner, None).await? {
            let authorization = authorization.to_owned();
            pending.push(crate::session::task(async move {
                identify(&live, &authorization).await
            }));
        }
        while let Some(result) = pending.next().await {
            match result {
                Ok(info) => controllers.push(info),
                Err(_) => failed = true,
            }
        }
        // 교시: "하나도 없으면 설치 안내 페이지로 리디렉션한다."
        // A failed identity request does not establish an empty session list.
        if controllers.is_empty() && failed {
            return Err(ErrorKind::WouldBlock.into());
        }
        controllers.sort_by(|left, right| left.machine.cmp(&right.machine));
        *started = true;
        return http::response(fd, 200, &serde_json::to_vec(&controllers)?)
            .await;
    }
    let target = head
        .path
        .strip_prefix("/relay/")
        .ok_or(ErrorKind::NotFound)?;
    let (machine, path) = target.split_once('/').ok_or(ErrorKind::NotFound)?;
    if path != "v1" && !path.starts_with("v1/") && !path.starts_with("v1?") {
        return Err(ErrorKind::NotFound.into());
    }
    let owner = match head.header("Authorization") {
        Some(value) => subject(auth::bearer(Some(value))?)?,
        None => head
            .path
            .split_once('?')
            .and_then(|(_, query)| {
                query
                    .split('&')
                    .find_map(|part| part.strip_prefix("relay_owner="))
            })
            .ok_or(ErrorKind::NotFound)?
            .into(),
    };
    let live = registry
        .find(owner, Some(machine.into()))
        .await?
        .into_iter()
        .next()
        .ok_or(ErrorKind::NotFound)?;
    let channel = live.link.open(head.encode(&format!("/{path}"))).await?;
    *started = true;
    let upgraded = head
        .header("Upgrade")
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"));
    channel
        .respond(
            connection.take().ok_or(ErrorKind::NotConnected)?,
            &head,
            upgraded,
        )
        .await
}

pub async fn serve(
    address: core::net::SocketAddr,
    config: Config,
    key: Vec<u8>,
) -> Result<()> {
    let registry = Registry::open().await?;
    let config = Rc::new(config);
    let key = Rc::new(key);
    let socket = builtins::socket::bind_tcp(address).await?;
    builtins::socket::listen(socket.as_raw_fd(), consts::BACKLOG).await?;
    let mut accepted =
        builtins::socket_stream::accept_multishot(socket.as_raw_fd()).await?;
    let mut workers =
        wasm_direct_core::futures::stream::FuturesUnordered::new();
    loop {
        use wasm_direct_core::futures::FutureExt;
        let next = accepted.try_next().fuse();
        let done = async {
            if workers.is_empty() {
                core::future::pending().await
            } else {
                workers.next().await
            }
        }
        .fuse();
        wasm_direct_core::futures::pin_mut!(next, done);
        wasm_direct_core::futures::select! {
            result = next => {
                let Some(connection) = result? else { break; };
                let config = config.clone();
                let key = key.clone();
                workers.push(spawn_local(async move {
                    let fd = connection.as_raw_fd();
                    let mut connection = Some(connection);
                    let mut started = false;
                    if let Err(error) = handle(&config, &key, registry, &mut connection, &mut started).await {
                        if !started {
                            let (status, body): (_, &[u8]) = match error.kind() {
                                ErrorKind::PermissionDenied => (401, b"{\"error\":\"authentication_required\"}"),
                                ErrorKind::NotFound => (404, b"{\"error\":\"controller_unavailable\"}"),
                                ErrorKind::InvalidInput | ErrorKind::InvalidData => (400, b"{\"error\":\"invalid_request\"}"),
                                ErrorKind::TimedOut => (504, b"{\"error\":\"controller_timeout\"}"),
                                _ => (502, b"{\"error\":\"controller_unavailable\"}"),
                            };
                            let _ = http::response(fd, status, body).await;
                        }
                        let message = format!("relay connection: {error:?}\n");
                        let _ = builtins::pipe::write(message.as_bytes(), 2, message.len() as u64, false).await;
                    }
                    if let Some(connection) = connection {
                        let _ = connection.close().await;
                    }
                }));
            },
            _ = done => (),
        }
    }
    socket.close().await
}
