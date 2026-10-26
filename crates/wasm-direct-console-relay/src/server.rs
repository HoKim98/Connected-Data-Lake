//! The relay keeps only the bindings whose WebSocket owner is alive.
// 교시: "WS 세션 종료 시 컨트롤러 정보를 지체없이 폐기한다."

use alloc::{collections::BTreeMap, format, rc::Rc, string::String, vec::Vec};
use core::time::Duration;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use wasm_direct_console::{Config, auth, control::ControllerInfo};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, RawFd},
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

#[derive(Clone, Copy)]
struct Registry(TypedTx<Command, RawFd>);

impl Registry {
    async fn open() -> Result<Self> {
        let queue = builtins::pipe::pipe2(consts::COMMANDS).await?;
        let registry = Self(queue.tx.detach());
        spawn_local(async move {
            let mut entries = BTreeMap::<(String, String), (u64, Live)>::new();
            let mut generation = 0_u64;
            while let Ok(command) = queue.rx.next().await {
                match command {
                    Command::Join(subject, live, reply) => {
                        generation += 1;
                        if let Some((_, previous)) = entries.insert(
                            (subject, live.info.machine.clone()),
                            (generation, live),
                        ) {
                            let _ = previous.link.stop().await;
                        }
                        let _ = reply.send(generation).await;
                        let _ = reply.close().await;
                    }
                    Command::Leave(subject, machine, generation) => {
                        let key = (subject, machine);
                        if entries
                            .get(&key)
                            .is_some_and(|(current, _)| *current == generation)
                        {
                            entries.remove(&key);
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
                            .map(|(_, (_, live))| live.clone())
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
    let encoded = token.split('.').nth(1).ok_or(ErrorKind::InvalidInput)?;
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| ErrorKind::InvalidInput)?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)?;
    Ok(value["sub"].as_str().ok_or(ErrorKind::InvalidInput)?.into())
}

async fn session(
    config: &Config,
    key: &[u8],
    registry: Registry,
    fd: RawFd,
    head: &Head,
) -> Result<()> {
    let nonce = head
        .header("Sec-WebSocket-Key")
        .ok_or(ErrorKind::InvalidInput)?;
    let accept = STANDARD.encode(
        Sha1::new()
            .chain_update(nonce)
            .chain_update(consts::WS_GUID)
            .finalize(),
    );
    let upgraded = format!(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    builtins::socket::send_exact(upgraded.as_bytes(), fd).await?;
    let mut client = Client::accepted(fd);
    let message = client
        .split()
        .0
        .recv_limit(consts::REGISTER_BYTES)
        .await?
        .ok_or(ErrorKind::UnexpectedEof)?;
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
    // A signed local binding avoids keeping an account database in the relay.
    // User API authorization still happens only at the controller.
    let binding = if registration.ticket.is_empty() {
        let user = match auth::authenticate(config, &registration.token).await
        {
            Ok(user) => user,
            Err(error) => {
                diagnostic("registration token", error.kind()).await;
                return Err(error);
            }
        };
        if user.sub != registration.subject {
            diagnostic("registration subject", &ErrorKind::PermissionDenied)
                .await;
            return Err(ErrorKind::PermissionDenied.into());
        }
        Claim {
            subject: user.sub,
            machine: machine.clone(),
        }
    } else {
        let binding = match claim(key, &registration.ticket) {
            Ok(binding) => binding,
            Err(error) => {
                diagnostic("registration binding", error.kind()).await;
                return Err(error);
            }
        };
        if binding.machine != *machine
            || binding.subject != registration.subject
        {
            diagnostic("registration machine", &ErrorKind::PermissionDenied)
                .await;
            return Err(ErrorKind::PermissionDenied.into());
        }
        binding
    };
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

// 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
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
    // 교시: "리소스, 토폴로지 등 UI 전체에서 연결이 끊겼거나 접근
    // 불가능한 장치를 보이지 않게 한다"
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
                return Ok(serde_json::from_slice(
                    &bytes[end..end + length],
                )?);
            }
        }
    }
    Err(ErrorKind::UnexpectedEof.into())
}

async fn handle(
    config: &Config,
    key: &[u8],
    registry: Registry,
    fd: RawFd,
) -> Result<()> {
    let head = Head::read(fd).await?;
    if head.path == "/healthz" {
        return http::response(fd, 200, b"{}").await;
    }
    if head.path == consts::SESSION_PATH && head.method == "GET" {
        return session(config, key, registry, fd, &head).await;
    }
    if head.path == consts::LIST_PATH && head.method == "GET" {
        let authorization = head
            .header("Authorization")
            .ok_or(ErrorKind::PermissionDenied)?;
        let owner = subject(auth::bearer(Some(authorization))?)?;
        let mut controllers = Vec::new();
        let mut pending = FuturesUnordered::new();
        for live in registry.find(owner, None).await? {
            pending.push(async move { identify(&live, authorization).await });
        }
        while let Some(result) = pending.next().await {
            if let Ok(info) = result {
                controllers.push(info);
            }
        }
        controllers.sort_by(|left, right| left.machine.cmp(&right.machine));
        return http::response(fd, 200, &serde_json::to_vec(&controllers)?)
            .await;
    }
    let target = head
        .path
        .strip_prefix("/relay/")
        .ok_or(ErrorKind::NotFound)?;
    let (machine, path) = target.split_once('/').ok_or(ErrorKind::NotFound)?;
    if path != "v1" && !path.starts_with("v1/") {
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
    let result = channel.respond(fd, &head.method).await;
    let _ = channel.close().await;
    result
}

// 교시: "물론 콘솔과 릴레이는 서로 다른 Deployment 로, Ingress 에서 만난다."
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
                    if let Err(error) = handle(&config, &key, registry, connection.as_raw_fd()).await {
                        let message = format!("relay connection: {error:?}\n");
                        let _ = builtins::pipe::write(message.as_bytes(), 2, message.len() as u64, false).await;
                    }
                    let _ = connection.close().await;
                }));
            },
            _ = done => (),
        }
    }
    socket.close().await
}
