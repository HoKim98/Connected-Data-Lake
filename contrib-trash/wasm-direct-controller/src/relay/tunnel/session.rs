//! The native relay owner submits each reverse stream to the local controller.

use alloc::{collections::BTreeMap, format, sync::Arc, vec::Vec};
use core::{future::Future, net::SocketAddr};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::AsRawFd,
    futures::{self, FutureExt, StreamExt},
    pipe::{TypedRx, TypedTx},
    result::Result,
};
use wasm_direct_tls::websocket::{Client, Sender};

use super::consts;

pub struct Target {
    pub address: SocketAddr,
    pub origin: alloc::string::String,
}

enum Command {
    Frame(Vec<u8>),
    Data(u64, Vec<u8>, TypedTx<Result<()>>),
    Consumed(u64),
    Close(u64),
    End,
    Retire,
    Stop,
}

#[derive(Clone)]
pub struct Link {
    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로"
    // The sender remains owned until every link ends. Closing its receiver
    // publishes completion without a shared liveness flag or a reused handle.
    queue: Arc<TypedTx<Command>>,
}

impl Link {
    async fn send(&self, command: Command) -> Result<()> {
        self.queue.send(command).await
    }

    pub async fn stop(&self) -> Result<()> {
        self.send(Command::Stop).await
    }

    pub async fn retire(&self) -> Result<()> {
        self.send(Command::Retire).await
    }

    async fn data(&self, id: u64, bytes: Vec<u8>) -> Result<()> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let answer = match self.send(Command::Data(id, bytes, reply.tx)).await {
            Ok(()) => crate::task::receive(&reply.rx)
                .await
                .and_then(|result| result),
            Err(error) => Err(error),
        };
        let _ = reply.rx.close().await;
        answer
    }
}

struct Stream {
    incoming: TypedTx<Vec<u8>>,
    credits: usize,
    receiving: usize,
    pending: Option<(Vec<u8>, TypedTx<Result<()>>)>,
}

impl Stream {
    async fn close(self) {
        if let Some((_, reply)) = self.pending {
            let _ = reply.send(Err(ErrorKind::BrokenPipe.into())).await;
            let _ = reply.close().await;
        }
        let _ = self.incoming.close().await;
    }

    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    // The close completes in its own task once the forward has received
    // every admitted chunk, so the session owner keeps serving its SQ.
    fn retire(self, closing: &mut crate::task::Retiring) {
        closing.push(async move {
            self.close().await;
            Ok(())
        });
    }
}

async fn packet(
    sender: Sender<'_>,
    kind: u8,
    id: u64,
    bytes: &[u8],
) -> Result<()> {
    let mut packet = Vec::with_capacity(consts::PACKET_HEADER + bytes.len());
    packet.push(kind);
    packet.extend_from_slice(&id.to_le_bytes());
    packet.extend_from_slice(bytes);
    sender.send(false, &packet).await
}

// 교시: "리소스에 대한 모든 접근은 로컬 컨트롤러를 통해야 한다."
// The relay transports HTTP bytes; the controller authenticates their bearer.
fn head(bytes: &[u8], target: &Target) -> Result<Option<Vec<u8>>> {
    let text = core::str::from_utf8(bytes)?;
    let mut lines = text.split("\r\n");
    let request = lines.next().ok_or(ErrorKind::InvalidData)?;
    // 교시: "릴레이 서버는 원격데스크톱 등 고부하 연산을 맡을 수 없다.
    // 관련 접속은 HTTP 405 로 우선 처리한다."
    // The controller owns its resource routes. The generic relay retains
    // its application-independent token and key transport.
    let path = request
        .split_ascii_whitespace()
        .nth(1)
        .ok_or(ErrorKind::InvalidData)?;
    let path = path.split_once('?').map_or(path, |(path, _)| path);
    if consts::RESOURCE_PATHS.iter().any(|prefix| {
        path == *prefix
            || path
                .strip_prefix(*prefix)
                .is_some_and(|suffix| suffix.starts_with('/'))
    }) {
        return Ok(None);
    }
    // 교시: "token 관리는 Ops 의 영역" "당연하겠지만, 유효한 사용자
    // 검증은 각 로컬 컨트롤러에서 한다."
    // The opaque relay namespace selects this socket. Its application bearer
    // reaches the existing local account owner for signature and account
    // checks.
    let authorization = lines
        .clone()
        .take_while(|line| !line.is_empty())
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case(crate::relay::CONTROLLER_AUTHORIZATION)
                .then_some(value.trim())
        });
    let mut head = format!("{request}\r\nHost: {}\r\n", target.address);
    for line in lines.take_while(|line| !line.is_empty()) {
        let (name, _) = line.split_once(':').ok_or(ErrorKind::InvalidData)?;
        if !name.eq_ignore_ascii_case("Host")
            && !name.eq_ignore_ascii_case("Origin")
            && !name
                .eq_ignore_ascii_case(crate::relay::CONTROLLER_AUTHORIZATION)
            && !(authorization.is_some()
                && name.eq_ignore_ascii_case("Authorization"))
            && !name
                .eq_ignore_ascii_case(wasm_direct_console::auth::RELAY_HEADER)
        {
            head.push_str(line);
            head.push_str("\r\n");
        }
    }
    if let Some(authorization) = authorization {
        head.push_str(&format!("Authorization: {authorization}\r\n"));
    }
    head.push_str(&format!(
        "Origin: {}\r\n{}: 1\r\n\r\n",
        target.origin,
        wasm_direct_console::auth::RELAY_HEADER,
    ));
    Ok(Some(head.into_bytes()))
}

enum Response {
    Head(Vec<u8>),
    Body(u64),
    Stream,
}

impl Response {
    // 교시: "릴레이: 신원증명 및 다른 컨트롤러를 중계. REST API 및 WS 중계."
    // Each reverse stream owns one local HTTP response. The native server
    // frames REST bodies with Content-Length and upgrades live streams.
    fn push(&mut self, bytes: Vec<u8>) -> Result<(Vec<u8>, bool)> {
        match self {
            Self::Head(head) => {
                head.extend_from_slice(&bytes);
                let Some(end) = head
                    .windows(consts::HEAD_END.len())
                    .position(|bytes| bytes == consts::HEAD_END)
                else {
                    return Ok((Vec::new(), false));
                };
                let offset = end + consts::HEAD_END.len();
                let text = core::str::from_utf8(&head[..end])?;
                let mut lines = text.split(consts::LINE_END);
                let status = lines.next().ok_or(ErrorKind::InvalidData)?;
                let code = status
                    .split_ascii_whitespace()
                    .nth(1)
                    .ok_or(ErrorKind::InvalidData)?
                    .parse::<u16>()
                    .map_err(|_| ErrorKind::InvalidData)?;
                if code == consts::SWITCHING_PROTOCOLS {
                    let bytes = core::mem::take(head);
                    *self = Self::Stream;
                    return Ok((bytes, false));
                }
                let mut length = None;
                let mut response = format!("{status}\r\n");
                for line in lines {
                    let (name, value) =
                        line.split_once(':').ok_or(ErrorKind::InvalidData)?;
                    if name.eq_ignore_ascii_case(consts::CONTENT_LENGTH) {
                        length = Some(
                            value
                                .trim()
                                .parse::<u64>()
                                .map_err(|_| ErrorKind::InvalidData)?,
                        );
                    }
                    if !name.eq_ignore_ascii_case(consts::CONNECTION) {
                        response.push_str(line);
                        response.push_str(consts::LINE_END);
                    }
                }
                response.push_str(consts::CONNECTION_CLOSE);
                let mut response = response.into_bytes();
                response.extend_from_slice(&head[offset..]);
                let remaining = length
                    .map(|length| {
                        length
                            .checked_sub((head.len() - offset) as u64)
                            .ok_or(ErrorKind::InvalidData)
                    })
                    .transpose()?;
                *self = match remaining {
                    Some(remaining) => Self::Body(remaining),
                    None => Self::Stream,
                };
                Ok((response, remaining == Some(0)))
            }
            Self::Body(remaining) => {
                *remaining = remaining
                    .checked_sub(bytes.len() as u64)
                    .ok_or(ErrorKind::InvalidData)?;
                Ok((bytes, *remaining == 0))
            }
            Self::Stream => Ok((bytes, false)),
        }
    }
}

async fn forward(
    target: SocketAddr,
    id: u64,
    head: Vec<u8>,
    incoming: TypedRx<Vec<u8>>,
    link: Link,
) -> Result<()> {
    let result = async {
        let socket = builtins::socket::connect_tcp(target).await?;
        let fd = socket.as_raw_fd();
        if let Err(error) = builtins::socket::send_exact(&head, fd).await {
            let _ = socket.close().await;
            return Err(error);
        }
        let read = async {
            let result = async {
                let mut response = Response::Head(Vec::new());
                loop {
                    let mut bytes = Vec::new();
                    let count = builtins::socket::recv(
                        fd,
                        &mut bytes,
                        consts::CHUNK_BYTES as u64,
                        true,
                    )
                    .await?;
                    if count == 0 {
                        break;
                    }
                    let (bytes, complete) = response.push(bytes)?;
                    for bytes in bytes.chunks(consts::CHUNK_BYTES) {
                        link.data(id, bytes.to_vec()).await?;
                    }
                    if complete {
                        break;
                    }
                }
                Ok(())
            }
            .await;
            let _ = link.send(Command::Close(id)).await;
            result
        };
        let write = async {
            let result = async {
                while let Ok(bytes) = incoming.next().await {
                    builtins::socket::send_exact(&bytes, fd).await?;
                    link.send(Command::Consumed(id)).await?;
                }
                Ok(())
            }
            .await;
            // 교시: "VPN 설정은 컨트롤러 종료나 재부팅 혹은 컨테이너
            // 재시작 시 휘발되도록 보장되어야 한다."
            // Retire the native receive before releasing its eDMA storage.
            crate::http::shutdown(fd);
            let _ = socket.close().await;
            result
        };
        let (read, write) = futures::join!(read, write);
        read.and(write)
    }
    .await;
    let _ = link.send(Command::Close(id)).await;
    let _ = incoming.close().await;
    result
}

pub struct Session {
    incoming: TypedRx<Command>,
    outgoing: Arc<TypedTx<Command>>,
}

impl Session {
    pub async fn open() -> Result<Self> {
        let commands = builtins::pipe::pipe2(consts::COMMANDS).await?;
        Ok(Self {
            incoming: commands.rx,
            outgoing: Arc::new(commands.tx),
        })
    }

    pub fn link(&self) -> Link {
        Link {
            queue: self.outgoing.clone(),
        }
    }

    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로"
    pub async fn run(
        self,
        client: &mut Client,
        target: Target,
        closed: impl Future<Output = ()>,
        #[cfg(target_os = "linux")] replacement: impl Future<Output = Result<()>>,
    ) -> Result<()> {
        let socket = client.take_socket().ok_or(ErrorKind::NotConnected)?;
        let mut receiver = client.take_receiver()?;
        let sender = client.sender();
        let link = self.link();
        let incoming = self.incoming.detach();
        let queue = self.outgoing.clone();
        let mut streams = BTreeMap::<u64, Stream>::new();
        let mut workers = crate::task::Pending::new();
        let mut closing = crate::task::Retiring::new();
        let receiving = async {
            let result = async {
                while let Some(message) = receiver
                    .recv_limit(consts::CHUNK_BYTES + consts::PACKET_HEADER)
                    .await?
                {
                    if message.text {
                        return Err(ErrorKind::InvalidData.into());
                    }
                    link.send(Command::Frame(message.bytes)).await?;
                }
                Ok(())
            }
            .await;
            let _ = queue.send(Command::End).await;
            result
        };
        let serving = async {
            let command = incoming.next().fuse();
            futures::pin_mut!(command);
            let mut ended = false;
            let mut retiring = false;
            #[cfg(target_os = "linux")]
            let mut replacement = Some(replacement);
            let result = async {
                loop {
                    let received = if workers.is_empty() {
                        command.as_mut().await?
                    } else {
                        futures::select_biased! {
                            received = command => received?,
                            _ = workers.next().fuse() => continue,
                        }
                    };
                    command.set(incoming.next().fuse());
                    closing.reap().await;
                    match received {
                        Command::End => {
                            ended = true;
                            break;
                        }
                        Command::Stop => break,
                        Command::Retire => retiring = true,
                        Command::Frame(bytes) => {
                            if bytes.len() < consts::PACKET_HEADER {
                                return Err(ErrorKind::InvalidData.into());
                            }
                            let id = u64::from_le_bytes(
                                bytes[1..consts::PACKET_HEADER]
                                    .try_into()
                                    .map_err(|_| ErrorKind::InvalidData)?,
                            );
                            let payload = &bytes[consts::PACKET_HEADER..];
                            match bytes[0] {
                                // 교시: "무중단 배포에는 마운트나 VPN, 원격
                                // 접속 등 일체 연결이 끊기지 않게 하는 것을
                                // 포함한다."
                                // The account owner starts a successor while
                                // this session keeps every admitted stream.
                                #[cfg(target_os = "linux")]
                                consts::HANDOFF
                                    if id == 0 && payload.is_empty() =>
                                {
                                    if let Some(replacement) =
                                        replacement.take()
                                    {
                                        replacement.await?;
                                    }
                                }
                                consts::OPEN => {
                                    if id == 0
                                        || streams.contains_key(&id)
                                        || streams.len() >= consts::STREAMS
                                    {
                                        return Err(
                                            ErrorKind::InvalidData.into()
                                        );
                                    }
                                    let Some(head) = head(payload, &target)?
                                    else {
                                        packet(
                                            sender,
                                            consts::DATA,
                                            id,
                                            consts::RESOURCE_RESPONSE,
                                        )
                                        .await?;
                                        packet(sender, consts::CLOSE, id, &[])
                                            .await?;
                                        continue;
                                    };
                                    let stream =
                                        builtins::pipe::pipe2(consts::CHUNKS)
                                            .await?;
                                    streams.insert(
                                        id,
                                        Stream {
                                            incoming: stream.tx,
                                            credits: consts::CHUNKS as usize,
                                            receiving: consts::CHUNKS as usize,
                                            pending: None,
                                        },
                                    );
                                    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA
                                    // 의 recv 로 하는데"
                                    // Each stream task starts at its OPEN and
                                    // joins after its completion CQ settles.
                                    workers.push(
                                        crate::task::start(forward(
                                            target.address,
                                            id,
                                            head,
                                            stream.rx,
                                            link.clone(),
                                        ))
                                        .await?,
                                    );
                                }
                                consts::DATA => {
                                    if let Some(stream) = streams.get_mut(&id) {
                                        stream.receiving = stream
                                            .receiving
                                            .checked_sub(1)
                                            .ok_or(ErrorKind::InvalidData)?;
                                        if stream
                                            .incoming
                                            .send(payload.to_vec())
                                            .await
                                            .is_err()
                                        {
                                            if let Some(stream) =
                                                streams.remove(&id)
                                            {
                                                stream.retire(&mut closing);
                                            }
                                            packet(
                                                sender,
                                                consts::CLOSE,
                                                id,
                                                &[],
                                            )
                                            .await?;
                                        }
                                    }
                                }
                                consts::CLOSE if payload.is_empty() => {
                                    if let Some(stream) = streams.remove(&id) {
                                        stream.retire(&mut closing);
                                    }
                                }
                                consts::CREDIT if payload.is_empty() => {
                                    if let Some(stream) = streams.get_mut(&id) {
                                        if stream.credits
                                            >= consts::CHUNKS as usize
                                        {
                                            return Err(
                                                ErrorKind::InvalidData.into()
                                            );
                                        }
                                        stream.credits += 1;
                                        if let Some((bytes, reply)) =
                                            stream.pending.take()
                                        {
                                            stream.credits -= 1;
                                            let answer = packet(
                                                sender,
                                                consts::DATA,
                                                id,
                                                &bytes,
                                            )
                                            .await;
                                            let _ = reply.send(answer).await;
                                            let _ = reply.close().await;
                                        }
                                    }
                                }
                                consts::HEARTBEAT
                                    if id == 0 && payload.is_empty() =>
                                {
                                    packet(sender, consts::HEARTBEAT, 0, &[])
                                        .await?;
                                }
                                _ => return Err(ErrorKind::InvalidData.into()),
                            }
                        }
                        Command::Data(id, bytes, reply) => {
                            let answer = match streams.get_mut(&id) {
                                Some(stream) if stream.credits != 0 => {
                                    stream.credits -= 1;
                                    packet(sender, consts::DATA, id, &bytes)
                                        .await
                                }
                                Some(stream) if stream.pending.is_none() => {
                                    stream.pending = Some((bytes, reply));
                                    continue;
                                }
                                _ => Err(ErrorKind::BrokenPipe.into()),
                            };
                            let _ = reply.send(answer).await;
                            let _ = reply.close().await;
                        }
                        Command::Consumed(id) => {
                            if let Some(stream) = streams.get_mut(&id) {
                                stream.receiving += 1;
                                packet(sender, consts::CREDIT, id, &[]).await?;
                            }
                        }
                        Command::Close(id) => {
                            if let Some(stream) = streams.remove(&id) {
                                stream.retire(&mut closing);
                                packet(sender, consts::CLOSE, id, &[]).await?;
                            }
                        }
                    }
                    if retiring && streams.is_empty() {
                        break;
                    }
                }
                Ok(())
            }
            .await;
            #[cfg(feature = "lifecycle-trace")]
            super::label(alloc::format!(
                "serving end ended={ended} streams={} workers={}",
                streams.len(),
                !workers.is_empty()
            ))
            .await;
            closed.await;
            // 교시: "VPN 설정은 컨트롤러 종료나 재부팅 혹은 컨테이너
            // 재시작 시 휘발되도록 보장되어야 한다."
            // Finish the relay receive through its WebSocket close reply;
            // closing a descriptor alone retains an admitted native receive.
            if !ended {
                let _ = sender.close().await;
            }
            #[cfg(feature = "lifecycle-trace")]
            super::label("sender closed".into()).await;
            crate::http::shutdown(socket.as_raw_fd());
            let _ = socket.close().await;
            for (_, stream) in streams {
                stream.retire(&mut closing);
            }
            #[cfg(feature = "lifecycle-trace")]
            super::label("streams closed".into()).await;
            while !ended {
                match command.as_mut().await {
                    Ok(Command::End) | Err(_) => ended = true,
                    Ok(command) => discard(command).await,
                }
                command.set(incoming.next().fuse());
            }
            #[cfg(feature = "lifecycle-trace")]
            super::label("receive ended".into()).await;
            // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
            // Settle admitted stream replies while their completion pipes
            // finish. Only public Stop/Retire submissions can outlive them.
            while !workers.is_empty() {
                futures::select! {
                    value = command => {
                        if let Ok(value) = value {
                            discard(value).await;
                        }
                        command.set(incoming.next().fuse());
                    },
                    _ = workers.next().fuse() => {},
                }
            }
            #[cfg(feature = "lifecycle-trace")]
            super::label("workers joined".into()).await;
            let _ = closing.close().await;
            // Consume the final FIFO barrier before closing the receiver so
            // every owned frame and the pending receive have settled.
            let finished = queue.send(Command::End);
            let drained = async {
                loop {
                    match command.as_mut().await {
                        Ok(Command::End) | Err(_) => break,
                        Ok(value) => discard(value).await,
                    }
                    command.set(incoming.next().fuse());
                }
            };
            let _ = futures::join!(finished, drained);
            let _ = self.incoming.close().await;
            result
        };
        let (received, served) = futures::join!(receiving, serving);
        served.and(received)
    }
}

async fn discard(command: Command) {
    if let Command::Data(_, _, reply) = command {
        let _ = reply.send(Err(ErrorKind::BrokenPipe.into())).await;
        let _ = reply.close().await;
    }
}
