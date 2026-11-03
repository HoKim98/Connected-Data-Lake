//! One pipe2 owner serializes a registered socket and its reverse streams.

use alloc::{collections::BTreeMap, sync::Arc, vec, vec::Vec};
use core::{
    future::Future,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::RawFd,
    futures::{self, FutureExt, future::FusedFuture},
    pipe::{TypedPipe2, TypedRx, TypedTx},
    result::Result,
};

use crate::consts;

#[derive(Clone)]
pub struct Link {
    commands: TypedTx<Command, RawFd>,
    live: Arc<AtomicBool>,
}

enum Command {
    Open(Vec<u8>, TypedTx<Result<Channel>>),
    Data(u64, Vec<u8>, TypedTx<Result<()>>),
    Consumed(u64),
    Close(u64),
    Frame(Frame),
    End,
    Stop,
    Retire,
    Handoff,
}

pub struct Channel {
    id: u64,
    link: Link,
    incoming: TypedRx<Vec<u8>>,
}

struct Stream {
    incoming: TypedTx<Vec<u8>>,
    credits: usize,
    receiving: usize,
    pending: Option<(Vec<u8>, TypedTx<Result<()>>)>,
}

impl Stream {
    fn new(incoming: TypedTx<Vec<u8>>) -> Self {
        Self {
            incoming,
            credits: usize::try_from(consts::CHUNKS).unwrap(),
            receiving: usize::try_from(consts::CHUNKS).unwrap(),
            pending: None,
        }
    }

    async fn close(self) {
        if let Some((_, reply)) = self.pending {
            let _ = reply.send(Err(ErrorKind::BrokenPipe.into())).await;
            let _ = reply.close().await;
        }
        let _ = self.incoming.close().await;
    }
}

impl Link {
    pub fn is_open(&self) -> bool {
        self.live.load(Ordering::Acquire)
    }

    async fn send(&self, command: Command) -> Result<()> {
        if !self.is_open() {
            return Err(ErrorKind::BrokenPipe.into());
        }
        self.commands.send(command).await
    }

    pub async fn stop(&self) -> Result<()> {
        self.send(Command::Stop).await
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
    // 하는 것을 포함한다."
    pub async fn retire(&self) -> Result<()> {
        self.send(Command::Retire).await
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
    // 하는 것을 포함한다."
    pub async fn handoff(&self) -> Result<()> {
        self.send(Command::Handoff).await
    }

    pub async fn open(&self, head: Vec<u8>) -> Result<Channel> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let result = match self.send(Command::Open(head, reply.tx)).await {
            Ok(()) => reply.rx.next().await.and_then(|answer| answer),
            Err(error) => Err(error),
        };
        let _ = reply.rx.close().await;
        result
    }
}

impl Channel {
    pub async fn send(&self, bytes: Vec<u8>) -> Result<()> {
        for bytes in bytes.chunks(consts::CHUNK_BYTES) {
            let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
            let result = match self
                .link
                .send(Command::Data(self.id, bytes.to_vec(), reply.tx))
                .await
            {
                Ok(()) => reply.rx.next().await.and_then(|answer| answer),
                Err(error) => Err(error),
            };
            let _ = reply.rx.close().await;
            result?;
        }
        Ok(())
    }

    pub async fn recv(&self) -> Result<Option<Vec<u8>>> {
        match self.incoming.next().await {
            Ok(bytes) => {
                // A closing peer can finish with buffered DATA. Keep those
                // bytes available even after the session retires its map entry.
                let _ = self.link.send(Command::Consumed(self.id)).await;
                Ok(Some(bytes))
            }
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    pub async fn shutdown(&self) -> Result<()> {
        self.link.send(Command::Close(self.id)).await
    }

    pub async fn close(self) -> Result<()> {
        let notified = self.shutdown().await;
        self.incoming.close().await.and(notified)
    }
}

struct Frame {
    opcode: u8,
    bytes: Vec<u8>,
}

// 교시: "기존 OPEN/DATA/CLOSE/CREDIT 역방향 터널 프레임 유지"
// The socket reader delivers control frames through the same pipe as DATA;
// the session owner writes every WebSocket frame in order.
async fn frame(fd: RawFd, opcode: u8, bytes: &[u8]) -> Result<()> {
    let mut frame = Vec::with_capacity(
        consts::PACKET_HEADER + consts::LENGTH_BYTES + bytes.len(),
    );
    frame.push(consts::WS_FINAL | opcode);
    if bytes.len() < usize::from(consts::WS_EXTENDED) {
        frame.push(
            u8::try_from(bytes.len()).map_err(|_| ErrorKind::InvalidInput)?,
        );
    } else if let Ok(length) = u16::try_from(bytes.len()) {
        frame.push(consts::WS_EXTENDED);
        frame.extend_from_slice(&length.to_be_bytes());
    } else {
        frame.push(consts::WS_LARGE);
        frame.extend_from_slice(
            &u64::try_from(bytes.len())
                .map_err(|_| ErrorKind::InvalidInput)?
                .to_be_bytes(),
        );
    }
    frame.extend_from_slice(bytes);
    builtins::socket::send_exact(&frame, fd).await
}

async fn packet(fd: RawFd, kind: u8, id: u64, bytes: &[u8]) -> Result<()> {
    let mut payload = Vec::with_capacity(consts::PACKET_HEADER + bytes.len());
    payload.push(kind);
    payload.extend_from_slice(&id.to_le_bytes());
    payload.extend_from_slice(bytes);
    frame(fd, consts::WS_BINARY, &payload).await
}

async fn receive(
    fd: RawFd,
    queue: TypedTx<Command, RawFd>,
    live: Arc<AtomicBool>,
) -> Result<()> {
    let result = async {
        let mut message = Vec::new();
        let mut fragmented = false;
        while live.load(Ordering::Acquire) {
            // 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
            let mut head = [0; consts::WS_HEADER_BYTES];
            builtins::socket::recv_buf_exact(fd, &mut head).await?;
            let final_frame = head[0] & consts::WS_FINAL != 0;
            let opcode = head[0] & consts::WS_OPCODE;
            if head[0] & consts::WS_RESERVED != 0
                || head[1] & consts::WS_FINAL == 0
            {
                return Err(ErrorKind::InvalidData.into());
            }
            let marker = head[1] & consts::WS_LENGTH;
            let length = match marker {
                consts::WS_EXTENDED => {
                    let mut bytes = [0; consts::WS_EXTENDED_BYTES];
                    builtins::socket::recv_buf_exact(fd, &mut bytes).await?;
                    let length = u16::from_be_bytes(bytes);
                    if length < u16::from(consts::WS_EXTENDED) {
                        return Err(ErrorKind::InvalidData.into());
                    }
                    usize::from(length)
                }
                consts::WS_LARGE => {
                    let mut bytes = [0; consts::LENGTH_BYTES];
                    builtins::socket::recv_buf_exact(fd, &mut bytes).await?;
                    let length = u64::from_be_bytes(bytes);
                    if length <= u64::from(u16::MAX) {
                        return Err(ErrorKind::InvalidData.into());
                    }
                    usize::try_from(length)
                        .map_err(|_| ErrorKind::InvalidData)?
                }
                length => usize::from(length),
            };
            let control = opcode >= consts::WS_END;
            if length > consts::CHUNK_BYTES + consts::PACKET_HEADER
                || (control
                    && (!final_frame || length > consts::WS_CONTROL_BYTES))
                || (!control
                    && message.len() + length
                        > consts::CHUNK_BYTES + consts::PACKET_HEADER)
            {
                return Err(ErrorKind::InvalidData.into());
            }
            let mut mask = [0; consts::WS_MASK_BYTES];
            builtins::socket::recv_buf_exact(fd, &mut mask).await?;
            let mut bytes = vec![0; length];
            builtins::socket::recv_buf_exact(fd, &mut bytes).await?;
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte ^= mask[index % consts::WS_MASK_BYTES];
            }
            if !live.load(Ordering::Acquire) {
                break;
            }
            match opcode {
                consts::WS_END | consts::WS_PING | consts::WS_PONG => {
                    queue.send(Command::Frame(Frame { opcode, bytes })).await?;
                    if opcode == consts::WS_END {
                        break;
                    }
                    continue;
                }
                consts::WS_BINARY if !fragmented => {}
                consts::WS_CONTINUATION if fragmented => {}
                _ => return Err(ErrorKind::InvalidData.into()),
            }
            message.extend_from_slice(&bytes);
            fragmented = !final_frame;
            if final_frame {
                queue
                    .send(Command::Frame(Frame {
                        opcode: consts::WS_BINARY,
                        bytes: core::mem::take(&mut message),
                    }))
                    .await?;
            }
        }
        Ok(())
    }
    .await;
    let _ = queue.send(Command::End).await;
    result
}

pub struct Session {
    commands: TypedPipe2<Command>,
    live: Arc<AtomicBool>,
}

impl Session {
    pub async fn open() -> Result<Self> {
        Ok(Self {
            commands: builtins::pipe::pipe2(consts::COMMANDS).await?,
            live: Arc::new(AtomicBool::new(true)),
        })
    }

    pub fn link(&self) -> Link {
        Link {
            commands: self.commands.tx.detach(),
            live: self.live.clone(),
        }
    }

    pub async fn close(self) -> Result<()> {
        self.live.store(false, Ordering::Release);
        let sent = self.commands.tx.close().await;
        // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만
        // 가능하고, 예외는 없다."
        // Settle commands admitted while the registration upgrade completes.
        while let Ok(command) = self.commands.rx.next().await {
            discard(command).await;
        }
        self.commands.rx.close().await.and(sent)
    }

    pub async fn run(
        self,
        fd: RawFd,
        closed: impl Future<Output = ()>,
    ) -> Result<()> {
        let incoming = self.commands.rx.detach();
        let link = self.link();
        let mut streams = BTreeMap::<u64, Stream>::new();
        let receiver =
            receive(fd, self.commands.tx.detach(), self.live.clone());
        let serving = async {
            let command = incoming.next().fuse();
            let heartbeat = builtins::time::sleep(Duration::from_secs(
                consts::HEARTBEAT_SECONDS,
            ))
            .fuse();
            futures::pin_mut!(command, heartbeat);
            let mut next = 0_u64;
            let mut ended = false;
            let mut retiring = false;
            let result = async {
                loop {
                    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게 하는 것을 포함한다."
                    // A replacement takes new requests while the old session
                    // retains every already-owned stream until it completes.
                    if retiring && streams.is_empty() { break; }
                    let received = futures::select_biased! {
                        received = command => received?,
                        result = heartbeat => {
                            result?;
                            packet(fd, consts::HEARTBEAT, 0, &[]).await?;
                            heartbeat.set(builtins::time::sleep(Duration::from_secs(consts::HEARTBEAT_SECONDS)).fuse());
                            continue;
                        },
                    };
                    command.set(incoming.next().fuse());
                    match received {
                        Command::End => { ended = true; break; }
                        Command::Stop => break,
                        Command::Retire => retiring = true,
                        // The current owner keeps admitting and serving its
                        // streams until the successor commits its registration.
                        Command::Handoff => packet(fd, consts::HANDOFF, 0, &[]).await?,
                        Command::Frame(Frame { opcode: consts::WS_END, .. }) => break,
                        Command::Frame(Frame { opcode: consts::WS_PING, bytes }) => frame(fd, consts::WS_PONG, &bytes).await?,
                        Command::Frame(Frame { opcode: consts::WS_PONG, .. }) => {},
                        Command::Frame(Frame { bytes, .. }) => {
                            if bytes.len() < consts::PACKET_HEADER { return Err(ErrorKind::InvalidData.into()); }
                            let id = u64::from_le_bytes(bytes[1..consts::PACKET_HEADER].try_into().map_err(|_| ErrorKind::InvalidData)?);
                            let payload = &bytes[consts::PACKET_HEADER..];
                            match bytes[0] {
                                consts::DATA if payload.len() <= consts::CHUNK_BYTES => {
                                    if let Some(stream) = streams.get_mut(&id) {
                                        stream.receiving = stream.receiving.checked_sub(1).ok_or(ErrorKind::InvalidData)?;
                                        if stream.incoming.send(payload.to_vec()).await.is_err() {
                                            if let Some(stream) = streams.remove(&id) { stream.close().await; }
                                            packet(fd, consts::CLOSE, id, &[]).await?;
                                        }
                                    }
                                }
                                consts::CLOSE if payload.is_empty() => {
                                    if let Some(stream) = streams.remove(&id) { stream.close().await; }
                                }
                                consts::CREDIT if payload.is_empty() => {
                                    if let Some(stream) = streams.get_mut(&id) {
                                        if stream.credits >= usize::try_from(consts::CHUNKS).unwrap() { return Err(ErrorKind::InvalidData.into()); }
                                        stream.credits += 1;
                                        if let Some((bytes, reply)) = stream.pending.take() {
                                            let answer = packet(fd, consts::DATA, id, &bytes).await;
                                            let failed = answer.is_err();
                                            stream.credits -= 1;
                                            let _ = reply.send(answer).await;
                                            let _ = reply.close().await;
                                            if failed { return Err(ErrorKind::BrokenPipe.into()); }
                                        }
                                    }
                                }
                                consts::HEARTBEAT if id == 0 && payload.is_empty() => {},
                                _ => return Err(ErrorKind::InvalidData.into()),
                            }
                        }
                        Command::Open(head, reply) => {
                            if retiring || streams.len() >= consts::STREAMS || head.len() > consts::CHUNK_BYTES {
                                let _ = reply.send(Err(ErrorKind::WouldBlock.into())).await;
                                let _ = reply.close().await;
                                continue;
                            }
                            next = next.checked_add(1).ok_or(ErrorKind::InvalidData)?;
                            let stream = builtins::pipe::pipe2(consts::CHUNKS).await?;
                            streams.insert(next, Stream::new(stream.tx));
                            let answer = packet(fd, consts::OPEN, next, &head).await;
                            let failed = answer.is_err();
                            let channel = Channel { id: next, link: link.clone(), incoming: stream.rx };
                            let _ = reply.send(answer.map(|()| channel)).await;
                            let _ = reply.close().await;
                            if failed { return Err(ErrorKind::BrokenPipe.into()); }
                        }
                        Command::Data(id, bytes, reply) => {
                            let answer = match streams.get_mut(&id) {
                                Some(stream) if stream.credits != 0 => {
                                    stream.credits -= 1;
                                    packet(fd, consts::DATA, id, &bytes).await
                                }
                                Some(stream) if stream.pending.is_none() => {
                                    stream.pending = Some((bytes, reply));
                                    continue;
                                }
                                Some(_) => Err(ErrorKind::WouldBlock.into()),
                                None => Err(ErrorKind::BrokenPipe.into()),
                            };
                            let _ = reply.send(answer).await;
                            let _ = reply.close().await;
                        }
                        Command::Consumed(id) => {
                            if let Some(stream) = streams.get_mut(&id) {
                                stream.receiving += 1;
                                packet(fd, consts::CREDIT, id, &[]).await?;
                            }
                        }
                        Command::Close(id) => {
                            if let Some(stream) = streams.remove(&id) {
                                stream.close().await;
                                packet(fd, consts::CLOSE, id, &[]).await?;
                            }
                        }
                    }
                }
                Ok(())
            }.await;
            self.live.store(false, Ordering::Release);
            // Registry removal precedes the peer's WebSocket close handshake.
            closed.await;
            // 교시: "모든 기능이 바로 수행되고"
            // Settle owned requests before awaiting the peer close frame.
            for (_, stream) in core::mem::take(&mut streams) {
                stream.close().await;
            }
            let _ = builtins::socket::send_exact(consts::WS_CLOSE, fd).await;
            // The gateway owns fd. Keep its submitted reader and storage alive
            // through the peer close; the edge owns the connection deadline.
            if command.is_terminated() {
                command.set(incoming.next().fuse());
            }
            while !ended {
                match command.as_mut().await {
                    Ok(Command::End) | Err(_) => ended = true,
                    Ok(other) => discard(other).await,
                }
                command.set(incoming.next().fuse());
            }
            let _ = self.commands.tx.close().await;
            while let Ok(other) = command.as_mut().await {
                discard(other).await;
                command.set(incoming.next().fuse());
            }
            let _ = self.commands.rx.close().await;
            if !heartbeat.is_terminated() {
                let _ = heartbeat.await;
            }
            result
        };
        let (received, served) = futures::join!(receiver, serving);
        served.and(received)
    }
}

async fn discard(command: Command) {
    match command {
        Command::Open(_, reply) => {
            let _ = reply.send(Err(ErrorKind::BrokenPipe.into())).await;
            let _ = reply.close().await;
        }
        Command::Data(_, _, reply) => {
            let _ = reply.send(Err(ErrorKind::BrokenPipe.into())).await;
            let _ = reply.close().await;
        }
        _ => {}
    }
}
