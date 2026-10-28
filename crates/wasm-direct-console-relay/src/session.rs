//! Each WebSocket and stream table has one eDMA queue owner.

use alloc::{collections::BTreeMap, format, sync::Arc, vec::Vec};
use core::{
    future::{Future, pending},
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, RawFd},
    future::spawn_local,
    futures::{self, FutureExt, StreamExt, stream::FuturesUnordered},
    pipe::{TypedPipe2, TypedRx, TypedTx},
    result::Result,
};
use wasm_direct_tls::websocket::{Client, Sender};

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
    Stop,
}

pub struct Channel {
    id: u64,
    link: Link,
    incoming: TypedRx<Option<Vec<u8>>>,
}

pub struct Session {
    commands: TypedPipe2<Command>,
    live: Arc<AtomicBool>,
}

struct Stream {
    incoming: TypedTx<Option<Vec<u8>>>,
    credits: usize,
    receiving: usize,
    pending: Option<(Vec<u8>, TypedTx<Result<()>>)>,
}

impl Stream {
    fn new(incoming: TypedTx<Option<Vec<u8>>>) -> Self {
        Self {
            incoming,
            credits: consts::CHUNKS as usize,
            receiving: consts::CHUNKS as usize,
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

#[derive(Clone)]
pub struct Target {
    pub address: SocketAddr,
    pub origin: alloc::string::String,
}

pub async fn deadline<T>(
    work: impl Future<Output = Result<T>>,
    seconds: u64,
) -> Result<T> {
    let timer = builtins::time::sleep(Duration::from_secs(seconds));
    futures::pin_mut!(work, timer);
    match futures::future::select(work, timer).await {
        futures::future::Either::Left((answer, _)) => answer,
        futures::future::Either::Right((answer, _)) => {
            answer?;
            Err(ErrorKind::TimedOut.into())
        }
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

    pub async fn open(&self, head: Vec<u8>) -> Result<Channel> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let result = match self.send(Command::Open(head, reply.tx)).await {
            Ok(()) => reply.rx.next().await?,
            Err(error) => Err(error),
        };
        reply.rx.close().await?;
        result
    }

    pub async fn stop(&self) -> Result<()> {
        self.send(Command::Stop).await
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
                Ok(()) => reply.rx.next().await.and_then(|result| result),
                Err(error) => Err(error),
            };
            reply.rx.close().await?;
            result?;
        }
        Ok(())
    }

    pub async fn recv(&self) -> Result<Option<Vec<u8>>> {
        let received = match self.incoming.next().await {
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
                ) =>
            {
                Ok(None)
            }
            result => result,
        }?;
        if received.is_some() {
            self.link.send(Command::Consumed(self.id)).await?;
        }
        Ok(received)
    }

    pub async fn close(self) -> Result<()> {
        // Release a blocked producer before submitting its close command.
        let closed = self.incoming.close().await;
        let notified = self.link.send(Command::Close(self.id)).await;
        closed.and(notified)
    }

    async fn upload(&self, fd: RawFd) -> Result<()> {
        loop {
            let mut bytes = Vec::new();
            if builtins::socket::recv(
                fd,
                &mut bytes,
                consts::CHUNK_BYTES as u64,
                true,
            )
            .await?
                == 0
            {
                return Ok(());
            }
            self.send(bytes).await?;
        }
    }

    pub async fn bridge(&self, fd: RawFd) -> Result<()> {
        let upload = self.upload(fd);
        let download = async {
            while let Some(bytes) = self.recv().await? {
                builtins::socket::send_exact(&bytes, fd).await?;
            }
            Ok(())
        };
        futures::pin_mut!(upload, download);
        match futures::future::select(upload, download).await {
            futures::future::Either::Left((answer, _)) => answer,
            futures::future::Either::Right((answer, _)) => answer,
        }
    }

    #[cfg(feature = "server")]
    pub async fn respond(
        &self,
        fd: RawFd,
        method: &str,
        upgraded: bool,
    ) -> Result<()> {
        let upload = self.upload(fd);
        let download = crate::http::forward(self, fd, method);
        futures::pin_mut!(upload, download);
        match futures::future::select(upload, download).await {
            futures::future::Either::Left((answer, download)) => {
                answer?;
                if upgraded {
                    return Ok(());
                }
                download.await
            }
            futures::future::Either::Right((answer, _)) => answer,
        }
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

async fn local(channel: Channel, target: Target, head: Vec<u8>) {
    let answer = async {
        let socket = builtins::socket::connect_tcp(target.address).await?;
        let result = async {
            // The local HTTP owner checks its normal Host and Origin values.
            let boundary = head
                .windows(4)
                .position(|bytes| bytes == b"\r\n\r\n")
                .ok_or(ErrorKind::InvalidData)?;
            let mut request = alloc::string::String::new();
            for (index, line) in core::str::from_utf8(&head[..boundary])?
                .split("\r\n")
                .enumerate()
            {
                if index == 0
                    || !line.split_once(':').is_some_and(|(name, _)| {
                        name.eq_ignore_ascii_case("Host")
                            || name.eq_ignore_ascii_case(wasm_direct_console::auth::RELAY_HEADER)
                    })
                {
                    request.push_str(line);
                    request.push_str("\r\n");
                }
            }
            // A relayed caller uses the browser API, including when Origin
            // was omitted, and cannot enter the loopback installer channel.
            if !core::str::from_utf8(&head[..boundary])?.split("\r\n").any(
                |line| {
                    line.split_once(':').is_some_and(|(name, _)| {
                        name.eq_ignore_ascii_case("Origin")
                    })
                },
            ) {
                request.push_str(&format!("Origin: {}\r\n", target.origin));
            }
            // 교시: "릴레이 서버는 오직 사용자 본인만을 위한 링크여야 한다."
            // The transport always identifies itself before local routing.
            request.push_str(&format!("{}: 1\r\n", wasm_direct_console::auth::RELAY_HEADER));
            request.push_str(&format!("Host: {}\r\n\r\n", target.address));
            builtins::socket::send_exact(
                request.as_bytes(),
                socket.as_raw_fd(),
            )
            .await?;
            builtins::socket::send_exact(
                &head[boundary + 4..],
                socket.as_raw_fd(),
            )
            .await?;
            channel.bridge(socket.as_raw_fd()).await
        }
        .await;
        socket.close().await?;
        result
    }
    .await;
    let _ = answer;
    let _ = channel.close().await;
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

    pub async fn run<F>(
        self,
        client: &mut Client,
        local_address: Option<Target>,
        closed: F,
    ) -> Result<()>
    where
        F: Future<Output = ()>,
    {
        let mut channels = BTreeMap::<u64, Stream>::new();
        let mut workers = FuturesUnordered::new();
        let mut next = 0_u64;
        let link = self.link();
        let (receiver, sender) = client.split();
        let result = async {
            let incoming = futures::stream::unfold(receiver, |mut receiver| async {
                let answer = receiver.recv_limit(consts::HEADER_BYTES * 2 + consts::PACKET_HEADER).await;
                Some((answer, receiver))
            });
            let command = self.commands.rx.next().fuse();
            let heartbeat = builtins::time::sleep(Duration::from_secs(consts::HEARTBEAT_SECONDS)).fuse();
            let idle = builtins::time::sleep(Duration::from_secs(consts::SESSION_SECONDS)).fuse();
            futures::pin_mut!(incoming, command, heartbeat, idle);
            loop {
                let received = incoming.next().fuse();
                let completed = async {
                    if workers.is_empty() { pending().await } else { workers.next().await }
                }.fuse();
                futures::pin_mut!(received, completed);
                futures::select! {
                    received = received => {
                        let Some(received) = received.ok_or(ErrorKind::UnexpectedEof)?? else { break; };
                        idle.set(builtins::time::sleep(Duration::from_secs(consts::SESSION_SECONDS)).fuse());
                        if received.text || received.bytes.len() < consts::PACKET_HEADER {
                            return Err(ErrorKind::InvalidData.into());
                        }
                        let id = u64::from_le_bytes(received.bytes[1..consts::PACKET_HEADER].try_into().unwrap());
                        let bytes = received.bytes[consts::PACKET_HEADER..].to_vec();
                        match received.bytes[0] {
                            consts::OPEN => {
                                let address = local_address.clone().ok_or(ErrorKind::InvalidInput)?;
                                if id == 0 || channels.contains_key(&id) || channels.len() >= consts::STREAMS {
                                    return Err(ErrorKind::InvalidData.into());
                                }
                                let stream = builtins::pipe::pipe2(consts::CHUNKS).await?;
                                channels.insert(id, Stream::new(stream.tx));
                                workers.push(spawn_local(local(Channel { id, link: link.clone(), incoming: stream.rx }, address, bytes)));
                            }
                            consts::DATA => {
                                if bytes.len() > consts::CHUNK_BYTES {
                                    return Err(ErrorKind::InvalidData.into());
                                }
                                if let Some(channel) = channels.get_mut(&id) {
                                    channel.receiving = channel.receiving.checked_sub(1).ok_or(ErrorKind::InvalidData)?;
                                    if channel.incoming.send(Some(bytes)).await.is_err() {
                                        if let Some(channel) = channels.remove(&id) {
                                            channel.close().await;
                                        }
                                        packet(sender, consts::CLOSE, id, &[]).await?;
                                    }
                                }
                            }
                            consts::CLOSE => {
                                if let Some(channel) = channels.remove(&id) {
                                    channel.close().await;
                                }
                            }
                            consts::CREDIT => {
                                if !bytes.is_empty() {
                                    return Err(ErrorKind::InvalidData.into());
                                }
                                if let Some(channel) = channels.get_mut(&id) {
                                    if channel.credits >= consts::CHUNKS as usize {
                                        return Err(ErrorKind::InvalidData.into());
                                    }
                                    channel.credits += 1;
                                    if let Some((bytes, reply)) = channel.pending.take() {
                                        let result = packet(sender, consts::DATA, id, &bytes).await;
                                        channel.credits -= 1;
                                        let _ = reply.send(result).await;
                                        let _ = reply.close().await;
                                    }
                                }
                            }
                            consts::HEARTBEAT if id == 0 && bytes.is_empty() => (),
                            _ => return Err(ErrorKind::InvalidData.into()),
                        }
                    },
                    received = command => {
                        match received? {
                            Command::Open(head, reply) => {
                                if local_address.is_some() || channels.len() >= consts::STREAMS {
                                    let _ = reply.send(Err(ErrorKind::WouldBlock.into())).await;
                                    let _ = reply.close().await;
                                    command.set(self.commands.rx.next().fuse());
                                    continue;
                                }
                                next = next.checked_add(1).ok_or(ErrorKind::InvalidData)?;
                                let stream = builtins::pipe::pipe2(consts::CHUNKS).await?;
                                channels.insert(next, Stream::new(stream.tx));
                                let result = packet(sender, consts::OPEN, next, &head).await;
                                let channel = Channel { id: next, link: link.clone(), incoming: stream.rx };
                                let _ = reply.send(result.map(|()| channel)).await;
                                let _ = reply.close().await;
                            }
                            Command::Data(id, bytes, reply) => {
                                let result = match channels.get_mut(&id) {
                                    Some(channel) if channel.credits != 0 => {
                                        let result = packet(sender, consts::DATA, id, &bytes).await;
                                        channel.credits -= 1;
                                        result
                                    }
                                    Some(channel) if channel.pending.is_none() => {
                                        channel.pending = Some((bytes, reply));
                                        command.set(self.commands.rx.next().fuse());
                                        continue;
                                    }
                                    Some(_) => Err(ErrorKind::WouldBlock.into()),
                                    None => Err(ErrorKind::BrokenPipe.into()),
                                };
                                let _ = reply.send(result).await;
                                let _ = reply.close().await;
                            }
                            Command::Consumed(id) => {
                                if let Some(channel) = channels.get_mut(&id) {
                                    channel.receiving += 1;
                                    packet(sender, consts::CREDIT, id, &[]).await?;
                                }
                            }
                            Command::Close(id) => {
                                if let Some(channel) = channels.remove(&id) {
                                    channel.close().await;
                                    packet(sender, consts::CLOSE, id, &[]).await?;
                                }
                            }
                            Command::Stop => break,
                        }
                        command.set(self.commands.rx.next().fuse());
                    },
                    _ = completed => (),
                    answer = heartbeat => {
                        answer?;
                        packet(sender, consts::HEARTBEAT, 0, &[]).await?;
                        heartbeat.set(builtins::time::sleep(Duration::from_secs(consts::HEARTBEAT_SECONDS)).fuse());
                    },
                    answer = idle => {
                        answer?;
                        return Err(ErrorKind::TimedOut.into());
                    },
                }
            }
            Ok(())
        }.await;
        // Remove discovery before waiting for outstanding local I/O owners.
        self.live.store(false, Ordering::Release);
        closed.await;
        let _ = self.commands.tx.close().await;
        for (_, channel) in channels {
            channel.close().await;
        }
        while let Ok(command) = self.commands.rx.next().await {
            match command {
                Command::Open(_, reply) => {
                    let _ = reply.send(Err(ErrorKind::BrokenPipe.into())).await;
                    let _ = reply.close().await;
                }
                Command::Data(_, _, reply) => {
                    let _ = reply.send(Err(ErrorKind::BrokenPipe.into())).await;
                    let _ = reply.close().await;
                }
                _ => (),
            }
        }
        let _ = self.commands.rx.close().await;
        while workers.next().await.is_some() {}
        result
    }
}
