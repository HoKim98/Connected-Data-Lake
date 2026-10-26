//! Each WebSocket and stream table has one eDMA queue owner.
// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라 wasm-direct-core
// task spawn + pipe2 로"

use alloc::{collections::BTreeMap, format, vec::Vec};
use core::{
    future::{Future, pending},
    net::SocketAddr,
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

#[derive(Clone, Copy)]
pub struct Link(TypedTx<Command, RawFd>);

enum Command {
    Open(Vec<u8>, TypedTx<Result<Channel>>),
    Data(u64, Vec<u8>),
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
}

#[derive(Clone)]
pub struct Target {
    pub address: SocketAddr,
    pub origin: alloc::string::String,
}

impl Link {
    pub async fn open(self, head: Vec<u8>) -> Result<Channel> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let result = match self.0.send(Command::Open(head, reply.tx)).await {
            Ok(()) => reply.rx.next().await?,
            Err(error) => Err(error),
        };
        reply.rx.close().await?;
        result
    }

    pub async fn stop(self) -> Result<()> {
        self.0.send(Command::Stop).await
    }
}

impl Channel {
    pub async fn send(&self, bytes: Vec<u8>) -> Result<()> {
        self.link.0.send(Command::Data(self.id, bytes)).await
    }

    pub async fn recv(&self) -> Result<Option<Vec<u8>>> {
        match self.incoming.next().await {
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
                ) =>
            {
                Ok(None)
            }
            result => result,
        }
    }

    pub async fn close(self) -> Result<()> {
        // 교시: "WS 세션 종료 시 컨트롤러 정보를 지체없이 폐기한다."
        // Release a blocked producer before submitting its close command.
        let closed = self.incoming.close().await;
        let notified = self.link.0.send(Command::Close(self.id)).await;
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

    // 교시: "백엔드 전체 API 를 노출한다."
    #[cfg(feature = "server")]
    pub async fn respond(&self, fd: RawFd, method: &str) -> Result<()> {
        let upload = self.upload(fd);
        let download = crate::http::forward(self, fd, method);
        futures::pin_mut!(upload, download);
        match futures::future::select(upload, download).await {
            futures::future::Either::Left((answer, _)) => answer,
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
                    })
                {
                    request.push_str(line);
                    request.push_str("\r\n");
                }
            }
            // 교시: "유효한 사용자 검증은 각 로컬 컨트롤러에서 한다."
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
        })
    }

    pub fn link(&self) -> Link {
        Link(self.commands.tx.detach())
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
        let mut channels = BTreeMap::<u64, TypedTx<Option<Vec<u8>>>>::new();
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
            futures::pin_mut!(incoming, command, heartbeat);
            loop {
                let received = incoming.next().fuse();
                let completed = async {
                    if workers.is_empty() { pending().await } else { workers.next().await }
                }.fuse();
                futures::pin_mut!(received, completed);
                futures::select! {
                    received = received => {
                        let Some(received) = received.ok_or(ErrorKind::UnexpectedEof)?? else { break; };
                        if received.text || received.bytes.len() < consts::PACKET_HEADER {
                            return Err(ErrorKind::InvalidData.into());
                        }
                        let id = u64::from_le_bytes(received.bytes[1..consts::PACKET_HEADER].try_into().unwrap());
                        let bytes = received.bytes[consts::PACKET_HEADER..].to_vec();
                        match received.bytes[0] {
                            consts::OPEN => {
                                let address = local_address.clone().ok_or(ErrorKind::InvalidInput)?;
                                let stream = builtins::pipe::pipe2(consts::CHUNKS).await?;
                                channels.insert(id, stream.tx);
                                workers.push(spawn_local(local(Channel { id, link, incoming: stream.rx }, address, bytes)));
                            }
                            consts::DATA => {
                                if let Some(channel) = channels.get(&id) {
                                    let _ = channel.send(Some(bytes)).await;
                                }
                            }
                            consts::CLOSE => {
                                if let Some(channel) = channels.remove(&id) {
                                    let _ = channel.close().await;
                                }
                            }
                            consts::HEARTBEAT => (),
                            _ => return Err(ErrorKind::InvalidData.into()),
                        }
                    },
                    received = command => {
                        match received? {
                            Command::Open(head, reply) => {
                                next = next.checked_add(1).ok_or(ErrorKind::InvalidData)?;
                                let stream = builtins::pipe::pipe2(consts::CHUNKS).await?;
                                channels.insert(next, stream.tx);
                                let result = packet(sender, consts::OPEN, next, &head).await;
                                let channel = Channel { id: next, link, incoming: stream.rx };
                                let _ = reply.send(result.map(|()| channel)).await;
                                let _ = reply.close().await;
                            }
                            Command::Data(id, bytes) => {
                                if channels.contains_key(&id) {
                                    for bytes in bytes.chunks(consts::CHUNK_BYTES) {
                                        packet(sender, consts::DATA, id, bytes).await?;
                                    }
                                }
                            }
                            Command::Close(id) => {
                                if let Some(channel) = channels.remove(&id) {
                                    let _ = channel.close().await;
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
                }
            }
            Ok(())
        }.await;
        // 교시: "WS 세션 종료 시 컨트롤러 정보를 지체없이 폐기한다."
        // Remove discovery before waiting for outstanding local I/O owners.
        closed.await;
        for (_, channel) in channels {
            let _ = channel.close().await;
        }
        // Closing the command reader releases worker submissions during
        // teardown.
        let _ = self.commands.rx.close().await;
        while workers.next().await.is_some() {}
        let _ = self.commands.tx.close().await;
        result
    }
}
