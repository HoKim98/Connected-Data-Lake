//! Each WebSocket and stream table has one eDMA queue owner.

use alloc::{
    boxed::Box, collections::BTreeMap, format, rc::Rc, sync::Arc, vec::Vec,
};
use core::{
    cell::Cell,
    future::{Future, pending, poll_fn},
    net::SocketAddr,
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll, Waker},
    time::Duration,
};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, OwnedFd, RawFd},
    future::spawn_local,
    futures::{
        self, FutureExt, StreamExt, future::FusedFuture,
        stream::FuturesUnordered,
    },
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

pub struct Channel<Fd = OwnedFd> {
    id: u64,
    link: Link,
    incoming: TypedRx<Option<Vec<u8>>, Fd>,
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

#[derive(Default)]
struct Retirement {
    complete: Cell<bool>,
    waiter: Cell<Option<Waker>>,
}

struct Retire(Rc<Retirement>);

impl Drop for Retire {
    fn drop(&mut self) {
        self.0.complete.set(true);
        if let Some(waiter) = self.0.waiter.take() {
            waiter.wake();
        }
    }
}

struct Task<F> {
    future: Pin<Box<F>>,
    _retire: Retire,
}

impl<F: Future> Future for Task<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut().future.as_mut().poll(cx)
    }
}

// 교시: "wasm-direct-core task spawn + pipe2"
// eDMA completions wake the owning core task. The join also retains the
// implementation until the scheduler has destroyed that task's I/O future.
pub(crate) fn task<F>(future: F) -> impl Future<Output = F::Output>
where
    F: Future + 'static,
    F::Output: 'static,
{
    let retirement = Rc::<Retirement>::default();
    let work = spawn_local(Task {
        future: Box::pin(future),
        _retire: Retire(retirement.clone()),
    });
    async move {
        poll_fn(|cx| {
            if retirement.complete.get() {
                Poll::Ready(())
            } else {
                retirement.waiter.set(Some(cx.waker().clone()));
                Poll::Pending
            }
        })
        .await;
        work.await
    }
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

impl<Fd: AsRawFd> Channel<Fd> {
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
}

impl Channel {
    fn borrowed(&self) -> Channel<RawFd> {
        Channel {
            id: self.id,
            link: self.link.clone(),
            incoming: self.incoming.detach(),
        }
    }

    pub async fn close(self) -> Result<()> {
        let closed = self.incoming.close().await;
        let notified = self.link.send(Command::Close(self.id)).await;
        closed.and(notified)
    }

    pub async fn bridge(self, socket: OwnedFd) -> Result<()> {
        let fd = socket.as_raw_fd();
        let channel = self.borrowed();
        let upload = channel.upload(fd);
        let download = async {
            while let Some(bytes) = channel.recv().await? {
                builtins::socket::send_exact(&bytes, fd).await?;
            }
            Ok(())
        };
        futures::pin_mut!(upload, download);
        let (uploaded, result) =
            match futures::future::select(upload.as_mut(), download.as_mut())
                .await
            {
                futures::future::Either::Left((answer, _)) => (true, answer),
                futures::future::Either::Right((answer, _)) => (false, answer),
            };
        // 교시: "그리고 릴레이 연결도 계속 끊기고, 새로고침하면 릴레이
        // 연결도 안 되기도 한다."
        // Close the owned socket while both pending I/O futures still live.
        // Their cancellation completes before this bridge releases its buffers.
        let closed = socket.close().await;
        // 교시: "상주 릴레이의 자동 재연결"
        // The other direction may own a pipe receive instead of socket I/O.
        let received = self.incoming.close().await;
        let notified = self.link.send(Command::Close(self.id)).await;
        // A pending acknowledgement finishes through the session queue.
        if uploaded {
            let _ = download.await;
        } else {
            let _ = upload.await;
        }
        result.and(closed).and(received).and(notified)
    }

    #[cfg(feature = "server")]
    pub async fn respond(
        self,
        socket: OwnedFd,
        head: &crate::http::Head,
        upgraded: bool,
    ) -> Result<()> {
        let fd = socket.as_raw_fd();
        let channel = self.borrowed();
        // 교시: "릴레이 연결도 즉각적이어야 한다."
        // Finite HTTP uploads finish before releasing their eDMA read owner.
        if !upgraded {
            let upload = crate::http::upload(&channel, fd, head);
            let download = crate::http::forward(&channel, fd, &head.method);
            let (uploaded, downloaded) = futures::join!(upload, download);
            let closed = socket.close().await;
            return uploaded
                .and(downloaded)
                .and(closed)
                .and(self.close().await);
        }
        let upload = channel.upload(fd);
        let download = crate::http::forward(&channel, fd, &head.method);
        futures::pin_mut!(upload, download);
        let (uploaded, result) =
            match futures::future::select(upload.as_mut(), download.as_mut())
                .await
            {
                futures::future::Either::Left((answer, _)) => (true, answer),
                futures::future::Either::Right((answer, _)) => (false, answer),
            };
        let closed = socket.close().await;
        let received = self.incoming.close().await;
        let notified = self.link.send(Command::Close(self.id)).await;
        if uploaded {
            let _ = download.await;
        } else {
            let _ = upload.await;
        }
        result.and(closed).and(received).and(notified)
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
    let answer: Result<OwnedFd> = async {
        let socket = builtins::socket::connect_tcp(target.address).await?;
        let result: Result<()> = async {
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
                            || name.eq_ignore_ascii_case(
                                wasm_direct_console::auth::RELAY_HEADER,
                            )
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
            request.push_str(&format!(
                "{}: 1\r\n",
                wasm_direct_console::auth::RELAY_HEADER
            ));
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
            Ok(())
        }
        .await;
        match result {
            Ok(()) => Ok(socket),
            Err(error) => {
                let _ = socket.close().await;
                Err(error)
            }
        }
    }
    .await;
    match answer {
        Ok(socket) => {
            let _ = channel.bridge(socket).await;
        }
        Err(_) => {
            let _ = channel.close().await;
        }
    }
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
        let socket = client.take_socket();
        let mut receiver = client.take_receiver()?;
        let sender = client.sender();
        let reception = builtins::pipe::pipe2(consts::COMMANDS).await?;
        // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
        // wasm-direct-core task spawn + pipe2 로"
        // A WebSocket receive can send a control reply. Its own task keeps
        // that reply moving while the session submits an outgoing packet.
        let receiving = task(async move {
            let answer = loop {
                let message = receiver
                    .recv_limit(consts::HEADER_BYTES * 2 + consts::PACKET_HEADER)
                    .await;
                let finished = !matches!(&message, Ok(Some(_)));
                if let Err(error) = reception.tx.send(message).await {
                    break Err(error);
                }
                if finished {
                    break Ok(());
                }
            };
            answer.and(reception.tx.close().await)
        });
        let result = async {
            let incoming = reception.rx.detach();
            let received = incoming.next().fuse();
            let commands = self.commands.rx.detach();
            let command = commands.next().fuse();
            let heartbeat = builtins::time::sleep(Duration::from_secs(consts::HEARTBEAT_SECONDS)).fuse();
            let idle = builtins::time::sleep(Duration::from_secs(consts::SESSION_SECONDS)).fuse();
            futures::pin_mut!(received, command, heartbeat, idle);
            let result = async { loop {
                let completed = async {
                    if workers.is_empty() { pending().await } else { workers.next().await }
                }.fuse();
                futures::pin_mut!(completed);
                futures::select! {
                    message = received => {
                        let Some(received_message) = message?? else { break; };
                        received.set(incoming.next().fuse());
                        let received = received_message;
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
                                // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등
                                // 일체 연결이 끊기지 않게 하는 것을 포함한다."
                                // The session owns each bridge future through its
                                // actual drop before releasing the implementation.
                                workers.push(task(local(Channel { id, link: link.clone(), incoming: stream.rx }, address, bytes)));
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
                                    command.set(commands.next().fuse());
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
                                        command.set(commands.next().fuse());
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
                        command.set(commands.next().fuse());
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
            Ok(()) }.await;
            // 교시: "릴레이 연결도 계속 끊기고, 새로고침하면 릴레이
            // 연결도 안 되기도 한다. 릴레이 연결도 즉각적이어야 한다."
            // Closing the transport releases its receive before the pinned
            // reader and its buffers leave this session's I/O owner.
            let result = match socket {
                Some(socket) => result.and(socket.close().await),
                None => result,
            };
            // 교시: "상주 릴레이의 자동 재연결"
            // Complete the already submitted receive before its storage drops.
            self.live.store(false, Ordering::Release);
            closed.await;
            if received.is_terminated() {
                received.set(incoming.next().fuse());
            }
            while matches!(received.as_mut().await, Ok(Ok(Some(_)))) {
                received.set(incoming.next().fuse());
            }
            let _ = reception.rx.close().await;
            let _ = receiving.await;
            let _ = self.commands.tx.close().await;
            for (_, channel) in channels {
                channel.close().await;
            }
            if command.is_terminated() {
                command.set(commands.next().fuse());
            }
            while let Ok(received) = command.as_mut().await {
            match received {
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
            command.set(commands.next().fuse());
            }
            let _ = self.commands.rx.close().await;
            while workers.next().await.is_some() {}
            result
        }.await;
        result
    }
}
