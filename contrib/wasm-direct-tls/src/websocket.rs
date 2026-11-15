//! WebSocket messages on an eDMA socket and the TLS record layer.
//!
//! The record exchange follows `client`; frame lengths and masking follow
//! `examples/web/converged-nvme-websocket/guest/src/protocol.rs`.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod owner;

use alloc::{boxed::Box, format, rc::Rc, vec::Vec};
#[cfg(windows)]
use core::future::Future;
use core::net::{Ipv4Addr, SocketAddr};
#[cfg(not(any(target_os = "linux", windows)))]
use core::{
    cell::RefCell,
    ops::{Deref, DerefMut},
    task::{Poll, Waker},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use sha1::{Digest, Sha1};
#[cfg(not(any(target_os = "linux", windows)))]
use wasm_direct_core::futures::future::poll_fn;
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::{AsRawFd, OwnedFd, RawFd},
    result::Result,
};

use crate::{
    Credentials, client,
    consts::websocket::{GUID, MAX_MESSAGE, READ_SIZE},
    handshake,
    record::{self, Protection},
};

type SharedWriter = cfg_select! {
    target_os = "linux" => linux::Output,
    windows => owner::Output,
    _ => {
        Lock<Writer>
    }
};

/// A message after its fragments have arrived and its mask is removed.
#[derive(Clone, Debug)]
pub struct Message {
    pub text: bool,
    pub bytes: Vec<u8>,
}

// The writer has one owner while an eDMA send is pending. Other futures
// register their wakers without retaining a RefCell borrow across an await.
#[cfg(not(any(target_os = "linux", windows)))]
struct Lock<T> {
    value: RefCell<Option<T>>,
    waiting: RefCell<Vec<Waker>>,
}

#[cfg(not(any(target_os = "linux", windows)))]
impl<T> Lock<T> {
    fn new(value: T) -> Self {
        Self {
            value: RefCell::new(Some(value)),
            waiting: RefCell::new(Vec::new()),
        }
    }

    async fn lock(&self) -> Guard<'_, T> {
        poll_fn(|cx| {
            if let Some(value) = self.value.borrow_mut().take() {
                return Poll::Ready(Guard {
                    lock: self,
                    value: Some(value),
                });
            }
            let mut waiting = self.waiting.borrow_mut();
            if !waiting.iter().any(|waker| waker.will_wake(cx.waker())) {
                waiting.push(cx.waker().clone());
            }
            Poll::Pending
        })
        .await
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
struct Guard<'a, T> {
    lock: &'a Lock<T>,
    value: Option<T>,
}

#[cfg(not(any(target_os = "linux", windows)))]
impl<T> Deref for Guard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.value.as_ref().unwrap()
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.value.as_mut().unwrap()
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        *self.lock.value.borrow_mut() = self.value.take();
        let waiting = core::mem::take(&mut *self.lock.waiting.borrow_mut());
        for waker in waiting {
            waker.wake();
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
impl Lock<Writer> {
    async fn protect(&self, protection: Protection) -> Result<()> {
        self.lock().await.protection = Some(protection);
        Ok(())
    }

    async fn write(&self, bytes: &[u8]) -> Result<()> {
        self.lock().await.write(bytes).await
    }

    async fn frame(&self, opcode: u8, bytes: &[u8]) -> Result<()> {
        self.lock().await.frame(opcode, bytes).await
    }

    async fn handshake(&self, update: bool) -> Result<()> {
        let mut writer = self.lock().await;
        let fd = writer.fd;
        let protection =
            writer.protection.as_mut().ok_or(ErrorKind::InvalidData)?;
        if update {
            protection
                .send(
                    fd,
                    record::HANDSHAKE,
                    crate::consts::websocket::KEY_UPDATE,
                )
                .await?;
            protection.update()
        } else {
            protection
                .send(
                    fd,
                    record::ALERT,
                    crate::consts::websocket::NO_RENEGOTIATION,
                )
                .await
        }
    }
}

struct Writer {
    fd: RawFd,
    protection: Option<Protection>,
    masked: bool,
}

impl Writer {
    async fn write(&mut self, bytes: &[u8]) -> Result<()> {
        match self.protection.as_mut() {
            Some(protection) => {
                protection
                    .send_message(self.fd, record::APPLICATION, bytes)
                    .await
            }
            None => builtins::socket::send_exact(bytes, self.fd).await,
        }
    }

    async fn frame(&mut self, opcode: u8, bytes: &[u8]) -> Result<()> {
        if bytes.len() > MAX_MESSAGE || (opcode >= 8 && bytes.len() > 125) {
            bail!(InvalidInput, "the WebSocket message exceeds its bound");
        }
        let mut header = Vec::with_capacity(14 + bytes.len());
        header.push(0x80 | opcode);
        let mask_bit = if self.masked { 0x80 } else { 0 };
        if bytes.len() < 126 {
            header.push(mask_bit | u8::try_from(bytes.len()).unwrap());
        } else if let Ok(length) = u16::try_from(bytes.len()) {
            header.push(mask_bit | 126);
            header.extend_from_slice(&length.to_be_bytes());
        } else {
            header.push(mask_bit | 127);
            header.extend_from_slice(
                &u64::try_from(bytes.len()).unwrap().to_be_bytes(),
            );
        }
        if self.masked {
            let mut mask = [0; 4];
            builtins::clock::fill_random(&mut mask).await?;
            header.extend_from_slice(&mask);
            let offset = header.len();
            header.extend_from_slice(bytes);
            for (index, byte) in header[offset..].iter_mut().enumerate() {
                *byte ^= mask[index % 4];
            }
        } else {
            header.extend_from_slice(bytes);
        }
        self.write(&header).await
    }
}

struct Reader {
    fd: RawFd,
    protection: Option<Protection>,
    pending: Vec<u8>,
    offset: usize,
    handshake: Vec<u8>,
    masked: bool,
}

impl Reader {
    async fn fill(
        &mut self,
        length: usize,
        writer: &SharedWriter,
    ) -> Result<bool> {
        if self.offset != 0 {
            self.pending.drain(..self.offset);
            self.offset = 0;
        }
        while self.pending.len() < length {
            match self.protection.as_mut() {
                Some(protection) => {
                    let Some((kind, bytes)) =
                        protection.recv(self.fd, None).await?
                    else {
                        return Ok(false);
                    };
                    match kind {
                        record::APPLICATION => {
                            self.pending.extend_from_slice(&bytes)
                        }
                        record::ALERT => return Ok(false),
                        record::HANDSHAKE => {
                            self.handshake.extend_from_slice(&bytes);
                            if self.handshake.len() > 64 << 10 {
                                bail!(
                                    InvalidData,
                                    "the TLS handshake message exceeds its bound"
                                );
                            }
                            if protection.is_tls12() {
                                while self.handshake.len() >= 4 {
                                    if self.handshake[..4] != [0, 0, 0, 0] {
                                        bail!(
                                            InvalidData,
                                            "unexpected TLS 1.2 handshake message"
                                        );
                                    }
                                    self.handshake.drain(..4);
                                    writer.handshake(false).await?;
                                }
                            } else if let Some(requested) =
                                handshake::take_key_update(&mut self.handshake)?
                            {
                                protection.update()?;
                                if requested {
                                    writer.handshake(true).await?;
                                }
                            }
                        }
                        _ => bail!(InvalidData, "unexpected TLS record type"),
                    }
                }
                None => {
                    if builtins::socket::recv(
                        self.fd,
                        &mut self.pending,
                        READ_SIZE,
                        true,
                    )
                    .await?
                        == 0
                    {
                        return Ok(false);
                    }
                }
            }
        }
        Ok(true)
    }
}

/// A client connection, or the message layer of an accepted HTTP upgrade.
pub struct Client {
    socket: Option<OwnedFd>,
    reader: Option<Reader>,
    writer: Rc<SharedWriter>,
}

impl Client {
    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로"
    fn new(
        fd: RawFd,
        masked: bool,
    ) -> cfg_select! {
        windows => { impl Future<Output = Result<Self>> }
        _ => { Self }
    } {
        let writer = Writer {
            fd,
            protection: None,
            masked,
        };
        cfg_select! {
            target_os = "linux" => {
                Self::from_writer(fd, masked, linux::Output::new(writer))
            }
            windows => {
                async move {
                    let writer = owner::Output::open(writer).await?;
                    Ok(Self::from_writer(fd, masked, writer))
                }
            }
            _ => Self::from_writer(fd, masked, Lock::new(writer)),
        }
    }

    /// Borrows the socket whose HTTP upgrade the caller has accepted.
    /// The HTTP owner sends its closing frame and releases the
    /// connection.
    pub fn accepted(
        fd: RawFd,
    ) -> cfg_select! {
        windows => { impl Future<Output = Result<Self>> }
        _ => { Self }
    } {
        Self::new(fd, false)
    }

    // 교시: "WS 세션 종료 시 컨트롤러 정보를 지체없이 폐기한다."
    // An owned upgrade closes its socket before pending reader work
    // drops.
    pub fn accepted_owned(
        socket: OwnedFd,
    ) -> cfg_select! {
        windows => { impl Future<Output = Result<Self>> }
        _ => { Self }
    } {
        let accepted = Self::accepted(socket.as_raw_fd());
        cfg_select! {
            windows => {
                async move {
                    let mut client = accepted.await?;
                    client.socket = Some(socket);
                    Ok(client)
                }
            }
            _ => {
                let mut client = accepted;
                client.socket = Some(socket);
                client
            }
        }
    }

    fn from_writer(fd: RawFd, masked: bool, writer: SharedWriter) -> Self {
        Self {
            socket: None,
            reader: Some(Reader {
                fd,
                protection: None,
                pending: Vec::new(),
                offset: 0,
                handshake: Vec::new(),
                masked: !masked,
            }),
            writer: Rc::new(writer),
        }
    }

    // 교시: "WS 세션 종료 시 컨트롤러 정보를 지체없이 폐기한다."
    // The session closes its transport before retiring pending receive work.
    pub fn take_socket(&mut self) -> Option<OwnedFd> {
        self.socket.take()
    }

    // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
    // OS 의존성이 극도로 높은 경우 외엔 예외는 없다."
    // The caller retains this client while interrupting its native socket,
    // then awaits the submitted operation before closing the descriptor.
    pub fn socket_fd(&self) -> Option<RawFd> {
        self.socket.as_ref().map(AsRawFd::as_raw_fd)
    }

    // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
    // 서브시스템이기도 하다." A receive owner keeps control-frame writes
    // progressing independently of the application's outgoing messages.
    pub fn take_receiver(&mut self) -> Result<OwnedReceiver> {
        Ok(OwnedReceiver {
            reader: self.reader.take().ok_or(ErrorKind::NotConnected)?,
            writer: self.writer.clone(),
        })
    }

    pub fn sender(&self) -> Sender<'_> {
        Sender {
            writer: &self.writer,
        }
    }

    /// Opens a WebSocket anchored in the system trust bundle.
    pub async fn connect(url: &str) -> Result<Self> {
        Self::connect_with_credentials(url, None).await
    }

    /// Opens a WebSocket with optional certificate authorities and identity.
    pub async fn connect_with_credentials(
        url: &str,
        credentials: Option<&Credentials<'_>>,
    ) -> Result<Self> {
        Self::connect_with_headers(url, credentials, &[]).await
    }

    // 교시: "Authorization Bearer token 헤더 값이 없으면 모든 종류의
    // 요청을 거절한다."
    pub async fn connect_with_headers(
        url: &str,
        credentials: Option<&Credentials<'_>>,
        headers: &[(&str, &str)],
    ) -> Result<Self> {
        client::answered(
            Self::connect_with_headers_halting(
                url,
                credentials,
                headers,
                &client::Endless,
            )
            .await?,
        )
    }

    /// Opens a WebSocket as [`Client::connect_with_headers`] does, or answers
    /// `Ok(None)` when `halt` ends the opening first. A halted opening
    /// interrupts its socket and retires every admitted operation.
    pub async fn connect_with_headers_halting(
        url: &str,
        credentials: Option<&Credentials<'_>>,
        headers: &[(&str, &str)],
        halt: &dyn client::Halt,
    ) -> Result<Option<Self>> {
        let url = if let Some(rest) = url.strip_prefix("wss://") {
            format!("https://{rest}")
        } else if let Some(rest) = url.strip_prefix("ws://") {
            format!("http://{rest}")
        } else {
            bail!(InvalidInput, "a WebSocket requires ws or wss");
        };
        let (secure, host, port, path) = client::split_target(&url)?;
        if host
            .bytes()
            .chain(path.bytes())
            .any(|byte| byte <= 32 || byte == 127)
            || path.contains('#')
        {
            bail!(InvalidInput, "invalid WebSocket target");
        }
        let address = if host.eq_ignore_ascii_case("localhost") {
            Ipv4Addr::LOCALHOST
        } else {
            match client::resolve_halting(host, halt).await? {
                Some(address) => address,
                None => return Ok(None),
            }
        };
        let Some(socket) =
            client::connect_halting(SocketAddr::from((address, port)), halt)
                .await?
        else {
            return Ok(None);
        };
        let fd = socket.as_raw_fd();
        let mut connection = cfg_select! {
            windows => Self::new(fd, true).await?,
            _ => Self::new(fd, true),
        };
        connection.socket = Some(socket);
        // 교시: "니놈 새끼는 영구히 작업을 멈추거나 블로킹 이지랄 할 권한이
        // 없다." The handshake and upgrade receives retire at the halt.
        let answer = client::settle(Box::pin(async {
            if secure {
                let session = handshake::connect(fd, host, credentials).await?;
                connection.reader.as_mut().unwrap().protection = Some(session.server);
                connection.writer.protect(session.client).await?;
            }
            let mut nonce = [0; 16];
            builtins::clock::fill_random(&mut nonce).await?;
            let key = STANDARD.encode(nonce);
            let accept = STANDARD.encode(Sha1::new().chain_update(key.as_bytes()).chain_update(GUID).finalize());
            let mut request = format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n");
            for (name, value) in headers {
                if name.is_empty()
                    || name.bytes().any(|byte| !byte.is_ascii_alphanumeric() && byte != b'-')
                    || value.bytes().any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
                {
                    bail!(InvalidInput, "invalid WebSocket request header");
                }
                request.push_str(&format!("{name}: {value}\r\n"));
            }
            request.push_str("\r\n");
            connection.writer.write(request.as_bytes()).await?;
            loop {
                let reader = connection.reader.as_mut().unwrap();
                let pending = &reader.pending;
                if let Some(end) = pending.windows(4).position(|part| part == b"\r\n\r\n") {
                    if end > 16384 { bail!(InvalidData, "the WebSocket response head exceeds its bound"); }
                    let head = core::str::from_utf8(&pending[..end])?;
                    let mut lines = head.split("\r\n");
                    let status = lines.next().unwrap_or("").split_ascii_whitespace().collect::<Vec<_>>();
                    let mut valid = status.first() == Some(&"HTTP/1.1") && status.get(1) == Some(&"101");
                    let (mut upgraded, mut connected, mut accepted, mut negotiated) = (false, false, false, false);
                    for line in lines {
                        let Some((name, value)) = line.split_once(':') else { bail!(InvalidData, "invalid WebSocket response header"); };
                        let value = value.trim();
                        if name.eq_ignore_ascii_case("upgrade") { upgraded = value.eq_ignore_ascii_case("websocket"); }
                        if name.eq_ignore_ascii_case("connection") { connected = value.split(',').any(|part| part.trim().eq_ignore_ascii_case("upgrade")); }
                        if name.eq_ignore_ascii_case("sec-websocket-accept") { valid &= !accepted; accepted = value == accept; }
                        if name.eq_ignore_ascii_case("sec-websocket-extensions") { valid = false; }
                        // 교시: "kubectl 사용을 금한다. wasm-direct-tls 가 있는데 감히?"
                        // Kubernetes command streams select one offered channel protocol.
                        if name.eq_ignore_ascii_case("sec-websocket-protocol") {
                            valid &= !negotiated && !value.is_empty() && headers.iter().any(|(name, offered)| {
                                name.eq_ignore_ascii_case("sec-websocket-protocol")
                                    && offered.split(',').any(|protocol| protocol.trim() == value)
                            });
                            negotiated = true;
                        }
                    }
                    if !(valid && upgraded && connected && accepted) { bail!(InvalidData, "the peer rejected the WebSocket upgrade"); }
                    reader.offset = end + 4;
                    return Ok(());
                }
                if pending.len() > 16384 { bail!(InvalidData, "the WebSocket response head exceeds its bound"); }
                if !reader.fill(pending.len() + 1, &connection.writer).await? { bail!(UnexpectedEof, "the peer closed during its WebSocket upgrade"); }
            }
        }), halt, fd).await;
        match answer {
            Some(Ok(())) => Ok(Some(connection)),
            Some(Err(error)) => {
                connection.close().await?;
                Err(error)
            }
            None => {
                connection.close().await?;
                Ok(None)
            }
        }
    }

    /// Receives one message as [`Receiver::recv_limit`] does, or answers
    /// `Ok(None)` when `halt` ends the receive first. A halted receive
    /// interrupts the socket and retires its admitted operation.
    pub async fn recv_limit_halting(
        &mut self,
        limit: usize,
        halt: &dyn client::Halt,
    ) -> Result<Option<Option<Message>>> {
        let fd = self.reader.as_ref().unwrap().fd;
        let (mut receiver, _) = self.split();
        let receive = Box::pin(async move { receiver.recv_limit(limit).await });
        client::settle(receive, halt, fd).await.transpose()
    }

    /// Splits receive state from the serialized sender.
    pub fn split(&mut self) -> (Receiver<'_>, Sender<'_>) {
        let sender = Sender {
            writer: &self.writer,
        };
        (
            Receiver {
                reader: self.reader.as_mut().unwrap(),
                sender,
            },
            sender,
        )
    }

    /// Closes an owned client socket. An accepted socket stays with HTTP.
    pub async fn close(mut self) -> Result<()> {
        let closed = match self.socket.take() {
            Some(socket) => socket.close().await,
            None => Ok(()),
        };
        cfg_select! {
            any(target_os = "linux", windows) => {
                closed.and(self.writer.close().await)
            }
            _ => closed,
        }
    }
}

/// The serialized outgoing direction of a connection.
#[derive(Copy, Clone)]
pub struct Sender<'a> {
    writer: &'a SharedWriter,
}

impl Sender<'_> {
    // 교시: "VPN 설정은 컨트롤러 종료나 재부팅 혹은 컨테이너 재시작 시
    // 휘발되도록 보장되어야 한다."
    // The receive owner retains its eDMA storage through the peer's close.
    pub async fn close(&self) -> Result<()> {
        self.writer
            .frame(crate::consts::websocket::CLOSE, &[])
            .await
    }

    pub async fn send(&self, text: bool, bytes: &[u8]) -> Result<()> {
        if text {
            core::str::from_utf8(bytes)?;
        }
        self.writer.frame(if text { 1 } else { 2 }, bytes).await
    }
}

/// The incoming direction. Only complete messages reach the caller.
pub struct Receiver<'a> {
    reader: &'a mut Reader,
    sender: Sender<'a>,
}

/// A receive direction that can belong to a dedicated local task.
pub struct OwnedReceiver {
    reader: Reader,
    writer: Rc<SharedWriter>,
}

impl OwnedReceiver {
    pub async fn recv_limit(
        &mut self,
        limit: usize,
    ) -> Result<Option<Message>> {
        Receiver {
            reader: &mut self.reader,
            sender: Sender {
                writer: &self.writer,
            },
        }
        .recv_limit(limit)
        .await
    }
}

impl Receiver<'_> {
    pub async fn recv(&mut self) -> Result<Option<Message>> {
        self.recv_limit(MAX_MESSAGE).await
    }

    /// Bounds the message before reserving its payload, including fragments.
    pub async fn recv_limit(
        &mut self,
        limit: usize,
    ) -> Result<Option<Message>> {
        let limit = limit.min(MAX_MESSAGE);
        let mut message = Vec::new();
        let mut opcode = None;
        loop {
            if !self.reader.fill(2, self.sender.writer).await? {
                return Ok(None);
            }
            let head = &self.reader.pending;
            let fin = head[0] & 0x80 != 0;
            let op = head[0] & 15;
            let small = head[1] & 127;
            if head[0] & 0x70 != 0
                || (head[1] & 0x80 != 0) != self.reader.masked
                || ![0, 1, 2, 8, 9, 10].contains(&op)
                || (op >= 8 && (!fin || small > 125))
            {
                bail!(InvalidData, "invalid WebSocket frame header");
            }
            let extra = match small {
                126 => 2,
                127 => 8,
                _ => 0,
            };
            if !self.reader.fill(2 + extra, self.sender.writer).await? {
                bail!(UnexpectedEof, "the peer closed within a frame");
            }
            let head = &self.reader.pending;
            let length = match small {
                126 => u64::from(u16::from_be_bytes(
                    head[2..4].try_into().unwrap(),
                )),
                127 => u64::from_be_bytes(head[2..10].try_into().unwrap()),
                n => u64::from(n),
            };
            if (small == 126 && length < 126)
                || (small == 127 && (length < 65536 || length >> 63 != 0))
            {
                bail!(InvalidData, "invalid WebSocket payload length");
            }
            if op < 8
                && length
                    > u64::try_from(limit.saturating_sub(message.len()))
                        .unwrap()
            {
                bail!(InvalidData, "the WebSocket message exceeds its bound");
            }
            let length =
                usize::try_from(length).map_err(|_| ErrorKind::InvalidData)?;
            let header = 2 + extra + if self.reader.masked { 4 } else { 0 };
            if !self
                .reader
                .fill(header + length, self.sender.writer)
                .await?
            {
                bail!(UnexpectedEof, "the peer closed within a frame");
            }
            let mut data =
                self.reader.pending[header..header + length].to_vec();
            if self.reader.masked {
                let mask = &self.reader.pending[header - 4..header];
                for (index, byte) in data.iter_mut().enumerate() {
                    *byte ^= mask[index % 4];
                }
            }
            self.reader.offset = header + length;
            match op {
                8 => {
                    if data.len() == 1 {
                        bail!(InvalidData, "invalid WebSocket close payload");
                    }
                    if data.len() >= 2 {
                        let code =
                            u16::from_be_bytes(data[..2].try_into().unwrap());
                        if !(1000..5000).contains(&code)
                            || [1004, 1005, 1006, 1015].contains(&code)
                            || (1016..3000).contains(&code)
                        {
                            bail!(InvalidData, "invalid WebSocket close code");
                        }
                        core::str::from_utf8(&data[2..])?;
                    }
                    if !self.reader.masked {
                        self.sender.writer.frame(8, &data).await?;
                    }
                    return Ok(None);
                }
                9 => {
                    self.sender.writer.frame(10, &data).await?;
                    continue;
                }
                10 => continue,
                0 if opcode.is_none() => bail!(
                    InvalidData,
                    "WebSocket continuation without a message"
                ),
                1 | 2 if opcode.is_some() => bail!(
                    InvalidData,
                    "WebSocket message interrupted by another message"
                ),
                1 | 2 => opcode = Some(op),
                _ => (),
            }
            message.extend_from_slice(&data);
            if fin {
                let text = opcode == Some(1);
                if text {
                    core::str::from_utf8(&message)?;
                }
                return Ok(Some(Message {
                    text,
                    bytes: message,
                }));
            }
        }
    }
}
