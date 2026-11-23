//! The link of a mount driver to a controller.

mod consts;

use alloc::vec::Vec;
use core::net::SocketAddr;

use wasm_direct_core::{
    builtins,
    error::bail,
    fd::{AsRawFd, OwnedFd, RawFd},
    primitive::{Primitive, ShortPrimitive, U64Primitive},
    result::Result,
};
use wasm_direct_http::WebSocketFrame;

use self::consts::{
    BINARY, CHUNK, CLOSE, CLOSING, ENTRY, FINAL_BINARY, GET, HANDSHAKE, LENGTH,
    LENGTH_16, LENGTH_64, MOUNT, PUSH, SLASH, STATUS, STREAM, UPGRADED,
};

// 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고,
// 예외는 없다." and "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야
// 한다." and "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
// 예외는 없다."
/// The link of a mount driver to the controller that holds its resource: one
/// connection upgraded to a WebSocket at `GET /v1/mount`, each command one
/// binary message and its completion the binary message that answers it, the
/// way a host rings a doorbell and reaps one completion. Every byte moves
/// through the eDMA socket works of wasm-direct-core, so a link at rest holds
/// one connection and zero works.
pub struct Link {
    socket: OwnedFd,
}

impl Link {
    /// Connects to the controller at `address` and upgrades the connection to
    /// a mount at `GET /v1/mount`, FS-over-WebSocket, through `open_at`.
    pub async fn open(address: SocketAddr) -> Result<Self> {
        Self::open_at(address, MOUNT).await
    }

    // 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만
    // 허용하고, 예외는 없다."
    /// Connects to the controller at `address` and upgrades the connection at
    /// `route`, such as `/v1/namespace?resource=<UUID>` of
    /// NVMe-over-WebSocket; a route without its leading slash or with a byte
    /// outside visible ASCII, a space or a line end among them, answers
    /// `InvalidInput` ahead of the connect, an answer other than the 101 of
    /// wasm-direct-http answers `InvalidData`, a status line outside
    /// `HTTP/1.1 101` as soon as its first `STATUS` bytes arrive, so a
    /// controller that keeps its connection after a 404 answers at once, and
    /// every failure after the connect answers after the connection closes.
    pub async fn open_at(address: SocketAddr, route: &str) -> Result<Self> {
        if !route.starts_with(SLASH)
            || !route.bytes().all(|byte| byte.is_ascii_graphic())
        {
            bail!(InvalidInput, "a route {route:?}");
        }
        let mut handshake = Vec::from(GET);
        handshake.extend_from_slice(route.as_bytes());
        handshake.extend_from_slice(HANDSHAKE);
        let socket = builtins::socket::connect_tcp(address).await?;
        let fd = socket.as_raw_fd();
        Self::no_delay(fd);
        let mut upgraded = [0; UPGRADED.len()];
        let (status, rest) = upgraded.split_at_mut(STATUS);
        let upgrade = async {
            builtins::socket::send_exact(handshake, fd).await?;
            builtins::socket::recv_buf_exact(fd, status).await?;
            if *status == UPGRADED[..STATUS] {
                builtins::socket::recv_buf_exact(fd, rest).await
            } else {
                Ok(())
            }
        };
        match upgrade.await {
            Ok(()) if upgraded == UPGRADED => Ok(Self { socket }),
            Ok(()) => {
                socket.close().await?;
                bail!(InvalidData, "an opening handshake answered outside 101");
            }
            Err(error) => socket.close().await.and(Err(error)),
        }
    }

    /// Sends `message` as one binary message and reads the message that
    /// answers it into `answer`, through `send` and `receive` on `answer`
    /// cleared.
    pub async fn ask(
        &self,
        message: &[u8],
        answer: &mut Vec<u8>,
    ) -> Result<()> {
        answer.clear();
        self.send(message).await?;
        self.receive(answer).await
    }

    // 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의
    // 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게
    // 최대한 낼 수 있어야 하며"
    /// Turns on TCP_NODELAY of tcp(7) on the socket `fd` on Linux, the option
    /// every socket the eDMA listen of wasm-direct-core accepts carries, so
    /// each segment of the link leaves as it stands; a socket that keeps its
    /// option answers one warning line.
    fn no_delay(fd: RawFd) {
        cfg_select! {
            target_os = "linux" => {
                let [level, name, on] = self::consts::NO_DELAY;
                let value = core::ptr::from_ref(&on).cast();
                let length = u32::try_from(size_of_val(&on));
                let length = length.unwrap_or(u32::MAX);
                // SAFETY: `value` points at `length` bytes of `on`, alive
                // for the call.
                let set = unsafe {
                    crate::os::linux::setsockopt(fd, level, name, value, length)
                };
                if set != 0 {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to turn on TCP_NODELAY of a link"
                    );
                }
            }
            _ => {
                let _ = fd;
            }
        }
    }

    /// Sends `message` as one binary message through `WebSocketFrame` of
    /// wasm-direct-http.
    pub async fn send(&self, message: &[u8]) -> Result<()> {
        let fd = self.socket.as_raw_fd();
        WebSocketFrame::new(BINARY, message).send(fd).await?;
        Ok(())
    }

    // 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의
    // 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게
    // 최대한 낼 수 있어야 하며"
    /// Sends the bytes of `buffer` from `start` on as one final binary
    /// message: its head as RFC 6455 clause 5.2 frames it, in the room of
    /// `buffer` right in front of `start`, so the head and the message leave
    /// in one eDMA `send_exact` with zero copies of the message; a room
    /// shorter than the head answers `InvalidInput`.
    pub async fn send_in(&self, buffer: &mut [u8], start: usize) -> Result<()> {
        let fd = self.socket.as_raw_fd();
        let length = buffer.len().saturating_sub(start).to_u64();
        let mut head = Vec::from([FINAL_BINARY]);
        if let Ok(tiny) = u8::try_from(length)
            && tiny < LENGTH_16
        {
            head.push(tiny);
        } else if let Ok(short) = u16::try_from(length) {
            head.push(LENGTH_16);
            head.extend_from_slice(&short.to_be_bytes());
        } else {
            head.push(LENGTH_64);
            head.extend_from_slice(&length.to_be_bytes());
        }
        let at = start.saturating_sub(head.len());
        let room = buffer.get_mut(at..start).unwrap_or_default();
        if room.len() != head.len() {
            bail!(InvalidInput, "a room of {start} bytes");
        }
        room.copy_from_slice(&head);
        builtins::socket::send_exact(&buffer[at..], fd).await
    }

    // 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의
    // 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게
    // 최대한 낼 수 있어야 하며"
    /// Sends one final binary message of the bytes of `buffer` from `start`
    /// on and the `count` bytes behind them on the socket `from`: its head as
    /// RFC 6455 clause 5.2 frames it, which `WebSocketFrame` of
    /// wasm-direct-http writes only with a payload it holds, in the room of
    /// `buffer` right in front of `start`, so the head and those bytes leave
    /// in one eDMA `send_exact`, and the `count` bytes from `from` to the
    /// socket of the link inside the kernel through the eDMA splice
    /// `copy_piped` of wasm-direct-core but their last `PUSH`, which the eDMA
    /// `recv_buf_exact` takes and the eDMA `send_exact` sends, so the last
    /// segment of the splice leaves with them; a room shorter than the head
    /// answers `InvalidInput`, and an end of `from` inside those bytes answers
    /// `ConnectionAborted`, since the message then stands short of its head.
    pub async fn splice(
        &self,
        buffer: &mut [u8],
        start: usize,
        from: RawFd,
        count: u64,
    ) -> Result<()> {
        let fd = self.socket.as_raw_fd();
        let message = buffer.len().saturating_sub(start).to_u64();
        let length = count.saturating_add(message);
        let mut head = Vec::from([FINAL_BINARY]);
        match u16::try_from(length) {
            Ok(short) => {
                head.push(LENGTH_16);
                head.extend_from_slice(&short.to_be_bytes());
            }
            Err(_) => {
                head.push(LENGTH_64);
                head.extend_from_slice(&length.to_be_bytes());
            }
        }
        let at = start.saturating_sub(head.len());
        let Some(room) = buffer.get_mut(at..start) else {
            bail!(InvalidInput, "a room of {start} bytes");
        };
        if room.len() != head.len() {
            bail!(InvalidInput, "a room of {start} bytes");
        }
        room.copy_from_slice(&head);
        builtins::socket::send_exact(&buffer[at..], fd).await?;
        let mut tail = [0; PUSH];
        let push = tail.len().to_u64().min(count);
        let spliced = count - push;
        let copied =
            builtins::pipe::copy_piped(from, STREAM, fd, STREAM, spliced);
        if copied.await? != spliced {
            bail!(ConnectionAborted, "a splice of {count} bytes ended");
        }
        let tail = tail.get_mut(..push.to_usize()).unwrap_or_default();
        builtins::socket::recv_buf_exact(from, tail).await?;
        builtins::socket::send_exact(&tail[..], fd).await
    }

    /// Appends the next message to `answer`, so a caller that keeps a head
    /// in `answer` takes the payload behind it in place; a frame other than
    /// a final binary one, the closing frame of a stopping controller among
    /// them, answers `ConnectionAborted`. The frames wasm-direct-http reads
    /// come from the `WebSocketHandle` that `HttpHandle::upgrade_ws` makes of
    /// the state of a request its server holds (`server.rs:357`,
    /// `server.rs:743`), so the client side reads the head of each answer
    /// through the eDMA `recv_buf_exact` of wasm-direct-core and its payload
    /// through the eDMA `recv` on first progress, each read at most `CHUNK`
    /// bytes, so `answer` grows by the bytes that arrive whatever length a
    /// head names.
    pub async fn receive(&self, answer: &mut Vec<u8>) -> Result<()> {
        let length = self.head().await?;
        self.payload(answer, length).await
    }

    // 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의
    // 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게
    // 최대한 낼 수 있어야 하며"
    /// Takes the next message as `receive` does, and when it carries bytes
    /// ahead of its completion entry, sends the bytes `answer` holds and
    /// then at most `most` of those bytes to `into` through the eDMA send
    /// and the eDMA splice `copy_piped` of wasm-direct-core, so they pass
    /// from the socket of the link to `into` inside the kernel, and appends
    /// only the rest of those bytes and the completion entry to `answer`;
    /// an end of the link inside those bytes answers `ConnectionAborted`.
    pub async fn forward(
        &self,
        into: RawFd,
        answer: &mut Vec<u8>,
        most: u64,
    ) -> Result<()> {
        let length = self.head().await?;
        let count = length.saturating_sub(ENTRY);
        if count == 0 {
            return self.payload(answer, length).await;
        }
        builtins::socket::send_exact(&answer[..], into).await?;
        let (fd, count) = (self.socket.as_raw_fd(), count.to_u64().min(most));
        let spliced =
            builtins::pipe::copy_piped(fd, STREAM, into, STREAM, count).await?;
        if spliced != count {
            bail!(ConnectionAborted, "a message of {length} bytes ended");
        }
        self.payload(answer, length - count.to_usize_or_max()).await
    }

    /// Takes the head of the next message and its first `entry` bytes into
    /// `answer`, as `receive` does, and names the bytes of the message that
    /// stand behind them, for `payload` or `pipe`.
    pub async fn entry(
        &self,
        answer: &mut Vec<u8>,
        entry: usize,
    ) -> Result<usize> {
        let length = self.head().await?;
        let entry = entry.min(length);
        self.payload(answer, entry).await?;
        Ok(length - entry)
    }

    // 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의
    // 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게
    // 최대한 낼 수 있어야 하며"
    /// Splices the next `count` bytes of the message in flight into the pipe
    /// `into` through the eDMA `splice` of wasm-direct-core, each splice at
    /// its first progress, so the bytes pass from the socket into the pipe
    /// with zero copies into user memory; an end of the link inside those
    /// bytes answers `ConnectionAborted`.
    pub async fn pipe(&self, count: u64, into: RawFd) -> Result<()> {
        let fd = self.socket.as_raw_fd();
        let mut done = u64::MIN;
        while done < count {
            let rest = count - done;
            let spliced =
                builtins::pipe::splice(fd, STREAM, into, STREAM, rest, true);
            match spliced.await? {
                u64::MIN => bail!(ConnectionAborted, "a message ended"),
                spliced => done = done.saturating_add(spliced),
            }
        }
        Ok(())
    }

    /// Reads the head of the next frame, a final binary one, and answers the
    /// length of its payload.
    async fn head(&self) -> Result<usize> {
        let fd = self.socket.as_raw_fd();
        let mut head = [0; 2];
        builtins::socket::recv_buf_exact(fd, &mut head).await?;
        if head[0] != FINAL_BINARY {
            bail!(
                ConnectionAborted,
                "a frame of the first byte {:#x}",
                head[0]
            );
        }
        let length = match head[1] & LENGTH {
            LENGTH_16 => {
                let mut length = [0; size_of::<u16>()];
                builtins::socket::recv_buf_exact(fd, &mut length).await?;
                u16::from_be_bytes(length).to_usize()
            }
            LENGTH_64 => {
                let mut length = [0; size_of::<u64>()];
                builtins::socket::recv_buf_exact(fd, &mut length).await?;
                u64::from_be_bytes(length).to_usize_or_max()
            }
            length => length.to_usize(),
        };
        Ok(length)
    }

    /// Appends the `length` bytes of a payload to `answer` through the eDMA
    /// `recv` on first progress, each read at most `CHUNK` bytes.
    pub async fn payload(
        &self,
        answer: &mut Vec<u8>,
        length: usize,
    ) -> Result<()> {
        let fd = self.socket.as_raw_fd();
        let end = answer.len().saturating_add(length);
        while answer.len() < end {
            let rest = (end - answer.len()).to_u64().min(CHUNK);
            let read = builtins::socket::recv(fd, answer, rest, true);
            if read.await? == u64::MIN {
                bail!(ConnectionAborted, "a message of {length} bytes ended");
            }
        }
        Ok(())
    }

    /// Sends the closing frame, the one `WebSocketHandle::close` of
    /// wasm-direct-http sends, reads the closing answer of the controller
    /// (zero bytes once it has closed), and closes the connection, so the
    /// controller ends its mount on that frame.
    pub async fn close(self) -> Result<()> {
        let fd = self.socket.as_raw_fd();
        let mut answer = Vec::<u8>::new();
        let ended = async {
            WebSocketFrame::new(CLOSE, &[]).send(fd).await?;
            builtins::socket::recv(fd, &mut answer, CLOSING, false).await
        };
        let ended = ended.await;
        self.socket.close().await.and(ended.map(drop))
    }
}

#[cfg(test)]
mod cases {
    use alloc::vec::Vec;
    use core::{net::SocketAddr, pin::pin};

    use wasm_direct_core::{
        RuntimeBuilder,
        builtins::socket,
        default::TryDefault,
        error::{Error, ErrorKind},
        fd::AsRawFd,
        futures::{StreamExt, future::join},
        result::Result,
    };
    use wasm_direct_http::{
        HttpHandle, HttpResponse, HttpRoutePattern, HttpServer,
        StaticHttpRouter, WebSocketFrame,
    };

    use super::{
        Link,
        consts::{BINARY, CLOSE, CLOSING, GET, HANDSHAKE, MOUNT, UPGRADED},
    };

    /// A final binary frame that names ten bytes of payload and carries three.
    const CUT_SHORT: &[u8] = &[0x82, 10, 1, 2, 3];

    /// The length of the message the echo answers with its closing frame.
    const LAST: usize = 70_000;

    /// The bytes of the frame of a one-byte message the link sends: its head
    /// of two bytes and the byte (RFC 6455 clause 5.2).
    const MESSAGE: usize = 3;

    /// The answer of a controller that serves no mount, its connection kept
    /// for the next request.
    const NOT_FOUND: &[u8] =
        b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n";

    /// Echoes each binary message of one mount, the message of `LAST` bytes
    /// answered by the closing frame alone, until the closing frame of the
    /// driver ends the frames, the way `Mount` of the controller stops.
    async fn echo(handle: HttpHandle) -> Result<HttpResponse> {
        let mut socket = handle.upgrade_ws().await?;
        {
            let (frames, sender) = socket.split();
            let mut frames = pin!(frames);
            while let Some(frame) = frames.next().await {
                let bytes = frame.bytes();
                let answer = match bytes.len() {
                    LAST => WebSocketFrame::new(CLOSE, &[]),
                    _ => WebSocketFrame::new(BINARY, &bytes),
                };
                sender.send(answer).await?;
            }
        }
        socket.close().await
    }

    /// Messages of 5, 300, 66,000 and 2,500,000 bytes come back whole through
    /// the 7-bit, the 16-bit and the 64-bit lengths, the last one across
    /// three reads of `CHUNK` bytes at most, the closing frame answers
    /// `ConnectionAborted`, and the close of the link ends the mount on its
    /// own closing frame.
    #[test]
    fn messages_of_every_length() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 17_330));
        runtime.block_on(async {
            let router = StaticHttpRouter::<&str>::default();
            let mut server = HttpServer::bind_with_router(address, 8, router)
                .await
                .unwrap();
            let route = HttpRoutePattern::from_static("^/v1/mount$");
            server.register("^/v1/mount$", route, || Some(echo));
            let server = async move {
                let fd = server.accept().await?.unwrap();
                server.handle_raw_once(fd.as_raw_fd()).await;
                fd.close().await?;
                server.close().await
            };
            let driver = async {
                let link = Link::open(address).await?;
                let mut echoed = Vec::new();
                for length in [5_u32, 300, 66_000, 2_500_000] {
                    let message: Vec<u8> =
                        (0..length).map(|i| i.to_le_bytes()[0]).collect();
                    let mut answer = Vec::new();
                    link.ask(&message, &mut answer).await?;
                    echoed.push(answer == message);
                }
                let mut answer = Vec::new();
                let closing = link.ask(&[0; LAST], &mut answer).await;
                link.close().await?;
                Ok::<_, Error>((echoed, closing))
            };
            let (server, driver) = join(server, driver).await;
            server.unwrap();
            let (echoed, closing) = driver.unwrap();
            assert_eq!(echoed, [true; 4]);
            let kind = *closing.unwrap_err().kind();
            assert_eq!(kind, ErrorKind::ConnectionAborted);
        })
    }

    /// An answer of the handshake outside 101 answers `InvalidData` while the
    /// controller keeps its connection, and an answer cut short by the end of
    /// the connection answers `ConnectionAborted`.
    #[test]
    fn answers_outside_a_mount() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 17_337));
        runtime.block_on(async {
            let listener = socket::bind_tcp(address).await.unwrap();
            let fd = listener.as_raw_fd();
            socket::listen(fd, 8).await.unwrap();
            let controller = async {
                let own = socket::accept(fd).await?;
                let mut handshake =
                    [0; GET.len() + MOUNT.len() + HANDSHAKE.len()];
                socket::recv_buf_exact(own.as_raw_fd(), &mut handshake).await?;
                socket::send_exact(Vec::from(NOT_FOUND), own.as_raw_fd())
                    .await?;
                let mut rest = Vec::<u8>::new();
                while let Ok(1..) =
                    socket::recv(own.as_raw_fd(), &mut rest, CLOSING, true)
                        .await
                {}
                own.close().await
            };
            let (controller, opened) =
                join(controller, Link::open(address)).await;
            controller.unwrap();
            let opened = opened.err().map(|error| *error.kind());
            assert_eq!(opened, Some(ErrorKind::InvalidData));
            let controller = async {
                let own = socket::accept(fd).await?;
                let mut handshake =
                    [0; GET.len() + MOUNT.len() + HANDSHAKE.len()];
                socket::recv_buf_exact(own.as_raw_fd(), &mut handshake).await?;
                socket::send_exact(Vec::from(UPGRADED), own.as_raw_fd())
                    .await?;
                let mut message = [0; MESSAGE];
                socket::recv_buf_exact(own.as_raw_fd(), &mut message).await?;
                socket::send_exact(Vec::from(CUT_SHORT), own.as_raw_fd())
                    .await?;
                own.close().await
            };
            let driver = async {
                let link = Link::open(address).await?;
                link.ask(&[0], &mut Vec::new()).await
            };
            let (controller, asked) = join(controller, driver).await;
            controller.unwrap();
            let asked = asked.map_err(|error| *error.kind());
            assert_eq!(asked, Err(ErrorKind::ConnectionAborted));
            listener.close().await.unwrap();
        })
    }

    /// A route without its leading slash, or with a space, a line end or a
    /// byte outside ASCII, answers `InvalidInput` ahead of any connect, so
    /// zero bytes leave for it.
    #[test]
    fn routes_outside_visible_ascii() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 17_339));
        let routes = ["", "v1/mount", "/v1/mount\r\nHost: x", "/v1 x", "/v1/é"];
        runtime.block_on(async {
            for route in routes {
                let opened = Link::open_at(address, route).await;
                let opened = opened.map(drop).map_err(|error| *error.kind());
                assert_eq!(opened, Err(ErrorKind::InvalidInput));
            }
        })
    }
}
