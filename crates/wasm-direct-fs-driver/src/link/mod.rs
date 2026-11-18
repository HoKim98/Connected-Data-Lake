//! The link of a mount driver to a controller.

mod consts;

use alloc::vec::Vec;
use core::net::SocketAddr;

use wasm_direct_core::{
    builtins,
    error::bail,
    fd::{AsRawFd, OwnedFd},
    primitive::{Primitive, ShortPrimitive},
    result::Result,
};
use wasm_direct_http::WebSocketFrame;

use self::consts::{
    BINARY, CLOSE, CLOSING, FINAL_BINARY, HANDSHAKE, LENGTH, LENGTH_16,
    LENGTH_64, UPGRADED,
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
    /// a mount; an answer other than the 101 of wasm-direct-http answers
    /// `InvalidData`, and every failure after the connect answers after the
    /// connection closes.
    pub async fn open(address: SocketAddr) -> Result<Self> {
        let socket = builtins::socket::connect_tcp(address).await?;
        let fd = socket.as_raw_fd();
        let mut upgraded = [0; UPGRADED.len()];
        let upgrade = async {
            builtins::socket::send_exact(Vec::from(HANDSHAKE), fd).await?;
            builtins::socket::recv_buf_exact(fd, &mut upgraded).await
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
    /// answers it into `answer`; a frame other than a final binary one, the
    /// closing frame of a stopping controller among them, answers
    /// `ConnectionAborted`. The frames wasm-direct-http reads come from the
    /// `WebSocketHandle` that `HttpHandle::upgrade_ws` makes of the state of
    /// a request its server holds (`server.rs:357`, `server.rs:743`), so the
    /// client side reads the head of each answer through the eDMA
    /// `recv_buf_exact` of wasm-direct-core.
    pub async fn ask(
        &self,
        message: &[u8],
        answer: &mut Vec<u8>,
    ) -> Result<()> {
        let fd = self.socket.as_raw_fd();
        WebSocketFrame::new(BINARY, message).send(fd).await?;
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
        answer.clear();
        answer.resize(length, 0);
        builtins::socket::recv_buf_exact(fd, answer).await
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
        consts::{BINARY, CLOSE},
    };

    /// The length of the message the echo answers with its closing frame.
    const LAST: usize = 70_000;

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

    /// Messages of 5, 300 and 66,000 bytes come back whole through the 7-bit,
    /// the 16-bit and the 64-bit lengths, the closing frame answers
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
                for length in [5_u32, 300, 66_000] {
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
            assert_eq!(echoed, [true, true, true]);
            let kind = *closing.unwrap_err().kind();
            assert_eq!(kind, ErrorKind::ConnectionAborted);
        })
    }
}
