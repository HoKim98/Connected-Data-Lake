//! The WebSocket (RFC 6455) messages of an upgraded server connection on
//! wasm-direct-core eDMA.

mod consts;
pub mod message;

use alloc::vec;

use wasm_direct_core::{
    builtins,
    error::bail,
    fd::RawFd,
    primitive::{Primitive, U64Primitive},
    result::Result,
};
use wasm_direct_http::WebSocketFrame;

use self::{
    consts::{
        BINARY, CLOSE, HEAD, LENGTH, MASK, MASKED, OPCODE, PING, PONG, SIXTEEN,
        SIXTY_FOUR, TEXT,
    },
    message::Message,
};

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고, 예외는
// 없다."
/// The WebSocket messages of a connection that an HTTP server accepted and
/// upgraded: each frame of the client arrives through eDMA socket reads, and
/// each message of the server leaves as one final unmasked `WebSocketFrame`
/// of wasm-direct-http through its one eDMA socket write.
pub struct Client {
    fd: RawFd,
}

impl Client {
    // 교시: "원칙을 위반한 인터페이스들은 모두 원칙을 준수하는 구조로
    // 재정립한다."
    /// Answers the messages of the upgraded connection `fd`. The HTTP handle
    /// of the connection keeps the descriptor.
    pub const fn accepted(fd: RawFd) -> Self {
        Self { fd }
    }

    /// Sends the closing frame of the server: a final closing frame of zero
    /// payload bytes.
    pub async fn close(self) -> Result<()> {
        self.frame(CLOSE, &[]).await
    }

    /// Receives the next text or binary message of at most `limit` payload
    /// bytes, answers each ping with its pong, and answers zero messages once
    /// the client sends its closing frame.
    pub async fn recv_limit(
        &mut self,
        limit: usize,
    ) -> Result<Option<Message>> {
        loop {
            let mut head = [0; HEAD];
            builtins::socket::recv_buf_exact(self.fd, &mut head).await?;
            let len = match head[1] & LENGTH {
                SIXTEEN => {
                    let mut len = [0; size_of::<u16>()];
                    builtins::socket::recv_buf_exact(self.fd, &mut len).await?;
                    u64::from(u16::from_be_bytes(len))
                }
                SIXTY_FOUR => {
                    let mut len = [0; size_of::<u64>()];
                    builtins::socket::recv_buf_exact(self.fd, &mut len).await?;
                    u64::from_be_bytes(len)
                }
                len => u64::from(len),
            };
            if len > limit.to_u64() {
                bail!(
                    InvalidData,
                    "a websocket frame of {len} bytes over the limit of {limit} bytes"
                );
            }
            let mut mask = [0; MASK];
            if head[1] & MASKED == MASKED {
                builtins::socket::recv_buf_exact(self.fd, &mut mask).await?;
            }
            let mut bytes = vec![0; len.to_usize_or_max()];
            if !bytes.is_empty() {
                builtins::socket::recv_buf_exact(self.fd, &mut bytes).await?;
            }
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte ^= mask[index % MASK];
            }
            match head[0] & OPCODE {
                BINARY => return Ok(Some(Message { bytes, text: false })),
                CLOSE => return Ok(None),
                PING => self.frame(PONG, &bytes).await?,
                PONG => {}
                TEXT => return Ok(Some(Message { bytes, text: true })),
                opcode => {
                    bail!(
                        InvalidData,
                        "a websocket frame of opcode {opcode:#x}"
                    )
                }
            }
        }
    }

    /// Sends `bytes` as one final text frame once `text` holds, else as one
    /// final binary frame.
    pub async fn send(&self, text: bool, bytes: &[u8]) -> Result<()> {
        self.frame(if text { TEXT } else { BINARY }, bytes).await
    }

    /// Splits the connection into its receiving half and its sending half.
    pub const fn split(&mut self) -> (Self, Self) {
        (Self { fd: self.fd }, Self { fd: self.fd })
    }

    // 교시: "wasm-direct-core, wasm-direct-http 를 쓰지 않고 니놈 새끼들이
    // 감히 지좆대로 구현을 쳐 해서 코드가 씨발 개판이 돼가는 모습을 더는
    // 보고있을 수 없다."
    /// Sends `bytes` as one final unmasked frame of `opcode`: the
    /// `WebSocketFrame` of wasm-direct-http writes its head in front of the
    /// payload in its own buffer and leaves through one eDMA socket write.
    async fn frame(&self, opcode: u8, bytes: &[u8]) -> Result<()> {
        WebSocketFrame::new(opcode, bytes).send(self.fd).await
    }
}

#[cfg(test)]
mod cases {
    use alloc::{vec, vec::Vec};
    use core::net::SocketAddr;

    use wasm_direct_core::{
        RuntimeBuilder,
        builtins::{pipe, socket},
        default::TryDefault,
        error::ErrorKind,
        fd::IntoRawFd,
        futures::future::join,
    };

    use super::Client;

    /// The client frame of the head bytes `head` and the payload `bytes`
    /// under the masking key 01 02 03 04.
    fn masked(head: &[u8], bytes: &[u8]) -> Vec<u8> {
        let mask = [1, 2, 3, 4];
        let payload = bytes.iter().zip(mask.iter().cycle());
        let payload = payload.map(|(byte, key)| byte ^ key);
        head.iter().chain(&mask).copied().chain(payload).collect()
    }

    #[test]
    fn messages_of_a_connection() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 47_301));
        let frames = [
            masked(&[0x81, 0x83], b"abc"),
            masked(&[0x89, 0x80], b""),
            masked(&[0x82, 0xfe, 0x01, 0x2c], &[7; 300]),
            masked(&[0x82, 0xff, 0, 0, 0, 0, 0, 1, 0, 0], &[9; 65_536]),
            masked(&[0x88, 0x80], b""),
        ];
        let answers: [&[u8]; 8] = [
            &[0x8a, 0x00],
            &[0x81, 0x03],
            b"xyz",
            &[0x82, 0x7e, 0x01, 0x2c],
            &[5; 300],
            &[0x82, 0x7f, 0, 0, 0, 0, 0, 1, 0, 0],
            &[6; 65_536],
            &[0x88, 0x00],
        ];
        let (frames, answers) = (frames.concat(), answers.concat());
        runtime.block_on(async {
            let listener = socket::bind_tcp(address).await.unwrap();
            let listener = listener.into_raw_fd();
            socket::listen(listener, 8).await.unwrap();
            let peer = socket::connect_tcp(address).await.unwrap();
            let peer = peer.into_raw_fd();
            let own = socket::accept(listener).await.unwrap().into_raw_fd();
            let client = async {
                socket::send_exact(frames, peer).await.unwrap();
                let mut read = vec![0; answers.len()];
                socket::recv_buf_exact(peer, &mut read).await.unwrap();
                read
            };
            let server = async {
                let mut connection = Client::accepted(own);
                let (mut receiver, sender) = connection.split();
                let mut messages = Vec::new();
                while let Some(message) =
                    receiver.recv_limit(65_536).await.unwrap()
                {
                    messages.push((message.text, message.bytes));
                }
                sender.send(true, b"xyz").await.unwrap();
                sender.send(false, &[5; 300]).await.unwrap();
                sender.send(false, &[6; 65_536]).await.unwrap();
                connection.close().await.unwrap();
                messages
            };
            let (read, messages) = join(client, server).await;
            assert_eq!(read, answers);
            let expected = [
                (true, b"abc".to_vec()),
                (false, vec![7; 300]),
                (false, vec![9; 65_536]),
            ];
            assert_eq!(messages, expected);
            for fd in [peer, own] {
                pipe::close(fd).await.unwrap();
            }
            for (frame, kind) in [
                (
                    masked(&[0x82, 0xfe, 0x01, 0x2d], &[0; 301]),
                    ErrorKind::InvalidData,
                ),
                (masked(&[0x83, 0x80], b""), ErrorKind::InvalidData),
                (vec![0x81], ErrorKind::UnexpectedEof),
            ] {
                let peer = socket::connect_tcp(address).await.unwrap();
                let peer = peer.into_raw_fd();
                let own = socket::accept(listener).await.unwrap().into_raw_fd();
                socket::send_exact(frame, peer).await.unwrap();
                pipe::close(peer).await.unwrap();
                let answer = Client::accepted(own).recv_limit(300).await;
                let answer = answer.map(|_| ()).map_err(|error| *error.kind());
                assert_eq!(answer, Err(kind));
                pipe::close(own).await.unwrap();
            }
            pipe::close(listener).await.unwrap();
        });
    }
}
