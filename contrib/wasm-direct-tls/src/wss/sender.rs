//! The sending half of a WebSocket connection of `Wss`.

use alloc::vec::Vec;

use wasm_direct_core::{builtins, primitive::U64Primitive, result::Result};

use crate::client;

use super::consts::{
    BINARY, CLOSE, FINAL, HEAD, MASK, MASKED, PONG, SIXTEEN, SIXTY_FOUR,
};

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라 wasm-direct-core
// task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당 작업담당자 task 를
// 전용으로 만들어 작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야
// 한다."
/// The sending half of a WebSocket connection over TLS 1.3: each message of
/// the client leaves as one final masked frame through the sending half of
/// `Client`.
pub struct Sender {
    client: client::sender::Sender,
}

impl Sender {
    /// Answers the sending half over `client`.
    pub const fn new(client: client::sender::Sender) -> Self {
        Self { client }
    }

    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
    // 예외는 없다."
    /// Sends the closing alert of the sending half of `Client`, the last
    /// write of the client: after its closing frame, once the closing frame
    /// of the server arrived (RFC 6455 clause 7.1.1).
    pub async fn close(self) -> Result<()> {
        self.client.close().await
    }

    // 교시: "릴레이 서버는 https://relay.mobilex.kr/local/<key> WS endpoint 를
    // 가진다." and "모든 기능이 바로 수행되고"
    /// Sends the closing frame of the client (RFC 6455 clause 5.5.1); the
    /// connection stays open for the closing frame of the server.
    pub async fn end(&mut self) -> Result<()> {
        self.frame(CLOSE, &[]).await
    }

    /// Sends `bytes` as the payload of one pong frame, the answer to the ping
    /// of the same payload.
    pub async fn pong(&mut self, bytes: &[u8]) -> Result<()> {
        self.frame(PONG, bytes).await
    }

    /// Sends `bytes` as one final masked binary frame.
    pub async fn send(&mut self, bytes: &[u8]) -> Result<()> {
        self.frame(BINARY, bytes).await
    }

    /// Sends `bytes` as one final frame of `opcode` under a masking key of
    /// four random bytes drawn through eDMA.
    async fn frame(&mut self, opcode: u8, bytes: &[u8]) -> Result<()> {
        let mut mask = [0; MASK];
        builtins::clock::fill_random(&mut mask).await?;
        let capacity = HEAD + size_of::<u64>() + MASK + bytes.len();
        let mut frame = Vec::with_capacity(capacity);
        frame.push(FINAL | opcode);
        let len = bytes.len().to_u64();
        match (u8::try_from(len), u16::try_from(len)) {
            (Ok(len), _) if len < SIXTEEN => frame.push(MASKED | len),
            (_, Ok(len)) => {
                frame.push(MASKED | SIXTEEN);
                frame.extend_from_slice(&len.to_be_bytes());
            }
            _ => {
                frame.push(MASKED | SIXTY_FOUR);
                frame.extend_from_slice(&len.to_be_bytes());
            }
        }
        frame.extend_from_slice(&mask);
        let payload = bytes.iter().zip(mask.iter().cycle());
        frame.extend(payload.map(|(byte, key)| byte ^ key));
        self.client.send(&frame).await
    }
}
