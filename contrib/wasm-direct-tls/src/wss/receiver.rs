//! The receiving half of a WebSocket connection of `Wss`.

use alloc::vec::Vec;

use wasm_direct_core::{
    error::bail,
    primitive::{Primitive, U64Primitive},
    result::Result,
};

use crate::client;

use super::consts::{
    BINARY, CLOSE, HEAD, LENGTH, OPCODE, PING, PONG, SIXTEEN, SIXTY_FOUR, TEXT,
};

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라 wasm-direct-core
// task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당 작업담당자 task 를
// 전용으로 만들어 작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야
// 한다."
/// The receiving half of a WebSocket connection over TLS 1.3: the frames of
/// the server arrive through the receiving half of `Client`, so one task
/// receives while another sends through the sending half.
pub struct Receiver {
    client: client::receiver::Receiver,
    pending: Vec<u8>,
    consumed: usize,
}

impl Receiver {
    /// Answers the receiving half over `client`, with `pending` holding the
    /// bytes that followed the opening handshake.
    pub const fn new(
        client: client::receiver::Receiver,
        pending: Vec<u8>,
    ) -> Self {
        Self {
            client,
            pending,
            consumed: usize::MIN,
        }
    }

    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
    // 예외는 없다."
    /// Closes the descriptor of the connection.
    pub async fn close(self) -> Result<()> {
        self.client.close().await
    }

    /// The TCP descriptor of the connection, for a shutdown that ends the
    /// eDMA works in flight on it in place of a drop.
    pub fn as_raw_fd(&self) -> wasm_direct_core::fd::RawFd {
        self.client.as_raw_fd()
    }

    /// Receives the payload of the next text or binary message of at most
    /// `limit` bytes, hands the payload of each ping to `pong`, and answers
    /// zero messages once the server sends its closing frame.
    pub async fn recv_limit<F>(
        &mut self,
        limit: usize,
        mut pong: F,
    ) -> Result<Option<Vec<u8>>>
    where
        F: AsyncFnMut(Vec<u8>) -> Result<()>,
    {
        loop {
            self.fill(HEAD).await?;
            let marker = self.pending[self.consumed + 1] & LENGTH;
            let extended = match marker {
                SIXTEEN => size_of::<u16>(),
                SIXTY_FOUR => size_of::<u64>(),
                _ => usize::MIN,
            };
            let start = HEAD + extended;
            self.fill(start).await?;
            let len = match marker {
                SIXTEEN | SIXTY_FOUR => self.pending
                    [self.consumed + HEAD..self.consumed + start]
                    .iter()
                    .fold(u64::MIN, |len, byte| {
                        len << u8::BITS | u64::from(*byte)
                    }),
                len => u64::from(len),
            };
            if len > limit.to_u64() {
                bail!(
                    InvalidData,
                    "a websocket frame of {len} bytes over the limit of {limit} bytes"
                );
            }
            let end = start + len.to_usize_or_max();
            self.fill(end).await?;
            let opcode = self.pending[self.consumed] & OPCODE;
            let payload = self.consumed + start..self.consumed + end;
            self.consumed = payload.end;
            match opcode {
                BINARY | TEXT => {
                    return Ok(Some(self.pending[payload].to_vec()));
                }
                CLOSE => return Ok(None),
                PING => pong(self.pending[payload].to_vec()).await?,
                PONG => {}
                opcode => {
                    bail!(
                        InvalidData,
                        "a websocket frame of opcode {opcode:#x}"
                    )
                }
            }
        }
    }

    /// Takes application data of the receiving half of `Client` until
    /// `count` bytes wait. The closing alert of the server ahead of them
    /// answers an unexpected end.
    async fn fill(&mut self, count: usize) -> Result<()> {
        if self.pending.len() - self.consumed >= count {
            return Ok(());
        }
        // Keep coalesced frames in place until more TLS data is needed.
        self.pending.drain(..self.consumed);
        self.consumed = usize::MIN;
        while self.pending.len() < count {
            let Some(bytes) = self.client.recv().await? else {
                bail!(UnexpectedEof, "a websocket frame up to its closing");
            };
            self.pending.extend_from_slice(&bytes);
        }
        Ok(())
    }
}
