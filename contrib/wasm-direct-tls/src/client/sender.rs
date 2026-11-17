//! The sending half of a TLS 1.3 connection of `Client`.

use wasm_direct_core::{builtins, fd::RawFd, result::Result};

use crate::record::Record;

use super::consts::{ALERT, APPLICATION_DATA, CLOSING, PLAINTEXT};

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라 wasm-direct-core
// task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당 작업담당자 task 를
// 전용으로 만들어 작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야
// 한다."
/// The sending half of a TLS 1.3 connection: the TCP descriptor that the
/// receiving half keeps and the record protection of the application data of
/// the client.
pub struct Sender {
    fd: RawFd,
    record: Record,
}

impl Sender {
    /// Answers the sending half of the connection `fd` under the record
    /// protection `record` of the client.
    pub const fn new(fd: RawFd, record: Record) -> Self {
        Self { fd, record }
    }

    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
    // 예외는 없다."
    /// Sends the closing alert of the client. The receiving half keeps the
    /// descriptor until the server closes its side.
    pub async fn close(mut self) -> Result<()> {
        let record = self.record.seal(ALERT, &CLOSING)?;
        builtins::socket::send_exact(record, self.fd).await
    }

    /// Sends `bytes` as application data records of at most 2^14 bytes each
    /// through eDMA.
    pub async fn send(&mut self, bytes: &[u8]) -> Result<()> {
        for chunk in bytes.chunks(PLAINTEXT) {
            let record = self.record.seal(APPLICATION_DATA, chunk)?;
            builtins::socket::send_exact(record, self.fd).await?;
        }
        Ok(())
    }
}
