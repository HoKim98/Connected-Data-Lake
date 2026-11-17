//! The receiving half of a TLS 1.3 connection of `Client`.

use alloc::vec::Vec;

use wasm_direct_core::{
    error::bail,
    fd::{AsRawFd, OwnedFd},
    result::Result,
};

use crate::record::Record;

use super::{
    consts::{ALERT, APPLICATION_DATA, CLOSE_NOTIFY, HANDSHAKE},
    read,
};

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라 wasm-direct-core
// task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당 작업담당자 task 를
// 전용으로 만들어 작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야
// 한다."
/// The receiving half of a TLS 1.3 connection: the TCP descriptor and the
/// record protection of the application data of the server, so one task
/// receives while another sends through the sending half.
pub struct Receiver {
    fd: OwnedFd,
    record: Record,
}

impl Receiver {
    /// Answers the receiving half of the connection `fd` under the record
    /// protection `record` of the server.
    pub const fn new(fd: OwnedFd, record: Record) -> Self {
        Self { fd, record }
    }

    /// Closes the descriptor of the connection, the last step of both
    /// halves: the sending half sends its closing alert ahead of it.
    pub async fn close(self) -> Result<()> {
        self.fd.close().await
    }

    /// Receives the contents of the next application data record through
    /// eDMA, the handshake records after the handshake passed, and answers
    /// zero contents once the server sends its closing alert. Another alert
    /// answers invalid data.
    pub async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            let mut record = read(self.fd.as_raw_fd()).await?;
            match self.record.open(&mut record)? {
                (APPLICATION_DATA, contents) => {
                    return Ok(Some(contents.to_vec()));
                }
                (ALERT, [_, CLOSE_NOTIFY]) => return Ok(None),
                (HANDSHAKE, _) => {}
                (kind, _) => bail!(InvalidData, "a TLS record of type {kind}"),
            }
        }
    }
}
