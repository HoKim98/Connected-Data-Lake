//! A request retains its gateway descriptor until the guest owner replies.

use alloc::{string::String, vec, vec::Vec};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use wasm_direct_core::{builtins, error::ErrorKind, fd::RawFd, result::Result};

use crate::{consts, registry::Generation};

#[derive(Serialize, Deserialize)]
pub enum Request {
    Register {
        token: String,
        key: String,
        fd: RawFd,
    },
    List {
        token: String,
    },
    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    Handoff {
        token: String,
        key: String,
    },
    Forward {
        token: String,
        key: String,
        fd: RawFd,
        head: Vec<u8>,
        websocket: bool,
    },
}

// 교시: "릴레이 서버는 컨트롤러와는 일절 관련없는 일반화된 구현이다."
// Cross-Pod session requests contain opaque names and bytes; gateway file
// descriptors appear only on the same-Pod request connection above.
#[derive(Serialize, Deserialize)]
pub enum SessionRequest {
    Open {
        token: String,
        key: String,
        generation: Generation,
        head: Vec<u8>,
        websocket: bool,
    },
    Alive {
        token: String,
        key: String,
        generation: Generation,
    },
    Stop {
        token: String,
        key: String,
        generation: Generation,
    },
    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    Retire {
        token: String,
        key: String,
        generation: Generation,
    },
    // 교시: "릴레이 서버는 컨트롤러와는 일절 관련없는 일반화된 구현이다."
    Handoff {
        token: String,
        key: String,
        generation: Generation,
    },
}

pub async fn send_bytes(fd: RawFd, bytes: &[u8]) -> Result<()> {
    if bytes.len() > consts::WIRE_BYTES {
        return Err(ErrorKind::InvalidData.into());
    }
    let length =
        u64::try_from(bytes.len()).map_err(|_| ErrorKind::InvalidData)?;
    // 교시: "KV 와 Relay 가 항상 20 쓰레드 동시 부하 요청에서도 5ms 내에
    // 반응할 수 있도록 실시간성을 보장해라."
    // Keep the unchanged wire frame together for its single eDMA send.
    let mut frame = Vec::with_capacity(consts::LENGTH_BYTES + bytes.len());
    frame.extend_from_slice(&length.to_le_bytes());
    frame.extend_from_slice(bytes);
    builtins::socket::send_exact(&frame, fd).await
}

pub async fn recv_bytes(fd: RawFd) -> Result<Vec<u8>> {
    let mut length = [0; consts::LENGTH_BYTES];
    builtins::socket::recv_buf_exact(fd, &mut length).await?;
    let length = u64::from_le_bytes(length);
    // 교시: "REST API 및 WS 중계."
    // A closed request cancels only its owned reverse stream.
    if length == consts::WIRE_CANCEL {
        return Err(ErrorKind::Interrupted.into());
    }
    let length = usize::try_from(length).map_err(|_| ErrorKind::InvalidData)?;
    if length > consts::WIRE_BYTES {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; length];
    builtins::socket::recv_buf_exact(fd, &mut bytes).await?;
    Ok(bytes)
}

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
// 예외는 없다."
pub async fn cancel(fd: RawFd) -> Result<()> {
    builtins::socket::send_exact(&consts::WIRE_CANCEL.to_le_bytes(), fd).await
}

pub async fn send<T: Serialize>(fd: RawFd, value: &T) -> Result<()> {
    send_bytes(fd, &serde_json::to_vec(value)?).await
}

pub async fn recv<T: DeserializeOwned>(fd: RawFd) -> Result<T> {
    Ok(serde_json::from_slice(&recv_bytes(fd).await?)?)
}
