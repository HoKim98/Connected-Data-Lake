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
}

pub async fn send_bytes(fd: RawFd, bytes: &[u8]) -> Result<()> {
    if bytes.len() > consts::WIRE_BYTES {
        return Err(ErrorKind::InvalidData.into());
    }
    let length =
        u64::try_from(bytes.len()).map_err(|_| ErrorKind::InvalidData)?;
    builtins::socket::send_exact(&length.to_le_bytes(), fd).await?;
    builtins::socket::send_exact(bytes, fd).await
}

pub async fn recv_bytes(fd: RawFd) -> Result<Vec<u8>> {
    let mut length = [0; consts::LENGTH_BYTES];
    builtins::socket::recv_buf_exact(fd, &mut length).await?;
    let length = usize::try_from(u64::from_le_bytes(length))
        .map_err(|_| ErrorKind::InvalidData)?;
    if length > consts::WIRE_BYTES {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; length];
    builtins::socket::recv_buf_exact(fd, &mut bytes).await?;
    Ok(bytes)
}

pub async fn send<T: Serialize>(fd: RawFd, value: &T) -> Result<()> {
    send_bytes(fd, &serde_json::to_vec(value)?).await
}

pub async fn recv<T: DeserializeOwned>(fd: RawFd) -> Result<T> {
    Ok(serde_json::from_slice(&recv_bytes(fd).await?)?)
}
