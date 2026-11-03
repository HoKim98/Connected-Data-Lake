//! eDMA requests to the resident guest's link owner.

use alloc::{vec, vec::Vec};
use serde::{Serialize, de::DeserializeOwned};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, RawFd},
    result::Result,
};

use super::{
    consts,
    model::{Answer, Client},
};

pub async fn now() -> Result<u64> {
    Ok(builtins::clock::wall_clock_now().await?.as_second() as u64)
}

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고"
pub async fn send<T: Serialize>(fd: RawFd, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > consts::FRAME_BYTES {
        return Err(ErrorKind::InvalidInput.into());
    }
    // 교시: "KV 와 Relay 가 항상 20 쓰레드 동시 부하 요청에서도 5ms 내에
    // 반응할 수 있도록 실시간성을 보장해라."
    // Submit the complete frame through one eDMA operation. The receiver
    // observes the same length and payload without a separate prefix send.
    let length = u32::try_from(bytes.len()).unwrap().to_be_bytes();
    let mut frame = Vec::with_capacity(consts::PREFIX_BYTES + bytes.len());
    frame.extend_from_slice(&length);
    frame.extend_from_slice(&bytes);
    builtins::socket::send_exact(&frame, fd).await
}

pub async fn recv<T: DeserializeOwned>(fd: RawFd) -> Result<T> {
    let mut prefix = [0; consts::PREFIX_BYTES];
    builtins::socket::recv_buf_exact(fd, &mut prefix).await?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length > consts::FRAME_BYTES {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut bytes: Vec<u8> = vec![0; length];
    builtins::socket::recv_buf_exact(fd, &mut bytes).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

pub async fn client(request: Client) -> Result<Answer> {
    let socket = builtins::socket::connect_tcp(
        consts::OWNER.parse().map_err(|_| ErrorKind::InvalidInput)?,
    )
    .await?;
    // The edge owns HTTP deadlines. This guest keeps each borrowed eDMA
    // buffer alive through its socket operation's completion.
    let result = async {
        send(socket.as_raw_fd(), &request).await?;
        recv(socket.as_raw_fd()).await
    }
    .await;
    let _ = socket.close().await;
    result
}
