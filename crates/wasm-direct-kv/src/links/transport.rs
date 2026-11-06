//! eDMA requests to the resident guest's link owner.

use alloc::{vec, vec::Vec};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, OwnedFd, RawFd},
    path::PathBuf,
    result::Result,
};

use super::{
    consts, encoding,
    model::{Answer, Client},
};

pub async fn now() -> Result<u64> {
    Ok(builtins::clock::wall_clock_now().await?.as_second() as u64)
}

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고"
pub async fn send<T: Serialize>(fd: RawFd, value: &T) -> Result<()> {
    // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
    // The local stream carries the complete JSON without another codec.
    let bytes = serde_json::to_vec(value)?;
    send_encoded(fd, &bytes).await
}

// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
// The resident forwards the exact committed JSON response without rebuilding
// its values between the consensus owner and the HTTP request owner.
pub async fn send_encoded(fd: RawFd, bytes: &[u8]) -> Result<()> {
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
    frame.extend_from_slice(bytes);
    builtins::socket::send_exact(&frame, fd).await
}

pub async fn recv<T: DeserializeOwned>(fd: RawFd) -> Result<T> {
    Ok(serde_json::from_slice(&recv_bytes(fd).await?)?)
}

// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
// The HTTP owner borrows values from the complete committed response frame.
// Keep the frame alive until its final response body has been submitted.
async fn recv_bytes(fd: RawFd) -> Result<Vec<u8>> {
    let mut prefix = [0; consts::PREFIX_BYTES];
    builtins::socket::recv_buf_exact(fd, &mut prefix).await?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length > consts::FRAME_BYTES {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut bytes: Vec<u8> = vec![0; length];
    builtins::socket::recv_buf_exact(fd, &mut bytes).await?;
    Ok(encoding::decode(&bytes)?.into_owned())
}

// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
pub async fn client<T: DeserializeOwned>(request: Client) -> Result<Answer<T>> {
    Ok(serde_json::from_slice(&client_bytes(request).await?)?)
}

// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
pub async fn client_bytes(request: Client) -> Result<Vec<u8>> {
    let mut session = Session::open().await?;
    let result = session.exchange(request, false).await;
    let _ = session.close().await;
    result
}

// 교시: "연결 재사용 상태의 요청 제출부터 본문 수신 완료까지"
// A WebSocket owner reuses its resident stream for ordered complete frames.
pub struct Session {
    socket: OwnedFd,
}

// 교시: "연결 재사용 상태의 요청 제출부터 본문 수신 완료까지"
// The caller owns the stream lifetime and declares its final exchange.
#[derive(Deserialize, Serialize)]
pub(crate) struct Exchange {
    pub request: Client,
    pub keep_alive: bool,
}

impl Session {
    pub async fn open() -> Result<Self> {
        let socket = builtins::socket::connect_unix(&PathBuf::try_from(
            consts::OWNER_SOCKET,
        )?)
        .await?;
        Ok(Self { socket })
    }

    // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을
    // 보장해라."
    // The resident decodes the original complete batch once. JSON escaping
    // keeps the namespace inside its existing typed Exchange envelope.
    pub async fn batch(
        &mut self,
        namespace: &str,
        body: &[u8],
    ) -> Result<Vec<u8>> {
        let namespace = serde_json::to_vec(namespace)?;
        let mut bytes = Vec::with_capacity(
            consts::BATCH_EXCHANGE_PREFIX.len()
                + namespace.len()
                + consts::BATCH_EXCHANGE_BODY.len()
                + body.len()
                + consts::BATCH_EXCHANGE_SUFFIX.len(),
        );
        bytes.extend_from_slice(consts::BATCH_EXCHANGE_PREFIX);
        bytes.extend_from_slice(&namespace);
        bytes.extend_from_slice(consts::BATCH_EXCHANGE_BODY);
        bytes.extend_from_slice(body);
        bytes.extend_from_slice(consts::BATCH_EXCHANGE_SUFFIX);
        send_encoded(self.socket.as_raw_fd(), &bytes).await?;
        recv_bytes(self.socket.as_raw_fd()).await
    }

    async fn exchange(
        &mut self,
        request: Client,
        keep_alive: bool,
    ) -> Result<Vec<u8>> {
        send(
            self.socket.as_raw_fd(),
            &Exchange {
                request,
                keep_alive,
            },
        )
        .await?;
        recv_bytes(self.socket.as_raw_fd()).await
    }

    pub async fn close(self) -> Result<()> {
        self.socket.close().await
    }
}
