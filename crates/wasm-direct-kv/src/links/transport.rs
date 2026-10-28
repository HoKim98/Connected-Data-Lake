//! eDMA transport between short requests and the guest's state owner.

use alloc::{boxed::Box, format, vec, vec::Vec};
use core::{future::Future, pin::Pin, time::Duration};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, OwnedFd, RawFd},
    result::Result,
};
use wasm_direct_tls::{Credentials, Halt, Request};

use super::{
    consts,
    model::{Answer, Client, Config},
    raft::Rpc,
};

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고, 예외는
// 없다."
#[derive(Deserialize, Serialize)]
pub enum Message {
    Client(Client),
    Raft(Rpc),
}

#[derive(Deserialize, Serialize)]
pub enum Reply {
    Client(Answer),
    Raft(Rpc),
}

// 교시: "kv 에 그 어떤 종류의 host 구현도 개입할 수 없다."
// A request's eDMA descriptor belongs to the guest state owner until the
// replicated operation completes. No host state or local helper owns it.
pub struct ClientReply(pub OwnedFd);

impl ClientReply {
    pub async fn send(&self, answer: Answer) -> Result<()> {
        send(self.0.as_raw_fd(), &Reply::Client(answer)).await
    }

    pub async fn close(self) -> Result<()> {
        self.0.close().await
    }
}

pub async fn now() -> Result<u64> {
    Ok(builtins::clock::wall_clock_now().await?.as_millisecond() as u64)
}

pub async fn send<T: Serialize>(fd: RawFd, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > consts::FRAME_BYTES {
        return Err(ErrorKind::InvalidInput.into());
    }
    let length = u32::try_from(bytes.len()).unwrap().to_be_bytes();
    builtins::socket::send_exact(length.as_slice(), fd).await?;
    builtins::socket::send_exact(bytes.as_slice(), fd).await
}

pub async fn recv<T: DeserializeOwned>(fd: RawFd) -> Result<T> {
    let mut prefix = [0; consts::PREFIX_BYTES];
    builtins::socket::recv_buf_exact(fd, &mut prefix).await?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length > consts::FRAME_BYTES {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut bytes = vec![0; length];
    builtins::socket::recv_buf_exact(fd, &mut bytes).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

pub async fn local(message: Message) -> Result<Reply> {
    let socket = builtins::socket::connect_tcp(
        consts::OWNER.parse().map_err(|_| ErrorKind::InvalidInput)?,
    )
    .await?;
    let result = async {
        send(socket.as_raw_fd(), &message).await?;
        recv(socket.as_raw_fd()).await
    }
    .await;
    let _ = socket.close().await;
    result
}

struct Deadline(u64);

impl Halt for Deadline {
    fn halted(&self) -> bool {
        false
    }

    fn halting(&self) -> Pin<Box<dyn Future<Output = ()> + '_>> {
        Box::pin(async move {
            let remaining =
                self.0.saturating_sub(now().await.unwrap_or(self.0));
            let _ =
                builtins::time::sleep(Duration::from_millis(remaining)).await;
        })
    }
}

pub async fn post<T: Serialize, R: DeserializeOwned>(
    url: &str,
    value: &T,
    deadline: u64,
) -> Result<R> {
    let body = serde_json::to_vec(value)?;
    let response = Request {
        method: consts::POST,
        url,
        headers: consts::JSON_HEADERS,
        body: &body,
    }
    .halting_bounded_with_credentials(
        &Credentials {
            ca_pem: &[],
            client_cert_pem: &[],
            client_key_pem: &[],
        },
        &Deadline(deadline),
        consts::FRAME_BYTES,
    )
    .await?
    .ok_or(ErrorKind::TimedOut)?;
    if response.status != 200 {
        return Err(ErrorKind::ConnectionAborted.into());
    }
    Ok(serde_json::from_slice(&response.body)?)
}

// 교시: "고가용성(샤딩)과 견고성(RAFT)과 휘발성 등이 보장되어야 한다."
pub async fn client(config: &Config, request: Client) -> Result<Answer> {
    let deadline = now().await? + config.request_ms;
    let mut answer = match local(Message::Client(request.clone())).await? {
        Reply::Client(answer) => answer,
        Reply::Raft(_) => return Err(ErrorKind::InvalidData.into()),
    };
    if answer.status != 503 || matches!(request, Client::Health) {
        return Ok(answer);
    }
    let mut peers: Vec<_> = (0..config.peers.len())
        .filter(|peer| *peer != config.member)
        .collect();
    if let Some(leader) = answer.leader {
        peers.sort_by_key(|peer| *peer != leader);
    }
    for peer in peers {
        let url = format!("{}{}", config.peers[peer], consts::CLIENT_ROUTE);
        if let Ok(next) = post(&url, &request, deadline).await {
            answer = next;
            if answer.status != 503 {
                break;
            }
        }
    }
    Ok(answer)
}
