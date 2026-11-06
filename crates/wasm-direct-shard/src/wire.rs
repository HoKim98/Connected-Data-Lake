use alloc::{vec, vec::Vec};
use core::net::SocketAddr;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind},
    fd::{AsRawFd, RawFd},
    result::Result,
};

use crate::{
    application::Submitted,
    consts,
    plan::{Plan, Reader},
};

// 교시: "실제 업무 대상에게 일감을 전달". The request keeps its exact
// identity while the Gateway API route converges to its assigned executor.
#[derive(Clone, Deserialize, Serialize)]
pub enum Answer {
    Value(#[serde(with = "crate::bytes")] Vec<u8>),
    Failure(Failure),
}

#[derive(Clone, Deserialize, Serialize)]
pub enum Failure {
    InvalidInput,
    InvalidData,
    NotFound,
    AlreadyExists,
    OutOfMemory,
    TimedOut,
    Interrupted,
    BrokenPipe,
}

impl Answer {
    pub(crate) fn capture(result: Result<Vec<u8>>) -> Self {
        match result {
            Ok(value) => Self::Value(value),
            Err(error) => Self::Failure(Failure::capture(error)),
        }
    }

    pub(crate) fn result(self) -> Result<Vec<u8>> {
        match self {
            Self::Value(value) => Ok(value),
            Self::Failure(error) => Err(error.error()),
        }
    }
}

impl Failure {
    fn capture(error: Error) -> Self {
        match error.kind() {
            ErrorKind::InvalidInput => Self::InvalidInput,
            ErrorKind::InvalidData => Self::InvalidData,
            ErrorKind::NotFound => Self::NotFound,
            ErrorKind::AlreadyExists => Self::AlreadyExists,
            ErrorKind::OutOfMemory => Self::OutOfMemory,
            ErrorKind::TimedOut => Self::TimedOut,
            ErrorKind::Interrupted => Self::Interrupted,
            _ => Self::BrokenPipe,
        }
    }

    fn error(self) -> Error {
        match self {
            Self::InvalidInput => ErrorKind::InvalidInput,
            Self::InvalidData => ErrorKind::InvalidData,
            Self::NotFound => ErrorKind::NotFound,
            Self::AlreadyExists => ErrorKind::AlreadyExists,
            Self::OutOfMemory => ErrorKind::OutOfMemory,
            Self::TimedOut => ErrorKind::TimedOut,
            Self::Interrupted => ErrorKind::Interrupted,
            Self::BrokenPipe => ErrorKind::BrokenPipe,
        }
        .into()
    }
}

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능"
pub(crate) async fn exchange(
    endpoint: SocketAddr,
    submitted: &Submitted,
    maximum: usize,
) -> Result<Vec<u8>> {
    let socket = builtins::socket::connect_tcp(endpoint).await?;
    let response = async {
        send(socket.as_raw_fd(), submitted, maximum).await?;
        receive::<Answer>(socket.as_raw_fd(), maximum)
            .await?
            .result()
    }
    .await;
    let closed = socket.close().await;
    let answer = response?;
    closed?;
    Ok(answer)
}

pub(crate) async fn send<T: Serialize>(
    fd: RawFd,
    value: &T,
    maximum: usize,
) -> Result<()> {
    let body = serde_json::to_vec(value)?;
    if body.len() > maximum {
        return Err(ErrorKind::InvalidInput.into());
    }
    let length =
        u32::try_from(body.len()).map_err(|_| ErrorKind::InvalidInput)?;
    let mut bytes = Vec::with_capacity(consts::FRAME_PREFIX + body.len());
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(&body);
    builtins::socket::send_exact(&bytes, fd).await
}

pub(crate) async fn receive<T: DeserializeOwned>(
    fd: RawFd,
    maximum: usize,
) -> Result<T> {
    let mut prefix = [0; consts::FRAME_PREFIX];
    builtins::socket::recv_buf_exact(fd, &mut prefix).await?;
    body(fd, prefix, maximum).await
}

// 교시: "Gateway API 로 본연의 업무만을 맡을 수 있도록 라우팅을 최적화하고"
// The existing data listener admits traffic after shared placement and its
// Gateway API routes have reached their actual programmed state.
pub(crate) async fn request(
    fd: RawFd,
    maximum: usize,
    root: &str,
    local: u64,
    incarnation: &str,
    plans: Reader,
) -> Result<Option<Submitted>> {
    let mut prefix = [0; consts::FRAME_PREFIX];
    builtins::socket::recv_buf_exact(fd, &mut prefix).await?;
    if &prefix != consts::PROBE_PREFIX {
        return body(fd, prefix, maximum).await.map(Some);
    }
    let mut header = prefix.to_vec();
    while !header.ends_with(consts::HEADER_END) {
        if header.len() == consts::PROBE_BYTES {
            return Err(ErrorKind::InvalidData.into());
        }
        let mut byte = [0];
        builtins::socket::recv_buf_exact(fd, &mut byte).await?;
        header.push(byte[0]);
    }
    let mut ready = Plan::serving(root, local, incarnation, None).await?;
    if ready {
        // 교시: "즉시 새로운 업무를 맡을 수 있도록 하는 것을 원칙으로 함"
        // The selected local slots finish their shared membership setup
        // before readiness confirms that same programmed placement.
        let generation = plans.prepare().await?;
        ready =
            Plan::serving(root, local, incarnation, Some(generation)).await?;
    }
    builtins::socket::send_exact(
        if ready {
            consts::READY_RESPONSE
        } else {
            consts::STARTING_RESPONSE
        },
        fd,
    )
    .await?;
    Ok(None)
}

async fn body<T: DeserializeOwned>(
    fd: RawFd,
    prefix: [u8; consts::FRAME_PREFIX],
    maximum: usize,
) -> Result<T> {
    let length = u32::from_be_bytes(prefix) as usize;
    if length > maximum {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut body = vec![0; length];
    builtins::socket::recv_buf_exact(fd, &mut body).await?;
    Ok(serde_json::from_slice(&body)?)
}
