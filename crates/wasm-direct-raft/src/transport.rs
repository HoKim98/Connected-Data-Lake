use alloc::vec::Vec;
use core::{net::SocketAddr, time::Duration};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, RawFd},
    result::Result,
};

use crate::engine::{Bootstrap, Failure, Outcome, RequestId};
use crate::{Envelope, Partition, Position, Replica, Request, consts};

// 교시: "Deployment 의 Pod 들이 자동으로 샤딩과 RAFT 를 이루는 구조다."
#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct Catalog {
    pub(crate) bootstrap: Bootstrap,
    pub(crate) committed: Position,
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) enum Packet {
    // 교시: "고가용성(샤딩)과 견고성(RAFT)"
    Depart {
        member: Replica,
        complete: bool,
    },
    Catalog {
        member: Replica,
        recovering: bool,
        after: Option<u64>,
    },
    Peer {
        bootstrap: Bootstrap,
        envelope: Envelope,
    },
    Request {
        id: RequestId,
        partition: Partition,
        request: Request,
    },
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) enum Response {
    Departed,
    Catalog {
        entries: Vec<Catalog>,
        next: Option<u64>,
    },
    Peer(Envelope),
    Result(Outcome),
    Redirect(Option<SocketAddr>),
    Failure(Failure),
}

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
// 예외는 없다."
// Every RPC owns its descriptor and buffers until the eDMA calls complete.
// Nonblocking calls bound a silent peer without dropping an active I/O frame.
pub(crate) async fn exchange(
    endpoint: SocketAddr,
    packet: Packet,
    maximum: usize,
) -> Result<Response> {
    let socket = builtins::socket::connect_tcp(endpoint).await?;
    let result = async {
        send(socket.as_raw_fd(), &packet, maximum).await?;
        receive(socket.as_raw_fd(), maximum).await
    }
    .await;
    let closed = socket.close().await;
    let response = result?;
    closed?;
    Ok(response)
}

pub(crate) async fn send<T: Serialize>(
    fd: RawFd,
    value: &T,
    maximum: usize,
) -> Result<()> {
    let payload = serde_json::to_vec(value)?;
    if payload.len() > maximum {
        return Err(ErrorKind::InvalidInput.into());
    }
    let length =
        u32::try_from(payload.len()).map_err(|_| ErrorKind::InvalidInput)?;
    let mut bytes = Vec::with_capacity(consts::PREFIX_BYTES + payload.len());
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(&payload);
    let mut offset = 0;
    let mut attempts = 0;
    while offset < bytes.len() {
        match builtins::socket::send(
            &bytes[offset..],
            fd,
            (bytes.len() - offset) as u64,
            true,
        )
        .await
        {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(count) => offset += count as usize,
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::WouldBlock | ErrorKind::Interrupted
                ) =>
            {
                wait(&mut attempts).await?;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

pub(crate) async fn receive<T: DeserializeOwned>(
    fd: RawFd,
    maximum: usize,
) -> Result<T> {
    let mut attempts = 0;
    let prefix = bytes(fd, consts::PREFIX_BYTES, &mut attempts).await?;
    let length = u32::from_be_bytes(
        prefix
            .as_slice()
            .try_into()
            .map_err(|_| ErrorKind::InvalidData)?,
    ) as usize;
    if length > maximum {
        return Err(ErrorKind::InvalidData.into());
    }
    let payload = bytes(fd, length, &mut attempts).await?;
    Ok(serde_json::from_slice(&payload)?)
}

async fn bytes(
    fd: RawFd,
    length: usize,
    attempts: &mut u64,
) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(length);
    while bytes.len() < length {
        let remaining = (length - bytes.len()) as u64;
        match builtins::socket::recv(fd, &mut bytes, remaining, true).await {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::WouldBlock | ErrorKind::Interrupted
                ) =>
            {
                wait(attempts).await?;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(bytes)
}

async fn wait(attempts: &mut u64) -> Result<()> {
    *attempts += 1;
    if *attempts > consts::IO_ATTEMPTS {
        return Err(ErrorKind::TimedOut.into());
    }
    builtins::time::sleep(Duration::from_millis(consts::IO_MILLISECONDS)).await
}
