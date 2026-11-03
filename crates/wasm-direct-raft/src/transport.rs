use alloc::vec::Vec;
use core::net::SocketAddr;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, OwnedFd, RawFd},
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

pub(crate) struct Connection {
    pub(crate) socket: OwnedFd,
    expires: u64,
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

// 교시: "KV 와 Relay 가 항상 20 쓰레드에서 60초간 무한한 동시 부하
// 요청에서도 5ms 내에 반응할 수 있도록 실시간성을 보장해라."
// The consensus owner lends one idle connection to one complete exchange.
// Its reply returns that connection to the same owner's queue. A failed
// exchange closes its descriptor and retains the owner's normal retry path.
pub(crate) async fn exchange_owned(
    endpoint: SocketAddr,
    packet: Packet,
    maximum: usize,
    connection: Option<Connection>,
) -> (Result<Response>, Option<Connection>) {
    let connection = match connection {
        Some(connection) => match milliseconds().await {
            Ok(now) if now < connection.expires => Some(connection),
            Ok(_) => {
                let _ = connection.socket.close().await;
                None
            }
            Err(error) => {
                let _ = connection.socket.close().await;
                return (Err(error), None);
            }
        },
        None => None,
    };
    let socket = match connection {
        Some(connection) => connection.socket,
        None => match builtins::socket::connect_tcp(endpoint).await {
            Ok(socket) => socket,
            Err(error) => return (Err(error), None),
        },
    };
    let result = async {
        send(socket.as_raw_fd(), &packet, maximum).await?;
        receive(socket.as_raw_fd(), maximum).await
    }
    .await;
    if result.is_ok()
        && let Ok(now) = milliseconds().await
    {
        return (
            result,
            Some(Connection {
                socket,
                expires: now
                    .saturating_add(consts::CONNECTION_IDLE_MILLISECONDS),
            }),
        );
    }
    let _ = socket.close().await;
    (result, None)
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
    let mut deadline = None;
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
                wait(&mut deadline).await?;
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
    let mut deadline = None;
    let prefix = bytes(fd, consts::PREFIX_BYTES, &mut deadline).await?;
    let length = u32::from_be_bytes(
        prefix
            .as_slice()
            .try_into()
            .map_err(|_| ErrorKind::InvalidData)?,
    ) as usize;
    if length > maximum {
        return Err(ErrorKind::InvalidData.into());
    }
    let payload = bytes(fd, length, &mut deadline).await?;
    Ok(serde_json::from_slice(&payload)?)
}

async fn bytes(
    fd: RawFd,
    length: usize,
    deadline: &mut Option<u64>,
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
                wait(deadline).await?;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(bytes)
}

// 교시: "KV 와 Relay 가 항상 20 쓰레드 동시 부하 요청에서도 5ms 내에
// 반응할 수 있도록 실시간성을 보장해라."
// 교시: "여러 작업이 동시에 닥쳐 바쁠 땐 스케줄러가 자동으로
// busy-poll 을 하므로"
// An active exchange resubmits through eDMA without an artificial timer.
// The original silent-peer deadline still bounds its complete operation.
async fn wait(deadline: &mut Option<u64>) -> Result<()> {
    let now = milliseconds().await?;
    let deadline = deadline.get_or_insert_with(|| {
        now.saturating_add(consts::IO_TIMEOUT_MILLISECONDS)
    });
    if now >= *deadline {
        return Err(ErrorKind::TimedOut.into());
    }
    // Ready exchanges share the owner's scheduler turn without a timed pause.
    wasm_direct_core::future::yield_now().await;
    Ok(())
}

async fn milliseconds() -> Result<u64> {
    let now = builtins::clock::wall_clock_now().await?;
    u64::try_from(now.as_millisecond())
        .map_err(|_| ErrorKind::InvalidData.into())
}
