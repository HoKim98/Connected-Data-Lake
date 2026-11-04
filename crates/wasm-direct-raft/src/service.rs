use alloc::{boxed::Box, format, string::String, vec, vec::Vec};
use core::{future::Future, net::SocketAddr};
use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, OwnedFd, RawFd},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

use crate::consts;

// 교시: "kv 와 relay 에 shard 와 raft 코드가 존재할 수 없다."
/// Applications supply domain operations and snapshots. The library owns
/// membership, replication, commit ordering and transport.
#[allow(async_fn_in_trait)]
pub trait Application {
    // 교시: "KV 와 Relay 가 항상 20 쓰레드 동시 부하 요청에서도 5ms 내에
    // 반응할 수 있도록 실시간성을 보장해라."
    // A quorum-confirmed read observes committed application state. State
    // changes continue through apply and its durable consensus log.
    async fn read(&self, operation: Operation) -> Result<Vec<u8>>;
    async fn apply(&mut self, operation: Operation) -> Result<Vec<u8>>;
    async fn snapshot(&mut self) -> Result<Vec<u8>>;
    async fn restore(&mut self, snapshot: Vec<u8>) -> Result<()>;
}

// 교시: "kv 와 relay 에 shard 와 raft 코드가 존재할 수 없다."
/// The shard library supplies replica placement to the replication owner.
/// Applications only supply `Application`; discovery and placement remain
/// inside the two libraries.
#[allow(async_fn_in_trait)]
#[cfg(feature = "placement")]
pub trait Placement: Clone + 'static {
    async fn locate(&mut self, operation: &Operation) -> Result<Partition>;
    // 교시: "Deployment 의 Pod 들이 자동으로 샤딩과 RAFT 를 이루는 구조다."
    async fn members(&mut self) -> Result<Vec<Replica>>;
    // 교시: "고가용성(샤딩)과 견고성(RAFT)"
    /// Stop assigning new work to members completing their committed departure.
    fn exclude(&mut self, members: &[crate::NodeId]);
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg(feature = "placement")]
pub struct Replica {
    pub id: crate::NodeId,
    pub endpoint: SocketAddr,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg(feature = "placement")]
pub struct Partition {
    pub id: u64,
    pub replicas: Vec<Replica>,
}

// 교시: "모든 환경변수와 CLI 인자는 Clap 을 통해서 받아야만 한다."
#[derive(Clone)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
#[cfg_attr(feature = "clap", group(id = consts::GROUP))]
pub struct Config {
    #[cfg_attr(
        feature = "clap",
        arg(
            id = consts::ARG_DISCOVERY,
            long = consts::ARG_DISCOVERY,
            env = consts::ENV_DISCOVERY
        )
    )]
    pub discovery: String,
    #[cfg_attr(
        feature = "clap",
        arg(
            id = consts::ARG_MEMBER,
            long = consts::ARG_MEMBER,
            env = consts::ENV_MEMBER
        )
    )]
    pub member: String,
    #[cfg_attr(feature = "clap", arg(id = consts::ARG_PEER_PORT, long = consts::ARG_PEER_PORT, env = consts::ENV_PEER_PORT, default_value_t = consts::PEER_PORT))]
    pub peer_port: u16,
    #[cfg_attr(feature = "clap", arg(id = consts::ARG_READY_PORT, long = consts::ARG_READY_PORT, env = consts::ENV_READY_PORT, default_value_t = consts::READY_PORT))]
    pub ready_port: u16,
    #[cfg_attr(feature = "clap", arg(id = consts::ARG_QUEUE_CAPACITY, long = consts::ARG_QUEUE_CAPACITY, env = consts::ENV_QUEUE_CAPACITY, default_value_t = consts::QUEUE_CAPACITY))]
    pub queue_capacity: i32,
    #[cfg_attr(feature = "clap", arg(id = consts::ARG_FRAME_BYTES, long = consts::ARG_FRAME_BYTES, env = consts::ENV_FRAME_BYTES, default_value_t = consts::FRAME_BYTES))]
    pub frame_bytes: usize,
    #[cfg_attr(feature = "clap", arg(id = consts::ARG_STORAGE, long = consts::ARG_STORAGE, env = consts::ENV_STORAGE, default_value = consts::JOURNAL_ROOT))]
    pub storage: String,
    #[cfg_attr(feature = "clap", arg(id = consts::ARG_TICK_MILLISECONDS, long = consts::ARG_TICK_MILLISECONDS, env = consts::ENV_TICK_MILLISECONDS, default_value_t = consts::TICK_MILLISECONDS))]
    pub tick_milliseconds: u64,
    #[cfg_attr(feature = "clap", arg(id = consts::ARG_HEARTBEAT_TICKS, long = consts::ARG_HEARTBEAT_TICKS, env = consts::ENV_HEARTBEAT_TICKS, default_value_t = consts::HEARTBEAT_TICKS))]
    pub heartbeat_ticks: u64,
    #[cfg_attr(feature = "clap", arg(id = consts::ARG_ELECTION_TICKS, long = consts::ARG_ELECTION_TICKS, env = consts::ENV_ELECTION_TICKS, default_value_t = consts::ELECTION_TICKS))]
    pub election_ticks: u64,
    #[cfg_attr(feature = "clap", arg(id = consts::ARG_ELECTION_JITTER_TICKS, long = consts::ARG_ELECTION_JITTER_TICKS, env = consts::ENV_ELECTION_JITTER_TICKS, default_value_t = consts::ELECTION_JITTER_TICKS))]
    pub election_jitter_ticks: u64,
    #[cfg_attr(feature = "clap", arg(id = consts::ARG_REQUEST_TICKS, long = consts::ARG_REQUEST_TICKS, env = consts::ENV_REQUEST_TICKS, default_value_t = consts::REQUEST_TICKS))]
    pub request_ticks: u64,
    #[cfg_attr(feature = "clap", arg(id = consts::ARG_PLACEMENT_TICKS, long = consts::ARG_PLACEMENT_TICKS, env = consts::ENV_PLACEMENT_TICKS, default_value_t = consts::PLACEMENT_TICKS))]
    pub placement_ticks: u64,
    #[cfg_attr(feature = "clap", arg(id = consts::ARG_SNAPSHOT_BYTES, long = consts::ARG_SNAPSHOT_BYTES, env = consts::ENV_SNAPSHOT_BYTES, default_value_t = consts::SNAPSHOT_BYTES))]
    pub snapshot_bytes: usize,
}

/// Namespace and key are opaque application input. The relay supplies its
/// token as the namespace; anonymous links use an empty namespace.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Operation {
    pub namespace: Vec<u8>,
    pub key: Vec<u8>,
    #[serde(deserialize_with = "crate::bytes::deserialize")]
    #[cfg_attr(
        feature = "compact",
        serde(serialize_with = "crate::bytes::serialize")
    )]
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum Request {
    Read(Operation),
    Commit(Operation),
    // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
    // Each client submits its next sequence after receiving the preceding
    // complete reply. The durable sequence retains the one retry result.
    Sequence {
        operation: Operation,
        client: [u8; consts::RANDOM_BYTES],
        sequence: u64,
    },
}

impl Request {
    pub fn operation(&self) -> &Operation {
        match self {
            Self::Read(operation) | Self::Commit(operation) => operation,
            Self::Sequence { operation, .. } => operation,
        }
    }

    /// Library owners receive framed application requests on their eDMA
    /// listeners. Peer replication messages stay in the library transport.
    pub async fn receive(fd: RawFd, maximum: usize) -> Result<Self> {
        Ok(serde_json::from_slice(&receive(fd, maximum).await?)?)
    }

    /// Owners release a commit reply after the committed operation is applied.
    pub async fn reply(
        fd: RawFd,
        payload: &[u8],
        maximum: usize,
    ) -> Result<()> {
        send(fd, payload, maximum).await
    }
}

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고, 예외는
// 없다."
/// Product code submits opaque reads and mutations through this client.
/// It never drives elections, peer discovery, replication or commit progress.
#[derive(Clone, Copy)]
pub struct Client {
    queue: TypedTx<Submission, RawFd>,
}

impl Client {
    pub async fn read(&self, operation: Operation) -> Result<Vec<u8>> {
        self.request(Request::Read(operation)).await
    }

    pub async fn commit(&self, operation: Operation) -> Result<Vec<u8>> {
        self.request(Request::Commit(operation)).await
    }

    // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
    pub async fn sequence(
        &self,
        operation: Operation,
        client: [u8; consts::RANDOM_BYTES],
        sequence: u64,
    ) -> Result<Vec<u8>> {
        self.request(Request::Sequence {
            operation,
            client,
            sequence,
        })
        .await
    }

    pub async fn request(&self, request: Request) -> Result<Vec<u8>> {
        let reply = builtins::pipe::pipe2(consts::REPLY_CAPACITY).await?;
        let submitted = self
            .queue
            .send(Submission {
                request,
                reply: reply.tx.detach(),
            })
            .await;
        let answer = match submitted {
            Ok(()) => reply.rx.next().await,
            Err(error) => Err(error),
        };
        let _ = reply.rx.close().await;
        let _ = reply.tx.close().await;
        answer?
    }
}

pub(crate) struct Submission {
    pub(crate) request: Request,
    pub(crate) reply: TypedTx<Result<Vec<u8>>, RawFd>,
}

// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
/// The application releases its queues before acknowledging the host's drain.
#[cfg(feature = "service")]
pub struct Departure {
    pub(crate) replies: Vec<OwnedFd>,
}

#[cfg(feature = "service")]
impl Departure {
    pub async fn complete(self) -> Result<()> {
        for socket in self.replies {
            let result = builtins::socket::send_exact(
                consts::READY_RESPONSE,
                socket.as_raw_fd(),
            )
            .await;
            let closed = socket.close().await;
            result?;
            closed?;
        }
        Ok(())
    }
}

// 교시: "shard raft 는 라이브러리라고"
// The guest retains the library owner and its application. Its consensus
// implementation consumes this queue and completes committed operations.
#[cfg(feature = "service")]
pub struct Service<A, P> {
    pub(crate) config: Config,
    pub(crate) application: A,
    pub(crate) placement: P,
    pub(crate) queue: TypedPipe2<Submission>,
}

#[cfg(feature = "service")]
impl<A: Application, P: Placement> Service<A, P> {
    pub async fn open(
        config: Config,
        application: A,
        placement: P,
    ) -> Result<(Client, Self)> {
        let queue = builtins::pipe::pipe2(config.queue_capacity).await?;
        let client = Client {
            queue: queue.tx.detach(),
        };
        Ok((
            client,
            Self {
                config,
                application,
                placement,
                queue,
            },
        ))
    }

    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    /// The product's resident guest work owns and polls this future together
    /// with its request receivers until every borrowed eDMA operation ends.
    pub async fn run(self) -> Result<()> {
        crate::owner::run(self, None).await?.complete().await
    }

    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해
    // 처리해야 한다."
    /// A departing application closes admission and settles its owned
    /// requests through this future before the library finishes departure.
    pub async fn run_with_shutdown(
        self,
        shutdown: impl Future<Output = Result<()>> + 'static,
    ) -> Result<Departure> {
        crate::owner::run(self, Some(Box::pin(shutdown))).await
    }
}

pub(crate) async fn send(
    fd: RawFd,
    bytes: &[u8],
    maximum: usize,
) -> Result<()> {
    if bytes.len() > maximum {
        return Err(ErrorKind::InvalidInput.into());
    }
    let length =
        u32::try_from(bytes.len()).map_err(|_| ErrorKind::InvalidInput)?;
    // 교시: "KV 와 Relay 가 항상 20 쓰레드 동시 부하 요청에서도 5ms 내에
    // 반응할 수 있도록 실시간성을 보장해라."
    let mut frame = Vec::with_capacity(consts::PREFIX_BYTES + bytes.len());
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(bytes);
    builtins::socket::send_exact(&frame, fd).await
}

pub(crate) async fn receive(fd: RawFd, maximum: usize) -> Result<Vec<u8>> {
    let mut length = [0; consts::PREFIX_BYTES];
    builtins::socket::recv_buf_exact(fd, &mut length).await?;
    let length = u32::from_be_bytes(length) as usize;
    if length > maximum {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut bytes = vec![0; length];
    builtins::socket::recv_buf_exact(fd, &mut bytes).await?;
    Ok(bytes)
}
