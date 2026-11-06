use alloc::{boxed::Box, format, string::String, vec::Vec};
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
/// The internal authority reports the elected representative and its term.
#[allow(async_fn_in_trait)]
pub(crate) trait Application {
    // 교시: "래프트 알고리즘은 ... 대표가 사라졌을 때 즉시 재선출하는
    // 역할만 맡는다." Each query confirms the elected term with its quorum.
    async fn read(&self, operation: Operation) -> Result<Vec<u8>>;
    // 교시: "래프트 알고리즘은 ... 컨트롤러 역할을 누가 맡느냐를 선출하고
    // 임기를 부여하는 역할". The quorum owner supplies the elected identity.
    async fn read_at(
        &self,
        operation: Operation,
        _leader: crate::NodeId,
        _term: crate::Term,
    ) -> Result<Vec<u8>> {
        self.read(operation).await
    }
    async fn snapshot(&mut self) -> Result<Vec<u8>>;
    async fn restore(&mut self, snapshot: Vec<u8>) -> Result<()>;
}

// 교시: "kv 와 relay 에 shard 와 raft 코드가 존재할 수 없다."
/// The shard library supplies voters for the single control-plane election.
#[allow(async_fn_in_trait)]
#[cfg(feature = "placement")]
pub trait Placement: Clone + 'static {
    async fn locate(&mut self) -> Result<Partition>;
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

/// The fixed control namespace and key identify the representative election.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Operation {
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
pub(crate) enum Request {
    Read(Operation),
}

impl Request {
    // 교시: "래프트 알고리즘은 ... 컨트롤러 역할을 누가 맡느냐를
    // 선출하고 임기를 부여하는 역할 ... 만 맡는다."
    pub(crate) fn control(&self) -> Result<()> {
        let operation = self.operation();
        if operation.namespace == consts::CONTROL_NAMESPACE
            && operation.key == consts::CONTROL_KEY
            && (operation.payload.is_empty()
                || serde_json::from_slice::<Vec<crate::NodeId>>(
                    &operation.payload,
                )
                .is_ok_and(|members| {
                    !members.is_empty()
                        && members.windows(2).all(|pair| pair[0] < pair[1])
                }))
        {
            Ok(())
        } else {
            Err(ErrorKind::InvalidInput.into())
        }
    }

    pub fn operation(&self) -> &Operation {
        match self {
            Self::Read(operation) => operation,
        }
    }
}

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고, 예외는
// 없다."
/// The internal voter submits fresh representative queries through its queue.
#[derive(Clone, Copy)]
pub(crate) struct Client {
    queue: TypedTx<Submission, RawFd>,
}

impl Client {
    pub async fn read(&self, operation: Operation) -> Result<Vec<u8>> {
        self.request(Request::Read(operation)).await
    }

    pub async fn request(&self, request: Request) -> Result<Vec<u8>> {
        request.control()?;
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
// The guest retains the election owner. Its queue confirms the current
// representative after the term and voting membership reach their quorum.
#[cfg(feature = "service")]
pub(crate) struct Service<A, P> {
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
