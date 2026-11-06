use alloc::{boxed::Box, vec::Vec};
use core::future::Future;
use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    builtins,
    fd::{AsRawFd, OwnedFd, RawFd},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

#[cfg(feature = "service")]
use crate::Discovery;
use crate::consts;

// 교시: "래프트 알고리즘은 ... 대표가 사라졌을 때 즉시 재선출하는
// 역할만 맡는다." Application requests belong to the shared storage owner.
#[allow(async_fn_in_trait)]
pub trait Application: Clone + 'static {
    async fn read(&self, operation: Operation) -> Result<Vec<u8>>;
    async fn apply(&mut self, operation: Operation) -> Result<Vec<u8>>;
    async fn snapshot(&mut self) -> Result<Vec<u8>>;
    async fn restore(&mut self, snapshot: Vec<u8>) -> Result<()>;
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Operation {
    pub namespace: Vec<u8>,
    pub key: Vec<u8>,
    #[serde(with = "crate::bytes")]
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum Request {
    Read(Operation),
    Commit(Operation),
    Sequence {
        operation: Operation,
        client: [u8; consts::SHARED_CLIENT_BYTES],
        sequence: u64,
    },
}

impl Request {
    pub fn operation(&self) -> &Operation {
        match self {
            Self::Read(operation)
            | Self::Commit(operation)
            | Self::Sequence { operation, .. } => operation,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct Submitted {
    pub(crate) id: [u8; consts::SHARED_CLIENT_BYTES],
    pub(crate) request: Request,
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
#[derive(Clone, Copy)]
pub struct Client {
    queue: TypedTx<Submission, RawFd>,
}

// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리"
// One caller retains its pipe through complete ordered request exchanges.
pub struct Connection {
    client: Client,
    reply: Option<TypedPipe2<Result<Vec<u8>>>>,
}

impl Client {
    pub fn connect(self) -> Connection {
        Connection {
            client: self,
            reply: None,
        }
    }

    pub async fn read(&self, operation: Operation) -> Result<Vec<u8>> {
        self.request(Request::Read(operation)).await
    }

    pub async fn commit(&self, operation: Operation) -> Result<Vec<u8>> {
        self.request(Request::Commit(operation)).await
    }

    pub async fn sequence(
        &self,
        operation: Operation,
        client: [u8; consts::SHARED_CLIENT_BYTES],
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
        let mut connection = self.connect();
        let answer = connection.request(request).await;
        let closed = connection.close().await;
        let answer = answer?;
        closed?;
        Ok(answer)
    }

    pub(crate) async fn submit(&self, submitted: Submitted) -> Result<Vec<u8>> {
        let mut connection = self.connect();
        let answer = connection.submit(submitted).await;
        let closed = connection.close().await;
        let answer = answer?;
        closed?;
        Ok(answer)
    }

    pub(crate) fn from_queue(queue: TypedTx<Submission, RawFd>) -> Self {
        Self { queue }
    }
}

impl Connection {
    // 교시: "연결 재사용 상태의 요청 제출부터 본문 수신 완료까지"
    pub async fn request(&mut self, request: Request) -> Result<Vec<u8>> {
        let mut id = [0; consts::SHARED_CLIENT_BYTES];
        builtins::clock::fill_random(&mut id).await?;
        let submitted = Submitted { id, request };
        loop {
            let answer = self.submit(submitted.clone()).await;
            if answer.as_ref().err().is_some_and(|error| {
                error.kind() == &wasm_direct_core::error::ErrorKind::Interrupted
            }) {
                builtins::time::sleep(core::time::Duration::from_millis(
                    consts::RETRY_MILLISECONDS,
                ))
                .await?;
                continue;
            }
            return answer;
        }
    }

    async fn submit(&mut self, submitted: Submitted) -> Result<Vec<u8>> {
        if self.reply.is_none() {
            self.reply =
                Some(builtins::pipe::pipe2(consts::REPLY_CAPACITY).await?);
        }
        let reply = self.reply.as_ref().unwrap();
        let sent = self
            .client
            .queue
            .send(Submission {
                submitted,
                reply: reply.tx.detach(),
            })
            .await;
        let answer = match sent {
            Ok(()) => reply.rx.next().await,
            Err(error) => Err(error),
        };
        answer?
    }

    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능"
    pub async fn close(self) -> Result<()> {
        if let Some(reply) = self.reply {
            let read = reply.rx.close().await;
            let write = reply.tx.close().await;
            read.and(write)
        } else {
            Ok(())
        }
    }
}

pub(crate) struct Submission {
    pub(crate) submitted: Submitted,
    pub(crate) reply: TypedTx<Result<Vec<u8>>, RawFd>,
}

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
            result.and(closed)?;
        }
        Ok(())
    }
}

// 교시: "각 인스턴스는 독자적인 상태 관리를 하지 못 하고"
// The cloned application is an execution workspace. Shared objects provide
// its complete state for each operation and own each acknowledged result.
#[cfg(feature = "service")]
pub struct Service<A> {
    pub(crate) config: wasm_direct_raft::Config,
    pub(crate) application: A,
    pub(crate) discovery: Discovery,
    pub(crate) queue: TypedPipe2<Submission>,
}

#[cfg(feature = "service")]
impl<A: Application> Service<A> {
    pub async fn open(
        config: wasm_direct_raft::Config,
        application: A,
        discovery: Discovery,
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
                discovery,
                queue,
            },
        ))
    }

    pub async fn run(self) -> Result<()> {
        crate::owner::run(self, None).await?.complete().await
    }

    pub async fn run_with_shutdown(
        self,
        shutdown: impl Future<Output = Result<()>> + 'static,
    ) -> Result<Departure> {
        crate::owner::run(self, Some(Box::pin(shutdown))).await
    }
}
