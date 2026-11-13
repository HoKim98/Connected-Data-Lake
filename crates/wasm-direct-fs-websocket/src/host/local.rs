//! Submission queues driven by the caller's existing native eDMA runtime.

use super::{
    Client, Completion, Connection, Socket, bounded, connect,
    consts::{CONNECT_SECONDS, RECONNECT_MILLIS},
    sleep,
};
use alloc::{boxed::Box, rc::Rc, vec::Vec};
use core::{cell::Cell, mem, time::Duration};
use serde_json::Value;
use wasm_direct_core::{
    error::{Error, bail},
    futures::future::select_all,
    result::Result,
};

struct Shared {
    queues: Vec<Client>,
    next: Cell<usize>,
}

// 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의 벤치마킹 시
// 각각 H/W 성능과 드라이버 성능을 거의 동일하게 최대한 낼 수 있어야 하며,
// 여기서 성능이란 대역폭과 지연시간을 의미한다."
// An asynchronous native driver already owns a runtime. Its queue handles use
// the same local completion wakers as Client, without crossing worker pipes.
#[derive(Clone)]
pub struct Remote {
    shared: Rc<Shared>,
}

impl Remote {
    pub async fn execute(
        &self,
        metadata: &Value,
        data: &[u8],
    ) -> Result<Completion> {
        let index = self.shared.next.get();
        self.shared.next.set((index + 1) % self.shared.queues.len());
        self.shared.queues[index].execute(metadata, data).await
    }

    // 교시: "블록 디바이스의 경우, NVMe-over-WebSocket 기술을 통해 공급될 수
    // 있어야 한다."
    pub async fn nvme(
        &self,
        entry: crate::wire::Submission,
        data: &[u8],
    ) -> Result<Completion> {
        let index = self.shared.next.get();
        self.shared.next.set((index + 1) % self.shared.queues.len());
        self.shared.queues[index].nvme(entry, data).await
    }
}

pub struct Session {
    sockets: Vec<Socket>,
    connections: Vec<Connection>,
    remote: Remote,
}

impl Session {
    pub async fn open(connections: Vec<Connection>) -> Result<Self> {
        if connections.is_empty() || connections.len() > 64 {
            bail!(InvalidInput, "invalid native filesystem queue count");
        }
        for connection in &connections {
            connection.validate()?;
        }
        let mut sockets: Vec<Socket> = Vec::with_capacity(connections.len());
        let mut queues = Vec::with_capacity(connections.len());
        for connection in &connections {
            let client = Client::with_namespace(
                connection.parameters,
                connection.namespace.clone(),
            )?;
            let socket = match bounded(10, connect(connection)).await {
                Ok((socket, _)) => socket,
                Err(error) => {
                    for socket in sockets {
                        let _ = socket.close().await;
                    }
                    return Err(error);
                }
            };
            sockets.push(socket);
            queues.push(client);
        }
        Ok(Self {
            sockets,
            connections,
            remote: Remote {
                shared: Rc::new(Shared {
                    queues,
                    next: Cell::new(0),
                }),
            },
        })
    }

    pub fn remote(&self) -> Remote {
        self.remote.clone()
    }

    pub async fn run(&mut self) -> Result<()> {
        // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데, 작업이
        // 없으면 스케줄러가 CPU를 할당하지 않고"
        // eDMA wakes its owning core task. Every queue polls with that task's
        // waker, so an idle queue's receive parks the driver.
        let mut pending = Vec::with_capacity(self.sockets.len());
        for ((socket, client), connection) in self
            .sockets
            .iter_mut()
            .zip(&self.remote.shared.queues)
            .zip(&self.connections)
        {
            pending.push(Box::pin(async move {
                // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체
                // 연결이 끊기지 않게 하는 것을 포함한다."
                // A retained queue continues on the successor's connection.
                loop {
                    {
                        let (mut receiver, sender) = socket.split();
                        client.run(&mut receiver, sender).await?;
                    }
                    let successor = loop {
                        match bounded(CONNECT_SECONDS, connect(connection))
                            .await
                        {
                            Ok((socket, _)) => break socket,
                            Err(_) => {
                                sleep(Duration::from_millis(RECONNECT_MILLIS))
                                    .await?
                            }
                        }
                    };
                    mem::replace(socket, successor).close().await?;
                }
                #[allow(unreachable_code)]
                Ok::<(), Error>(())
            }));
        }
        select_all(pending).await.0
    }

    pub async fn close(self) -> Result<()> {
        for client in &self.remote.shared.queues {
            client.close();
        }
        let mut result = Ok(());
        for socket in self.sockets {
            if let Err(error) = socket.close().await {
                result = Err(error);
            }
        }
        result
    }
}
