//! Submission queues driven by the caller's existing native eDMA runtime.

use super::{Client, Completion, Connection, Socket, bounded, connect};
use alloc::{rc::Rc, vec::Vec};
use core::cell::Cell;
use serde_json::Value;
use wasm_direct_core::{
    error::{ErrorKind, bail},
    futures::{StreamExt, stream::FuturesUnordered},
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
        for connection in connections {
            let client = Client::with_namespace(
                connection.parameters,
                connection.namespace.clone(),
            )?;
            let socket = match bounded(10, connect(&connection)).await {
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
        let mut pending = FuturesUnordered::new();
        for (socket, client) in
            self.sockets.iter_mut().zip(&self.remote.shared.queues)
        {
            pending.push(async move {
                let (mut receiver, sender) = socket.split();
                client.run(&mut receiver, sender).await
            });
        }
        pending.next().await.ok_or(ErrorKind::ConnectionAborted)?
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
