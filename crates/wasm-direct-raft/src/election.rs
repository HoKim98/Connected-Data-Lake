use alloc::vec::Vec;
use core::future::Future;
use serde::{Deserialize, Serialize};
use wasm_direct_core::{error::ErrorKind, result::Result};

use crate::{
    Application, Client, Config, Departure, NodeId, Operation, Placement,
    Service, Term, consts,
};

// 교시: "래프트 알고리즘은 샤딩 등 제어를 누가 할 것인지를 선출하는
// 기능, 즉 컨트롤러 역할을 누가 맡느냐를 선출하고 임기를 부여하는 역할,
// 그리고 대표가 사라졌을 때 즉시 재선출하는 역할만 맡는다."
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Leadership {
    pub representative: NodeId,
    pub term: Term,
}

#[derive(Clone, Copy)]
pub struct Voter {
    client: Client,
}

impl Voter {
    pub async fn current(&self) -> Result<Leadership> {
        self.query(Vec::new()).await
    }

    // 교시: "대표가 사라졌을 때 즉시 재선출하는 역할만 맡는다."
    // A replacement becomes ready after its exact stable voting membership
    // has committed and the current representative confirms that quorum.
    pub async fn established(&self, members: &[NodeId]) -> Result<Leadership> {
        self.query(serde_json::to_vec(members)?).await
    }

    async fn query(&self, payload: Vec<u8>) -> Result<Leadership> {
        let bytes = self
            .client
            .read(Operation {
                namespace: consts::CONTROL_NAMESPACE.to_vec(),
                key: consts::CONTROL_KEY.to_vec(),
                payload,
            })
            .await?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

pub struct Control<P> {
    service: Service<Authority, P>,
}

impl<P: Placement> Control<P> {
    pub async fn open(config: Config, placement: P) -> Result<(Voter, Self)> {
        let (client, service) =
            Service::open(config, Authority, placement).await?;
        Ok((Voter { client }, Self { service }))
    }

    pub async fn run_with_shutdown(
        self,
        shutdown: impl Future<Output = Result<()>> + 'static,
    ) -> Result<Departure> {
        self.service.run_with_shutdown(shutdown).await
    }
}

// Control records carry terms, votes and voting membership. Application
// values and retry responses belong to the shared storage implementation.
struct Authority;

impl Application for Authority {
    async fn read(&self, _operation: Operation) -> Result<Vec<u8>> {
        Err(ErrorKind::Interrupted.into())
    }

    async fn read_at(
        &self,
        _operation: Operation,
        representative: NodeId,
        term: Term,
    ) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&Leadership {
            representative,
            term,
        })?)
    }

    async fn snapshot(&mut self) -> Result<Vec<u8>> {
        Ok(Vec::new())
    }

    async fn restore(&mut self, snapshot: Vec<u8>) -> Result<()> {
        if snapshot.is_empty() {
            Ok(())
        } else {
            Err(ErrorKind::InvalidData.into())
        }
    }
}
