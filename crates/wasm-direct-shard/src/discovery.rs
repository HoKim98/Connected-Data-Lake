use alloc::{
    collections::BTreeSet,
    string::{String, ToString},
    vec::Vec,
};
use core::net::{IpAddr, SocketAddr};
use wasm_direct_core::{
    builtins, error::ErrorKind, fs, path::PathBuf, result::Result,
};
use wasm_direct_raft::{Partition, Placement, Replica};

use crate::{
    Config, Gateway, Member, Membership, consts, plan::Electors, routing::score,
};

/// Reads the Pod's own address from its kubelet-managed identity files.
pub async fn local_member() -> Result<String> {
    let hostname = fs::read(&PathBuf::try_from(consts::HOSTNAME_PATH)?).await?;
    let hostname = core::str::from_utf8(&hostname)?.trim();
    let hosts = fs::read(&PathBuf::try_from(consts::HOSTS_PATH)?).await?;
    let hosts = core::str::from_utf8(&hosts)?;
    for line in hosts.lines() {
        let mut fields = line
            .split('#')
            .next()
            .unwrap_or_default()
            .split_whitespace();
        let Some(address) = fields.next() else {
            continue;
        };
        if fields.any(|name| name == hostname)
            && let Ok(ip) = address.parse::<IpAddr>()
            && !ip.is_loopback()
            && !ip.is_unspecified()
        {
            return Ok(ip.to_string());
        }
    }
    Err(ErrorKind::NotFound.into())
}

// 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
// 서브시스템이기도 하다."
/// The replication owner's eDMA request queue exclusively owns this placement.
/// EndpointSlice discovery and its member list execute inside that guest task.
#[derive(Clone)]
pub struct Discovery {
    pub(crate) config: Config,
    members: Option<Membership>,
    expires: i64,
    excluded: BTreeSet<wasm_direct_raft::NodeId>,
    gateway: Option<Gateway>,
}

impl Discovery {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            members: None,
            expires: 0,
            excluded: BTreeSet::new(),
            gateway: None,
        }
    }

    // 교시: "고유 UUID 를 지원하는 경우 그 값을 그대로 사용하고"
    pub(crate) async fn local(&mut self) -> Result<Replica> {
        let address = endpoint(&self.config.member, self.config.peer_port)?;
        Ok(replica_at(address))
    }
}

// 교시: "kv 와 relay 에 shard 와 raft 코드가 존재할 수 없다."
impl Placement for Discovery {
    // 교시: "고가용성(샤딩)과 견고성(RAFT)"
    fn exclude(&mut self, members: &[wasm_direct_raft::NodeId]) {
        self.excluded = members.iter().copied().collect();
    }

    // 교시: "Deployment 의 Pod 들이 자동으로 샤딩과 RAFT 를 이루는 구조다."
    async fn members(&mut self) -> Result<Vec<Replica>> {
        self.current().await?;
        self.members
            .as_ref()
            .ok_or(ErrorKind::NotFound)?
            .members()
            .iter()
            .map(replica)
            .collect()
    }

    async fn locate(&mut self) -> Result<Partition> {
        if self.config.discovery.is_empty()
            || self.config.replicas == 0
            || self.config.peer_port == 0
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
        // 서브시스템이기도 하다."
        // The owning task refreshes membership through members(). All queued
        // partitions use that discovered view through their catalog and voter
        // transitions, including while a retiring member hands over its work.
        if self.members.is_none() {
            self.current().await?;
        }
        // 교시: "래프트 알고리즘은 ... 대표가 사라졌을 때 즉시 재선출하는
        // 역할만 맡는다." Data assignments belong to shared placement state.
        let electors = Electors::current(&self.config.storage).await?;
        self.place(
            wasm_direct_raft::consts::CONTROL_NAMESPACE,
            wasm_direct_raft::consts::CONTROL_KEY,
            electors
                .as_ref()
                .map(|electors| electors.members.as_slice()),
        )
    }
}

impl Discovery {
    async fn current(&mut self) -> Result<()> {
        let now = builtins::clock::wall_clock_now().await?.as_second();
        if self.members.is_none() || now >= self.expires {
            self.refresh(now).await?;
        }
        Ok(())
    }

    // 교시: "Deployment 의 Pod 들이 자동으로 샤딩과 RAFT 를 이루는
    // 구조다."
    async fn refresh(&mut self, now: i64) -> Result<()> {
        // 교시: "서비스 디스커버리는 단일 Service 에 연결된 Endpointslices
        // 들을 활용하는 것으로 구현한다."
        // Reuse the resolved API identity; read all linked slices each round.
        if self.gateway.is_none() {
            self.gateway = Some(Gateway::open(self.config.clone()).await?);
        }
        let endpoints = self.gateway.as_ref().unwrap().endpoints().await?;
        let mut members = Vec::with_capacity(endpoints.len());
        for member in endpoints {
            let address = member.replica.endpoint;
            let endpoint = address.to_string();
            // 교시: "모든 기능이 바로 수행되고"
            // Initial recovery still discovers the complete catalog. A new
            // address joins an established discovery view once its eDMA
            // listener exists, keeping cold guest compilation outside each
            // application's catalog request. RAFT owns every voter change.
            if let Some(previous) = &self.members
                && !previous
                    .members()
                    .iter()
                    .any(|member| member.address == endpoint)
            {
                let Ok(socket) = builtins::socket::connect_tcp(address).await
                else {
                    continue;
                };
                socket.close().await?;
            }
            // The Pod IP provides one identity on the Deployment's address
            // family. A replacement Pod enters through a new membership.
            members.push(Member {
                id: member.replica.id,
                address: endpoint,
            });
        }
        let members =
            Membership::new(members).map_err(|_| ErrorKind::InvalidData)?;
        self.members = Some(members);
        self.expires = now.saturating_add(consts::MEMBER_REFRESH_SECONDS);
        Ok(())
    }

    fn place(
        &self,
        namespace: &[u8],
        key: &[u8],
        cohort: Option<&[u64]>,
    ) -> Result<Partition> {
        let members = self.members.as_ref().ok_or(ErrorKind::NotFound)?;
        let mut replicas = Vec::new();
        // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을
        // 보장해라." Include enough ranked members to skip every excluded
        // identity while retaining the same configured replication count.
        // 교시: "물론 이 역할은 제어 평면이므로 대표가 함"
        // A complete listening replacement cohort takes over through joint
        // consensus. The full peer catalog remains available for catch-up.
        let cohort = cohort.filter(|cohort| {
            members
                .members()
                .iter()
                .filter(|member| {
                    cohort.contains(&member.id)
                        && !self.excluded.contains(&member.id)
                })
                .count()
                >= self.config.replicas
        });
        let count = members.members().len();
        for member in members
            .replicas(namespace, key, count)
            .into_iter()
            .filter(|member| {
                !self.excluded.contains(&member.id)
                    && cohort.is_none_or(|cohort| cohort.contains(&member.id))
            })
            .take(self.config.replicas)
        {
            replicas.push(replica(member)?);
        }
        Ok(Partition {
            // A membership update changes replicas while retaining the
            // namespace/key partition needed by the replication owner.
            id: score(consts::PARTITION_DOMAIN, namespace, key)
                .max(consts::FIRST_ID),
            replicas,
        })
    }
}

fn replica(member: &Member) -> Result<Replica> {
    Ok(Replica {
        id: member.id,
        endpoint: member.address.parse().map_err(|_| ErrorKind::InvalidData)?,
    })
}

// 교시: "고유 UUID 를 지원하는 경우 그 값을 그대로 사용하고"
// Keep the existing voter identity while EndpointSlices supply its address.
pub(crate) fn replica_at(address: SocketAddr) -> Replica {
    let identity = address.ip().to_string();
    Replica {
        id: score(
            consts::MEMBER_DOMAIN,
            consts::MEMBER_NAMESPACE,
            identity.as_bytes(),
        )
        .max(consts::FIRST_ID),
        endpoint: address,
    }
}

fn endpoint(value: &str, port: u16) -> Result<SocketAddr> {
    if let Ok(address) = value.parse::<SocketAddr>() {
        return Ok(address);
    }
    let address = value
        .parse::<IpAddr>()
        .map_err(|_| ErrorKind::InvalidInput)?;
    Ok(SocketAddr::new(address, port))
}
