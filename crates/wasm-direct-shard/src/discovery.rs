use alloc::{
    collections::BTreeSet,
    string::{String, ToString},
    vec::Vec,
};
use core::net::{IpAddr, SocketAddr};
use wasm_direct_core::{
    builtins, error::ErrorKind, fs, path::PathBuf, result::Result,
};
use wasm_direct_raft::{Operation, Partition, Placement, Replica};

use crate::{Config, Member, Membership, consts, dns, routing::score};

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
/// DNS discovery and its cached member list execute inside that guest task.
#[derive(Clone)]
pub struct Discovery {
    config: Config,
    members: Option<Membership>,
    expires: i64,
    excluded: BTreeSet<wasm_direct_raft::NodeId>,
}

impl Discovery {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            members: None,
            expires: 0,
            excluded: BTreeSet::new(),
        }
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

    async fn locate(&mut self, operation: &Operation) -> Result<Partition> {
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
        self.place(&operation.namespace, &operation.key)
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
        let (mut endpoints, ttl) = if self.config.discovery.starts_with('/') {
            let path = PathBuf::try_from(self.config.discovery.as_str())?;
            let bytes = fs::read(&path).await?;
            let text = core::str::from_utf8(&bytes)
                .map_err(|_| ErrorKind::InvalidData)?;
            let mut endpoints = Vec::new();
            for line in text.lines() {
                let address = line.split('#').next().unwrap_or("").trim();
                if address.is_empty() {
                    continue;
                }
                endpoints.push(endpoint(address, self.config.peer_port)?);
            }
            (endpoints, consts::MEMBER_REFRESH_SECONDS)
        } else {
            let local = endpoint(&self.config.member, self.config.peer_port)?;
            let answer =
                dns::resolve(&self.config.discovery, local.is_ipv6()).await?;
            let endpoints = answer
                .addresses
                .into_iter()
                .map(|address| SocketAddr::new(address, self.config.peer_port))
                .collect();
            (endpoints, i64::from(answer.ttl))
        };
        endpoints.sort_unstable();
        endpoints.dedup();
        let mut members = Vec::with_capacity(endpoints.len());
        for address in endpoints {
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
            let bytes = address.ip().to_string();
            let id = score(
                consts::MEMBER_DOMAIN,
                consts::MEMBER_NAMESPACE,
                bytes.as_bytes(),
            )
            .max(consts::FIRST_ID);
            members.push(Member {
                id,
                address: endpoint,
            });
        }
        let members =
            Membership::new(members).map_err(|_| ErrorKind::InvalidData)?;
        self.members = Some(members);
        self.expires = now.saturating_add(ttl);
        Ok(())
    }

    fn place(&self, namespace: &[u8], key: &[u8]) -> Result<Partition> {
        let members = self.members.as_ref().ok_or(ErrorKind::NotFound)?;
        let mut replicas = Vec::new();
        // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을
        // 보장해라." Include enough ranked members to skip every excluded
        // identity while retaining the same configured replication count.
        let count = self
            .config
            .replicas
            .saturating_add(self.excluded.len());
        for member in members
            .replicas(namespace, key, count)
            .into_iter()
            .filter(|member| !self.excluded.contains(&member.id))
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

fn endpoint(value: &str, port: u16) -> Result<SocketAddr> {
    if let Ok(address) = value.parse::<SocketAddr>() {
        return Ok(address);
    }
    let address = value
        .parse::<IpAddr>()
        .map_err(|_| ErrorKind::InvalidInput)?;
    Ok(SocketAddr::new(address, port))
}
