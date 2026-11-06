use alloc::{collections::BTreeMap, string::String, vec::Vec};
use serde::{Deserialize, Serialize};
use wasm_direct_core::{error::ErrorKind, result::Result};

use crate::{consts, plan::Generation, routing::score};

// 교시: "공동 저장 공간 자체의 관리와 토폴로지에 따른 다중 저장
// 공간-인스턴스 역할배치 최적화는 제어 평면이므로 대표가 함"
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Pool {
    pub name: String,
    pub path: String,
    pub nodes: Vec<String>,
    pub zones: Vec<String>,
    pub accessible: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Instance {
    pub id: u64,
    pub incarnation: String,
    pub pod: String,
    pub node: String,
    pub zone: String,
    pub address: String,
}

// 교시: "각 인스턴스는 독자적인 상태 관리를 하지 못 하고, 언제든지 다른
// 인스턴스가 생성 혹은 삭제되어 업무 공간이 달라지더라도 즉시 새로운
// 업무를 맡을 수 있도록 하는 것을 원칙으로 함"
// Slot storage remains authoritative across instance replacements. Placement
// changes the executor, while every executor opens the same shared data.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Assignment {
    pub slot: usize,
    pub pool: String,
    pub path: String,
    pub instance: u64,
    pub incarnation: String,
    pub generation: Generation,
    pub previous: Vec<Publication>,
}

// 교시: "공동 저장 공간 자체의 관리와 토폴로지에 따른 다중 저장
// 공간-인스턴스 역할배치 최적화는 제어 평면이므로 대표가 함"
// A changed placement retains each authoritative publication's shared path.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Publication {
    pub path: String,
    pub generation: Generation,
}

impl Pool {
    fn cost(&self, instance: &Instance) -> Option<u64> {
        if !self.accessible.is_empty()
            && !self.accessible.contains(&instance.node)
        {
            return None;
        }
        Some(if self.nodes.contains(&instance.node) {
            consts::TOPOLOGY_NODE_COST
        } else if self.zones.contains(&instance.zone) {
            consts::TOPOLOGY_ZONE_COST
        } else {
            consts::TOPOLOGY_REMOTE_COST
        })
    }
}

// 교시: "물론 공동 저장 공간 자체의 관리와 토폴로지에 따른 다중 저장
// 공간-인스턴스 역할배치 최적화는 제어 평면이므로 대표가 함"
pub fn assign(
    pools: &[Pool],
    instances: &[Instance],
    current: &[Assignment],
    generation: Generation,
) -> Result<Vec<Assignment>> {
    let mut assignments = Vec::with_capacity(consts::SHARD_SLOTS);
    let mut assigned = BTreeMap::<u64, u64>::new();
    for slot in 0..consts::SHARD_SLOTS {
        let previous = current.iter().find(|entry| entry.slot == slot);
        let pool = previous
            .and_then(|entry| {
                pools.iter().find(|pool| {
                    pool.name == entry.pool
                        && instances
                            .iter()
                            .any(|instance| pool.cost(instance).is_some())
                })
            })
            .or_else(|| {
                pools
                    .iter()
                    .filter(|pool| {
                        instances
                            .iter()
                            .any(|instance| pool.cost(instance).is_some())
                    })
                    .max_by_key(|pool| {
                        score(slot as u64, pool.name.as_bytes(), &[])
                    })
            })
            .ok_or(ErrorKind::NotFound)?;
        let instance = instances
            .iter()
            .filter_map(|instance| {
                pool.cost(instance).map(|cost| {
                    let load = assigned.get(&instance.id).copied().unwrap_or(0);
                    let order = score(
                        instance.id,
                        pool.name.as_bytes(),
                        &(slot as u64).to_le_bytes(),
                    );
                    (instance, (cost, load, u64::MAX - order))
                })
            })
            .min_by_key(|(_, priority)| *priority)
            .map(|(instance, _)| instance)
            .ok_or(ErrorKind::NotFound)?;
        *assigned.entry(instance.id).or_default() += 1;
        let mut earlier = previous
            .map(|entry| entry.previous.clone())
            .unwrap_or_default();
        let generation = match previous {
            Some(entry)
                if entry.instance == instance.id
                    && entry.incarnation == instance.incarnation
                    && entry.path == pool.path =>
            {
                entry.generation
            }
            Some(entry) => {
                earlier.insert(
                    0,
                    Publication {
                        path: entry.path.clone(),
                        generation: entry.generation,
                    },
                );
                generation
            }
            None => generation,
        };
        assignments.push(Assignment {
            slot,
            pool: pool.name.clone(),
            path: pool.path.clone(),
            instance: instance.id,
            incarnation: instance.incarnation.clone(),
            generation,
            previous: earlier,
        });
    }
    Ok(assignments)
}

// 교시: "Gateway API 를 사용해 진입시 자동 분기되도록 샤딩을 연동"
// The same public prefix selects a slot in HTTPRoute and the request owner.
pub fn slot(key: &[u8]) -> usize {
    let index = |byte: u8| {
        consts::ROUTE_ALPHABET
            .iter()
            .position(|value| *value == byte)
    };
    match key {
        [.., first, second] => match (index(*first), index(*second)) {
            (Some(first), Some(second)) => {
                (first * consts::SLOT_MULTIPLIER + second) % consts::SHARD_SLOTS
            }
            _ => score(0, &[], key) as usize % consts::SHARD_SLOTS,
        },
        _ => score(0, &[], key) as usize % consts::SHARD_SLOTS,
    }
}
