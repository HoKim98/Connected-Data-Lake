use alloc::{string::String, vec::Vec};

use crate::consts;

pub type NodeId = u64;

// 교시: "Deployment 의 Pod 들이 자동으로 샤딩과 RAFT 를 이루는 구조다."
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct Member {
    pub id: NodeId,
    pub address: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MembershipError {
    Empty,
    ZeroId,
    EmptyAddress,
    DuplicateId,
}

/// Membership belongs to its calling owner task. Discovery replaces the
/// complete routing view after resolving the configured Pod addresses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Membership {
    members: Vec<Member>,
}

impl Membership {
    pub fn new(mut members: Vec<Member>) -> Result<Self, MembershipError> {
        if members.is_empty() {
            return Err(MembershipError::Empty);
        }
        members.sort_unstable_by_key(|member| member.id);
        for (index, member) in members.iter().enumerate() {
            if member.id == 0 {
                return Err(MembershipError::ZeroId);
            }
            if member.address.is_empty() {
                return Err(MembershipError::EmptyAddress);
            }
            if index > 0 && members[index - 1].id == member.id {
                return Err(MembershipError::DuplicateId);
            }
        }
        Ok(Self { members })
    }

    pub fn members(&self) -> &[Member] {
        &self.members
    }

    pub fn member(&self, id: NodeId) -> Option<&Member> {
        self.members
            .binary_search_by_key(&id, |member| member.id)
            .ok()
            .map(|index| &self.members[index])
    }

    // 교시: "token+key 값에 따라 고가용성(샤딩)과 견고성(RAFT)을 보장한다."
    /// KV passes an empty namespace. Relay passes its opaque token bytes.
    /// Length-prefixed components distinguish every namespace/key partition.
    pub fn owner(&self, namespace: &[u8], key: &[u8]) -> &Member {
        let mut owner = &self.members[0];
        let mut priority = score(owner.id, namespace, key);
        for member in &self.members[1..] {
            let candidate = score(member.id, namespace, key);
            if candidate > priority
                || (candidate == priority && member.id > owner.id)
            {
                owner = member;
                priority = candidate;
            }
        }
        owner
    }

    pub fn replicas(
        &self,
        namespace: &[u8],
        key: &[u8],
        count: usize,
    ) -> Vec<&Member> {
        // 교시: "token+key 값에 따라 고가용성(샤딩)과 견고성(RAFT)을 보장한다."
        // Scalar selection retains the same deterministic rendezvous score
        // and node-ID tie break throughout the guest's lowering path.
        let mut selected: Vec<&Member> = Vec::new();
        while selected.len() < count.min(self.members.len()) {
            let mut owner: Option<&Member> = None;
            let mut priority = 0;
            for member in &self.members {
                if selected.iter().any(|previous| previous.id == member.id) {
                    continue;
                }
                let candidate = score(member.id, namespace, key);
                if owner.is_none_or(|previous| {
                    candidate > priority
                        || (candidate == priority && member.id > previous.id)
                }) {
                    owner = Some(member);
                    priority = candidate;
                }
            }
            selected.push(owner.unwrap());
        }
        selected
    }
}

#[inline(never)]
pub(crate) fn score(id: NodeId, namespace: &[u8], key: &[u8]) -> u64 {
    let value = component(consts::SCORE_SEED, namespace);
    let value = component(value, key);
    let mut value = component(value, &id.to_le_bytes());
    value = (value ^ (value >> consts::MIX_SHIFT_FIRST))
        .wrapping_mul(consts::MIX_FIRST);
    value = (value ^ (value >> consts::MIX_SHIFT_SECOND))
        .wrapping_mul(consts::MIX_SECOND);
    value ^ (value >> consts::MIX_SHIFT_LAST)
}

#[inline(never)]
fn component(mut value: u64, bytes: &[u8]) -> u64 {
    let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_le_bytes();
    for byte in length {
        value ^= u64::from(byte);
        value = value.wrapping_mul(consts::SCORE_MULTIPLIER);
    }
    for byte in bytes {
        value ^= u64::from(*byte);
        value = value.wrapping_mul(consts::SCORE_MULTIPLIER);
    }
    value
}
