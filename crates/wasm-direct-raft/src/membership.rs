use alloc::vec::Vec;

use crate::{Index, NodeId, consts};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MembershipError {
    Empty,
    ZeroId,
    DuplicateId,
}

// 교시: "Deployment 의 Pod 들이 자동으로 샤딩과 RAFT 를 이루는 구조다."
/// Joint changes require a majority in each voter set. The calling owner
/// commits this configuration through its log before installing membership.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct Configuration {
    incoming: Vec<NodeId>,
    outgoing: Vec<NodeId>,
}

impl Configuration {
    pub fn new(
        incoming: Vec<NodeId>,
        outgoing: Vec<NodeId>,
    ) -> Result<Self, MembershipError> {
        if incoming.is_empty() {
            return Err(MembershipError::Empty);
        }
        Ok(Self {
            incoming: ordered(incoming)?,
            outgoing: ordered(outgoing)?,
        })
    }

    pub fn incoming(&self) -> &[NodeId] {
        &self.incoming
    }

    pub fn outgoing(&self) -> &[NodeId] {
        &self.outgoing
    }

    pub fn contains(&self, id: NodeId) -> bool {
        self.incoming.binary_search(&id).is_ok()
            || self.outgoing.binary_search(&id).is_ok()
    }

    pub fn has_quorum(&self, acknowledgements: &[NodeId]) -> bool {
        majority(&self.incoming, acknowledgements)
            && (self.outgoing.is_empty()
                || majority(&self.outgoing, acknowledgements))
    }

    /// The caller applies the current-term rule through Journal::commit.
    pub fn replicated_index(&self, matches: &[(NodeId, Index)]) -> Index {
        let incoming = replicated(&self.incoming, matches);
        if self.outgoing.is_empty() {
            incoming
        } else {
            incoming.min(replicated(&self.outgoing, matches))
        }
    }
}

fn ordered(mut members: Vec<NodeId>) -> Result<Vec<NodeId>, MembershipError> {
    members.sort_unstable();
    if members.first() == Some(&0) {
        return Err(MembershipError::ZeroId);
    }
    if members.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(MembershipError::DuplicateId);
    }
    Ok(members)
}

fn majority(members: &[NodeId], acknowledgements: &[NodeId]) -> bool {
    members
        .iter()
        .filter(|id| acknowledgements.contains(id))
        .count()
        > members.len() / 2
}

fn replicated(members: &[NodeId], matches: &[(NodeId, Index)]) -> Index {
    let mut positions = members
        .iter()
        .map(|id| {
            matches
                .iter()
                .filter(|(member, _)| member == id)
                .map(|(_, index)| *index)
                .max()
                .unwrap_or(consts::INITIAL_INDEX)
        })
        .collect::<Vec<_>>();
    positions.sort_unstable_by(|left, right| right.cmp(left));
    positions
        .get(positions.len() / 2)
        .copied()
        .unwrap_or(consts::INITIAL_INDEX)
}
