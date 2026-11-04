use alloc::vec::Vec;

use crate::{Index, Term, consts};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct Position {
    pub index: Index,
    pub term: Term,
}

impl Position {
    pub fn at_least(self, other: Self) -> bool {
        // 교시: "견고성(RAFT)"
        // Compare the scalar term before the index in the guest call path.
        self.term > other.term
            || (self.term == other.term && self.index >= other.index)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct Entry {
    pub position: Position,
    #[cfg_attr(
        feature = "serde",
        serde(deserialize_with = "crate::bytes::deserialize")
    )]
    #[cfg_attr(
        feature = "compact",
        serde(serialize_with = "crate::bytes::serialize")
    )]
    pub payload: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AppendError {
    MissingPrevious,
    PreviousTerm,
    Noncontiguous,
    RegressingTerm,
    CommittedConflict,
    PayloadConflict,
    CommitBeyondTail,
    Compacted,
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라 wasm-direct-core
// task spawn + pipe2"
/// A single owner holds the journal and persists changed entries with eDMA
/// before delivering append acknowledgements or committed application values.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct Journal {
    base: Position,
    entries: Vec<Entry>,
    commit: Index,
    // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
    #[cfg_attr(feature = "serde", serde(skip))]
    revision: u64,
}

impl Default for Journal {
    fn default() -> Self {
        Self {
            base: Position {
                index: consts::INITIAL_INDEX,
                term: consts::INITIAL_TERM,
            },
            entries: Vec::new(),
            commit: consts::INITIAL_INDEX,
            revision: consts::INITIAL_INDEX,
        }
    }
}

impl Journal {
    pub fn restore(
        base: Position,
        entries: Vec<Entry>,
        commit: Index,
    ) -> Result<Self, AppendError> {
        contiguous(base, &entries)?;
        let tail = entries.last().map_or(base, |entry| entry.position);
        if commit < base.index || commit > tail.index {
            return Err(AppendError::CommitBeyondTail);
        }
        Ok(Self {
            base,
            entries,
            commit,
            revision: consts::INITIAL_INDEX,
        })
    }

    pub fn base(&self) -> Position {
        self.base
    }

    pub(crate) fn revision(&self) -> u64 {
        self.revision
    }

    pub fn last(&self) -> Position {
        self.entries
            .last()
            .map_or(self.base, |entry| entry.position)
    }

    pub fn committed(&self) -> Index {
        self.commit
    }

    pub fn position(&self, index: Index) -> Option<Position> {
        if index == self.base.index {
            Some(self.base)
        } else {
            self.entry(index).map(|entry| entry.position)
        }
    }

    pub fn entry(&self, index: Index) -> Option<&Entry> {
        let offset = index.checked_sub(self.base.index)?.checked_sub(1)?;
        self.entries.get(usize::try_from(offset).ok()?)
    }

    pub fn entries_from(&self, index: Index) -> Option<&[Entry]> {
        let offset = index.checked_sub(self.base.index)?.checked_sub(1)?;
        self.entries.get(usize::try_from(offset).ok()?..)
    }

    /// Follower append keeps an unchanged suffix and replaces only conflicting
    /// uncommitted entries after a matching previous position.
    pub fn append(
        &mut self,
        previous: Position,
        entries: Vec<Entry>,
        leader_commit: Index,
    ) -> Result<Index, AppendError> {
        let local = self
            .position(previous.index)
            .ok_or(AppendError::MissingPrevious)?;
        if local.term != previous.term {
            return Err(AppendError::PreviousTerm);
        }
        contiguous(previous, &entries)?;
        let accepted = entries
            .last()
            .map_or(previous.index, |entry| entry.position.index);
        let mut replace = entries.len();
        for (offset, incoming) in entries.iter().enumerate() {
            if let Some(current) = self.entry(incoming.position.index) {
                if current.position.term == incoming.position.term {
                    if current.payload != incoming.payload {
                        return Err(AppendError::PayloadConflict);
                    }
                    continue;
                }
                if incoming.position.index <= self.commit {
                    return Err(AppendError::CommittedConflict);
                }
            }
            replace = offset;
            break;
        }
        if replace < entries.len() {
            let first = entries[replace].position.index;
            let offset = usize::try_from(first - self.base.index - 1)
                .map_err(|_| AppendError::Noncontiguous)?;
            self.entries.truncate(offset);
            self.entries.extend(entries.into_iter().skip(replace));
            self.revision = self.revision.wrapping_add(consts::FIRST_INDEX);
        }
        self.commit = self.commit.max(leader_commit.min(accepted));
        Ok(accepted)
    }

    /// Leaders advance only through an entry in their own term.
    pub fn commit(&mut self, index: Index, term: Term) -> bool {
        if index <= self.commit
            || self.position(index).is_none_or(|entry| entry.term != term)
        {
            return false;
        }
        self.commit = index;
        true
    }

    pub fn compact(&mut self, index: Index) -> Result<Position, AppendError> {
        if index < self.base.index {
            return Err(AppendError::Compacted);
        }
        if index > self.commit {
            return Err(AppendError::CommitBeyondTail);
        }
        let base = self.position(index).ok_or(AppendError::MissingPrevious)?;
        let count = usize::try_from(index - self.base.index)
            .map_err(|_| AppendError::Noncontiguous)?;
        self.entries.drain(..count);
        self.base = base;
        self.revision = self.revision.wrapping_add(consts::FIRST_INDEX);
        Ok(base)
    }
}

fn contiguous(
    mut previous: Position,
    entries: &[Entry],
) -> Result<(), AppendError> {
    for entry in entries {
        if previous.index.checked_add(1) != Some(entry.position.index) {
            return Err(AppendError::Noncontiguous);
        }
        if entry.position.term < previous.term {
            return Err(AppendError::RegressingTerm);
        }
        previous = entry.position;
    }
    Ok(())
}
