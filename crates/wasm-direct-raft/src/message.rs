use alloc::vec::Vec;

use crate::{Configuration, Entry, Index, NodeId, Position, Term};

// 교시: "샤딩과 RAFT의 경우, 각각 wasm-direct-shard, wasm-direct-raft crate 로
// library 를 만들어 의존성으로 사용한다."
/// The owner persists term and vote before releasing the corresponding reply.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct HardState {
    pub term: Term,
    pub voted_for: Option<NodeId>,
    pub commit: Index,
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct Envelope {
    pub from: NodeId,
    pub to: NodeId,
    pub message: Message,
}

/// eDMA transports these owned messages; the library performs no host I/O.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub enum Message {
    RequestVote {
        term: Term,
        last: Position,
    },
    Vote {
        term: Term,
        granted: bool,
    },
    // 교시: "고가용성(샤딩)과 견고성(RAFT)"
    Transfer {
        term: Term,
        last: Position,
    },
    Transferred {
        term: Term,
    },
    Append {
        term: Term,
        previous: Position,
        entries: Vec<Entry>,
        commit: Index,
    },
    Appended {
        term: Term,
        accepted: Option<Index>,
        next: Index,
    },
    Snapshot {
        term: Term,
        last: Position,
        configuration: Configuration,
        #[cfg_attr(
            feature = "serde",
            serde(deserialize_with = "crate::bytes::deserialize")
        )]
        #[cfg_attr(
            feature = "compact",
            serde(serialize_with = "crate::bytes::serialize")
        )]
        data: Vec<u8>,
    },
    Installed {
        term: Term,
        last: Position,
    },
    SnapshotChunk {
        term: Term,
        last: Position,
        configuration: Configuration,
        offset: u64,
        #[cfg_attr(
            feature = "serde",
            serde(deserialize_with = "crate::bytes::deserialize")
        )]
        #[cfg_attr(
            feature = "compact",
            serde(serialize_with = "crate::bytes::serialize")
        )]
        data: Vec<u8>,
        done: bool,
    },
    ChunkInstalled {
        term: Term,
        last: Position,
        next: u64,
        complete: bool,
    },
}
