//! The PE queue command set: the stage task frames the node posts to the
//! first core of a cluster, the record header of each queue entry, the
//! command descriptor of the file of a group and the reply frame.
//!
//! A frame opens with the 16-byte frame header (the signature, the operation,
//! the task identifier and the body length) and spans up to 1,000 bytes; its
//! reply opens with the same header and carries the Status at bytes 15:12.

use ::alloc::vec::Vec;

use ::polytime_core::Result;
use ::wasm_direct_core::error::bail;

use crate::consts::{
    FRAME_HEADER, FRAME_LIMIT, FRAME_WORDS, QUEUE_COMMAND, QUEUE_COPY,
    QUEUE_DESCRIPTOR, QUEUE_INITIALIZE, QUEUE_LOAD, QUEUE_OPCODE_SHIFT,
    QUEUE_PLACE, QUEUE_RECORDS_SHIFT, QUEUE_RUN, QUEUE_RUN_BATCH,
    QUEUE_RUN_CACHED, QUEUE_RUN_COPIES, QUEUE_TRANSFER, QUEUE_WRITE,
    REPLY_LIMIT, REPLY_TICKS, SIGNATURE, TASKS,
};

/// The operation of a stage task frame.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u16)]
#[expect(
    dead_code,
    reason = "the command set stands whole, each entry for the stage rows that take it"
)]
pub(crate) enum Operation {
    Initialize = QUEUE_INITIALIZE,
    Load = QUEUE_LOAD,
    Run = QUEUE_RUN,
    Copy = QUEUE_COPY,
    RunWithCopies = QUEUE_RUN_COPIES,
    RunCached = QUEUE_RUN_CACHED,
    RunBatch = QUEUE_RUN_BATCH,
    Place = QUEUE_PLACE,
}

/// The opcode of the record header of a PE queue entry.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
#[expect(
    dead_code,
    reason = "the command set stands whole, each entry for the stage rows that take it"
)]
pub(crate) enum Opcode {
    /// The node writes a frame and takes a single signed status.
    WriteRequest = QUEUE_WRITE,
    /// The node sends a frame and takes a reply frame.
    CommandRequest = QUEUE_COMMAND,
    /// The core asks the node for a transfer of bytes.
    ElementTransfer = QUEUE_TRANSFER,
}

/// One copy record of a frame: the source, the destination and the bytes.
pub(crate) type Copy = (u64, u64, u64);

/// One stage task frame with its operation and its task identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Frame {
    pub(crate) operation: Operation,
    pub(crate) task: u32,
    pub(crate) bytes: Vec<u8>,
}

impl Opcode {
    /// Answers the record header of an entry of `records` payload records
    /// for the request `identifier`.
    #[expect(
        dead_code,
        reason = "the command set stands whole, each entry for the stage rows that take it"
    )]
    pub(crate) const fn header(self, records: u8, identifier: u32) -> u64 {
        ((self as u64) << QUEUE_OPCODE_SHIFT)
            | ((records as u64) << QUEUE_RECORDS_SHIFT)
            | identifier as u64
    }
}

impl Frame {
    /// Answers the frame of `operation` for `task` over `body`.
    fn new(operation: Operation, task: u32, body: &[u8]) -> Result<Self> {
        let length = FRAME_HEADER + body.len();
        if length > FRAME_LIMIT {
            bail!(InvalidInput, "a {operation:?} frame spans {length} bytes")
        }
        let mut bytes = Vec::with_capacity(length);
        bytes.extend_from_slice(&SIGNATURE.to_le_bytes());
        bytes.extend_from_slice(&(operation as u16).to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&task.to_le_bytes());
        bytes.extend_from_slice(&(body.len() as u32).to_le_bytes());
        bytes.extend_from_slice(body);
        Ok(Self {
            operation,
            task,
            bytes,
        })
    }

    /// Answers the Initialize frame of the cluster of `pe` on card `chip`
    /// beside `peer`, with the poll budget of `ticks` and the program cache
    /// flag.
    pub(crate) fn initialize(
        chip: u32,
        pe: u32,
        peer: u32,
        ticks: u64,
        cache: u64,
    ) -> Result<Self> {
        let mut body = Vec::with_capacity(32);
        for value in [chip, pe, peer, peer] {
            body.extend_from_slice(&value.to_le_bytes());
        }
        body.extend_from_slice(&ticks.to_le_bytes());
        body.extend_from_slice(&cache.to_le_bytes());
        Self::new(Operation::Initialize, 0, &body)
    }

    /// Answers the Load frame of the text of `task`: `bytes` bytes at
    /// `address` in card memory, entered at `entry`.
    pub(crate) fn load(
        task: u32,
        address: u64,
        bytes: u32,
        entry: u32,
    ) -> Result<Self> {
        if !(1..TASKS).contains(&task) || entry >= bytes {
            bail!(InvalidInput, "task {task} takes {bytes} bytes at {entry}")
        }
        let mut body = Vec::with_capacity(16);
        body.extend_from_slice(&address.to_le_bytes());
        body.extend_from_slice(&bytes.to_le_bytes());
        body.extend_from_slice(&entry.to_le_bytes());
        Self::new(Operation::Load, task, &body)
    }

    /// Answers the Run frame of `task` over the argument `words`, or the Run
    /// with Copies frame where `copies` hold copy records.
    pub(crate) fn run(
        task: u32,
        words: &[u64],
        copies: &[Copy],
    ) -> Result<Self> {
        if !(1..TASKS).contains(&task) || words.len() > FRAME_WORDS {
            bail!(InvalidInput, "task {task} takes {} words", words.len())
        }
        let mut body = Vec::new();
        body.extend_from_slice(&(words.len() as u32).to_le_bytes());
        body.extend_from_slice(&(copies.len() as u32).to_le_bytes());
        for word in words {
            body.extend_from_slice(&word.to_le_bytes());
        }
        self::records(&mut body, copies);
        let operation = if copies.is_empty() {
            Operation::Run
        } else {
            Operation::RunWithCopies
        };
        Self::new(operation, task, &body)
    }

    /// Answers the Copy frame of the copy records `copies`.
    #[expect(
        dead_code,
        reason = "the command set stands whole, each entry for the stage rows that take it"
    )]
    pub(crate) fn copy(copies: &[Copy]) -> Result<Self> {
        let mut body = Vec::with_capacity(copies.len() * 24);
        self::records(&mut body, copies);
        Self::new(Operation::Copy, 0, &body)
    }

    /// Answers the Run Cached frame of `task` through the frame cache
    /// `slot`.
    #[expect(
        dead_code,
        reason = "the command set stands whole, each entry for the stage rows that take it"
    )]
    pub(crate) fn run_cached(task: u32, slot: u16) -> Result<Self> {
        Self::new(Operation::RunCached, task, &u64::from(slot).to_le_bytes())
    }

    /// Answers the Run Batch frame of `entries`, each a task and its frame
    /// cache slot, or the Place frame of `entries`, each a task and its
    /// program cache address.
    pub(crate) fn list(
        operation: Operation,
        entries: &[(u32, u32)],
    ) -> Result<Self> {
        let mut body = Vec::with_capacity(8 + entries.len() * 8);
        body.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        body.extend_from_slice(&0_u32.to_le_bytes());
        for &(task, value) in entries {
            let entry = u64::from(task) | (u64::from(value) << 32);
            body.extend_from_slice(&entry.to_le_bytes());
        }
        Self::new(operation, 0, &body)
    }

    /// Answers the command descriptor of the frame for the file of a group:
    /// the address of `buffer` in process memory, which holds the frame at
    /// the post and the reply after the completion, its capacity and the
    /// length of the frame.
    pub(crate) fn descriptor(
        &self,
        buffer: u64,
        capacity: usize,
    ) -> [u8; QUEUE_DESCRIPTOR] {
        let mut descriptor = [0; QUEUE_DESCRIPTOR];
        descriptor[..8].copy_from_slice(&buffer.to_le_bytes());
        let capacity = capacity.min(REPLY_LIMIT) as u16;
        descriptor[8..10].copy_from_slice(&capacity.to_le_bytes());
        let length = self.bytes.len() as u16;
        descriptor[10..12].copy_from_slice(&length.to_le_bytes());
        descriptor
    }

    /// Answers the CNT ticks of the program copy and of the task of the Run
    /// reply frame in `reply`, which the resident loop writes past its
    /// Status.
    pub(crate) fn ticks(reply: &[u8]) -> [u64; 2] {
        [0, 8].map(|k| {
            let at = REPLY_TICKS + k;
            let bytes = reply.get(at..at + 8);
            let ticks = bytes.and_then(|bytes| bytes.try_into().ok());
            ticks.map_or(0, u64::from_le_bytes)
        })
    }

    /// Answers the Status of the reply frame in `reply`, or the error of a
    /// reply of another operation or another task.
    pub(crate) fn reply(&self, reply: &[u8]) -> Result<i32> {
        let word = |at: usize| {
            let bytes = reply.get(at..at + 4).and_then(|b| b.try_into().ok());
            bytes.map(u32::from_le_bytes)
        };
        let operation = word(4).map(|word| word as u16);
        let same = word(0) == Some(SIGNATURE)
            && operation == Some(self.operation as u16)
            && word(8) == Some(self.task);
        match word(12) {
            Some(status) if same && reply.len() <= REPLY_LIMIT => {
                Ok(status as i32)
            }
            _ => {
                bail!(InvalidData, "a reply answers past {:?}", self.operation)
            }
        }
    }
}

/// Writes each copy record of `copies` into `body`.
fn records(body: &mut Vec<u8>, copies: &[Copy]) {
    for &(source, destination, bytes) in copies {
        for value in [source, destination, bytes] {
            body.extend_from_slice(&value.to_le_bytes());
        }
    }
}
