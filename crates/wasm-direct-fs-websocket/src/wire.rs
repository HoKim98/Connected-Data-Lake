//! The queue entries follow core's `sys/device/nvme/{squeue,cqueue}.rs`.
//! Each frame carries one entry, UTF-8 command metadata, then inline data.

use crate::consts::ERROR_STATUSES;
use alloc::{vec, vec::Vec};
use serde_json::Value;
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};

pub use crate::consts::{
    COMPLETION, FILE_COMMAND, FS_PROTOCOL as PROTOCOL, MAX_DATA, MAX_MESSAGE,
    MAX_METADATA, SUBMISSION,
};

/// Submission entry, adapted from core's NVMe submission entry.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C, align(64))]
pub struct Submission {
    pub opcode: u8,
    pub flags: u8,
    pub cid: u16,
    pub nsid: u32,
    pub cdw02: u32,
    pub cdw03: u32,
    pub mptr: u64,
    pub dptr: u64,
    pub cdw08: u32,
    pub cdw09: u32,
    pub cdw10: u32,
    pub cdw11: u32,
    pub cdw12: u32,
    pub cdw13: u32,
    pub cdw14: u32,
    pub cdw15: u32,
}

/// Completion entry, adapted from core's NVMe completion entry.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C, align(16))]
pub struct Entry {
    pub command_specific: u32,
    pub rsvd0: u32,
    pub sqhead: u16,
    pub sqid: u16,
    pub cid: u16,
    pub status: u16,
}

/// One admitted command. Its data remains in the received frame allocation.
pub struct Command {
    pub entry: Submission,
    pub metadata: Value,
    pub(crate) bytes: Vec<u8>,
    pub(crate) data_offset: usize,
}

impl Command {
    pub fn decode(bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() < SUBMISSION || bytes.len() > MAX_MESSAGE {
            bail!(InvalidData, "invalid filesystem submission length");
        }
        let word =
            |at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let entry = Submission {
            opcode: bytes[0],
            flags: bytes[1],
            cid: u16::from_le_bytes(bytes[2..4].try_into().unwrap()),
            nsid: word(4),
            cdw02: word(8),
            cdw03: word(12),
            mptr: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            dptr: u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
            cdw08: word(32),
            cdw09: word(36),
            cdw10: word(40),
            cdw11: word(44),
            cdw12: word(48),
            cdw13: word(52),
            cdw14: word(56),
            cdw15: word(60),
        };
        if entry.opcode != FILE_COMMAND
            || entry.flags != 0
            || entry.nsid != 1
            || entry.cdw02 != 0
            || entry.cdw03 != 0
            || entry.mptr != 0
            || entry.dptr != 0
            || entry.cdw08 != 0
            || entry.cdw09 != 0
            || entry.cdw12 != 0
            || entry.cdw13 != 0
            || entry.cdw14 != 0
            || entry.cdw15 != 0
        {
            bail!(InvalidData, "invalid filesystem submission fields");
        }
        let metadata = entry.cdw10 as usize;
        let data = entry.cdw11 as usize;
        if metadata > MAX_METADATA
            || data > MAX_DATA
            || bytes.len() != SUBMISSION + metadata + data
        {
            bail!(
                InvalidData,
                "filesystem submission payload differs from its lengths"
            );
        }
        let data_offset = SUBMISSION + metadata;
        let metadata: Value =
            serde_json::from_slice(&bytes[SUBMISSION..data_offset])?;
        if !metadata.is_object() {
            bail!(InvalidData, "filesystem command metadata must be an object");
        }
        Ok(Self {
            entry,
            metadata,
            bytes,
            data_offset,
        })
    }

    pub fn data(&self) -> &[u8] {
        &self.bytes[self.data_offset..]
    }

    pub fn size(&self) -> usize {
        self.bytes.len()
    }

    pub fn encode(cid: u16, metadata: &Value, data: &[u8]) -> Result<Vec<u8>> {
        let metadata = serde_json::to_vec(metadata)?;
        if metadata.len() > MAX_METADATA || data.len() > MAX_DATA {
            bail!(
                InvalidInput,
                "filesystem command exceeds the transfer bound"
            );
        }
        let mut bytes = vec![0; SUBMISSION];
        bytes[0] = FILE_COMMAND;
        bytes[2..4].copy_from_slice(&cid.to_le_bytes());
        bytes[4..8].copy_from_slice(&1u32.to_le_bytes());
        bytes[40..44].copy_from_slice(&(metadata.len() as u32).to_le_bytes());
        bytes[44..48].copy_from_slice(&(data.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&metadata);
        bytes.extend_from_slice(data);
        Ok(bytes)
    }
}

pub struct Reply {
    pub metadata: Value,
    pub data: Vec<u8>,
}

pub struct Completion {
    pub entry: Entry,
    pub metadata: Value,
    pub(crate) bytes: Vec<u8>,
    pub(crate) data_offset: usize,
}

impl Completion {
    pub fn decode(bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() < COMPLETION || bytes.len() > MAX_MESSAGE {
            bail!(InvalidData, "invalid filesystem completion length");
        }
        let half =
            |at| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap());
        let entry = Entry {
            command_specific: u32::from_le_bytes(
                bytes[..4].try_into().unwrap(),
            ),
            rsvd0: u32::from_le_bytes(bytes[4..8].try_into().unwrap()),
            sqhead: half(8),
            sqid: half(10),
            cid: half(12),
            status: half(14),
        };
        let metadata = entry.command_specific as usize;
        let data_offset = COMPLETION + metadata;
        if entry.rsvd0 != 0
            || metadata > MAX_METADATA
            || data_offset > bytes.len()
            || bytes.len() - data_offset > MAX_DATA
        {
            bail!(InvalidData, "invalid filesystem completion fields");
        }
        let metadata = serde_json::from_slice(&bytes[COMPLETION..data_offset])?;
        Ok(Self {
            entry,
            metadata,
            bytes,
            data_offset,
        })
    }

    pub fn data(&self) -> &[u8] {
        &self.bytes[self.data_offset..]
    }

    pub fn result(&self) -> Result<()> {
        match self.entry.status & !1 {
            0 => Ok(()),
            status => Err(status_error(status).into()),
        }
    }
}

pub fn complete(mut entry: Entry, result: Result<Reply>) -> Result<Vec<u8>> {
    let reply = match result {
        Ok(reply) => reply,
        Err(error) => {
            entry.status |= error_status(*error.kind())?;
            Reply {
                metadata: Value::Null,
                data: Vec::new(),
            }
        }
    };
    let metadata = serde_json::to_vec(&reply.metadata)?;
    if metadata.len() > MAX_METADATA || reply.data.len() > MAX_DATA {
        bail!(
            InvalidData,
            "filesystem completion exceeds the transfer bound"
        );
    }
    entry.command_specific = metadata.len() as u32;
    let mut bytes =
        Vec::with_capacity(COMPLETION + metadata.len() + reply.data.len());
    bytes.extend_from_slice(&entry.command_specific.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    for value in [entry.sqhead, entry.sqid, entry.cid, entry.status] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes.extend_from_slice(&metadata);
    bytes.extend_from_slice(&reply.data);
    Ok(bytes)
}

// 교시: "Unsupported, Other 같은 코드는 STATUS.md 에서 각각 부재/구현중
// 상태가 아니라면 사용할 수 없다."
// The connection owner retains failures without a filesystem status.
// Only defined protocol statuses cross the completion queue.
fn error_status(kind: ErrorKind) -> Result<u16> {
    ERROR_STATUSES
        .iter()
        .find(|(candidate, _)| *candidate == kind)
        .map(|(_, status)| *status)
        .ok_or_else(|| kind.into())
}

fn status_error(status: u16) -> ErrorKind {
    ERROR_STATUSES
        .iter()
        .find(|(_, candidate)| *candidate == status)
        .map(|(kind, _)| *kind)
        .unwrap_or(ErrorKind::InvalidData)
}
