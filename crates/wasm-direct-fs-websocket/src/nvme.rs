//! NVM command entries use core's sys/device/nvme submission layout.

use crate::wire::{
    COMPLETION, Command, Completion, Entry, MAX_DATA, Reply, SUBMISSION,
    Submission,
};
use alloc::{string::String, vec, vec::Vec};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};

// 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만
// 허용하고, 예외는 없다."
pub use crate::consts::{FLUSH, NVME_PROTOCOL as PROTOCOL, READ, WRITE};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Namespace {
    pub uuid: String,
    pub blocks: u64,
    pub block_size: u32,
}

impl Namespace {
    pub fn validate(&self) -> Result<()> {
        if self.uuid.len() != 36
            || self.blocks == 0
            || !(512..=65536).contains(&self.block_size)
            || !self.block_size.is_power_of_two()
            || self
                .blocks
                .checked_mul(u64::from(self.block_size))
                .is_none()
        {
            bail!(InvalidData, "invalid NVMe namespace geometry");
        }
        Ok(())
    }

    pub fn size(&self) -> u64 {
        self.blocks * u64::from(self.block_size)
    }

    pub fn command(
        &self,
        opcode: u8,
        address: u64,
        blocks: u32,
        flush: bool,
    ) -> Result<Submission> {
        let entry = Submission {
            opcode,
            nsid: 1,
            cdw10: address as u32,
            cdw11: (address >> 32) as u32,
            cdw12: blocks.saturating_sub(1) | (u32::from(flush) << 30),
            ..Submission::default()
        };
        if opcode != FLUSH && !(1..=65536).contains(&blocks) {
            bail!(InvalidInput, "invalid NVMe transfer block count");
        }
        self.transfer(&entry)?;
        Ok(entry)
    }

    pub fn transfer(&self, entry: &Submission) -> Result<usize> {
        if !matches!(entry.opcode, FLUSH | READ | WRITE)
            || entry.flags != 0
            || entry.nsid != 1
            || entry.cdw02 != 0
            || entry.cdw03 != 0
            || entry.mptr != 0
            || entry.dptr != 0
            || entry.cdw08 != 0
            || entry.cdw09 != 0
            || entry.cdw12 & !(0xffff | (1 << 30)) != 0
            || entry.cdw13 != 0
            || entry.cdw14 != 0
            || entry.cdw15 != 0
        {
            bail!(InvalidInput, "invalid NVMe command fields");
        }
        if entry.opcode == FLUSH {
            if entry.cdw10 != 0 || entry.cdw11 != 0 || entry.cdw12 != 0 {
                bail!(InvalidInput, "invalid NVMe flush fields");
            }
            return Ok(0);
        }
        let blocks = u64::from(entry.cdw12 & 0xffff) + 1;
        let address = u64::from(entry.cdw10) | (u64::from(entry.cdw11) << 32);
        let length = blocks * u64::from(self.block_size);
        if address
            .checked_add(blocks)
            .is_none_or(|end| end > self.blocks)
            || length > MAX_DATA as u64
        {
            bail!(InvalidInput, "NVMe transfer exceeds the namespace range");
        }
        Ok(length as usize)
    }
}

impl Command {
    // 교시: "블록 디바이스의 경우, NVMe-over-WebSocket 기술을 통해 공급될
    // 수 있어야 한다." NVM frames carry the 64-byte entry and block bytes.
    pub fn decode_nvme(bytes: Vec<u8>, namespace: &Namespace) -> Result<Self> {
        if bytes.len() < SUBMISSION || bytes.len() > SUBMISSION + MAX_DATA {
            bail!(InvalidData, "invalid NVMe submission length");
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
        let length = namespace.transfer(&entry)?;
        let payload = if entry.opcode == WRITE { length } else { 0 };
        if bytes.len() != SUBMISSION + payload {
            bail!(InvalidData, "NVMe payload differs from its block count");
        }
        Ok(Self {
            entry,
            metadata: Value::Null,
            bytes,
            data_offset: SUBMISSION,
        })
    }

    pub fn encode_nvme(cid: u16, entry: Submission, data: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; SUBMISSION];
        bytes[0] = entry.opcode;
        bytes[2..4].copy_from_slice(&cid.to_le_bytes());
        bytes[4..8].copy_from_slice(&entry.nsid.to_le_bytes());
        bytes[40..44].copy_from_slice(&entry.cdw10.to_le_bytes());
        bytes[44..48].copy_from_slice(&entry.cdw11.to_le_bytes());
        bytes[48..52].copy_from_slice(&entry.cdw12.to_le_bytes());
        bytes.extend_from_slice(data);
        bytes
    }
}

impl Completion {
    pub fn decode_nvme(bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() < COMPLETION || bytes.len() > COMPLETION + MAX_DATA {
            bail!(InvalidData, "invalid NVMe completion length");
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
        if entry.command_specific != 0 || entry.rsvd0 != 0 {
            bail!(InvalidData, "invalid NVMe completion fields");
        }
        Ok(Self {
            entry,
            metadata: Value::Null,
            bytes,
            data_offset: COMPLETION,
        })
    }
}

pub fn complete(mut entry: Entry, result: Result<Reply>) -> Result<Vec<u8>> {
    let data = match result {
        Ok(reply) => reply.data,
        Err(error) => {
            entry.status |= match error.kind() {
                ErrorKind::InvalidInput | ErrorKind::InvalidData => 0x02 << 1,
                _ => 0x06 << 1,
            };
            Vec::new()
        }
    };
    if data.len() > MAX_DATA {
        bail!(InvalidData, "NVMe completion exceeds the transfer bound");
    }
    let mut bytes = Vec::with_capacity(COMPLETION + data.len());
    bytes.extend_from_slice(&0u64.to_le_bytes());
    for value in [entry.sqhead, entry.sqid, entry.cid, entry.status] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes.extend_from_slice(&data);
    Ok(bytes)
}
