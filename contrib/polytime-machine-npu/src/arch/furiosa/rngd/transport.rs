//! Direct encodings of the published RNGD driver ring and PDMA ABI.
//! These are transport words, not tensor instruction opcodes.

use crate::{Error, Result};

pub const SUBMISSION_RING: usize = 127;
pub const COMPLETION_RING: usize = 255;
pub const MAX_PAYLOAD_WORDS: u8 = 125;

/// Installed RNGD driver PE IPC command. The driver adds its own ring header
/// and replaces the buffer contents with the firmware response before CQE.
/// The CQE result is status, not the response length; decode the firmware frame
/// to determine its length. Keep the writable buffer alive until completion.
///
/// Requiring whole words prevents the driver from padding a partial final
/// word with unspecified allocation contents. Capacity must cover the largest
/// expected response as well as the input; that protocol-specific bound is the
/// caller's responsibility.
pub fn ipc_command(
    buffer: u64,
    capacity: u16,
    input: u16,
) -> Result<(u32, [u8; 16])> {
    if buffer == 0
        || !buffer.is_multiple_of(8)
        || input == 0
        || !input.is_multiple_of(8)
        || !capacity.is_multiple_of(8)
        || capacity < input
        || input > u16::from(MAX_PAYLOAD_WORDS) * 8
        || buffer.checked_add(u64::from(capacity)).is_none()
    {
        return Err(Error::Invalid("invalid RNGD PE IPC buffer"));
    }
    let mut command = [0; 16];
    command[..8].copy_from_slice(&buffer.to_le_bytes());
    command[8..10].copy_from_slice(&capacity.to_le_bytes());
    command[10..12].copy_from_slice(&input.to_le_bytes());
    Ok((0, command))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub id: u32,
    pub words: u8,
}

impl Entry {
    pub fn submission(self) -> Result<[u8; 8]> {
        if self.words > MAX_PAYLOAD_WORDS {
            return Err(Error::Invalid(
                "RNGD submission exceeds 125 payload words",
            ));
        }
        Ok(
            (u64::from(self.id)
                | (u64::from(self.words) << 48)
                | (1_u64 << 56))
                .to_le_bytes(),
        )
    }

    pub fn completion(bytes: [u8; 8], expected_id: u32) -> Result<Self> {
        if bytes[4..6] != [0, 0] || bytes[7] != 1 || bytes[6] != 3 {
            return Err(Error::Invalid("invalid RNGD completion header"));
        }
        let id = u32::from_le_bytes(bytes[..4].try_into().expect("four bytes"));
        if id != expected_id {
            return Err(Error::Invalid("RNGD completion request ID mismatch"));
        }
        Ok(Self { id, words: 3 })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    HostToDevice,
    DeviceToHost,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostMemory {
    Pageable,
    DmaBuf(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    pub source: u64,
    pub destination: u64,
    pub bytes: u64,
}

impl Segment {
    pub fn encode(self) -> Result<[u8; 24]> {
        if self.bytes == 0
            || self.source.checked_add(self.bytes).is_none()
            || self.destination.checked_add(self.bytes).is_none()
        {
            return Err(Error::Invalid("empty or overflowing PDMA segment"));
        }
        let mut bytes = [0; 24];
        bytes[..8].copy_from_slice(&self.source.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.destination.to_le_bytes());
        bytes[16..].copy_from_slice(&self.bytes.to_le_bytes());
        Ok(bytes)
    }
}

/// io_uring URING_CMD operation and its sixteen inlined payload bytes.
pub fn dma_command(
    direction: Direction,
    host: HostMemory,
    count: u32,
    descriptors: u64,
) -> Result<(u32, [u8; 16])> {
    if count == 0 || descriptors == 0 || !descriptors.is_multiple_of(8) {
        return Err(Error::Invalid(
            "PDMA requires a nonempty aligned descriptor array",
        ));
    }
    let mut bytes = [0; 16];
    let opcode = match (host, direction) {
        (HostMemory::Pageable, Direction::DeviceToHost) => 0,
        (HostMemory::Pageable, Direction::HostToDevice) => 1,
        (HostMemory::DmaBuf(_), Direction::DeviceToHost) => 3,
        (HostMemory::DmaBuf(_), Direction::HostToDevice) => 4,
    };
    match host {
        HostMemory::Pageable => {
            bytes[..8].copy_from_slice(&u64::from(count).to_le_bytes())
        }
        HostMemory::DmaBuf(fd) => {
            if i32::try_from(fd).is_err() {
                return Err(Error::Invalid(
                    "PDMA dma-buf descriptor exceeds i32",
                ));
            }
            bytes[..4].copy_from_slice(&fd.to_le_bytes());
            bytes[4..8].copy_from_slice(&count.to_le_bytes());
        }
    }
    bytes[8..].copy_from_slice(&descriptors.to_le_bytes());
    Ok((opcode, bytes))
}
