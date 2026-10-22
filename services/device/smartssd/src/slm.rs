//! Byte-addressed NVMe subsystem local memory over endpoint-owned storage.

use crate::{
    wire::{u32_at, u64_at, Command, Completion, Status},
    Memory,
};

pub const CSI: u8 = 3;
pub const COPY_BYTES: u64 = 1024 * 1024;
pub const COPY_RANGES: usize = 128;
const ADDRESS: Status = Status(0x080);
const COPY_LIMIT: Status = Status(0x183);
const FAST_COPY: Status = Status(0x186);
const OVERLAP: Status = Status(0x187);
const UNREACHABLE: Status = Status(0x188);
const FORMAT: Status = Status(0x10a);

pub struct Namespace {
    id: u32,
}

impl Namespace {
    pub fn new(id: u32) -> Result<Self, Status> {
        if id == 0 || id == u32::MAX {
            return Err(Status::NAMESPACE);
        }
        Ok(Self { id })
    }

    fn extent<M: Memory>(
        memory: &M,
        id: u32,
        start: u64,
        length: u64,
    ) -> Result<(), Status> {
        if (start | length) & 3 != 0 {
            return Err(Status::FIELD);
        }
        let size = memory.length(id).ok_or(Status::FIELD)?;
        if start.checked_add(length).is_none_or(|end| end > size) {
            return Err(ADDRESS);
        }
        Ok(())
    }

    pub fn admin<M: Memory>(
        &self,
        command: &Command,
        data: &mut [u8],
        memory: &mut M,
    ) -> Completion {
        let result = (|| {
            if command.opcode() == 0x80 {
                if command.namespace() != self.id {
                    return Err(Status::NAMESPACE);
                }
                let fields = command.0[10];
                if fields & 0x300f != 0 {
                    return Err(FORMAT);
                }
                // The memory namespace exposes one byte-addressed format.
                // User Data Erase and ordinary Format both clear its contents.
                if (fields >> 9) & 7 > 1 {
                    return Err(Status::FIELD);
                }
                let length = memory.length(self.id).ok_or(Status::NAMESPACE)?;
                let length =
                    usize::try_from(length).map_err(|_| Status::INTERNAL)?;
                memory
                    .bytes(self.id, 0, length)
                    .ok_or(Status::INTERNAL)?
                    .fill(0);
                return Ok(0);
            }
            if command.opcode() != 6 || command.0[11] >> 24 != u32::from(CSI) {
                return Err(Status::FIELD);
            }
            let output = data.get_mut(..4096).ok_or(Status::TRANSFER)?;
            output.fill(0);
            match command.0[10] & 255 {
                5 => {
                    if command.namespace() != self.id {
                        return Err(Status::NAMESPACE);
                    }
                    let length =
                        memory.length(self.id).ok_or(Status::NAMESPACE)?;
                    output[..8].copy_from_slice(&length.to_le_bytes());
                    output[13..21].copy_from_slice(&COPY_BYTES.to_le_bytes());
                    output[21..25]
                        .copy_from_slice(&(COPY_BYTES as u32).to_le_bytes());
                    output[25] = (COPY_RANGES - 1) as u8;
                    output[527] = 0x80;
                }
                6 => output[..4].copy_from_slice(&0x0001_0300u32.to_le_bytes()),
                _ => return Err(Status::FIELD),
            }
            Ok(0)
        })();
        result.into()
    }

    pub fn command<M: Memory>(
        &self,
        command: &Command,
        data: &mut [u8],
        memory: &mut M,
    ) -> Completion {
        let result = (|| {
            if command.namespace() != self.id {
                return Err(Status::NAMESPACE);
            }
            if command.opcode() == 0 {
                return Ok(0);
            }
            let start = command.qword(10);
            let length = u64::from(command.0[12]);
            match command.opcode() {
                1 => self.copy(command, data, memory),
                2 | 4 | 5 => {
                    Self::extent(memory, self.id, start, length)?;
                    let length = usize::try_from(length)
                        .map_err(|_| Status::TRANSFER)?;
                    if command.opcode() != 4 && data.len() < length {
                        return Err(Status::TRANSFER);
                    }
                    let bytes =
                        memory.bytes(self.id, start, length).ok_or(ADDRESS)?;
                    match command.opcode() {
                        2 => data[..length].copy_from_slice(bytes),
                        4 => bytes.fill(0),
                        5 => bytes.copy_from_slice(&data[..length]),
                        _ => unreachable!(),
                    }
                    Ok(0)
                }
                _ => Err(Status::OPCODE),
            }
        })();
        result.into()
    }

    fn copy<M: Memory>(
        &self,
        command: &Command,
        data: &[u8],
        memory: &mut M,
    ) -> Result<u64, Status> {
        let count = (command.0[12] & 255) as usize + 1;
        let format = (command.0[12] >> 8) & 15;
        if format != 4 {
            return Err(Status::FIELD);
        }
        if count > COPY_RANGES || command.qword(2) > COPY_BYTES {
            return Err(COPY_LIMIT);
        }
        let ranges = data.get(..count * 32).ok_or(Status::TRANSFER)?;
        let target = command.qword(10);
        Self::extent(memory, self.id, target, command.qword(2))?;
        let mut total = 0u64;
        for entry in ranges.chunks_exact(32) {
            let source = u32_at(entry, 0);
            let start = u64_at(entry, 8);
            let length = u64::from(u32_at(entry, 16));
            if length > COPY_BYTES {
                return Err(COPY_LIMIT);
            }
            Self::extent(memory, source, start, length)?;
            if !memory.reachable(source, self.id) {
                return Err(UNREACHABLE);
            }
            if entry[23] & 0x80 != 0 {
                return Err(FAST_COPY);
            }
            if source == self.id
                && length != 0
                && command.qword(2) != 0
                && start < target + command.qword(2)
                && target < start + length
            {
                return Err(OVERLAP);
            }
            total = total.checked_add(length).ok_or(COPY_LIMIT)?;
            if total > COPY_BYTES {
                return Err(COPY_LIMIT);
            }
        }
        if total != command.qword(2) {
            return Err(Status::FIELD);
        }
        let mut at = target;
        for entry in ranges.chunks_exact(32) {
            let length = u32_at(entry, 16) as usize;
            memory
                .copy(u32_at(entry, 0), u64_at(entry, 8), self.id, at, length)
                .ok_or(ADDRESS)?;
            at += length as u64;
        }
        Ok(0)
    }
}
