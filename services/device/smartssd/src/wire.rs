use wasm_direct_core::primitive::{Primitive, SplitPrimitive, U64Primitive};

/// A decoded 64-byte NVMe submission. Dwords retain their host-independent
/// value.
#[derive(Copy, Clone, Debug)]
pub struct Command(pub [u32; 16]);

impl Command {
    pub fn from_bytes(bytes: &[u8; 64]) -> Self {
        Self(core::array::from_fn(|i| {
            u32::from_le_bytes(
                bytes[i * 4..i * 4 + 4].try_into().expect("NVMe dword"),
            )
        }))
    }

    pub fn opcode(&self) -> u8 {
        self.0[0].low_half().low_half()
    }

    pub fn cid(&self) -> u16 {
        self.0[0].high_half()
    }

    pub fn namespace(&self) -> u32 {
        self.0[1]
    }

    pub fn qword(&self, dword: usize) -> u64 {
        u64::from(self.0[dword]) | u64::from(self.0[dword + 1]) << 32
    }
}

/// NVMe status code and status-code type, before the CQ phase-bit shift.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Status(pub u16);

impl Status {
    pub const ABORTED: Self = Self(0x007);
    pub const FIELD: Self = Self(0x002);
    pub const INACTIVE: Self = Self(0x198);
    pub const INTERNAL: Self = Self(0x006);
    pub const LOG: Self = Self(0x109);
    pub const MAX_ACTIVE: Self = Self(0x193);
    pub const MAX_BYTES: Self = Self(0x194);
    pub const MAX_RANGES: Self = Self(0x191);
    pub const MAX_RANGE_SETS: Self = Self(0x192);
    pub const MEMORY_NAMESPACE: Self = Self(0x18b);
    pub const MEMORY_RANGE: Self = Self(0x18c);
    pub const NAMESPACE: Self = Self(0x00b);
    pub const NO_PROGRAM: Self = Self(0x196);
    pub const OPCODE: Self = Self(0x001);
    pub const OVERLAP: Self = Self(0x197);
    pub const PROGRAM_BUSY: Self = Self(0x199);
    pub const PROGRAM_DATA: Self = Self(0x18e);
    pub const PROGRAM_FIXED: Self = Self(0x19a);
    pub const PROGRAM_INDEX: Self = Self(0x18f);
    pub const PROGRAM_RESOURCES: Self = Self(0x18a);
    pub const PROGRAM_SIZE: Self = Self(0x19b);
    pub const PROGRAM_TYPE: Self = Self(0x190);
    pub const RANGE_BUSY: Self = Self(0x195);
    pub const RANGE_ID: Self = Self(0x18d);
    pub const SUCCESS: Self = Self(0);
    pub const TRANSFER: Self = Self(0x004);
}

#[derive(Copy, Clone, Debug)]
pub struct Completion {
    pub result: u64,
    pub status: Status,
}

impl From<Result<u64, Status>> for Completion {
    fn from(result: Result<u64, Status>) -> Self {
        match result {
            Ok(result) => Self {
                result,
                status: Status::SUCCESS,
            },
            Err(status) => Self { result: 0, status },
        }
    }
}

impl Completion {
    pub fn bytes(
        &self,
        sq_head: u16,
        sq_id: u16,
        cid: u16,
        phase: bool,
    ) -> [u8; 16] {
        let mut out = [0; 16];
        out[..8].copy_from_slice(&self.result.to_le_bytes());
        out[8..10].copy_from_slice(&sq_head.to_le_bytes());
        out[10..12].copy_from_slice(&sq_id.to_le_bytes());
        out[12..14].copy_from_slice(&cid.to_le_bytes());
        out[14..].copy_from_slice(
            &((self.status.0 << 1) | u16::from(phase)).to_le_bytes(),
        );
        out
    }
}

pub(crate) fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(
        bytes[offset..offset + 4].try_into().expect("NVMe dword"),
    )
}
pub(crate) fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(
        bytes[offset..offset + 8].try_into().expect("NVMe qword"),
    )
}

pub(crate) struct Window<'a> {
    offset: u64,
    bytes: &'a mut [u8],
}

impl<'a> Window<'a> {
    pub(crate) fn new(offset: u64, bytes: &'a mut [u8]) -> Self {
        bytes.fill(0);
        Self { offset, bytes }
    }

    pub(crate) fn put(&mut self, at: u64, value: &[u8]) {
        let left = at.max(self.offset);
        let right = at
            .saturating_add(value.len().to_u64())
            .min(self.offset.saturating_add(self.bytes.len().to_u64()));
        if left < right {
            let destination = (left - self.offset).to_usize_or_max();
            let source = (left - at).to_usize_or_max();
            let count = (right - left).to_usize_or_max();
            self.bytes[destination..destination + count]
                .copy_from_slice(&value[source..source + count]);
        }
    }
}
