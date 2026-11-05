// SPDX-License-Identifier: GPL-2.0-or-later
//! Signal declarations shared by the host and Linux admission paths.

#[derive(Copy, Clone, Debug, Default)]
#[repr(C)]
pub struct Condition {
    pub mask: u64,
    pub value: u64,
    /// Inputs occupy 0..5; 5 selects the returned signal word.
    pub argument: u32,
    pub reserved: u32,
}

#[derive(Copy, Clone, Debug, Default)]
#[repr(C)]
pub struct Projection {
    pub mask: u64,
    /// Arguments occupy 0..5; 5 names the returned signal word.
    pub value: u32,
    pub shift: u32,
}

#[derive(Copy, Clone, Debug, Default)]
#[repr(C)]
pub struct Rule {
    pub conditions: [Condition; 4],
    pub projections: [Projection; 4],
    pub expected: u64,
    pub condition_count: u32,
    pub projection_count: u32,
}

pub const MAX_RULES: usize = 64;

/// A combinational selector. Wires 0 and 1 are constants, 2..322 are the
/// five input words in argument order, and subsequent wires are gate outputs.
/// Each gate consumes only constants, inputs, or preceding gate outputs.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
#[repr(C)]
pub struct Gate {
    pub condition: u32,
    pub when_clear: u32,
    pub when_set: u32,
}

pub const CIRCUIT_INPUT_WIRES: usize = 2 + 5 * 64;
pub const MAX_CIRCUIT_GATES: usize = 1048576;
pub const CIRCUIT_REQUEST_BYTES: usize = 360;
pub const CIRCUIT_IOCTL: u32 = 0xc1685303;

impl Rule {
    pub const ENCODED_BYTES: usize = 176;

    /// Portable little-endian declaration, independent of Rust padding.
    pub fn to_le_bytes(self) -> [u8; Self::ENCODED_BYTES] {
        let mut bytes = [0; Self::ENCODED_BYTES];
        for (index, condition) in self.conditions.iter().enumerate() {
            let at = index * 24;
            bytes[at..at + 8].copy_from_slice(&condition.mask.to_le_bytes());
            bytes[at + 8..at + 16]
                .copy_from_slice(&condition.value.to_le_bytes());
            bytes[at + 16..at + 20]
                .copy_from_slice(&condition.argument.to_le_bytes());
            bytes[at + 20..at + 24]
                .copy_from_slice(&condition.reserved.to_le_bytes());
        }
        for (index, projection) in self.projections.iter().enumerate() {
            let at = 96 + index * 16;
            bytes[at..at + 8].copy_from_slice(&projection.mask.to_le_bytes());
            bytes[at + 8..at + 12]
                .copy_from_slice(&projection.value.to_le_bytes());
            bytes[at + 12..at + 16]
                .copy_from_slice(&projection.shift.to_le_bytes());
        }
        bytes[160..168].copy_from_slice(&self.expected.to_le_bytes());
        bytes[168..172].copy_from_slice(&self.condition_count.to_le_bytes());
        bytes[172..176].copy_from_slice(&self.projection_count.to_le_bytes());
        bytes
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::ENCODED_BYTES {
            return None;
        }
        let mut rule = Self::default();
        for (index, condition) in rule.conditions.iter_mut().enumerate() {
            let at = index * 24;
            condition.mask =
                u64::from_le_bytes(bytes[at..at + 8].try_into().ok()?);
            condition.value =
                u64::from_le_bytes(bytes[at + 8..at + 16].try_into().ok()?);
            condition.argument =
                u32::from_le_bytes(bytes[at + 16..at + 20].try_into().ok()?);
            condition.reserved =
                u32::from_le_bytes(bytes[at + 20..at + 24].try_into().ok()?);
        }
        for (index, projection) in rule.projections.iter_mut().enumerate() {
            let at = 96 + index * 16;
            projection.mask =
                u64::from_le_bytes(bytes[at..at + 8].try_into().ok()?);
            projection.value =
                u32::from_le_bytes(bytes[at + 8..at + 12].try_into().ok()?);
            projection.shift =
                u32::from_le_bytes(bytes[at + 12..at + 16].try_into().ok()?);
        }
        rule.expected = u64::from_le_bytes(bytes[160..168].try_into().ok()?);
        rule.condition_count =
            u32::from_le_bytes(bytes[168..172].try_into().ok()?);
        rule.projection_count =
            u32::from_le_bytes(bytes[172..176].try_into().ok()?);
        Some(rule)
    }

    /// A valid stream retains its entire signal word while ready is clear.
    pub fn hold() -> Self {
        let mut rule = Self::default();
        rule.conditions[0] = Condition {
            mask: 1,
            value: 1,
            argument: 0,
            reserved: 0,
        };
        rule.conditions[1] = Condition {
            mask: 1,
            value: 0,
            argument: 1,
            reserved: 0,
        };
        rule.projections[0] = Projection {
            mask: u64::MAX,
            value: 5,
            shift: 0,
        };
        rule.projections[1] = Projection {
            mask: u64::MAX,
            value: 0,
            shift: 0,
        };
        rule.condition_count = 2;
        rule.projection_count = 2;
        rule
    }

    /// The XOR of the two 32-bit fields survives every transition.
    pub fn paired() -> Self {
        let mut rule = Self::default();
        for (index, projection) in rule.projections.iter_mut().enumerate() {
            *projection = Projection {
                mask: u64::from(u32::MAX),
                value: if index < 2 { 5 } else { 0 },
                shift: u32::from(index & 1 != 0) * 32,
            };
        }
        rule.projection_count = 4;
        rule
    }
}

#[derive(Copy, Clone, Debug)]
#[repr(C)]
pub struct Options {
    pub nodes: u32,
    pub paths: u32,
    pub steps: u32,
    pub reserved: u32,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            nodes: 262144,
            paths: 128,
            steps: 1000000,
            reserved: 0,
        }
    }
}

#[derive(Copy, Clone, Debug, Default)]
#[repr(C)]
pub struct Outcome {
    /// 0 accepted, 1 signal violation, 2 unsupported instruction/effect,
    /// 3 resource ceiling, 4 malformed declaration.
    pub status: u32,
    pub instruction: u32,
    pub rule: u32,
    pub nodes: u32,
    pub paths: u32,
    pub steps: u32,
    pub arguments: [u64; 5],
    pub output: u64,
}

/// One synchronous invocation over borrowed rows of five inputs and one output.
/// Row words use little endian; this ioctl record uses native endian.
#[derive(Copy, Clone, Debug, Default)]
#[repr(C)]
pub struct MemoryRequest {
    pub address: u64,
    pub count: u32,
    pub stride: u32,
    pub member: u32,
    pub channel: u32,
    pub output: u64,
    pub completed: u32,
    pub reserved: u32,
}

pub const MEMORY_IOCTL: u32 = 0xc0285302;
pub const MEMORY_ROW_BYTES: usize = 48;

/// Bound work and pinned storage before any row is accessed.
pub fn memory_span(count: u32, stride: u32) -> Option<usize> {
    let count = usize::try_from(count).ok()?;
    let stride = usize::try_from(stride).ok()?;
    if count == 0
        || count > 4096
        || stride < MEMORY_ROW_BYTES
        || stride & 7 != 0
    {
        return None;
    }
    let length = (count - 1)
        .checked_mul(stride)?
        .checked_add(MEMORY_ROW_BYTES)?;
    (length <= 1024 * 1024).then_some(length)
}

/// Progress of one borrowed-memory command. Only a completed output store
/// advances the prefix exposed through the command completion record.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RowCursor {
    count: u32,
    stride: usize,
    length: usize,
    completed: u32,
    output: u64,
}

impl RowCursor {
    pub(crate) fn new(count: u32, stride: u32) -> Option<Self> {
        Some(Self {
            count,
            stride: stride as usize,
            length: memory_span(count, stride)?,
            completed: 0,
            output: 0,
        })
    }

    pub(crate) fn length(&self) -> usize {
        self.length
    }

    pub(crate) fn count(&self) -> u32 {
        self.count
    }

    pub(crate) fn stride(&self) -> usize {
        self.stride
    }

    pub(crate) fn completed(&self) -> u32 {
        self.completed
    }

    pub(crate) fn output(&self) -> u64 {
        self.output
    }

    pub(crate) fn pending(&self) -> bool {
        self.completed < self.count
    }

    pub(crate) fn offset(&self) -> usize {
        self.completed as usize * self.stride
    }

    #[inline]
    fn complete(&mut self, output: u64) {
        self.output = output;
        self.completed += 1;
    }

    /// Read five words, call the retained operation, then publish one word.
    /// The memory owner supplies allocation-relative aligned word access.
    #[inline]
    pub(crate) fn apply(
        &mut self,
        mut read: impl FnMut(usize) -> u64,
        mut write: impl FnMut(usize, u64),
        mut operation: impl FnMut([u64; 5]) -> u64,
    ) -> bool {
        if !self.pending() {
            return false;
        }
        let offset = self.offset();
        let arguments = core::array::from_fn(|word| read(offset + word * 8));
        let output = operation(arguments);
        write(offset + 40, output);
        self.complete(output);
        true
    }
}
