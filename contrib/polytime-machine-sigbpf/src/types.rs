// SPDX-License-Identifier: GPL-2.0-or-later
//! Signal declarations shared by the host and Linux admission paths.

#[derive(Copy, Clone, Debug, Default)]
#[repr(C)]
pub struct Condition {
    pub mask: u64,
    pub value: u64,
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

impl Rule {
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
