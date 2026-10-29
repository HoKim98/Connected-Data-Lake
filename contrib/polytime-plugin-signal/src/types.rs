// SPDX-License-Identifier: GPL-2.0-or-later
//! Signal declarations shared by the host and Linux admission paths.

#[derive(Copy, Clone, Debug, Default)]
#[repr(C)]
pub(crate) struct Condition {
    pub(crate) mask: u64,
    pub(crate) value: u64,
    /// Inputs occupy 0..5; 5 selects the returned signal word.
    pub(crate) argument: u32,
    pub(crate) reserved: u32,
}

#[derive(Copy, Clone, Debug, Default)]
#[repr(C)]
pub(crate) struct Projection {
    pub(crate) mask: u64,
    /// Arguments occupy 0..5; 5 names the returned signal word.
    pub(crate) value: u32,
    pub(crate) shift: u32,
}

#[derive(Copy, Clone, Debug, Default)]
#[repr(C)]
pub(crate) struct Rule {
    pub(crate) conditions: [Condition; 4],
    pub(crate) projections: [Projection; 4],
    pub(crate) expected: u64,
    pub(crate) condition_count: u32,
    pub(crate) projection_count: u32,
}

/// A combinational selector. Wires 0 and 1 are constants, 2..322 are the
/// five input words in argument order, and subsequent wires are gate outputs.
/// Each gate consumes only constants, inputs, or preceding gate outputs.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
#[repr(C)]
pub(crate) struct Gate {
    pub(crate) condition: u32,
    pub(crate) when_clear: u32,
    pub(crate) when_set: u32,
}

pub(crate) const CIRCUIT_INPUT_WIRES: usize = 2 + 5 * 64;
impl Rule {
    pub(crate) const ENCODED_BYTES: usize = 176;

    /// Portable little-endian declaration, independent of Rust padding.
    pub(crate) fn to_le_bytes(self) -> [u8; Self::ENCODED_BYTES] {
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

    pub(crate) fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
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
    pub(crate) fn hold() -> Self {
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
    pub(crate) fn paired() -> Self {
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
pub(crate) struct Options {
    pub(crate) nodes: u32,
    pub(crate) paths: u32,
    pub(crate) steps: u32,
    pub(crate) reserved: u32,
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
pub(crate) struct Outcome {
    /// 0 accepted, 1 signal violation, 2 unsupported instruction/effect,
    /// 3 resource ceiling, 4 malformed declaration.
    pub(crate) status: u32,
    pub(crate) instruction: u32,
    pub(crate) rule: u32,
    pub(crate) nodes: u32,
    pub(crate) paths: u32,
    pub(crate) steps: u32,
    pub(crate) arguments: [u64; 5],
    pub(crate) output: u64,
}
