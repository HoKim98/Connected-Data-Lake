use crate::graph::BlockId;

/// A statically provable function capability.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Capability {
    Wasm = 0,
    Rust = 1,
    Ebpf = 2,
    Xdp = 3,
    Verilog = 4,
    StaticMemory = 5,
    StaticMemoryUpper = 6,
    LinuxSafe = 7,
    StaticClock = 8,
    Accelerator = 9,
    Native = 10,
    Cuda = 11,
    Dpa = 12,
    Ptx = 13,
    P4 = 14,
    LlvmBridge = 15,
}

impl Capability {
    /// Every capability in stable bit order.
    pub const ALL: [Self; 16] = [
        Self::Wasm,
        Self::Rust,
        Self::Ebpf,
        Self::Xdp,
        Self::Verilog,
        Self::StaticMemory,
        Self::StaticMemoryUpper,
        Self::LinuxSafe,
        Self::StaticClock,
        Self::Accelerator,
        Self::Native,
        Self::Cuda,
        Self::Dpa,
        Self::Ptx,
        Self::P4,
        Self::LlvmBridge,
    ];

    #[inline]
    pub const fn bit(self) -> u32 {
        1_u32 << self as u8
    }
}

/// A reason why a capability was not proven.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum RejectionReason {
    Call,
    CompilerEvidence,
    DynamicMemory,
    Float,
    HeapAllocation,
    InvalidGraph,
    MemoryOutOfBounds,
    MissingClock,
    NonPure,
    NonStraightLine,
    Syscall,
    UnboundedLoop,
    UnsupportedInstruction,
}

/// A source-located failed proof obligation.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Rejection {
    pub capability: Capability,
    pub reason: RejectionReason,
    pub block: Option<BlockId>,
    pub instruction: Option<u32>,
}

#[cfg(test)]
mod tests {
    use crate::capability::model::Capability;

    #[test]
    fn assigns_one_bit_to_each_capability() {
        let mut bits = 0_u32;
        for capability in Capability::ALL {
            assert_eq!(bits & capability.bit(), 0);
            bits |= capability.bit();
        }
        assert_eq!(bits.count_ones(), Capability::ALL.len() as u32);
        assert_eq!(bits, ::polyasm::ALWAYS_CAPABILITY_MASK);
    }
}
