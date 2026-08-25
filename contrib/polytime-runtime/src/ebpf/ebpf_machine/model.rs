use crate::hybrid::RegionContext;

pub(super) const MAX_INSTRUCTIONS: usize = 4_096;
pub(super) const MAX_CALL_DEPTH: usize = 8;
pub(super) const MAX_EXECUTED_INSTRUCTIONS: usize = 1_000_000;
pub(super) const NUM_REGISTERS: usize = 11;
pub(super) const STACK_BYTES: usize = 512;
pub(super) const STACK_STORAGE_BYTES: usize = STACK_BYTES * MAX_CALL_DEPTH;
pub(super) const GUEST_BASE: u64 = 0x0000_0001_0000_0000;
pub(super) const STACK_BASE: u64 = 0x4000_0000_0000_0000;

pub(in crate::ebpf) struct Machine<'code, 'context> {
    pub(crate) block: u32,
    pub(crate) call_depth: usize,
    pub(crate) code: &'code [u8],
    pub(crate) conformance: bool,
    pub(crate) context: RegionContext<'context>,
    pub(crate) frames: [CallFrame; MAX_CALL_DEPTH],
    pub(crate) guest_guard_checks: usize,
    pub(crate) initialized: [bool; NUM_REGISTERS],
    pub(crate) input_len: usize,
    pub(crate) pc: usize,
    pub(crate) registers: [u64; NUM_REGISTERS],
    pub(crate) remaining: usize,
    pub(crate) stack: [u8; STACK_STORAGE_BYTES],
    pub(crate) stack_initialized: [bool; STACK_STORAGE_BYTES],
    pub(crate) static_guest_memory: bool,
}

#[derive(Copy, Clone)]
pub(in crate::ebpf) struct CallFrame {
    pub(crate) initialized: [bool; 4],
    pub(crate) registers: [u64; 4],
    pub(crate) return_pc: usize,
    pub(crate) stack_pointer: u64,
}

impl CallFrame {
    pub(super) const EMPTY: Self = Self {
        initialized: [false; 4],
        registers: [0; 4],
        return_pc: 0,
        stack_pointer: STACK_BASE,
    };
}
