//! Structured reasons for rejecting an external instruction image.

use core::fmt;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AdmissionReason {
    Capacity(usize),
    Destination,
    Source,
    WideSource,
    WideIncomplete,
    WideContinuation,
    JumpBounds,
    JumpContinuation,
    InfiniteLoop,
    MissingHelper(u32),
    EndianWidth,
    SubprogramEnd,
    AlreadyLoaded,
    UnknownOpcode(u8),
    AtomicImmediate(i32, u8),
}

/// The instruction and semantic reason retained by a failed adoption.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AdmissionError {
    pub instruction: usize,
    pub reason: AdmissionReason,
}

impl fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pc = self.instruction;
        match self.reason {
            AdmissionReason::UnknownOpcode(opcode) => {
                write!(f, "unknown opcode {opcode:#04x} at PC {pc}")
            }
            AdmissionReason::AtomicImmediate(immediate, opcode) => write!(
                f,
                "Invalid immediate value {immediate} for opcode {opcode:02X}."
            ),
            AdmissionReason::Capacity(limit) => {
                write!(f, "too many instructions (max {limit})")
            }
            AdmissionReason::Destination => {
                write!(f, "invalid destination register at PC {pc}")
            }
            AdmissionReason::Source => {
                write!(f, "invalid source register at PC {pc}")
            }
            AdmissionReason::WideSource => {
                write!(f, "invalid source register for LDDW at PC {pc}")
            }
            AdmissionReason::WideIncomplete => {
                write!(f, "incomplete lddw at PC {pc}")
            }
            AdmissionReason::WideContinuation => {
                write!(f, "invalid lddw second half at PC {pc}")
            }
            AdmissionReason::JumpBounds => {
                write!(f, "jump out of bounds at PC {pc}")
            }
            AdmissionReason::JumpContinuation => {
                write!(f, "jump to middle of lddw at PC {pc}")
            }
            AdmissionReason::InfiniteLoop => {
                write!(f, "infinite loop at PC {pc}")
            }
            AdmissionReason::MissingHelper(ordinal) => {
                write!(f, "call to nonexistent function {ordinal} at PC {pc}")
            }
            AdmissionReason::EndianWidth => {
                write!(f, "invalid endian immediate at PC {pc}")
            }
            AdmissionReason::SubprogramEnd => write!(
                f,
                "sub-program does not end with EXIT or unconditional jump at PC {pc}"
            ),
            AdmissionReason::AlreadyLoaded => {
                write!(
                    f,
                    "code has already been loaded into this VM. Use ubpf_unload_code() if you need to reuse this VM"
                )
            }
        }
    }
}

impl core::error::Error for AdmissionError {}
