//! Stable bytes at the boundary between an emitter and a Linux loader.

use ::alloc::vec::Vec;
use ::polytime_machine_ebpf::{INSTRUCTION_BYTES, Insn};
use ::wasm_direct_core::{error::bail, result::Result};

/// One complete eBPF instruction image.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Program {
    instructions: Vec<Insn>,
}

impl Program {
    /// Takes already decoded eBPF words.
    #[inline]
    pub fn from_instructions(instructions: Vec<Insn>) -> Result<Self> {
        if instructions.is_empty() {
            bail!(InvalidInput, "an eBPF program cannot be empty")
        }
        Ok(Self { instructions })
    }

    /// Decodes the exact eight-byte kernel instruction layout.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            bail!(InvalidInput, "an eBPF program cannot be empty")
        }
        if !bytes.len().is_multiple_of(INSTRUCTION_BYTES) {
            bail!(
                InvalidData,
                "an eBPF image has {} trailing byte(s)",
                bytes.len() % INSTRUCTION_BYTES,
            )
        }
        let mut instructions =
            Vec::with_capacity(bytes.len() / INSTRUCTION_BYTES);
        for encoded in bytes.chunks_exact(INSTRUCTION_BYTES) {
            let encoded: [u8; INSTRUCTION_BYTES] =
                encoded.try_into().map_err(|_| {
                    ::wasm_direct_core::error::Error::from_kind(
                        ::wasm_direct_core::error::ErrorKind::InvalidData,
                    )
                })?;
            instructions.push(Insn::from_bytes(encoded));
        }
        Ok(Self { instructions })
    }

    /// Answers the words exactly as the emitter wrote them.
    #[inline]
    pub fn instructions(&self) -> &[Insn] {
        &self.instructions
    }

    /// Encodes the exact bytes Linux and the userspace machine share.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(
            self.instructions.len().saturating_mul(INSTRUCTION_BYTES),
        );
        for instruction in &self.instructions {
            bytes.extend_from_slice(&instruction.bytes());
        }
        bytes
    }
}

#[cfg(test)]
mod tests {
    use ::alloc::vec;

    use super::Program;
    use ::polytime_machine_ebpf::Insn;

    #[test]
    fn instruction_image_round_trips_without_host_endian_conversion() {
        let instructions = vec![
            Insn {
                opcode: 0xb7,
                registers: 0,
                offset: 0,
                immediate: 42,
            },
            Insn {
                opcode: 0x95,
                registers: 0,
                offset: 0,
                immediate: 0,
            },
        ];
        let program = Program::from_instructions(instructions.clone())
            .expect("the control program is nonempty");
        let decoded = Program::decode(&program.encode())
            .expect("the encoded control program decodes");

        assert_eq!(decoded.instructions(), instructions);
    }

    #[test]
    fn partial_instruction_is_refused() {
        assert!(Program::decode(&[0_u8; 9]).is_err());
    }
}
