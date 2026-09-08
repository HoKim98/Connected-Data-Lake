//! Portable instruction words and their owned Linux data relocations.

use ::alloc::vec::Vec;
use ::polytime_machine_ebpf::{INSTRUCTION_BYTES, Insn};
use ::wasm_direct_core::{error::bail, result::Result};

/// A data address at one complete native `LD_IMM64` pair.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MapValueRelocation {
    /// Index of the first eight-byte native instruction, after all sizing.
    pub instruction: usize,
    /// Byte offset within the owned linked data, never a host address or fd.
    pub data_offset: u32,
}

/// The single contiguous data allocation referenced by an emitted program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkedData {
    /// Initial value of the allocation, including any linker padding.
    pub bytes: Vec<u8>,
    /// Sorted, nonoverlapping native address sites.
    pub relocations: Vec<MapValueRelocation>,
}

/// Named inputs for an instruction image with owned linked data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkedProgram {
    /// Native instruction words with zeroed scalar `LD_IMM64` placeholders.
    pub instructions: Vec<Insn>,
    /// Data bytes and the exact native sites referring to them.
    pub data: LinkedData,
}

/// One complete eBPF program; descriptors never occur in its stored image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    instructions: Vec<Insn>,
    data: Option<LinkedData>,
}

impl Program {
    /// Takes self-contained raw eBPF words, without external resources.
    #[inline]
    pub fn from_instructions(instructions: Vec<Insn>) -> Result<Self> {
        validate_instructions(&instructions)?;
        Ok(Self {
            instructions,
            data: None,
        })
    }

    /// Takes all data and address sites before any Linux resources exist.
    pub fn linked(request: LinkedProgram) -> Result<Self> {
        let LinkedProgram { instructions, data } = request;
        validate_instructions(&instructions)?;
        if data.bytes.is_empty() || data.bytes.len() > i32::MAX as usize {
            bail!(
                InvalidInput,
                "linked data must fit a nonempty Linux map value"
            )
        }
        let mut previous_end = 0;
        for relocation in &data.relocations {
            let Some(pair) = instructions
                .get(relocation.instruction..)
                .and_then(|tail| tail.get(..2))
            else {
                bail!(
                    InvalidInput,
                    "data relocation has no complete native pair"
                )
            };
            if relocation.instruction < previous_end
                || pair[0].opcode != 0x18
                || pair[0].immediate != 0
                || pair[1] != Insn::EMPTY
                || relocation.data_offset as usize >= data.bytes.len()
            {
                bail!(
                    InvalidInput,
                    "data relocation is overlapping, polluted, or outside its allocation"
                )
            }
            previous_end = relocation.instruction + 2;
        }
        Ok(Self {
            instructions,
            data: Some(data),
        })
    }

    /// Decodes raw eight-byte instructions or this machine's ELF64 object.
    ///
    /// A linked artifact is an `EM_BPF` relocatable ELF with `.text`, `.data`,
    /// and `R_BPF_64_64` relocations. Other ELF profiles are refused.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.starts_with(b"\x7fELF") {
            return super::object::decode(bytes);
        }
        Self::from_instructions(decode_instructions(bytes)?)
    }

    /// Answers the unbound native words; data sites remain canonical zeros.
    #[inline]
    pub fn instructions(&self) -> &[Insn] {
        &self.instructions
    }

    /// Answers data and relocations owned by this artifact, if any.
    #[inline]
    pub fn linked_data(&self) -> Option<&LinkedData> {
        self.data.as_ref()
    }

    /// Serializes the entire artifact without process-local descriptors.
    ///
    /// Data-free programs retain the kernel's raw eight-byte word format.
    /// Programs with data use one ELF64 object containing every data byte
    /// and relocation; no sidecar or discarded metadata is permitted.
    pub fn encode(&self) -> Vec<u8> {
        if let Some(data) = &self.data {
            return super::object::encode(self, data);
        }
        self.instructions.iter().flat_map(Insn::bytes).collect()
    }
}

pub(super) fn decode_instructions(bytes: &[u8]) -> Result<Vec<Insn>> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(INSTRUCTION_BYTES) {
        bail!(
            InvalidData,
            "an eBPF image must contain complete native words"
        )
    }
    let mut instructions = Vec::with_capacity(bytes.len() / INSTRUCTION_BYTES);
    for encoded in bytes.chunks_exact(INSTRUCTION_BYTES) {
        let encoded: [u8; INSTRUCTION_BYTES] =
            encoded.try_into().map_err(|_| {
                ::wasm_direct_core::error::Error::from_kind(
                    ::wasm_direct_core::error::ErrorKind::InvalidData,
                )
            })?;
        instructions.push(Insn::from_bytes(encoded));
    }
    Ok(instructions)
}

fn validate_instructions(instructions: &[Insn]) -> Result<()> {
    if instructions.is_empty() {
        bail!(InvalidInput, "an eBPF program cannot be empty")
    }
    let mut instruction = 0;
    while instruction < instructions.len() {
        let word = instructions[instruction];
        if word.opcode == 0x18 {
            let Some(continuation) = instructions.get(instruction + 1) else {
                bail!(InvalidInput, "LD_IMM64 is missing its continuation")
            };
            // Register nibbles are inspected only at the raw encoding boundary.
            if word.registers & 0xf0 != 0
                || word.registers & 0x0f > 9
                || word.offset != 0
                || continuation.opcode != 0
                || continuation.registers != 0
                || continuation.offset != 0
            {
                bail!(
                    InvalidInput,
                    "an artifact cannot carry a bound fd, pseudo address, or malformed LD_IMM64"
                )
            }
            instruction += 2;
        } else {
            instruction += 1;
        }
    }
    Ok(())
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
