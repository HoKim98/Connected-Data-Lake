use crate::{
    ebpf::{
        ebpf_machine::model::MAX_INSTRUCTIONS,
        isa::{
            self, BPF_ALU, BPF_ALU64, BPF_ATOMIC, BPF_CALL, BPF_CLASS, BPF_DIV,
            BPF_DW, BPF_EXIT, BPF_IMM, BPF_JA, BPF_JMP, BPF_JMP32, BPF_LD,
            BPF_LDX, BPF_MEM, BPF_MEMSX, BPF_MOV, BPF_ST, BPF_STX, BPF_X,
            INSTRUCTION_BYTES, Instruction,
        },
    },
    error::{Error, ErrorKind, Result},
};

/// Decodes the instruction at one program counter.
///
/// The whole eight-byte word is taken in one lookup and destructured, so a
/// counter past the end of the code, or a multiplication that outran `usize`,
/// is answered as a refusal rather than reached as an access. The array
/// pattern also holds [`INSTRUCTION_BYTES`] against the fields it is split
/// into, which makes a changed width a build failure rather than a misread
/// immediate.
pub(super) fn decode(
    code: &[u8],
    pc: usize,
    block: u32,
) -> Result<Instruction> {
    let refused =
        || Error::new(ErrorKind::Trap, crate::consts::NO_LOCATION, block);
    let start = pc.checked_mul(INSTRUCTION_BYTES).ok_or_else(refused)?;
    let end = start.checked_add(INSTRUCTION_BYTES).ok_or_else(refused)?;
    let word: [u8; INSTRUCTION_BYTES] = code
        .get(start..end)
        .and_then(|window| window.try_into().ok())
        .ok_or_else(refused)?;
    let [opcode, registers, offset_low, offset_high, immediate @ ..] = word;
    Ok(Instruction {
        code: opcode,
        dst: registers & 0x0f,
        immediate: i32::from_le_bytes(immediate),
        offset: i16::from_le_bytes([offset_low, offset_high]),
        src: registers >> 4,
    })
}

#[inline]
pub(in crate::ebpf) fn validate_code(code: &[u8], block: u32) -> Result<usize> {
    validate_code_for_abi(code, block, false)
}

pub(super) fn validate_code_for_abi(
    code: &[u8],
    block: u32,
    standard_abi: bool,
) -> Result<usize> {
    let instructions = code.len() / INSTRUCTION_BYTES;
    if code.is_empty()
        || !code.len().is_multiple_of(INSTRUCTION_BYTES)
        || instructions > MAX_INSTRUCTIONS
    {
        return Err(Error::new(
            ErrorKind::UnsupportedInstruction,
            u32::MAX,
            block,
        ));
    }
    let mut pc = 0;
    while pc < instructions {
        let instruction = decode(code, pc, block)?;
        if instruction.code == BPF_LD | BPF_DW | BPF_IMM {
            let high = decode(code, pc + 1, block)?;
            if instruction.src != 0
                || instruction.offset != 0
                || instruction.dst >= 10
                || high.code != 0
                || high.dst != 0
                || high.src != 0
                || high.offset != 0
            {
                return Err(Error::new(
                    ErrorKind::UnsupportedInstruction,
                    u32::MAX,
                    pc as u32,
                ));
            }
            pc += 2;
            continue;
        }
        if !uses_only_defined_fields(instruction, standard_abi) {
            return Err(Error::new(
                ErrorKind::UnsupportedInstruction,
                u32::MAX,
                pc as u32,
            ));
        }
        pc += 1;
    }
    Ok(instructions)
}

fn uses_only_defined_fields(
    instruction: Instruction,
    standard_abi: bool,
) -> bool {
    match instruction.code & BPF_CLASS {
        BPF_ALU | BPF_ALU64 => {
            let operation = instruction.code & 0xf0;
            let register = instruction.code & BPF_X == BPF_X;
            let source_is_valid = if operation == 0xd0 {
                instruction.src == 0
            } else if register {
                instruction.immediate == 0
            } else {
                instruction.src == 0
            };
            let offset_is_valid = match operation {
                BPF_DIV | isa::BPF_MOD => matches!(instruction.offset, 0 | 1),
                BPF_MOV => matches!(instruction.offset, 0 | 8 | 16 | 32),
                _ => instruction.offset == 0,
            };
            let special_is_valid = match operation {
                isa::BPF_NEG => {
                    !register
                        && instruction.src == 0
                        && instruction.immediate == 0
                }
                0xd0 => {
                    matches!(instruction.code, 0xd4 | 0xd7 | 0xdc)
                        && instruction.src == 0
                }
                _ => true,
            };
            source_is_valid
                && offset_is_valid
                && special_is_valid
                && isa::alu(instruction, 1, 1).is_some()
        }
        BPF_JMP | BPF_JMP32 => {
            let operation = instruction.code & 0xf0;
            match operation {
                BPF_EXIT => {
                    instruction.code == BPF_JMP | BPF_EXIT
                        && instruction.dst == 0
                        && instruction.src == 0
                        && instruction.offset == 0
                        && instruction.immediate == 0
                }
                BPF_CALL => match instruction.code {
                    code if code == BPF_JMP | BPF_CALL && !standard_abi => true,
                    code if code == BPF_JMP | BPF_CALL => {
                        instruction.dst == 0
                            && matches!(instruction.src, 0 | 1)
                            && instruction.offset == 0
                    }
                    code if code == BPF_JMP | BPF_CALL | BPF_X => {
                        instruction.src == 0
                            && instruction.offset == 0
                            && instruction.immediate == 0
                    }
                    _ => false,
                },
                BPF_JA => match instruction.code {
                    code if code == BPF_JMP | BPF_JA => {
                        instruction.dst == 0
                            && instruction.src == 0
                            && instruction.immediate == 0
                    }
                    code if code == BPF_JMP32 | BPF_JA => {
                        instruction.dst == 0
                            && instruction.src == 0
                            && instruction.offset == 0
                    }
                    _ => false,
                },
                operation => {
                    let register = instruction.code & BPF_X == BPF_X;
                    let source_is_valid = if register {
                        instruction.immediate == 0
                    } else {
                        instruction.src == 0
                    };
                    source_is_valid && isa::jump(operation, 0, 0, 64).is_some()
                }
            }
        }
        BPF_LDX => {
            instruction.immediate == 0
                && (isa::memory_width(instruction.code, BPF_LDX | BPF_MEM)
                    .is_some()
                    || isa::memory_width(instruction.code, BPF_LDX | BPF_MEMSX)
                        .is_some())
        }
        BPF_ST => {
            instruction.src == 0
                && isa::memory_width(instruction.code, BPF_ST | BPF_MEM)
                    .is_some()
        }
        BPF_STX => {
            let atomic = instruction.code & 0xe0 == BPF_ATOMIC;
            (atomic || instruction.immediate == 0)
                && if atomic {
                    isa::memory_width(instruction.code, BPF_STX | BPF_ATOMIC)
                        .is_some()
                } else {
                    isa::memory_width(instruction.code, BPF_STX | BPF_MEM)
                        .is_some()
                }
        }
        _ => false,
    }
}
