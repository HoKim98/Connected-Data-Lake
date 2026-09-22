//! Complete variant inventory of the pinned TUC word serializer, plus DMA_W.
//! Encoding is independently checked for every variant. Encoding availability
//! alone does not establish a valid device schedule or operand-register data.
use crate::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Instruction {
    Nop,
    ImmToSfr {
        operand: u8,
        immediate: u32,
    },
    SetSfrFromRegister([u8; 2]),
    LoadSfrFromMemory(u8),
    LoadSfr([u8; 2]),
    Stall(u8),
    ParallelMemSet([u8; 3]),
    ParallelCopy([u8; 2]),
    LoadTable([u8; 2]),
    LoadRegisterFile([u8; 4]),
    LoadVectorRegisterFile([u8; 4]),
    Execute {
        context: bool,
        main: u8,
        units: u16,
    },
    Wait {
        context: bool,
        selector: u8,
        id: u16,
    },
    Interrupt,
    DmaWide([u8; 4]),
    Profile(u8),
    ProfileImmediate {
        kind: u16,
        id: u16,
    },
    ProfileFlush,
    SetProfileId,
    SetProfileIdImmediate {
        kind: u8,
        context: bool,
        id: u16,
    },
    Add([u8; 3]),
    AddImmediate {
        operands: [u8; 2],
        immediate: u16,
    },
}

fn registers(opcode: u32, operands: &[u8]) -> Result<u32> {
    let mut word = opcode << 25;
    for (&operand, shift) in operands.iter().zip([19, 13, 7, 1]) {
        if operand >= 64 {
            return Err(Error::Invalid("TUC operand exceeds six bits"));
        }
        word |= u32::from(operand) << shift;
    }
    Ok(word)
}

impl Instruction {
    /// Decode one canonical word from the pinned serializer's instruction set.
    /// Re-encoding checks reserved bits as well as operand widths. The result
    /// describes the word; execution also requires its register/SFR schedule.
    pub fn decode(bytes: [u8; 4]) -> Result<Self> {
        use Instruction::*;
        let word = u32::from_le_bytes(bytes);
        let register = |shift: u32| ((word >> shift) & 63_u32) as u8;
        let pair = [register(19), register(13)];
        let triple = [pair[0], pair[1], register(7)];
        let quad = [triple[0], triple[1], triple[2], register(1)];
        let instruction = match word >> 25 {
            0 => Nop,
            1 => ImmToSfr {
                operand: pair[0],
                immediate: word & ((1 << 19) - 1),
            },
            2 => SetSfrFromRegister(pair),
            4 => LoadSfrFromMemory(pair[0]),
            5 => LoadSfr(pair),
            7 => Stall(pair[0]),
            8 => ParallelMemSet(triple),
            10 => ParallelCopy(pair),
            11 => LoadTable(pair),
            12 => LoadRegisterFile(quad),
            13 => LoadVectorRegisterFile(quad),
            16 => Execute {
                context: word & (1 << 24) != 0,
                main: ((word >> 16) & 255) as u8,
                units: (word & 65535) as u16,
            },
            17 => Wait {
                context: word & (1 << 24) != 0,
                selector: ((word >> 16) & 255) as u8,
                id: (word & 65535) as u16,
            },
            18 => Interrupt,
            22 => DmaWide(quad),
            24 => Profile(pair[0]),
            25 => ProfileImmediate {
                kind: ((word >> 16) & 511) as u16,
                id: (word & 65535) as u16,
            },
            26 => ProfileFlush,
            27 => SetProfileId,
            28 => SetProfileIdImmediate {
                kind: ((word >> 17) & 255) as u8,
                context: word & (1 << 16) != 0,
                id: (word & 65535) as u16,
            },
            32 => Add(triple),
            33 => AddImmediate {
                operands: pair,
                immediate: (word & 8191) as u16,
            },
            _ => return Err(Error::Invalid("unknown TUC opcode")),
        };
        if instruction.encode()? != bytes {
            return Err(Error::Invalid("nonzero reserved TUC instruction bits"));
        }
        Ok(instruction)
    }

    /// Encode one little-endian word. Every operand field is range checked;
    /// reserved bits are zero. The caller separately owns queue/register/SFR
    /// state and supplies the architecture-specific operand data and waits.
    pub fn encode(self) -> Result<[u8; 4]> {
        use Instruction::*;
        let word = match self {
            Nop => 0,
            ImmToSfr { operand, immediate } => {
                if immediate >= 1 << 19 {
                    return Err(Error::Invalid(
                        "SFR immediate exceeds 19 bits",
                    ));
                }
                registers(1, &[operand])? | immediate
            }
            SetSfrFromRegister(v) => registers(2, &v)?,
            LoadSfrFromMemory(v) => registers(4, &[v])?,
            LoadSfr(v) => registers(5, &v)?,
            Stall(v) => registers(7, &[v])?,
            ParallelMemSet(v) => registers(8, &v)?,
            ParallelCopy(v) => registers(10, &v)?,
            LoadTable(v) => registers(11, &v)?,
            LoadRegisterFile(v) => registers(12, &v)?,
            LoadVectorRegisterFile(v) => registers(13, &v)?,
            Execute {
                context,
                main,
                units,
            } => {
                (16 << 25)
                    | (u32::from(context) << 24)
                    | (u32::from(main) << 16)
                    | u32::from(units)
            }
            Wait {
                context,
                selector,
                id,
            } => {
                (17 << 25)
                    | (u32::from(context) << 24)
                    | (u32::from(selector) << 16)
                    | u32::from(id)
            }
            Interrupt => 18 << 25,
            DmaWide(v) => registers(22, &v)?,
            Profile(v) => registers(24, &[v])?,
            ProfileImmediate { kind, id } => {
                if kind >= 512 {
                    return Err(Error::Invalid(
                        "profile kind exceeds nine bits",
                    ));
                }
                (25 << 25) | (u32::from(kind) << 16) | u32::from(id)
            }
            ProfileFlush => 26 << 25,
            SetProfileId => 27 << 25,
            SetProfileIdImmediate { kind, context, id } => {
                (28 << 25)
                    | (u32::from(kind) << 17)
                    | (u32::from(context) << 16)
                    | u32::from(id)
            }
            Add(v) => registers(32, &v)?,
            AddImmediate {
                operands,
                immediate,
            } => {
                if immediate >= 8192 {
                    return Err(Error::Invalid(
                        "addition immediate exceeds 13 bits",
                    ));
                }
                registers(33, &operands)? | u32::from(immediate)
            }
        };
        Ok(word.to_le_bytes())
    }
}
