//! Linux skb packet-load register preservation and representable offsets.
//!
//! An ABS/IND instruction destroys the kernel's caller-saved register state.
//! PolyASM only writes its named answer. After branch relocation, a backward
//! liveness fixed point identifies the other values that cross each packet
//! load. Only those values are spilled: saving an uninitialized eBPF register
//! would itself be rejected by the kernel verifier. The seven preservation
//! slots and one index slot occupy the bottom 64 bytes of the BPF frame,
//! outside a guest's declared frame. No packet emitter chooses an origin or a
//! width here.
//!
//! Data ABS offsets are representable from zero through `i32::MAX`. MAC and
//! network ABS offsets are representable from zero through `0x000f_ffff`;
//! each emitter encodes its own fixed Linux negative-offset origin. IND
//! offsets need a dominating numeric range proof inside the same record.
//! Constants, register moves, nonnegative immediate masks and logical right
//! shifts provide that proof. Unproved control-flow joins and offsets outside
//! the fixed origin's range are refused instead of truncated or redirected.
//! The generic signed packet address space is wider than Linux's ABS/IND
//! encoding, so these refusals are part of this machine's current boundary.
//!
//! PacketDataStart and PacketDataEnd use the Linux XDP context ABI. They are
//! emitted as the context-field loads the XDP verifier turns into full-width
//! packet pointers. The skb-only ABS/IND family does not belong in an XDP
//! program; the kernel-mode tests exercise both program-type boundaries.
//!
//! PacketDataRange compares the original full-width boundaries and a checked
//! unsigned prefix in eight fixed instructions. Its private register holds
//! the candidate end; only the named answer is overwritten. Native unsigned
//! branches reject reversed windows, wrapping sums and short prefixes before
//! writing canonical zero or one. Linux limits packet range proofs to 65535
//! bytes, so wider constants are refused before any instruction is written.
//! The caller retains the original pointer through native moves, typed stack
//! spills and BPF calls. A scalar or reloaded pointer gains no verifier proof.

use ::polyasm_format::register::Register;
use ::polytime_core::Result;
use ::wasm_direct_core::error::bail;

use crate::Insn;

pub(crate) const EMPTY_SLOT: Insn = Insn {
    opcode: 0x05,
    registers: 0,
    offset: 0,
    immediate: 0,
};

pub(crate) const RANGE_SLOTS: usize = 8;

pub(crate) struct Holding {
    pub register: Register,
    pub registers: usize,
}

pub(crate) fn held(holding: Holding) -> Result<Register> {
    if usize::from(holding.register.number()) >= holding.registers
        || holding.register >= Register::R10
    {
        bail!(
            InvalidInput,
            "the packet operand names no writable eBPF register"
        )
    }
    Ok(crate::abi::REGISTERS[usize::from(holding.register.number())])
}

pub(crate) struct Absolute {
    pub displacement: i32,
    pub maximum: i32,
    pub bias: i32,
}

pub(crate) fn absolute(absolute: Absolute) -> Result<i32> {
    if !(0..=absolute.maximum).contains(&absolute.displacement) {
        bail!(
            Unsupported,
            "the fixed packet origin cannot encode displacement {} with Linux ABS",
            absolute.displacement
        )
    }
    absolute
        .displacement
        .checked_add(absolute.bias)
        .ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "packet displacement overflow"
            )
        })
}

#[derive(Copy, Clone, Debug)]
pub(crate) struct Record {
    pub first: usize,
    pub answer: Register,
    pub context: Register,
    pub offset: Option<Register>,
    pub maximum_offset: i64,
}

pub(crate) struct Resolving<'a> {
    pub code: &'a mut [Insn],
    pub records: &'a [Option<Record>],
    pub frame_peak: u32,
    pub first: usize,
}

fn bit(register: Register) -> u16 {
    1_u16 << register.number()
}

fn source(instruction: Insn) -> Register {
    Register::named(instruction.source()).unwrap_or(Register::R31)
}

fn destination(instruction: Insn) -> Register {
    Register::named(instruction.destination()).unwrap_or(Register::R31)
}

fn used(register: Register) -> u16 {
    if register <= Register::R10 {
        bit(register)
    } else {
        0
    }
}

struct Effects {
    reads: u16,
    writes: u16,
}

fn effects(instruction: Insn) -> Effects {
    let destination = used(destination(instruction));
    let source = used(source(instruction));
    let register_source = instruction.opcode & 8 != 0;
    let operation = instruction.opcode & 0xf0;
    let (reads, writes) = match instruction.opcode & 7 {
        // The second word of LD_IMM64 is data, not a write to R0.
        0 if instruction.opcode == 0 => (0, 0),
        0 if instruction.opcode & 0xe0 == 0 => (0, destination),
        0 => (bit(Register::R6) | source, 0x3f),
        1 => (source, destination),
        2 => (destination, 0),
        3 => {
            let atomic_answer = match instruction.opcode & 0xe0 {
                0xc0 if instruction.immediate == 0xf1 => bit(Register::R0),
                0xc0 if instruction.immediate & 1 != 0 => source,
                _ => 0,
            };
            let compared = if instruction.opcode & 0xe0 == 0xc0
                && instruction.immediate == 0xf1
            {
                bit(Register::R0)
            } else {
                0
            };
            (destination | source | compared, atomic_answer)
        }
        4 | 7 => {
            let rhs = if register_source && operation != 0xd0 {
                source
            } else {
                0
            };
            let lhs = if operation == 0xb0 { 0 } else { destination };
            (lhs | rhs, destination)
        }
        5 | 6 => match operation {
            0x80 => (0x3e, 0x3f),
            0x90 => (bit(Register::R0), 0),
            0 => (0, 0),
            _ => (destination | if register_source { source } else { 0 }, 0),
        },
        _ => (0, 0),
    };
    Effects { reads, writes }
}

fn jump_target(index: usize, instruction: Insn) -> Option<usize> {
    let distance = if instruction.opcode == 0x06 {
        i64::from(instruction.immediate)
    } else {
        i64::from(instruction.offset)
    };
    usize::try_from(index as i64 + 1 + distance).ok()
}

struct Range {
    minimum: i64,
    maximum: i64,
}

/// A straight-line numeric proof refuses branch joins instead of assuming
/// that a value last emitted is the value every execution will observe.
fn range_before(
    code: &[Insn],
    before: usize,
    register: Register,
) -> Option<Range> {
    let mut wanted = register;
    let mut index = before;
    while index > 0 {
        index -= 1;
        let instruction = code[index];
        if matches!(instruction.opcode & 7, 5 | 6) {
            if instruction == EMPTY_SLOT {
                continue;
            }
            return None;
        }
        // A transfer from any earlier block into this straight-line suffix
        // means that the preceding definition is not a dominance proof.
        if code[..index].iter().enumerate().any(|(at, instruction)| {
            matches!(instruction.opcode & 7, 5 | 6)
                && !matches!(instruction.opcode & 0xf0, 0x80 | 0x90)
                && jump_target(at, *instruction) == Some(index + 1)
        }) {
            return None;
        }
        if effects(instruction).writes & bit(wanted) == 0 {
            continue;
        }
        if destination(instruction) != wanted {
            return None;
        }
        if code.iter().enumerate().any(|(at, branch)| {
            matches!(branch.opcode & 7, 5 | 6)
                && !matches!(branch.opcode & 0xf0, 0x80 | 0x90)
                && (at < index || at >= before)
                && jump_target(at, *branch)
                    .is_some_and(|target| target > index && target <= before)
        }) {
            return None;
        }
        return match instruction.opcode {
            0xb7 => Some(Range {
                minimum: i64::from(instruction.immediate),
                maximum: i64::from(instruction.immediate),
            }),
            0xb4 => Some(Range {
                minimum: i64::from(instruction.immediate as u32),
                maximum: i64::from(instruction.immediate as u32),
            }),
            0xbf => {
                wanted = source(instruction);
                range_before(code, index, wanted)
            }
            0x18 => {
                let high = code.get(index + 1)?.immediate as u32;
                let value = ((u64::from(high) << 32)
                    | u64::from(instruction.immediate as u32))
                    as i64;
                Some(Range {
                    minimum: value,
                    maximum: value,
                })
            }
            0xbc => Some(Range {
                minimum: 0,
                maximum: i64::from(u32::MAX),
            }),
            0x54 | 0x57 if instruction.immediate >= 0 => Some(Range {
                minimum: 0,
                maximum: i64::from(instruction.immediate),
            }),
            0x74 if (0..32).contains(&instruction.immediate) => Some(Range {
                minimum: 0,
                maximum: i64::from(u32::MAX >> instruction.immediate),
            }),
            0x77 if (1..64).contains(&instruction.immediate) => Some(Range {
                minimum: 0,
                maximum: (u64::MAX >> instruction.immediate) as i64,
            }),
            _ => None,
        };
    }
    None
}

pub(crate) fn resolve<const SLOTS: usize>(
    resolving: Resolving<'_>,
) -> Result<u32> {
    let Resolving {
        code,
        records,
        frame_peak,
        first,
    } = resolving;
    if records.is_empty() {
        return Ok(frame_peak);
    }
    if frame_peak > 448 {
        bail!(
            Unsupported,
            "skb packet loads leave at most 448 bytes for the guest frame"
        )
    }
    if code.len() > SLOTS {
        bail!(OutOfMemory, "packet liveness exceeds the instruction arena")
    }
    for (index, instruction) in code.iter().copied().enumerate().skip(first) {
        if records
            .iter()
            .flatten()
            .any(|record| (record.first..record.first + 19).contains(&index))
        {
            continue;
        }
        let base = match instruction.opcode & 7 {
            1 => Some(source(instruction)),
            2 | 3 => Some(destination(instruction)),
            _ => None,
        };
        if base == Some(Register::R10) && instruction.offset < -448 {
            bail!(
                Unsupported,
                "the guest stack access overlaps Linux packet register-preservation slots"
            )
        }
    }
    for record in records.iter().flatten() {
        if let Some(offset) = record.offset {
            let Some(displacement) =
                range_before(&code[first..], record.first - first, offset)
            else {
                bail!(
                    Unsupported,
                    "Linux IND needs a proven fixed-origin offset range; this register has no dominating numeric range proof"
                )
            };
            if displacement.minimum < 0
                || displacement.maximum > record.maximum_offset
            {
                bail!(
                    Unsupported,
                    "the Linux IND offset would select a different packet origin or truncate its signed 64-bit displacement"
                )
            }
        }
    }
    let mut live = [0_u16; SLOTS];
    loop {
        let mut changed = false;
        for index in (0..code.len()).rev() {
            let packet = records
                .iter()
                .flatten()
                .find(|record| record.first == index);
            let incoming = if let Some(record) = packet {
                let outgoing = live.get(index + 19).copied().unwrap_or(0);
                (outgoing & !bit(record.answer))
                    | bit(record.context)
                    | record.offset.map(bit).unwrap_or(0)
            } else {
                let instruction = code[index];
                let class = instruction.opcode & 7;
                let operation = instruction.opcode & 0xf0;
                let mut outgoing = live.get(index + 1).copied().unwrap_or(0);
                if matches!(class, 5 | 6) {
                    if operation == 0x90 {
                        outgoing = 0;
                    } else if operation != 0x80 {
                        let target = jump_target(index, instruction)
                            .and_then(|target| live.get(target))
                            .copied()
                            .unwrap_or(0);
                        outgoing = if operation == 0 {
                            target
                        } else {
                            outgoing | target
                        };
                    }
                }
                let Effects { reads, writes } = effects(instruction);
                (outgoing & !writes) | reads
            };
            changed |= live[index] != incoming;
            live[index] = incoming;
        }
        if !changed {
            break;
        }
    }
    for record in records.iter().flatten() {
        let outgoing = live.get(record.first + 19).copied().unwrap_or(0);
        let preserved = outgoing & !bit(record.answer);
        for (slot, register) in [
            Register::R0,
            Register::R1,
            Register::R2,
            Register::R3,
            Register::R4,
            Register::R5,
            Register::R6,
        ]
        .into_iter()
        .enumerate()
        {
            if preserved & bit(register) == 0 {
                continue;
            }
            let offset = -512 + (slot as i16 * 8);
            code[record.first + slot] = Insn {
                opcode: 0x7b,
                registers: Register::R10.number() | (register.number() << 4),
                offset,
                immediate: 0,
            };
            code[record.first + 12 + slot] = Insn {
                opcode: 0x79,
                registers: register.number() | (Register::R10.number() << 4),
                offset,
                immediate: 0,
            };
        }
    }
    let stack_peak = code[first..]
        .iter()
        .filter_map(|instruction| {
            let base = match instruction.opcode & 7 {
                1 => source(*instruction),
                2 | 3 => destination(*instruction),
                _ => return None,
            };
            (base == Register::R10 && instruction.offset < 0)
                .then_some(u32::from(instruction.offset.unsigned_abs()))
        })
        .max()
        .unwrap_or(0);
    Ok(frame_peak.max(stack_peak))
}
