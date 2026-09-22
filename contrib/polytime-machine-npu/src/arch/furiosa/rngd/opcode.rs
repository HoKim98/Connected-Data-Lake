//! Complete seven-bit TUC opcode-space probe for the pinned FOPT v0.8.1
//! firmware. The embedded `tuc.h` union `tuc_command_t` places `option` at
//! bit 0, four six-bit operand indices at bits 1, 7, 13 and 19, and `opcode`
//! at bit 25 with seven bits, so the encodable command universe is exactly
//! 128 values. This module emits one ARM control task per probed word; a
//! sweep over all 128 values establishes which values the Tensor Unit
//! Controller retires, which it leaves pending, and which fault the PE.
//!
//! The task never returns a nonzero launch status: every outcome is stored as
//! a record in caller-owned DRAM, so one probe result never poisons the
//! session that carries the next one. The task also clears TUC general
//! registers 0..=3 first, so an operand index the probed word names reads a
//! defined zero instead of whatever a previous schedule left behind.

use crate::{Error, Result};

/// Bytes the probe writes at the record address.
pub const RECORD_BYTES: usize = 32;
/// Bytes the emitted control task occupies.
pub const TASK_BYTES: usize = 256;
/// Poll iterations the task spends waiting for the queue head to retire the
/// probed command before it reports [`Outcome::Pending`].
pub const POLL_BUDGET: u64 = 0x40_0000;

/// Hardware response to one probed command word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The controller advanced the queue head past the probed command.
    Retired,
    /// The queue already held work when the task started, so the probe never
    /// published its command word.
    QueueBusy,
    /// The controller left the queue head behind the published tail for the
    /// whole poll budget.
    Pending,
}

impl Outcome {
    /// Read one record written by [`universe_probe`]: the probed opcode, the
    /// outcome, the unspent poll budget and the last queue head the task read.
    pub fn decode(record: &[u8; RECORD_BYTES]) -> Result<(u8, Self, u64, u64)> {
        let word = |index: usize| {
            u64::from_le_bytes(
                record[index * 8..index * 8 + 8]
                    .try_into()
                    .expect("eight-byte record word"),
            )
        };
        let opcode = u8::try_from(word(0))
            .map_err(|_| Error::Invalid("probe record opcode exceeds a byte"))?;
        if opcode >= 128 {
            return Err(Error::Invalid("probe record opcode exceeds seven bits"));
        }
        let outcome = match word(1) {
            0 => Self::Retired,
            1 => Self::QueueBusy,
            2 => Self::Pending,
            _ => return Err(Error::Invalid("unknown probe record status")),
        };
        Ok((opcode, outcome, word(2), word(3)))
    }
}

/// Pack one command word exactly as `tuc_command_t` lays its fields out.
///
/// # Errors
/// Rejects an opcode wider than seven bits and an operand index wider than six.
pub fn command_word(opcode: u8, operands: [u8; 4], option: bool) -> Result<u32> {
    if opcode >= 128 {
        return Err(Error::Invalid("TUC opcode exceeds seven bits"));
    }
    if operands.iter().any(|&operand| operand >= 64) {
        return Err(Error::Invalid("TUC operand exceeds six bits"));
    }
    let mut word = u32::from(opcode) << 25 | u32::from(option);
    for (&operand, shift) in operands.iter().zip([19, 13, 7, 1]) {
        word |= u32::from(operand) << shift;
    }
    Ok(word)
}

const fn movz(register: u32, immediate: u16) -> u32 {
    0xd280_0000 | ((immediate as u32) << 5) | register
}

const fn movk(register: u32, immediate: u16, shift: u32) -> u32 {
    0xf280_0000 | (shift << 21) | ((immediate as u32) << 5) | register
}

const fn branch(delta: i32) -> u32 {
    0x1400_0000 | ((delta as u32) & 0x03ff_ffff)
}

const fn branch_if(delta: i32, condition: u32) -> u32 {
    0x5400_0000 | (((delta as u32) & 0x0007_ffff) << 5) | condition
}

/// Emit an ARM control task that publishes one command word and reports what
/// the controller did with it.
///
/// The `record` address receives four little-endian words: the probed opcode,
/// the [`Outcome`] discriminant, the unspent poll budget, and the queue head
/// the task last read. The address must lie in caller-owned DRAM and be
/// 64-byte aligned so the task's single cache-line clean publishes the whole
/// record.
///
/// # Errors
/// Rejects a word the seven-bit opcode and six-bit operand fields reject, and
/// a record address outside a 64-byte boundary.
pub fn universe_probe(
    opcode: u8,
    operands: [u8; 4],
    option: bool,
    record: u64,
) -> Result<[u8; TASK_BYTES]> {
    let command = command_word(opcode, operands, option)?;
    if !record.is_multiple_of(64) || record == 0 {
        return Err(Error::Invalid("probe record needs a 64-byte alignment"));
    }
    let part = |shift: u32| ((record >> shift) & 0xffff) as u16;
    let words: [u32; 50] = [
        // 0x00: x10 = TUC base; x16 = record address; x15 = unspent budget.
        movz(10, 0),
        movk(10, 0x0c00, 1),
        movz(16, part(0)),
        movk(16, part(16), 1),
        movk(16, part(32), 2),
        movk(16, part(48), 3),
        movz(15, 0),
        // 0x1c: clear the four general registers the operand indices reach.
        0x9108_0151,
        0xf900_023f,
        0xf900_063f,
        0xf900_0a3f,
        0xf900_0e3f,
        0xd503_3f9f,
        // 0x34: read head and tail; an occupied queue reports QueueBusy.
        0xf940_114b,
        0xf940_154c,
        0xeb0c_017f,
        branch_if(37 - 16, 1),
        // 0x44: store the probed word at the tail entry, then advance tail.
        0x9104_014d,
        movz(1, (command & 0xffff) as u16),
        movk(1, (command >> 16) as u16, 1),
        0x8b0c_09ae,
        0xb900_01c1,
        0x9100_058c,
        0xd340_158c,
        0xd503_3f9f,
        0xf900_154c,
        // 0x68: bounded poll for the head to reach the published tail.
        movz(15, (POLL_BUDGET & 0xffff) as u16),
        movk(15, (POLL_BUDGET >> 16) as u16, 1),
        0xf940_114b,
        0xeb0c_017f,
        branch_if(35 - 30, 0),
        0xf100_05ef,
        branch_if(28 - 32, 1),
        // 0x84: exhausted budget, retired head, and occupied queue statuses.
        movz(2, 2),
        branch(38 - 34),
        movz(2, 0),
        branch(38 - 36),
        movz(2, 1),
        // 0x98: publish the record and clean its cache line.
        movz(3, u16::from(opcode)),
        0xf900_0203,
        0xf900_0602,
        0xf900_0a0f,
        0xf900_0e0b,
        0xd503_3f9f,
        0xd50b_7a30,
        0xd503_3f9f,
        // 0xb8: exit(0) through the pinned firmware coroutine.
        0xd280_0000,
        0x5282_1809,
        0x72a0_0029,
        0xd61f_0120,
    ];
    let mut bytes = [0; TASK_BYTES];
    for (output, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        output.copy_from_slice(&word.to_le_bytes());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECORD: u64 = 0xc0_1040_0000;

    fn word(task: &[u8; TASK_BYTES], index: usize) -> u32 {
        u32::from_le_bytes(
            task[index * 4..index * 4 + 4].try_into().expect("word"),
        )
    }

    fn published(task: &[u8; TASK_BYTES]) -> u32 {
        let low = (word(task, 18) >> 5) & 0xffff;
        let high = (word(task, 19) >> 5) & 0xffff;
        (high << 16) | low
    }

    #[test]
    fn command_word_matches_the_tuc_command_field_order() {
        // option at bit 0, operands at bits 1, 7, 13 and 19, opcode at 25.
        assert_eq!(command_word(0, [0; 4], true).expect("word"), 1);
        assert_eq!(command_word(0, [0, 0, 0, 1], false).expect("word"), 1 << 1);
        assert_eq!(command_word(0, [0, 0, 1, 0], false).expect("word"), 1 << 7);
        assert_eq!(command_word(0, [0, 1, 0, 0], false).expect("word"), 1 << 13);
        assert_eq!(command_word(0, [1, 0, 0, 0], false).expect("word"), 1 << 19);
        assert_eq!(command_word(1, [0; 4], false).expect("word"), 1 << 25);
        assert!(command_word(128, [0; 4], false).is_err());
        assert!(command_word(0, [64, 0, 0, 0], false).is_err());
    }

    #[test]
    fn probe_publishes_every_opcode_in_the_seven_bit_field() {
        for opcode in 0..128_u8 {
            let task =
                universe_probe(opcode, [0; 4], false, RECORD).expect("task");
            let command = published(&task);
            assert_eq!(command >> 25, u32::from(opcode));
            assert_eq!(command & 0x01ff_ffff, 0, "operands and option stay zero");
        }
    }

    #[test]
    fn probe_publishes_operands_and_the_option_bit() {
        let task =
            universe_probe(22, [0, 1, 2, 3], true, RECORD).expect("task");
        assert_eq!(
            published(&task),
            command_word(22, [0, 1, 2, 3], true).expect("word")
        );
    }

    #[test]
    fn probe_clears_the_four_reachable_general_registers() {
        let task = universe_probe(0, [0; 4], false, RECORD).expect("task");
        // ADD x17, x10, #0x200 reaches TUC_GENERAL_REGISTERS.
        assert_eq!(word(&task, 7), 0x9108_0151);
        for (slot, offset) in (8..12).zip([0, 1, 2, 3]) {
            assert_eq!(word(&task, slot), 0xf900_023f | (offset << 10));
        }
    }

    #[test]
    fn record_address_is_materialized_as_four_halfwords() {
        let record = 0xc0_1040_0040_u64;
        let task = universe_probe(3, [0; 4], false, record).expect("task");
        let mut rebuilt = 0_u64;
        for (index, slot) in (2..6).enumerate() {
            let immediate = u64::from((word(&task, slot) >> 5) & 0xffff);
            rebuilt |= immediate << (16 * index);
        }
        assert_eq!(rebuilt, record);
    }

    #[test]
    fn branches_land_on_their_status_writers() {
        let task = universe_probe(0, [0; 4], false, RECORD).expect("task");
        let conditional = |index: usize| {
            let raw = word(&task, index);
            assert_eq!(raw & 0xff00_0000, 0x5400_0000, "conditional branch");
            let delta = ((raw >> 5) & 0x7ffff) as i32;
            let delta = if delta & 0x40000 != 0 {
                delta - 0x80000
            } else {
                delta
            };
            (index as i32 + delta) as usize
        };
        assert_eq!(word(&task, conditional(16)), movz(2, 1), "queue busy");
        assert_eq!(word(&task, conditional(30)), movz(2, 0), "retired");
        assert_eq!(word(&task, conditional(32)), 0xf940_114b, "poll edge");
    }

    #[test]
    fn unconditional_branches_reach_the_record_writer() {
        let task = universe_probe(0, [0; 4], false, RECORD).expect("task");
        for index in [34, 36] {
            let raw = word(&task, index);
            assert_eq!(raw & 0xfc00_0000, 0x1400_0000, "unconditional branch");
            let target = index + (raw & 0x03ff_ffff) as usize;
            assert_eq!(word(&task, target), movz(3, 0), "record writer");
        }
    }

    #[test]
    fn records_decode_into_outcomes() {
        let mut record = [0; RECORD_BYTES];
        record[0] = 22;
        record[8] = 2;
        record[16] = 7;
        record[24] = 9;
        assert_eq!(
            Outcome::decode(&record).expect("record"),
            (22, Outcome::Pending, 7, 9)
        );
        record[8] = 5;
        assert!(Outcome::decode(&record).is_err());
    }

    #[test]
    fn misaligned_records_are_rejected() {
        assert!(universe_probe(0, [0; 4], false, 0xc0_1040_0020).is_err());
        assert!(universe_probe(0, [0; 4], false, 0).is_err());
    }
}
