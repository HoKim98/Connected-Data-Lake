//! What this design reads out of a packed operand word.
//!
//! Three fields share one sixteen-bit word and two of the three are five bits
//! wide. The third is not: `OperandLayout::PackedU6` puts a shift amount
//! where `OperandLayout::PackedRegisters` puts a register number, and a shift
//! names a distance of up to sixty-three where a register number stops one
//! bit below that. Both widths are `polyasm-format`'s statement, and this
//! design reads them from there.
//!
//! # Why this file exists
//!
//! The mask was `polytime-core`'s once. Moving it into the format made the
//! two crates that read it read one number, and the way to know a move like
//! that is worth anything is to change the number and see who notices.
//! `polytime-core`'s own decoder noticed. This design read the same constant
//! and noticed nothing at all: no fixture in this crate ever put a shift
//! amount above thirty-one on the wire, so five bits and six bits answered
//! the same thing everywhere it looked. That is a reading held true by
//! nobody, and this is what holds it.

use ::polyasm_format::executable::{Opcode, OperandLayout, instructions};
use ::polytime_machine_verilog::decode::fields;

/// How many bytes one instruction frame's header takes.
///
/// Read off the format's own framing rather than written down: a frame is a
/// header and its operand bytes, and this fixture writes one by hand.
const FRAME_HEADER_BYTES: usize = 10;

/// The register the low field of the fixture's operand word names.
const LOW_REGISTER: u8 = 1;

/// The register the middle field of the fixture's operand word names.
const HIGH_REGISTER: u8 = 2;

/// The shift amount the fixture's operand word names.
///
/// Thirty-three, which is the whole point of the fixture: it is above what
/// five bits can name and below what six can, so a design reading the field
/// five bits wide answers one and a design reading it six bits wide answers
/// thirty-three. No smaller number separates the two readings.
const AMOUNT: u8 = 33;

#[test]
fn saved_frame_decoder_retains_both_halves() {
    use polyasm_format::executable::{InstructionRecord, InstructionStream};
    use polyasm_format::saved::{self, FrameSave};
    let word = saved::carried(FrameSave {
        extent_bytes: 992,
        preserved_mask: saved::every(),
    })
    .unwrap();
    for opcode in [Opcode::PushFrameSave, Opcode::PopFrameRestore] {
        let stream = InstructionStream::try_encoded(&[InstructionRecord {
            opcode,
            advance: 6,
            operand_offset: 2,
            operands: word.to_le_bytes().to_vec(),
        }])
        .unwrap();
        let frame = instructions(stream.bytes(), stream.code_size())
            .unwrap()
            .next()
            .unwrap();
        assert_eq!(fields(frame, 0).unwrap().aux, word);
    }
}

/// Writes one instruction frame carrying one packed operand word.
///
/// The header is the format's: the tag, how many operand bytes follow, how
/// far the instruction advances the counter, where its operands sit inside
/// that advance, and two reserved bytes that have to be zero. The advance is
/// the offset plus the operand length, which is what the format's own
/// verification holds a frame to.
fn framed(opcode: Opcode, word: u16) -> Vec<u8> {
    let operands = word.to_le_bytes();
    let offset =
        u16::try_from(size_of::<u16>()).expect("an opcode tag is two bytes");
    let length = u16::try_from(operands.len())
        .expect("one packed operand word is two bytes");
    let advance = offset
        .checked_add(length)
        .expect("a frame no counter can advance past");
    let mut bytes = Vec::with_capacity(FRAME_HEADER_BYTES + operands.len());
    bytes.extend_from_slice(&opcode.tag().to_le_bytes());
    bytes.extend_from_slice(&length.to_le_bytes());
    bytes.extend_from_slice(&advance.to_le_bytes());
    bytes.extend_from_slice(&offset.to_le_bytes());
    bytes.extend_from_slice(&0_u16.to_le_bytes());
    bytes.extend_from_slice(&operands);
    bytes
}

/// Answers the packed operand word naming two registers and one amount.
///
/// The shifts are the format's own field widths, read rather than written
/// again, so a word this fixture builds and a word the design reads are laid
/// out by one statement.
fn packed(low: u8, high: u8, amount: u8) -> u16 {
    let bits = ::polyasm_format::executable::PACKED_REGISTER_BITS;
    u16::from(low)
        | (u16::from(high) << bits)
        | (u16::from(amount) << bits.saturating_mul(2))
}

/// A packed shift amount is read six bits wide and not five.
///
/// The two registers beside it are asserted as well, because a design that
/// read every field six bits wide would answer this amount correctly and the
/// middle register wrongly, and a fixture asking about the amount alone
/// cannot tell that apart from a design that is right.
#[test]
fn a_packed_shift_amount_is_read_six_bits_wide() {
    assert_eq!(
        Opcode::Xshl64U6.operand_layout(),
        OperandLayout::PackedU6,
        "the row this fixture builds no longer carries the schema it is \
         built for",
    );
    let bytes = framed(
        Opcode::Xshl64U6,
        packed(LOW_REGISTER, HIGH_REGISTER, AMOUNT),
    );
    let size = u32::try_from(bytes.len())
        .expect("one frame is no larger than a counter names")
        .saturating_sub(u32::try_from(FRAME_HEADER_BYTES).unwrap_or_default())
        .saturating_add(u32::try_from(size_of::<u16>()).unwrap_or_default());
    let frame = instructions(&bytes, size)
        .expect("a frame the format verifies")
        .next()
        .expect("one instruction");
    let read = fields(frame, 0).expect("the operands read");

    assert_eq!(
        read.regs.map(|register| register.number()),
        [LOW_REGISTER, HIGH_REGISTER, 0, 0],
        "a packed operand word read against the wrong field widths",
    );
    assert_eq!(read.aux, u32::from(AMOUNT));
}

/// The lowest register of the upper half of the file.
///
/// Sixteen, which is the first number whose fifth bit is set. Every register
/// any fixture in this tree had ever put on a packed line stood below it, so
/// the fifth bit of every field was zero everywhere anything looked and a
/// design recovering four bits was indistinguishable from one recovering
/// five.
const UPPER_HALF: u8 = 16;

/// The three registers the packed-register fixture names.
///
/// All at or above [`UPPER_HALF`], and no two of them share their low four
/// bits, so a reader one bit short answers three numbers that are neither
/// each other nor any of these.
const UPPER_REGISTERS: [u8; 3] = [17, 24, 31];

/// A packed operand names a register from the upper half of the file.
///
/// The same silence as the amount above, one field over. Five bits name
/// thirty-two registers and a design reading four names sixteen, and the
/// second reading answers what the first answers at every register anything
/// ever asked about. What separates them is a register at or above sixteen,
/// which is what this puts on the line.
#[test]
fn a_packed_operand_names_a_register_from_the_upper_half_of_the_file() {
    assert_eq!(
        Opcode::Xadd64.operand_layout(),
        OperandLayout::PackedRegisters,
        "the row this fixture builds no longer carries the schema it is \
         built for",
    );
    let [first, second, third] = UPPER_REGISTERS;
    assert!(
        UPPER_REGISTERS
            .iter()
            .all(|register| *register >= UPPER_HALF),
        "a fixture for the upper half of the file names a register below it",
    );
    let bytes = framed(Opcode::Xadd64, packed(first, second, third));
    let size = u32::try_from(bytes.len())
        .expect("one frame is no larger than a counter names")
        .saturating_sub(u32::try_from(FRAME_HEADER_BYTES).unwrap_or_default())
        .saturating_add(u32::try_from(size_of::<u16>()).unwrap_or_default());
    let frame = instructions(&bytes, size)
        .expect("a frame the format verifies")
        .next()
        .expect("one instruction");
    let read = fields(frame, 0).expect("the operands read");

    assert_eq!(
        read.regs.map(|register| register.number()),
        [
            UPPER_REGISTERS[0],
            UPPER_REGISTERS[1],
            UPPER_REGISTERS[2],
            0
        ],
        "a packed operand lost the fifth bit of a register's name, so every \
         register at or above sixteen reads as the one fifteen below it",
    );
}
