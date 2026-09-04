//! What this machine writes for a conversion between the two scalar files.
//!
//! Sixteen rows read a float and write a whole number and eight more read a
//! whole number and write a float. This machine spelled the eight plain
//! signed ones and refused the rest, and five of the refusals held
//! seventy-six call sites of one image: eleven bodies of
//! `compiler_builtins::math` reach one, and a body that reaches a refused
//! record stands at the host's own door with a trapped status.
//!
//! # What is asked here
//!
//! Not that the directive answers. A conversion emitted as the plain
//! instruction answers, walks, and is wrong at both ends and at every value
//! that is not a number — which is the whole of what a saturating row is for,
//! and is what this silicon's own truncating conversion does: it collapses
//! "too large", "too small", both infinities and "not a number" into one
//! value, and two of those five readings are wrong.
//!
//! So the emitted bytes are read back and the corrections are asked for by
//! name: the bound compared against, the end clamped to, and the condition
//! each correction is taken under. The bound and the end are recomputed here
//! out of [`::polyasm_format::convert`] by a different road than the machine
//! takes — the machine builds the bound's exponent field and this multiplies
//! twos — so a machine that agreed with itself about a wrong number is caught.

use ::polyasm_format::{
    convert::{Conversion, OutOfRange, converted},
    executable::Opcode,
};
use ::polytime_core::{capability::Capabilities, machine::Emitter};
use ::polytime_machine_host::{
    NativeMachine, arch::x86_64::Entry, consts::UNSEATED_WINDOW,
    options::NativeMachineOptions,
};
use ::wasm_direct_core::primitive::{ShortPrimitive, UnsignedPrimitive};

/// How many guest registers the machine below carries.
const REGISTERS: usize = 32;

/// The second opcode byte of the conditional move taken at or above.
const MOVE_AT_OR_ABOVE: u8 = 0x43;

/// The second opcode byte of the conditional move taken when unordered.
const MOVE_UNORDERED: u8 = 0x4a;

/// The second opcode byte of the conditional move taken when less.
const MOVE_LESS: u8 = 0x4c;

/// The second opcode byte of the transfer taken when the sign is set.
const BRANCH_SIGN: u8 = 0x88;

/// The opcode byte of the unconditional transfer.
const JUMP: u8 = 0xe9;

/// The second opcode byte of the unordered floating comparison.
const COMPARE_UNORDERED: u8 = 0x2e;

/// The second opcode byte of the truncating conversion into an integer.
const TO_INTEGER: u8 = 0x2c;

/// The second opcode byte of the conversion out of an integer.
const FROM_INTEGER: u8 = 0x2a;

/// The second opcode byte of the floating addition.
const FLOAT_ADD: u8 = 0x58;

/// The last opcode byte of the whole-vector disjunction.
const PACKED_OR: u8 = 0xeb;

struct Room {
    code: Vec<u8>,
    map: Vec<Entry>,
    placed: Vec<::polytime_machine_host::native::Placed>,
    pending: Vec<::polytime_machine_host::native::Pending>,
    linear: Vec<u8>,
}

impl Room {
    fn new() -> Self {
        Self {
            code: vec![0; 1 << 16],
            map: vec![Entry::EMPTY; 1 << 12],
            placed: vec![::polytime_machine_host::native::Placed::EMPTY; 64],
            pending: vec![::polytime_machine_host::native::Pending::EMPTY; 64],
            linear: Vec::new(),
        }
    }

    fn machine(&mut self) -> NativeMachine<'_, REGISTERS> {
        NativeMachine::new(
            NativeMachineOptions {
                hold_across_branch: true,
                hold_across_landing: false,
                landing_window: UNSEATED_WINDOW,
                counted_extension: false,
                indexed_add: false,
                live_write_back: true,
                preserved_bank: false,
                resident_bank: false,
                promote_frame_cell: false,
                indirect_dispatch_slot: 65,
                status_returned: 0,
                status_trapped: 1,
            },
            Capabilities::default(),
            &mut self.code,
            &mut self.map,
            &mut self.placed,
            &mut self.pending,
            &mut self.linear,
        )
    }
}

/// Directs one conversion row by its own method.
///
/// A match and never a tag handed to one method: the trait carries one method
/// per row, so a sweep over the registry names each row here exactly as a
/// producer would, and a row this list forgets is a row the sweep reports as
/// refused rather than one it silently skips.
fn direct<const REGISTERS: usize>(
    machine: &mut NativeMachine<'_, REGISTERS>,
    opcode: Opcode,
) -> Option<()> {
    let answered = match opcode {
        Opcode::X32FromF32SSat => machine.emit_X32FromF32SSat(1, 2),
        Opcode::X32FromF32USat => machine.emit_X32FromF32USat(1, 2),
        Opcode::X32FromF64SSat => machine.emit_X32FromF64SSat(1, 2),
        Opcode::X32FromF64USat => machine.emit_X32FromF64USat(1, 2),
        Opcode::X64FromF32SSat => machine.emit_X64FromF32SSat(1, 2),
        Opcode::X64FromF32USat => machine.emit_X64FromF32USat(1, 2),
        Opcode::X64FromF64SSat => machine.emit_X64FromF64SSat(1, 2),
        Opcode::X64FromF64USat => machine.emit_X64FromF64USat(1, 2),
        Opcode::F32FromX32U => machine.emit_F32FromX32U(1, 2),
        Opcode::F64FromX32U => machine.emit_F64FromX32U(1, 2),
        Opcode::F32FromX64U => machine.emit_F32FromX64U(1, 2),
        Opcode::F64FromX64U => machine.emit_F64FromX64U(1, 2),
        _ => return None,
    };
    answered.ok()
}

/// Emits one conversion alone in a record and answers its instructions.
fn emitted(opcode: Opcode) -> Option<Vec<Vec<u8>>> {
    let mut room = Room::new();
    let mut machine = room.machine();
    machine.open(0).expect("a record that will not open");
    direct(&mut machine, opcode)?;
    machine.emit_Ret().expect("a return");
    machine.close().expect("a record that will not close");
    Some(
        machine
            .instructions(0)
            .expect("no such record")
            .iter()
            .map(|entry| {
                let at = entry.offset.to_usize();
                machine
                    .code()
                    .get(at..at.saturating_add(usize::from(entry.length)))
                    .expect("an instruction the map places outside the code")
                    .to_vec()
            })
            .collect(),
    )
}

/// Answers whether one instruction carries this two-byte escaped opcode.
///
/// The prefixes ahead of it are skipped rather than matched, because which
/// ones stand there is the operand size's business and this asks only which
/// instruction was written.
fn escaped(bytes: &[u8], opcode: u8) -> bool {
    let mut at = 0;
    while bytes
        .get(at)
        .copied()
        .is_some_and(|byte| matches!(byte, 0x66 | 0xf2 | 0xf3) || byte & 0xf0 == 0x40)
    {
        at = at.saturating_add(1);
    }
    bytes.get(at).copied() == Some(0x0f)
        && bytes.get(at.saturating_add(1)).copied() == Some(opcode)
}

/// Answers how many instructions of a record carry one escaped opcode.
fn counted(written: &[Vec<u8>], opcode: u8) -> usize {
    written.iter().filter(|bytes| escaped(bytes, opcode)).count()
}

/// Answers every constant one record places, whatever its encoding.
///
/// This machine writes a constant two ways: a `mov` with a four-byte signed
/// field where the value fits one, and a `mov` with a whole eight-byte field
/// where it does not. Both are read here, so a bound that outgrew the narrow
/// form is still found.
fn constants(written: &[Vec<u8>]) -> Vec<i64> {
    let mut answered = Vec::new();
    for bytes in written {
        let mut at = 0;
        while bytes.get(at).copied().is_some_and(|byte| byte & 0xf0 == 0x40) {
            at = at.saturating_add(1);
        }
        match bytes.get(at).copied() {
            Some(0xc7) => {
                let start = at.saturating_add(2);
                if let Some(held) = bytes
                    .get(start..start.saturating_add(4))
                    .and_then(|slice| <[u8; 4]>::try_from(slice).ok())
                {
                    answered.push(i64::from(i32::from_le_bytes(held)));
                }
            }
            Some(byte) if byte & 0xf8 == 0xb8 => {
                let start = at.saturating_add(1);
                if let Some(held) = bytes
                    .get(start..start.saturating_add(8))
                    .and_then(|slice| <[u8; 8]>::try_from(slice).ok())
                {
                    answered.push(i64::from_le_bytes(held));
                }
            }
            _ => {}
        }
    }
    answered
}

/// Answers the bits of one power of two as a float of the stated precision.
///
/// Reached by multiplying twos rather than by building an exponent field,
/// which is the road the machine takes. The two have to agree, and they are
/// written differently on purpose: a bound built the same way in both places
/// would be one statement wearing two hats.
fn bound_bits(above: i128, wide: bool) -> u64 {
    let mut value = 1.0_f64;
    let mut counted = above;
    while counted > 1 {
        value *= 2.0;
        counted /= 2;
    }
    match wide {
        true => value.to_bits(),
        false => u64::from(f64_to_f32(value).to_bits()),
    }
}

/// Answers one double as the single-precision float of the same value.
///
/// Every bound this is asked about is a power of two well inside single
/// precision, so nothing rounds.
fn f64_to_f32(value: f64) -> f32 {
    let mut held = 1.0_f32;
    let mut counted = value;
    while counted > 1.0 {
        held *= 2.0;
        counted /= 2.0;
    }
    held
}

/// Every saturating conversion this machine spells writes both corrections.
///
/// The high end is compared against the first value past it and clamped to
/// the end itself; a value that is not a number is answered zero. Both
/// numbers are the registry's and are recomputed here, so a machine reading
/// the wrong bound is caught rather than agreeing with itself.
#[test]
fn every_clamping_conversion_writes_the_two_corrections() {
    let mut spelled = 0_usize;
    for tagged in 0..=u16::MAX {
        let Some(opcode) = Opcode::from_tag(tagged) else {
            continue;
        };
        let Some(conversion) = converted(opcode) else {
            continue;
        };
        let Conversion::ToInteger {
            source,
            destination,
            signed,
            out_of_range: OutOfRange::Clamps,
        } = conversion
        else {
            continue;
        };
        let Some(written) = emitted(opcode) else {
            assert!(
                !signed && !destination.is_narrowed(),
                "{opcode:?} is refused and it is not the one this machine \
                 states it has no wider place for",
            );
            continue;
        };
        spelled = spelled.saturating_add(1);
        let (_low_end, high_end) =
            conversion.range().expect("a clamping row states its ends");
        let above = conversion.above().expect("a clamping row states a bound");
        let bound = bound_bits(above, !source.is_narrowed());
        let placed = constants(&written);

        assert_eq!(
            counted(&written, TO_INTEGER),
            1,
            "{opcode:?} wrote other than one truncating conversion",
        );
        assert!(
            placed.contains(&bound.to_signed()),
            "{opcode:?} placed {placed:?} and none of them is the bound \
             {bound:#x} its own row names",
        );
        assert!(
            i64::try_from(high_end).is_ok_and(|end| placed.contains(&end)),
            "{opcode:?} placed {placed:?} and none of them is the end \
             {high_end} its own row clamps to",
        );
        assert_eq!(
            counted(&written, MOVE_AT_OR_ABOVE),
            1,
            "{opcode:?} wrote no correction for a source past its high end",
        );
        assert!(
            counted(&written, COMPARE_UNORDERED) >= 1,
            "{opcode:?} clamps against a bound it never compares against",
        );
        match signed {
            true => assert_eq!(
                counted(&written, MOVE_UNORDERED),
                1,
                "{opcode:?} wrote no correction for a source that is not a \
                 number",
            ),
            false => assert_eq!(
                counted(&written, MOVE_LESS),
                1,
                "{opcode:?} wrote no correction for a source below its low \
                 end",
            ),
        }
    }

    assert_eq!(
        spelled, 6,
        "this machine spells {spelled} of the eight clamping conversions",
    );
}

/// A source that is not a number is corrected after the bound and not before.
///
/// The order is the claim and it is not a preference. An unordered comparison
/// leaves the carry set, and "at or above" is taken when the carry is clear,
/// so a value that is not a number is not read as being past the high end —
/// but only while the two corrections stand in this order. Written the other
/// way round, the zero would be overwritten by the high end for every source
/// that is not a number.
#[test]
fn the_unordered_correction_stands_after_the_one_for_the_high_end() {
    for opcode in [
        Opcode::X32FromF32SSat,
        Opcode::X32FromF64SSat,
        Opcode::X64FromF32SSat,
        Opcode::X64FromF64SSat,
    ] {
        let written = emitted(opcode).expect("a conversion this machine spells");
        let above = written
            .iter()
            .position(|bytes| escaped(bytes, MOVE_AT_OR_ABOVE))
            .expect("a correction for the high end");
        let unordered = written
            .iter()
            .position(|bytes| escaped(bytes, MOVE_UNORDERED))
            .expect("a correction for a source that is not a number");

        assert!(
            unordered > above,
            "{opcode:?} answers a source that is not a number before it \
             answers one past its high end, so the second overwrites the \
             first",
        );
    }
}

/// A whole unsigned source reaches a float through the halving sequence.
///
/// This silicon reads a conversion's integer operand as signed at both
/// widths, so a source with its top bit set arrives as a negative number.
/// The sequence that answers it is `(x >> 1) | (x & 1)` converted and
/// doubled, taken only where the sign is set, and every instruction of it is
/// asked for here: the branch on the sign, the transfer over the slow path,
/// the disjunction that keeps the lowest bit, and the doubling.
#[test]
fn a_whole_unsigned_source_reaches_a_float_through_the_halving() {
    for opcode in [Opcode::F32FromX64U, Opcode::F64FromX64U] {
        let written = emitted(opcode).expect("a conversion this machine spells");

        assert_eq!(
            counted(&written, BRANCH_SIGN),
            1,
            "{opcode:?} wrote no branch on the source's own sign",
        );
        assert_eq!(
            written
                .iter()
                .filter(|bytes| bytes.first().copied() == Some(JUMP))
                .count(),
            1,
            "{opcode:?} wrote no transfer over its halving path",
        );
        assert_eq!(
            counted(&written, PACKED_OR),
            1,
            "{opcode:?} halves its source and drops the bit that decides how \
             it rounds",
        );
        assert_eq!(
            counted(&written, FLOAT_ADD),
            1,
            "{opcode:?} halves its source and never doubles the answer",
        );
        assert_eq!(
            counted(&written, FROM_INTEGER),
            2,
            "{opcode:?} wrote other than one conversion on each of its two \
             paths",
        );
    }
}

/// The narrow unsigned sources keep the sequence they already had.
///
/// A thirty-two-bit unsigned source fits the wider signed conversion whole,
/// so it is one zero extension and one instruction, and nothing above may
/// turn it into the halving sequence.
#[test]
fn a_narrow_unsigned_source_takes_no_branch() {
    for opcode in [Opcode::F32FromX32U, Opcode::F64FromX32U] {
        let written = emitted(opcode).expect("a conversion this machine spells");

        assert_eq!(
            counted(&written, BRANCH_SIGN),
            0,
            "{opcode:?} took a branch a narrow source never needs",
        );
        assert_eq!(
            counted(&written, FROM_INTEGER),
            1,
            "{opcode:?} wrote other than one conversion",
        );
    }
}
