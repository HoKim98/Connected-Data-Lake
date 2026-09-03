//! What an atomic actually does to memory, read back out of the cell.
//!
//! # Why this file exists at all
//!
//! Every fixture in `emission.rs` that goes outside this crate asks one of
//! two questions: does an eBPF disassembler read these words, and does the
//! kernel verifier admit them. Neither can see an atomic that is the right
//! instruction at the wrong width. `llvm-mc` names
//! `lock *(u64 *)(r1 + -8) += r2` for a word the guest meant as a four-byte
//! add, and the verifier admits it, because a sixty-four-bit atomic against a
//! frame slot is a perfectly good program. It is simply not the guest's
//! program, and the four bytes above the ones it meant to touch belong to
//! whatever the guest put there.
//!
//! The runtime beside it could have seen it and did not, because it refused
//! every atomic on the grounds that one thread serves none. That is backwards
//! (indivisibility is a claim about what another thread observes in the
//! middle, and a run with no other thread has no middle), and it costs every
//! atomic the shared emitter writes its only chance of running. An emitter
//! putting `BPF_DW` in the size field of every atomic, whatever width the
//! opcode names, then stays green for exactly as long as nothing reads the
//! cell afterwards.
//!
//! So every fixture here reads the cell afterwards. Each one is written so
//! that the width is the only thing it can be measuring: the low half is left
//! one below its own wrap, so a four-byte add wraps inside the half it names
//! and an eight-byte add carries out of it. The two answers differ in the
//! upper four bytes, which is the difference the word's size field makes and
//! nothing else about the program.

use polyasm_format::executable::Opcode;
use polytime_machine_ubpf::{
    Emitter, Environment, UbpfMachine, UbpfMachineOptions,
};

/// How wide a register file these fixtures direct.
const REGISTERS: usize = 8;

/// How many instruction slots each arena holds.
const STEPS: usize = 1 << 10;

/// How deep the userspace return stack is.
const DEPTH: usize = 8;

/// How many bytes of memory a run is lent.
const LINEAR: usize = 1 << 16;

/// Where every fixture's cell sits, below the frame pointer.
const CELL: i64 = -8;

/// The eight bytes every fixture starts its cell at.
///
/// The low four are one below their own wrap and the high four hold a one. A
/// four-byte step wraps the low half and leaves the high half alone; an
/// eight-byte step carries into the high half. Nothing else about the two
/// spellings differs, so the upper four bytes are the measurement.
const PLANTED: u128 = 0x0000_0001_ffff_ffff;

/// What the cell holds after a four-byte increment of [`PLANTED`].
const NARROWED: u64 = 0x0000_0001_0000_0000;

/// What the cell would hold after an eight-byte increment of [`PLANTED`].
///
/// Named so the assertion below can say which wrong answer it is refusing,
/// rather than only that the right one did not appear. This is the value the
/// emitter produced before the size field reads off the opcode.
const WIDENED: u64 = 0x0000_0002_0000_0000;

/// The low half of [`PLANTED`], which is what a four-byte fetch answers.
const FETCHED: u64 = 0x0000_0000_ffff_ffff;

/// Answers the wire tag one opcode carries.
fn tag(opcode: Opcode) -> u32 {
    u32::from(opcode.tag())
}

/// A machine with [`PLANTED`] in the cell and a record open over it.
///
/// Register one holds the frame pointer and register two the operand, which
/// is also where a fetching atomic answers: eBPF writes the value the cell held
/// into the source register, which is why the emitter refuses a fetching atomic
/// whose destination is not its operand.
fn planted(
    linear: &mut [u8],
    operand: u128,
) -> UbpfMachine<'_, REGISTERS, STEPS, DEPTH> {
    let mut user = UbpfMachine::new(linear, UbpfMachineOptions::default());
    Emitter::open(&mut user, 0).expect("the record opens");
    Emitter::emit_frame_pointer(&mut user, 1).expect("the frame pointer");
    Emitter::emit_const(&mut user, tag(Opcode::Xconst64), 3, PLANTED)
        .expect("the planted word");
    Emitter::emit_store(&mut user, tag(Opcode::XStore64LeO64), 3, 1, CELL)
        .expect("the cell is planted");
    Emitter::emit_const(&mut user, tag(Opcode::Xconst64), 2, operand)
        .expect("the operand");
    user
}

/// Answers the whole eight-byte cell after the record has run.
fn cell(user: &mut UbpfMachine<'_, REGISTERS, STEPS, DEPTH>) -> u64 {
    let linear = user.linear();
    let end = linear.len();
    let start = end.checked_sub(8).expect("the window holds a cell");
    let mut bytes = [0_u8; 8];
    for (slot, byte) in bytes
        .iter_mut()
        .zip(linear.get(start..end).expect("the cell"))
    {
        *slot = *byte;
    }
    u64::from_le_bytes(bytes)
}

/// A four-byte atomic add changes four bytes and leaves the four above them.
///
/// The claim the size field carries, put to the runtime rather than to a
/// disassembler. Emitting `BPF_DW` here answers [`WIDENED`], which every
/// outside tool this tree reaches accepts and which is eight bytes of change
/// where the guest asked for four.
#[test]
fn a_four_byte_atomic_add_wraps_inside_its_own_half_and_carries_into_nothing() {
    let mut linear = vec![0_u8; LINEAR];
    let mut user = planted(&mut linear, 1);
    Emitter::emit_atomic(
        &mut user,
        tag(Opcode::AtomicAddI32Little),
        2,
        1,
        CELL,
        2,
    )
    .expect("a four-byte atomic add is written");
    Emitter::emit_return(&mut user).expect("a return");
    Emitter::close(&mut user).expect("the record closes");
    user.enter(0).expect("the record runs");

    let held = cell(&mut user);
    assert_ne!(
        held, WIDENED,
        "the atomic carried out of the half its opcode names, which is the \
         eight-byte word written where a four-byte one is asked for",
    );
    assert_eq!(
        held, NARROWED,
        "a four-byte atomic add wraps inside its own four bytes and leaves \
         the four above them exactly as they stand",
    );
    assert_eq!(
        user.registers()[2],
        FETCHED,
        "a fetching atomic answers the value the cell held at the width it reads, and \
         the four bytes above the cell are not part of that answer",
    );
}

/// An eight-byte atomic add changes all eight, which is what makes the
/// fixture above a measurement of the width and not of the arithmetic.
///
/// Both fixtures direct the same operation over the same cell with the same
/// operand, and the only thing that differs is which opcode named the width.
/// If the two answered alike, neither would be saying anything about the size
/// field, and the one above would pass against a machine that ignored the
/// opcode entirely.
#[test]
fn an_eight_byte_atomic_add_carries_where_the_four_byte_one_wraps() {
    let mut linear = vec![0_u8; LINEAR];
    let mut user = planted(&mut linear, 1);
    Emitter::emit_atomic(
        &mut user,
        tag(Opcode::AtomicAddI64Little),
        2,
        1,
        CELL,
        2,
    )
    .expect("an eight-byte atomic add is written");
    Emitter::emit_return(&mut user).expect("a return");
    Emitter::close(&mut user).expect("the record closes");
    user.enter(0).expect("the record runs");

    assert_eq!(
        cell(&mut user),
        WIDENED,
        "an eight-byte atomic add carries out of its low half, which is what \
         the four-byte one must not do",
    );
}

/// An exchange swaps the cell and the register at the width it names.
///
/// The second of the two spellings whose fetch bit is inside its own number,
/// so it reaches the runtime by a different arm than a fetching add does and
/// is checked separately.
#[test]
fn a_four_byte_exchange_swaps_only_the_half_its_opcode_names() {
    let mut linear = vec![0_u8; LINEAR];
    let mut user = planted(&mut linear, u128::from(u32::MAX) + 1);
    Emitter::emit_atomic(
        &mut user,
        tag(Opcode::AtomicExchangeI32Little),
        2,
        1,
        CELL,
        2,
    )
    .expect("a four-byte exchange is written");
    Emitter::emit_return(&mut user).expect("a return");
    Emitter::close(&mut user).expect("the record closes");
    user.enter(0).expect("the record runs");

    assert_eq!(
        cell(&mut user),
        NARROWED,
        "an exchange writes the low four bytes of its operand and leaves the \
         four above the cell alone",
    );
    assert_eq!(
        user.registers()[2],
        FETCHED,
        "an exchange always answers the value the cell held, at the width it reads it",
    );
}

/// A one-byte atomic is refused, and refused where it is asked for rather
/// than widened into an eight-byte one.
///
/// eBPF fills two of the four sizes in `BPF_ATOMIC` and this is one of the
/// two it does not. Emitting the double-word word for it is the same fault
/// the fixtures above measure, one size further from what the guest asked:
/// an atomic increment of one byte is an atomic increment of eight.
#[test]
fn a_one_byte_atomic_is_refused_rather_than_widened_to_one_ebpf_has() {
    let mut linear = vec![0_u8; LINEAR];
    let mut user = planted(&mut linear, 1);
    let refusal = Emitter::emit_atomic(
        &mut user,
        tag(Opcode::AtomicAddI8),
        2,
        1,
        CELL,
        2,
    );
    assert!(
        refusal.is_err(),
        "eBPF spells an atomic of four or eight bytes and this is one; \
         widening it changes seven bytes the guest never named",
    );
}

/// A big-endian atomic is refused rather than spelled as its little-endian
/// twin.
///
/// The two carry the same width, the same family and the same direction, and
/// before the registry declared the byte order they could not be told apart
/// at all. eBPF reads and writes an atomic in the running machine's own
/// order, so the little-endian word is not a spelling of the big-endian
/// opcode; it answers the bytes reversed.
#[test]
fn a_big_endian_atomic_is_refused_rather_than_spelled_the_other_way_round() {
    let mut linear = vec![0_u8; LINEAR];
    let mut user = planted(&mut linear, 1);
    let refusal = Emitter::emit_atomic(
        &mut user,
        tag(Opcode::AtomicAddI32Big),
        2,
        1,
        CELL,
        2,
    );
    assert!(
        refusal.is_err(),
        "a big-endian atomic spelled as the little-endian word answers the \
         bytes reversed, which no outside tool this tree reaches can see",
    );
}

/// A compare-and-swap that finds what it expected stores, and one that does
/// not leaves the cell alone; both answer the value the cell held.
///
/// The third arm, and the one whose expected value comes from a register the
/// step never names: `r0` holds it and `r0` receives the answer, which is the
/// eBPF rule and the reason this spelling names no destination of its own.
#[test]
fn a_compare_and_swap_stores_only_when_the_cell_still_holds_what_it_expected() {
    for (expected, stored) in [
        (FETCHED, u64::from(u32::MAX) + 1),
        (0, PLANTED_LOW_ELSEWHERE),
    ] {
        let mut linear = vec![0_u8; LINEAR];
        let mut user = planted(&mut linear, u128::from(u32::MAX) + 1);
        Emitter::emit_const(
            &mut user,
            tag(Opcode::Xconst64),
            0,
            u128::from(expected),
        )
        .expect("the expected value");
        Emitter::emit_atomic(
            &mut user,
            tag(Opcode::AtomicCompareAndSwapI32Little),
            0,
            1,
            CELL,
            2,
        )
        .expect("a four-byte compare-and-swap is written");
        Emitter::emit_return(&mut user).expect("a return");
        Emitter::close(&mut user).expect("the record closes");
        user.enter(0).expect("the record runs");

        assert_eq!(
            cell(&mut user),
            stored,
            "a compare-and-swap expecting {expected:#x} left the wrong cell",
        );
        assert_eq!(
            user.registers()[0],
            FETCHED,
            "a compare-and-swap answers the value the cell held whether or not it \
             stored, at the width it reads it",
        );
    }
}

/// What the cell holds when a compare-and-swap expected the wrong value.
///
/// The planted word, unchanged: a comparison that does not hold writes
/// nothing at all.
const PLANTED_LOW_ELSEWHERE: u64 = 0x0000_0001_ffff_ffff;
