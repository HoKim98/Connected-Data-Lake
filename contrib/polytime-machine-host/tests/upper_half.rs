//! What this host leaves in the upper half of a register a narrow
//! instruction writes.
//!
//! The machine keeps a set of guest registers whose upper half it has already
//! found zero, and every extension into a register already in that set is an
//! instruction it does not have to write. What fills the set is read off the
//! operand size the encoder chose, at the sites whose last written instruction
//! is the one that answer sized.
//!
//! Four shapes were left out of that filling on purpose, because each of them
//! ends in an instruction whose upper half is a claim about this host and not
//! about the format: an extremum that finishes with a conditional move whose
//! condition is false, a shift whose count rides in `cl`, a division, and the
//! high half of a widening multiply. A wrong claim there is not one
//! instruction spent, it is one value lost.
//!
//! This file is where those four stop being claims. Each test writes the
//! instruction the machine writes, on the processor the machine emits for,
//! into a register whose upper half is all ones, and reads back what is left.
//! The answer is measured on the host running the test and never read out of a
//! manual, so a host that answers differently fails here rather than losing a
//! value in an emitted library.
//!
//! Only `x86_64` is compiled, because the machine these questions are about is
//! the one this crate emits for.
#![cfg(target_arch = "x86_64")]

/// The value every destination below starts at, so that an upper half left
/// alone is told apart from one written with zeroes.
///
/// Every bit set and not a pattern, because what is being read is whether the
/// upper half is *cleared*, and a half that is already partly zero cannot
/// answer that.
const DIRTY: u64 = u64::MAX;

/// How far to shift a value down to read the upper half of a register alone.
const UPPER_HALF: u32 = 32;

/// Answers the upper half of one register's value.
fn upper(held: u64) -> u64 {
    held >> UPPER_HALF
}

/// A thirty-two-bit conditional move clears the upper half of its destination
/// even where its condition is false.
///
/// This is the question an extremum waits on. `Xmax32` and its siblings are
/// spelled as a compare and a conditional move, and the move is the last
/// instruction written, so whether the destination may be counted narrow is
/// whether this host writes the destination at all when it does not take the
/// move. The compare here is a register against itself, which sets the zero
/// flag, and the move is taken on *not* zero, so the condition is false on
/// every run of this test.
#[test]
fn a_narrow_conditional_move_clears_the_upper_half_its_condition_refuses() {
    let mut destination: u64 = DIRTY;
    let source: u64 = 0;
    // SAFETY: both operands are registers this block names and the sequence
    // reads no memory, so the only state it touches is the two registers the
    // operand list already declares and the flags the options do not preserve.
    unsafe {
        ::core::arch::asm!(
            "cmp {source:e}, {source:e}",
            "cmovne {destination:e}, {source:e}",
            destination = inout(reg) destination,
            source = in(reg) source,
            options(nomem, nostack),
        );
    }
    assert_eq!(
        upper(destination),
        0,
        "a thirty-two-bit conditional move whose condition is false left \
         {destination:#018x} behind, so an extremum spelled with one may not \
         be counted narrow on this host",
    );
}

/// A thirty-two-bit shift whose count rides in `cl` clears the upper half of
/// its destination.
///
/// This is the question a variable shift waits on. The count is one, so the
/// answer is a value whose own thirty-two bits are not all zero, which keeps
/// the assertion about the upper half rather than about the whole register.
#[test]
fn a_narrow_variable_shift_clears_the_upper_half_of_its_destination() {
    let mut destination: u64 = DIRTY;
    // SAFETY: the destination is a register this block names, the count is
    // the one register this instruction reads it from, and nothing here
    // touches memory.
    unsafe {
        ::core::arch::asm!(
            "shl {destination:e}, cl",
            destination = inout(reg) destination,
            in("cl") 1_u8,
            options(nomem, nostack),
        );
    }
    assert_eq!(
        upper(destination),
        0,
        "a thirty-two-bit variable shift left {destination:#018x} behind, so \
         a shift may not be counted narrow on this host",
    );
}

/// A thirty-two-bit division clears the upper half of both registers it
/// writes.
///
/// This is the question a division and a remainder wait on together, because
/// this host writes both out of one instruction: the quotient into the
/// accumulator and the remainder into the register beside it. Seven over three
/// is two and one, and both are values whose own thirty-two bits are not zero.
#[test]
fn a_narrow_division_clears_the_upper_half_of_both_registers_it_writes() {
    let mut quotient: u64 = DIRTY & !0xFFFF_FFFF | 7;
    let mut remainder: u64 = DIRTY & !0xFFFF_FFFF;
    // SAFETY: the two registers written are the two the operand list pins by
    // name, the divisor is a third this block names, and nothing here reads
    // memory. The divisor is a constant three, so the division cannot fault.
    unsafe {
        ::core::arch::asm!(
            "div {divisor:e}",
            divisor = in(reg) 3_u32,
            inout("rax") quotient,
            inout("rdx") remainder,
            options(nomem, nostack),
        );
    }
    assert_eq!(
        (quotient & 0xFFFF_FFFF, remainder & 0xFFFF_FFFF),
        (2, 1),
        "seven over three is two and one, and this host answered \
         {quotient:#018x} and {remainder:#018x}",
    );
    assert_eq!(
        (upper(quotient), upper(remainder)),
        (0, 0),
        "a thirty-two-bit division left {quotient:#018x} and \
         {remainder:#018x} behind, so neither answer may be counted narrow on \
         this host",
    );
}

/// A thirty-two-bit widening multiply clears the upper half of both registers
/// it writes, the high one included.
///
/// This is the question the high half of a multiply waits on. The product
/// below is chosen so that the high thirty-two bits of the *product* are not
/// zero, because a product that fits in thirty-two bits would leave the high
/// register holding a zero this test could not tell from a cleared one.
#[test]
fn a_narrow_widening_multiply_clears_the_upper_half_of_its_high_answer() {
    let mut low: u64 = DIRTY & !0xFFFF_FFFF | 0x1_0000;
    let mut high: u64 = DIRTY;
    // SAFETY: the two registers written are the two the operand list pins by
    // name, the multiplier is a third this block names, and nothing here
    // reads memory.
    unsafe {
        ::core::arch::asm!(
            "mul {multiplier:e}",
            multiplier = in(reg) 0x1_0000_u32,
            inout("rax") low,
            inout("rdx") high,
            options(nomem, nostack),
        );
    }
    assert_eq!(
        (low & 0xFFFF_FFFF, high & 0xFFFF_FFFF),
        (0, 1),
        "sixty-five thousand five hundred thirty-six squared is one in the \
         high half and zero in the low, and this host answered {low:#018x} \
         and {high:#018x}",
    );
    assert_eq!(
        (upper(low), upper(high)),
        (0, 0),
        "a thirty-two-bit widening multiply left {low:#018x} and \
         {high:#018x} behind, so neither half may be counted narrow on this \
         host",
    );
}
