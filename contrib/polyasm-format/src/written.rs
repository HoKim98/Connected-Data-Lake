//! Which operand field of one registry row is the one it writes.
//!
//! # The declaration that was missing
//!
//! [`crate::executable::opcode`] states five things about a row: its wire
//! tag, the operand schema a decoder advances by, which register file each
//! operand slot names, how its immediate reaches the width it is used at, and
//! what it does to the guest's linear memory. **Which of its operands is the
//! destination is not among them**, and it is the one every lowering, every
//! liveness walk and every register allocator has to know before it can place
//! a single value.
//!
//! Two hundred and thirty-four rows declare a memory column, so their
//! direction is answered; the other three hundred and forty-four say nothing
//! about where their result lands. So each consumer wrote it down again.
//!
//! # What the three existing calls answer, and why none of them is this
//!
//! [`crate::compose::reading`] answers *where* a row's operands are read —
//! the **site**, once a consumer has folded a comparison into a branch. It
//! names no register and no field, and a walk asking it which operand is
//! written gets a site back.
//!
//! [`crate::width::seated`] answers what a row leaves above its result, and
//! its own documentation states the collapse: it answers `None` both for a
//! row that defines the whole register and for a row that writes no integer
//! register at all. Read as a destination test it calls `Xmov` and `Ret` the
//! same thing.
//!
//! [`crate::signature`] names the fields and carries no direction. That is
//! the sharpest form of the absence: `AddressOffsetLoad` and
//! `AddressOffsetStore` both call their register slot zero `value`, and in
//! the first it is the destination while in the second it is the source. A
//! consumer reading the signature alone cannot tell those two apart, and
//! nothing in the expansion says so.
//!
//! # The rows that punish a reading off the shape
//!
//! Seventy-seven rows carry `TwoRegisters`. Seventy-five of them write the
//! register in slot zero. **`MemoryCopy8` and `MemoryCopy64` write neither
//! register**: both slots hold addresses and what the rows write is the
//! guest's memory. The only thing in the registry that parts them from the
//! other seventy-five is the memory column, which is why this reads it and
//! why the negative canary below is those two rows.
//!
//! `polytime-backend-jit` carries the reading twice and is wrong in both.
//! `src/schema.rs` states `TwoRegisters` is unary and therefore writes its
//! first slot, which is false for exactly those two rows and survives only
//! because `walk.rs` happens to ask about the memory run first.
//! `src/analysis/passes.rs` lists forty schemas by hand and answers `Unknown`
//! for twenty-five of them. The LLVM lane's `lower.rs` knows its own
//! destination at each of one thousand five hundred and seventy-six emission
//! sites, which is the same table written out one site at a time.
//!
//! # Why the answer is a field and not a slot
//!
//! A slot number is a fact about the wire and this is a fact about the
//! instruction. [`crate::wire`] already owns the first and answers it better
//! than a number here could. A consumer handed `2` has to go back to the
//! schema to learn what sits there; a consumer handed [`Field::Value`] has
//! the name its own generated method already binds, because
//! [`crate::operand_signature`] gave it that name.
//!
//! # Why it is total and closed
//!
//! [`crate::compose::reading`]'s reason. An `Option` here would answer
//! `None` for a branch, for a store, for a call and for a frame directive
//! alike — four different facts about what a machine has to emit — and a
//! consumer that ignored the `None` would carry on placing a definition at
//! slot zero, which is right for four hundred and thirty-two rows and wrong
//! for the rest. The absence [`crate::width::seated`] is criticised for above
//! is the absence this refuses to repeat.
//!
//! # Where the two halves that are not fields go
//!
//! Two answers name no field because the rows name no operand for what they
//! write, and both hand off to a call that already exists rather than
//! restating it. [`Written::Called`] is the register set a call lets a callee
//! destroy, which [`crate::transfer::calls`] already names the rows of.
//! [`Written::Unnamed`] is the frame directives: the cell is
//! [`crate::frame::frames_cell`]'s answer and the bank, where the row carries
//! one, is [`crate::saved::banked`]'s. That hand-off is not new ground — it
//! is exactly what `banked` was written to answer, for exactly two rows, and
//! the shape of the question was accepted into this format then.

use crate::executable::{Opcode, OperandLayout};

/// The operand field one row writes, named as [`crate::signature`] names it.
///
/// A closed set of six, and every one of them is a name that module already
/// binds in the method it generates. A consumer holding this reaches for the
/// parameter of that name; it never converts back to a slot number, which is
/// the reading [`crate::wire`] owns.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Field {
    /// `answer`, the register a counted comparison leaves its verdict in.
    ///
    /// One row, `MemoryCompare`. It reads two runs of the guest's memory and
    /// writes no byte of it, so it is a memory row that writes a register and
    /// the only one.
    Answer,

    /// `into`, the destination every ordinary row names first.
    ///
    /// The arithmetic, the moves, the constants, the packed lanes, the
    /// selects, the address materialisations and the atomics that answer a
    /// value.
    Into,

    /// `into_high`, the upper half of a result two registers hold.
    IntoHigh,

    /// `into_low`, the lower half of a result two registers hold.
    IntoLow,

    /// `lhs`, the one cell a row reads and writes in place.
    ///
    /// `AccumulateU32` says so in the registry's own words — its slot is both
    /// an operand and the destination — and `SteppedTarget` is the same shape
    /// with a branch fused on: the row steps `lhs` and then tests it.
    Lhs,

    /// `value`, the destination of a load.
    ///
    /// The field whose direction the signature cannot carry: a store names
    /// its slot zero `value` too, and there it is the source.
    Value,
}

/// What one registry row writes.
///
/// Total over the registry and closed, so a consumer that places definitions
/// states what it does with each case and the compiler names it if it leaves
/// one out.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Written {
    /// The row writes no register of any file and no byte of guest memory.
    ///
    /// The branches, the fused compare-and-branches, the jump and its table,
    /// the refusal, the fence, `Nop` and `Ret`.
    Nothing,

    /// The row writes guest memory and no register of any file.
    ///
    /// Every store, every counted copy and fill, and the two fixed-extent
    /// memory copies that carry a two-register schema.
    Memory,

    /// The row writes only an invocation-private integer slot.
    Spill,

    /// The row writes the one register the named field holds.
    One(Field),

    /// The row writes the two registers the named halves hold.
    ///
    /// Four rows: `Xwidemul64S`, `Xwidemul64U`, `Xadd128` and `Xsub128`. They
    /// are the reason this is not one field and an arity — a consumer that
    /// answered "slot zero" for them would leave the upper half of every
    /// wide result standing as whatever was there before.
    Halves {
        /// The field holding the upper half.
        high: Field,
        /// The field holding the lower half.
        low: Field,
    },

    /// The row writes registers no operand of it names.
    ///
    /// The six frame directives. The cell is
    /// [`crate::frame::frames_cell`]'s answer, and where the row carries a
    /// preserved mask the bank it restores is [`crate::saved::banked`]'s.
    /// Neither is restated here, because both already answer.
    Unnamed,

    /// The row enters another body, which writes whatever the convention
    /// lets a callee destroy.
    ///
    /// The seven rows [`crate::transfer::calls`] names. What is destroyed is
    /// a property of the calling convention and of the callee, and this
    /// format states neither, so answering a field would be inventing one.
    Called,
}

/// Answers what one row writes.
///
/// Read off the row's own schema and its memory column, which are two things
/// the registry declares, so a row added under a schema is answered by the
/// fact of carrying it rather than by being listed again. The one reading
/// that is neither is the frame directives, whose schemas they share with
/// nothing and whose `None` schema they share with `Nop`, `Ret` and
/// `AtomicFence`: [`crate::frame::frames_cell`] parts those, and it parts
/// them by the row's own frame declaration.
///
/// The seven call rows are answered by their schemas alone, and the test
/// beside this holds that reading against [`crate::transfer::calls`] so the
/// two cannot come apart.
#[inline]
#[must_use]
pub const fn written(opcode: Opcode) -> Written {
    if crate::frame::frames_cell(opcode).is_some() {
        return Written::Unnamed;
    }
    match opcode.operand_layout() {
        OperandLayout::None
        | OperandLayout::Site
        | OperandLayout::Target
        | OperandLayout::RegisterTarget
        | OperandLayout::TwoRegistersTarget
        | OperandLayout::RegisterImmediate8Target
        | OperandLayout::RegisterImmediate32Target
        | OperandLayout::JumpTable
        | OperandLayout::RuntimeWorkAbort
        | OperandLayout::RuntimeWorkWake
        | OperandLayout::RuntimeWorkWakeCurrent => Written::Nothing,

        OperandLayout::Record
        | OperandLayout::OneRegisterRecord
        | OperandLayout::TwoRegistersRecord
        | OperandLayout::ThreeRegistersRecord
        | OperandLayout::FourRegistersRecord
        | OperandLayout::RegisterIndirect
        | OperandLayout::SyscallId => Written::Called,

        OperandLayout::U32 | OperandLayout::TwoU16 => Written::Unnamed,

        OperandLayout::IntegerSpill => Written::Spill,
        OperandLayout::IntegerRestore => Written::One(Field::Answer),

        OperandLayout::AddressOffsetStore
        | OperandLayout::AddressGuardedStore
        | OperandLayout::AddressIndexedStore
        | OperandLayout::AtomicStore
        | OperandLayout::CountedCopy
        | OperandLayout::CountedFill => Written::Memory,

        OperandLayout::TwoRegisters => match opcode.run() {
            Some(_) => Written::Memory,
            None => Written::One(Field::Into),
        },

        OperandLayout::AddressOffsetLoad
        | OperandLayout::AddressGuardedLoad
        | OperandLayout::AddressIndexedLoad => Written::One(Field::Value),

        OperandLayout::AccumulateU32 | OperandLayout::SteppedTarget => {
            Written::One(Field::Lhs)
        }

        OperandLayout::PacketAbsolute
        | OperandLayout::PacketIndirect
        | OperandLayout::PacketRange
        | OperandLayout::PacketBoundary
        | OperandLayout::CountedCompare
        | OperandLayout::EpipeRunHost
        | OperandLayout::RuntimeWorkRead => Written::One(Field::Answer),

        OperandLayout::WideMultiply | OperandLayout::SixRegisters => {
            Written::Halves {
                high: Field::IntoHigh,
                low: Field::IntoLow,
            }
        }

        OperandLayout::Register
        | OperandLayout::RegisterDisplacement
        | OperandLayout::RegisterRelocation
        | OperandLayout::RegisterI8
        | OperandLayout::RegisterI16
        | OperandLayout::RegisterI32
        | OperandLayout::RegisterI64
        | OperandLayout::RegisterF64
        | OperandLayout::RegisterU32
        | OperandLayout::RegisterU128
        | OperandLayout::PackedRegisters
        | OperandLayout::PackedU6
        | OperandLayout::TwoRegistersU8
        | OperandLayout::TwoRegistersI8
        | OperandLayout::TwoRegistersU32
        | OperandLayout::ThreeRegisters
        | OperandLayout::ThreeRegistersU8
        | OperandLayout::ThreeRegistersU128
        | OperandLayout::AccumulateRegisters
        | OperandLayout::SelectRegisters
        | OperandLayout::AtomicLoad
        | OperandLayout::Atomic => Written::One(Field::Into),
    }
}

/// Answers whether one row writes any register of the guest's file.
///
/// The one-bit reading of [`written`], for a consumer that only asks whether
/// a definition stands here. It is derived and never a second table, so it
/// cannot answer differently from the value it reads.
///
/// [`Written::Called`] answers `true`: a call destroys registers, and a walk
/// that read it as `false` would carry a value across one.
#[inline]
#[must_use]
pub const fn writes_a_register(opcode: Opcode) -> bool {
    match self::written(opcode) {
        Written::Nothing | Written::Memory | Written::Spill => false,
        Written::One(_)
        | Written::Halves { .. }
        | Written::Unnamed
        | Written::Called => true,
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;
    use crate::{frame::frames_cell, transfer::calls, width::seated};

    /// Every opcode the registry names, in tag order.
    fn every_opcode() -> Vec<Opcode> {
        (0..=u16::MAX).filter_map(Opcode::from_tag).collect()
    }

    /// The positive canary: every row of the registry answers, and the arms
    /// are the counts the registry holds.
    ///
    /// The denominators are the whole guard. A reading that went short by a
    /// schema would answer for fewer rows and nothing else here would move,
    /// so the arms are counted and summed against the registry's own size.
    #[test]
    fn every_row_states_what_it_writes_and_the_arms_sum_to_the_registry() {
        let mut nothing = 0_usize;
        let mut memory = 0_usize;
        let mut spill = 0_usize;
        let mut into = 0_usize;
        let mut value = 0_usize;
        let mut lhs = 0_usize;
        let mut answer = 0_usize;
        let mut halves = 0_usize;
        let mut unnamed = 0_usize;
        let mut called = 0_usize;
        let mut stray = 0_usize;

        for opcode in every_opcode() {
            match written(opcode) {
                Written::Nothing => nothing += 1,
                Written::Memory => memory += 1,
                Written::Spill => spill += 1,
                Written::One(Field::Into) => into += 1,
                Written::One(Field::Value) => value += 1,
                Written::One(Field::Lhs) => lhs += 1,
                Written::One(Field::Answer) => answer += 1,
                Written::One(Field::IntoHigh | Field::IntoLow) => {
                    stray += 1;
                }
                Written::Halves { .. } => halves += 1,
                Written::Unnamed => unnamed += 1,
                Written::Called => called += 1,
            }
        }

        assert_eq!(
            stray, 0,
            "a row names one half of a wide result as its whole destination",
        );
        assert_eq!(nothing, 71, "the rows that write nothing are seventy-one");
        assert_eq!(memory, 61, "the rows that write only memory are sixty-one");
        assert_eq!(into, 344, "the rows that write `into` are not the count");
        assert_eq!(value, 81, "the loads that write `value` are eighty-one");
        assert_eq!(lhs, 6, "the rows that write their own operand are six");
        assert_eq!(
            answer, 25,
            "packet, runtime and restore rows write answers"
        );
        assert_eq!(spill, 1, "one row writes invocation-private storage");
        assert_eq!(halves, 4, "the rows that write two registers are four");
        assert_eq!(unnamed, 6, "the frame directives are six");
        assert_eq!(called, 7, "the rows that enter another body are seven");

        assert_eq!(
            nothing
                + spill
                + memory
                + into
                + value
                + lhs
                + answer
                + halves
                + unnamed
                + called
                + stray,
            every_opcode().len(),
            "the arms walked a different registry than there is",
        );
    }

    /// The negative canary: the two memory copies carry a two-register
    /// schema and write neither register.
    ///
    /// **The counter-example a reading off the shape gets wrong.** Seventy-five
    /// of the seventy-seven `TwoRegisters` rows write the register their first
    /// slot names; `MemoryCopy8` and `MemoryCopy64` hold two addresses and
    /// write the guest's memory. `polytime-backend-jit` states the unary
    /// reading for the whole schema and is saved only by asking about the
    /// memory run first.
    ///
    /// The two halves are held apart as values as well as counted, because
    /// a `Written` that compared equal for *writes memory* and *writes the
    /// first register* would let the whole distinction be optimised away by
    /// whoever wrote the next consumer.
    #[test]
    fn the_two_memory_copies_write_neither_register_they_name() {
        for opcode in [Opcode::MemoryCopy8, Opcode::MemoryCopy64] {
            assert_eq!(
                opcode.operand_layout(),
                OperandLayout::TwoRegisters,
                "{opcode:?} no longer carries the schema the fault needs",
            );
            assert_eq!(
                written(opcode),
                Written::Memory,
                "{opcode:?} was read off its schema, so a walk places a \
                 definition on an address register and the copy's own \
                 destination is never written",
            );
            assert!(
                !writes_a_register(opcode),
                "{opcode:?} was made to define a register it only reads",
            );
        }

        let unary: Vec<Opcode> = every_opcode()
            .into_iter()
            .filter(|opcode| {
                matches!(opcode.operand_layout(), OperandLayout::TwoRegisters)
                    && written(*opcode) == Written::One(Field::Into)
            })
            .collect();
        assert_eq!(
            unary.len(),
            75,
            "the two-register rows that do write their first slot are \
             seventy-five, and the two that do not are what parts them",
        );

        assert_ne!(
            Written::Memory,
            Written::One(Field::Into),
            "writing the guest's memory and writing the first register are \
             one answer, which is the collapse this value exists against",
        );
    }

    /// The two hand-offs answer exactly the rows the calls that own them
    /// name.
    ///
    /// Two readings of one set, held against each other the way
    /// [`crate::frame::frames_by_schema`] is held against
    /// [`crate::frame::frame`]. The calls are answered here off their
    /// schemas and nothing else; the frame rows are answered off their frame
    /// declaration. A row that joined one set and not the other parts the two
    /// and is heard here.
    #[test]
    fn the_two_hand_offs_name_the_rows_their_own_calls_name() {
        for opcode in every_opcode() {
            assert_eq!(
                written(opcode) == Written::Called,
                calls(opcode),
                "{opcode:?} is a call to one reading and not to the other",
            );
            assert_eq!(
                written(opcode) == Written::Unnamed,
                frames_cell(opcode).is_some(),
                "{opcode:?} writes a register no operand names to one \
                 reading and not to the other",
            );
        }
    }

    /// A load and a store call their register slot one name and this parts
    /// them.
    ///
    /// The absence [`crate::signature`] cannot close: both spell slot zero
    /// `value`, and a consumer reading the signature alone places a
    /// definition on the store's source.
    #[test]
    fn a_load_and_a_store_share_a_field_name_and_not_a_direction() {
        let loads: Vec<Opcode> = every_opcode()
            .into_iter()
            .filter(|opcode| {
                matches!(
                    opcode.operand_layout(),
                    OperandLayout::AddressOffsetLoad
                )
            })
            .collect();
        let stores: Vec<Opcode> = every_opcode()
            .into_iter()
            .filter(|opcode| {
                matches!(
                    opcode.operand_layout(),
                    OperandLayout::AddressOffsetStore
                )
            })
            .collect();

        assert_eq!(loads.len(), 43, "the offset loads are forty-three");
        assert_eq!(stores.len(), 26, "the offset stores are twenty-six");
        for opcode in loads {
            assert_eq!(written(opcode), Written::One(Field::Value));
        }
        for opcode in stores {
            assert_eq!(written(opcode), Written::Memory);
        }
    }

    /// The seating call cannot be read as a destination test, and this can.
    ///
    /// [`crate::width::seated`] answers a fill for `BrIfXeq32`, which writes
    /// no register at all: its `None` means *the whole register* and *no
    /// register*, and its own documentation says so. A consumer that reached
    /// for it to find a definition placed one on a branch.
    #[test]
    fn a_branch_that_seats_a_width_still_writes_no_register() {
        assert!(
            seated(Opcode::BrIfXeq32).is_some(),
            "the seating call stopped answering for the branch this is about",
        );
        assert_eq!(
            written(Opcode::BrIfXeq32),
            Written::Nothing,
            "a fused compare and branch was made to define a register",
        );
        assert!(!writes_a_register(Opcode::BrIfXeq32));
    }
}
