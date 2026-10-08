//! Which opcodes move the program counter, and how.
//!
//! Whether a spelling is a call, a branch, a plain jump or a return is a fact
//! about the instruction registry, so it is answered here rather than in each
//! stage that has to know. A selection deciding what to spell, a pass
//! deciding what a body reaches, and a decode deciding where a transfer
//! resolves all read the same answer, and an opcode added to the registry
//! changes this file rather than each of them.
//!
//! # The branch question reads schemas
//!
//! `Xpcadd` adds the displacement its field holds to the program counter and
//! writes the sum into a register, so it carries `RegisterDisplacement`, and
//! the branch family carries the four schemas a landing follows a comparison
//! in. [`branches`] reads those schemas and no tag number. The call reading
//! names its spellings because they are seven and one schema serves a direct
//! call and an indirect one alike.

use crate::{
    executable::{Opcode, OperandLayout},
    operands::OpCode,
    wire::{self, WireOperand},
};

/// The in-record destinations carried by one complete instruction.
///
/// A transfer either carries no destination, one destination, or the borrowed
/// table selected by a register.  Keeping the three shapes closed means a
/// control-flow walk cannot mistake a call's record ordinal or a trap's
/// program counter for a landing in the current body.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Landings<'a> {
    /// The instruction does not transfer within its record.
    None,

    /// The instruction carries one destination in the current record.
    One(u32),

    /// The instruction selects one destination from a borrowed table.
    Table(&'a [Option<u32>]),
}

/// Reads the destination-bearing layouts without restating opcode names.
macro_rules! row_landings {
    (Target, $operands:ident) => {
        Landings::One($operands.target)
    };
    (RegisterTarget, $operands:ident) => {
        Landings::One($operands.target)
    };
    (TwoRegistersTarget, $operands:ident) => {
        Landings::One($operands.target)
    };
    (RegisterImmediate8Target, $operands:ident) => {
        Landings::One($operands.target)
    };
    (RegisterImmediate32Target, $operands:ident) => {
        Landings::One($operands.target)
    };
    (SteppedTarget, $operands:ident) => {
        Landings::One($operands.landing)
    };
    (JumpTable, $operands:ident) => {
        Landings::Table($operands.arms)
    };
    ($layout:ident, $operands:ident) => {{
        let _ = $operands;
        Landings::None
    }};
}

/// Gives every carried instruction the landing shape its schema declares.
macro_rules! carried_landings {
    ($($name:ident = $tag:literal => $layout:ident $(($named:tt))?
        => $banks:tt => $immediate:expr
        $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+) => {
        impl OpCode<'_> {
            /// Answers every in-record destination this instruction carries.
            ///
            /// The operand layout is the single declaration of where a
            /// landing lives.  A row added under a destination-bearing layout
            /// therefore joins this answer in the same edit, while record
            /// calls and trap sites remain distinct sources.
            #[inline]
            #[must_use]
            pub fn landings(&self) -> Landings<'_> {
                match self {
                    $(Self::$name(operands) => {
                        row_landings!($layout, operands)
                    })+
                }
            }
        }
    };
}

crate::opcode_registry!(carried_landings);

/// Answers how many of one row's trailing operand bytes are its landing.
///
/// [`crate::consts::TRANSFER_BYTES`] states that a displacement is the tail of
/// every schema that names a target, and this answers *which* schemas those
/// are, for every writer that places a displacement and every reader that
/// recovers one. [`crate::wire`] states every schema's fields in wire order,
/// and a trailing landing is the last of them, so this reads that map.
///
/// `None` is the answer for a row whose schema spends no trailing bytes on a
/// landing, and that is not the same claim as "reaches nowhere".
/// [`Opcode::BrTable32`] carries a landing for every arm of its table, and
/// carries none of them at the tail, so it answers `None` here and `true` to
/// [`branches`]; a caller asking where a *single* displacement sits is
/// asking this, and a caller asking whether the counter moves is asking
/// those.
///
/// Three sources wear that tail — a landing among this body's steps, a record
/// in the image's table, and an address a linker resolved. They are three
/// numbers and [`crate::signature`] keeps them apart; the question here is
/// where the four bytes sit, which is one answer for all three.
#[inline]
#[must_use]
pub const fn trailing_landing_bytes(opcode: Opcode) -> Option<usize> {
    let map = wire::fields(opcode.operand_layout());
    let Some(last) = map.len().checked_sub(1) else {
        return None;
    };
    let field = map[last];
    match field.operand {
        WireOperand::Target | WireOperand::Record | WireOperand::Address => {
            Some(field.extent.width().bytes())
        }
        WireOperand::Register(_)
        | WireOperand::Signed
        | WireOperand::Unsigned
        | WireOperand::Wide
        | WireOperand::TargetIndex
        | WireOperand::TargetOffset
        | WireOperand::SyscallId
        | WireOperand::ArmCount
        | WireOperand::Arm
        | WireOperand::PackedRegisterWord
        | WireOperand::PackedShiftWord
        | WireOperand::GuardedAddressWord
        | WireOperand::FrameSaveWord
        | WireOperand::SpillSlot => None,
    }
}

/// Answers whether one opcode takes a branch when its operands say so.
///
/// A branch carries its comparison in the opcode, which is why this is asked
/// of the opcode and not of the step: a machine that fuses a compare into a
/// branch needs to know before it has looked at an operand.
///
/// Read off [`Opcode::operand_layout`] and knowing no tag. Four schemas carry
/// a landing after a comparison, and they are the four every spelling of the
/// branch family takes: a condition register, two registers, and a register
/// against a one-byte or a four-byte immediate. A row added to the registry
/// under one of those four is a branch by the fact of its schema, and a row
/// that is not a branch cannot be given one of them without saying so here.
#[inline]
pub const fn branches(opcode: Opcode) -> bool {
    matches!(reach(opcode), Some(Reach::Tested))
}

/// How one row that takes its landing on its operands gets there.
///
/// **The one statement, and [`branches`] and [`steps_and_branches`] are two
/// readings of it.** A consumer that matches this names both arms or the
/// build stops, and the stepped arm is the one that writes a register, so a
/// forwarding pass and a definition counter see that write.
///
/// # Why the two readings stay
///
/// They are what a consumer with one question asks, and each is derived from
/// this, so the three always agree.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Reach {
    /// The row reads its operands, compares them, and goes. It writes no
    /// register at all, which is what every schema but one of this family
    /// means.
    Tested,

    /// The row adds its step into the register it names, writes the sum back
    /// into that register, and *then* compares the sum and goes.
    ///
    /// So it is a transfer by its tail and a definition by its first operand,
    /// and both halves are true at once.
    SteppedThenTested,
}

/// Answers how one row reaches the landing it takes on its operands, and
/// nothing for a row that takes none.
///
/// Read off [`Opcode::operand_layout`] and knowing no tag, for the reason
/// [`branches`] was: five schemas carry a landing after a comparison, and a
/// row added to the registry under one of them is a branch by the fact of its
/// schema.
///
/// `None` is not "reaches nowhere". [`Opcode::Jump`] goes every time it runs
/// and every call enters a body; neither takes its landing *on its operands*,
/// which is what this asks. [`trailing_landing_bytes`] is what says where a
/// displacement sits, whatever this answers.
#[inline]
#[must_use]
pub const fn reach(opcode: Opcode) -> Option<Reach> {
    match opcode.operand_layout() {
        OperandLayout::RegisterTarget
        | OperandLayout::TwoRegistersTarget
        | OperandLayout::RegisterImmediate8Target
        | OperandLayout::RegisterImmediate32Target => Some(Reach::Tested),
        OperandLayout::SteppedTarget => Some(Reach::SteppedThenTested),
        _ => None,
    }
}

/// Answers whether one row takes its branch on a register it also writes.
///
/// **The one property of this registry that two readings disagree about, and
/// the disagreement is the point.** Every other row that ends in a landing is
/// a test and a landing and nothing else: it reads its operands, compares
/// them, and goes. A `SteppedTarget` row adds its step to a register, writes
/// the sum back, and *then* compares the sum. So it is a transfer by its tail
/// and a definition by its first operand, and a consumer that settles it with
/// one question gets whichever half it asked about.
///
/// [`branches`] answers **false** here and that is deliberate. What that
/// reading is for is "this row's whole content is a test and a landing", and
/// a pass that treats this row that way loses the write. A reachability walk
/// still has to follow the landing, and [`trailing_landing_bytes`] is what
/// says so — the tail is there whatever this answers.
///
/// # The trap this exists to close
///
/// A consumer that asks "does this row transfer?" before it asks "what does
/// this row write?" answers *nothing written*, because no other transfer of
/// this registry writes anything. Two things then go wrong at once, both
/// silently: a forwarding pass answers a load from the
/// register's stale cell, because it does not know the register was just
/// overwritten; and a definition counter counts one definition where there
/// are two. Both produce a guest that runs and answers the wrong number.
///
/// # Where the order is kept
///
/// [`Reach`] keeps it. One closed answer carries both halves, so a consumer
/// that matches it names the stepped arm or the build stops, and the order
/// stays right by construction. This reading and [`branches`] are derived
/// from it, so the three readings agree.
///
/// A row this answers true for writes [`Register`]-many operands the way any
/// arithmetic row does, and carries a landing besides.
///
/// [`Register`]: crate::register::Register
#[inline]
#[must_use]
pub const fn steps_and_branches(opcode: Opcode) -> bool {
    matches!(reach(opcode), Some(Reach::SteppedThenTested))
}

/// Answers whether one opcode enters another body.
///
/// The indirect forms are included: what they enter is not known until the
/// guest computes it, but that they are calls is what decides whether a
/// selection spells a call at all, and
/// [`crate::ir::Program::callee`] is what answers the ones that can be known.
///
/// Every operator row is included as well: it executes what `Call1`
/// executes, entering the portable body its record names, and a machine that
/// answers the row with its own engines answers that same call.
#[inline]
pub const fn calls(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Call
            | Opcode::Call1
            | Opcode::Call2
            | Opcode::Call3
            | Opcode::Call4
            | Opcode::CallIndirect
            | Opcode::CallIndirectHost
            | crate::operator_rows!()
    )
}

/// Answers whether one opcode enters a body named at compile time.
///
/// The one test a caller of [`crate::ir::Program::callee`] wants: an indirect
/// call and a host call are calls, and neither has a record ordinal anyone
/// could answer, so asking for one is a question about this narrower set.
#[inline]
pub const fn calls_direct(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Call
            | Opcode::Call1
            | Opcode::Call2
            | Opcode::Call3
            | Opcode::Call4
            | crate::operator_rows!()
    )
}

/// Whether the row standing after this one can be reached from it.
///
/// A closed pair and never a `bool`, because a reader that held a `bool`
/// named `terminator` would be asked *terminator of what* — a call ends a
/// step and control comes back, a branch ends a step and control may or may
/// not, and only these four end a step and never continue.
///
/// **What this is for.** A walk that wants to know whether two steps of one
/// body stand on one road asks two things: whether anything between them
/// leaves, and whether anything between them is landed on from somewhere
/// else. This answers the first. A walk that asked only the second calls a
/// landing reached from one place a fork, and a landing reached from one
/// place is a join of one road with nothing — which is not a fork at all.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Onward {
    /// Control continues at the row standing after this one, whether or not
    /// this row also reaches somewhere else.
    Continues,

    /// Control never continues at the row standing after this one.
    Leaves,
}

/// Answers whether control can continue at the row standing after this one.
///
/// Three of the four are read off [`Opcode::operand_layout`] and not off a
/// name, for the reason [`branches`] is: `Target`, `Site` and `JumpTable` are
/// schemas the registry gives to exactly one row each, and a second row given
/// one of them is answered here by the fact of its schema. `Ret` carries the
/// `None` schema, which `Nop` carries too, so it is the one name spelled.
#[inline]
#[must_use]
pub const fn onward(opcode: Opcode) -> Onward {
    if matches!(opcode, Opcode::Ret) {
        return Onward::Leaves;
    }
    if matches!(
        opcode.operand_layout(),
        OperandLayout::Target | OperandLayout::Site | OperandLayout::JumpTable
    ) {
        return Onward::Leaves;
    }
    Onward::Continues
}

/// States the branch family's inverse relation, once, as pairs.
///
/// Each pair is written once and both directions come out of it, so a
/// relation that held one way and not the other cannot be spelled here.
///
/// # A negation is a row
///
/// `!(a < b)` is `a >= b`, and the registry spells the `>` and `>=` rows
/// between two registers for the reason [`crate::compose::reversed_form`]
/// states, so every negation is a change of row alone and this answers the
/// row.
macro_rules! inverses {
    ($($left:ident = $right:ident;)+) => {
        /// Answers the row that branches exactly where one row does not, and
        /// nothing for a row that takes no branch on its operands.
        ///
        /// A lowering that rotates a loop, or that falls through the taken
        /// arm, needs the negation of the test the row carries, and reads it
        /// here for all fifty-four rows of the family, the
        /// compare-against-an-immediate half included.
        ///
        /// A `_ => None` closes the match over the rest of the registry.
        #[inline]
        #[must_use]
        pub const fn inverse(opcode: Opcode) -> Option<Opcode> {
            match opcode {
                $(
                    Opcode::$left => Some(Opcode::$right),
                    Opcode::$right => Some(Opcode::$left),
                )+
                _ => None,
            }
        }
    };
}

inverses! {
    BrIf = BrIfNot;

    BrIfXeq32 = BrIfXneq32;
    BrIfXeq64 = BrIfXneq64;
    BrIfXslt32 = BrIfXsgteq32;
    BrIfXslt64 = BrIfXsgteq64;
    BrIfXsgt32 = BrIfXslteq32;
    BrIfXsgt64 = BrIfXslteq64;
    BrIfXult32 = BrIfXugteq32;
    BrIfXult64 = BrIfXugteq64;
    BrIfXugt32 = BrIfXulteq32;
    BrIfXugt64 = BrIfXulteq64;

    BrIfXeq32I8 = BrIfXneq32I8;
    BrIfXeq64I8 = BrIfXneq64I8;
    BrIfXslt32I8 = BrIfXsgteq32I8;
    BrIfXslt64I8 = BrIfXsgteq64I8;
    BrIfXsgt32I8 = BrIfXslteq32I8;
    BrIfXsgt64I8 = BrIfXslteq64I8;
    BrIfXult32U8 = BrIfXugteq32U8;
    BrIfXult64U8 = BrIfXugteq64U8;
    BrIfXugt32U8 = BrIfXulteq32U8;
    BrIfXugt64U8 = BrIfXulteq64U8;

    BrIfXeq32I32 = BrIfXneq32I32;
    BrIfXeq64I32 = BrIfXneq64I32;
    BrIfXslt32I32 = BrIfXsgteq32I32;
    BrIfXslt64I32 = BrIfXsgteq64I32;
    BrIfXsgt32I32 = BrIfXslteq32I32;
    BrIfXsgt64I32 = BrIfXslteq64I32;
    BrIfXult32U32 = BrIfXugteq32U32;
    BrIfXult64U32 = BrIfXugteq64U32;
    BrIfXugt32U32 = BrIfXulteq32U32;
    BrIfXugt64U32 = BrIfXulteq64U32;
}
