//! Which opcodes put a value into a register by placing rather than computing
//! it.
//!
//! Two families, and every stage that lowers PolyASM tells them from
//! everything else: a row that places a constant, and a row that carries one
//! register's bits into another. A machine writes each as one instruction and
//! reads zero operands to decide.
//!
//! The registry answers the question here, the way [`crate::transfer`]
//! answers what moves the program counter, so a walk, a selection and every
//! machine's `emit_const` directive read one answer for `Xpcadd`,
//! `Vconst128` and every other row.
//!
//! # Two readings, and the rows they part on
//!
//! [`places_constant`] names its rows and [`places_constant_by_schema`] reads
//! the operand schema each row declares. Each stands on its own source,
//! and the three rows they disagree about are named below with the reason,
//! so a row added to the registry that belongs to one reading alone
//! is heard here rather than in a machine that wrote the wrong
//! instruction for it.
//!
//! The schema reading has to ask [`Opcode::access`] as well, and that is
//! load-bearing: `Fload32LeG32` and `Fload64LeG32` are guarded floating-point
//! loads carrying `RegisterU32`, which is `FConst32`'s own schema. A schema
//! reading that kept the rows touching memory would call both of
//! them constants, which is the exact fault the registry's own doc for
//! [`Opcode::access`] writes down as the reason `access` is declared per row
//! rather than derived.

use crate::executable::{Opcode, OperandLayout};

/// Answers whether one opcode puts a constant into a register.
///
/// The named reading. A machine writes one instruction for every row here
/// and reads zero operands of the step to decide which, so the set is a fact
/// about the instruction registry and belongs beside it.
///
/// `Xzero` and `Xone` carry their value in the opcode and have zero immediate
/// fields, which is why a lowering that read the immediate turned
/// every `Xone` into an `Xzero`. `Xpcadd` carries an address the linker
/// resolved: what its target field holds by the time anything lowers it is a
/// number, so a stage directing it as a transfer would be resolving a
/// relocation that is resolved. Both are constants and both stay unspelled in
/// a constant's schema, which is what the second reading below is for.
#[inline]
pub const fn places_constant(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Xzero
            | Opcode::Xone
            | Opcode::Xconst8
            | Opcode::Xconst16
            | Opcode::Xconst32
            | Opcode::Xconst64
            | Opcode::Xpcadd
            | Opcode::FConst32
            | Opcode::FConst64
            | Opcode::Vconst128
    )
}

/// Answers whether one opcode's operand schema is a constant's.
///
/// The second reading, off [`Opcode::operand_layout`] alone, sharing zero
/// statements with the one above: this knows zero opcode names and that one
/// knows zero schemas.
///
/// Seven schemas name one register and one immediate beside it, at every
/// width the registry carries a constant at, and the seventh is the double:
/// `FConst64` carries `RegisterF64`, apart from `Xconst64`'s `RegisterI64`.
/// The two guarded floating-point loads carry `AddressGuardedLoad`, so every
/// one of these schemas is a constant's.
#[inline]
pub const fn places_constant_by_schema(opcode: Opcode) -> bool {
    matches!(
        opcode.operand_layout(),
        OperandLayout::RegisterI8
            | OperandLayout::RegisterI16
            | OperandLayout::RegisterI32
            | OperandLayout::RegisterI64
            | OperandLayout::RegisterF64
            | OperandLayout::RegisterU32
            | OperandLayout::RegisterU128
    )
}

/// Where the value one constant-placing row carries is written down.
///
/// The two readings above answer *whether* a row places a constant. This
/// answers *where its value is*, which is the next question every lowering
/// asks and the one each of them answered differently. A lowering that read
/// the immediate field of every constant answered zero for `Xone`, because
/// `Xone` has zero immediate fields; a lowering that read zero target fields
/// placed an address a relocation resolved as if it is an ordinary number.
///
/// Every row named here is one the readings above name, apart from the
/// two values a row carries in its own opcode. Those two are in the registry
/// alone, since the schema of both is one register and zero fields,
/// so they are written once, beside the registry, rather than in each
/// machine that places them.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Placement {
    /// In the opcode, which names the value and carries zero fields for it.
    Opcode(u128),

    /// In the row's own immediate field, at the width its schema declares.
    Immediate,

    /// In the field a branch spends on a landing, holding what a relocation
    /// resolved.
    ///
    /// What that field holds is an address of the linked image. A machine
    /// whose registers name zero addresses of the image has zero values to
    /// place for such a row, and that is a different stop from lacking an
    /// instruction for a constant: the instruction is `i64.const` either
    /// way and the number to put in it is the part that is missing.
    Relocation,
}

/// Answers where one row's constant is written down, and an absent answer for
/// a row that places zero constants.
///
/// Reads the two readings above and the schema whose field a relocation
/// fills, and states zero sets of its own beyond the two opcode-carried values.
/// Every row [`places_constant`] answers true for gets a placement here.
///
/// `RegisterDisplacement` is that schema and one row carries it, so the
/// schema alone separates it from the branch schemas.
#[inline]
pub const fn placement(opcode: Opcode) -> Option<Placement> {
    if !places_constant(opcode) {
        return None;
    }
    if places_constant_by_schema(opcode) {
        return Some(Placement::Immediate);
    }
    if matches!(opcode.operand_layout(), OperandLayout::RegisterDisplacement) {
        return Some(Placement::Relocation);
    }
    match opcode {
        Opcode::Xzero => Some(Placement::Opcode(0)),
        Opcode::Xone => Some(Placement::Opcode(1)),
        _ => None,
    }
}

/// Answers whether one opcode carries one register's bits into another of the
/// same file.
///
/// Three rows, one per register file, and what separates them from every
/// other two-register row is that both the width and the precision of the
/// value stay unread: the bits arrive as they left. `Fmov` is a carry rather
/// than a conversion and `Vmov` is a carry rather than a splat.
///
/// This one reads the names: `TwoRegisters` is the schema of every unary row
/// in the registry, so a schema reading would call a negate a move. All three
/// carry that schema and name one file in both slots, which is the shape a
/// move has and an intra-file conversion lacks.
///
/// `XmovFp` and `XmovLr` are spelled like moves and stand apart from these.
/// Each names one register and reads a site the guest leaves unwritten, the
/// frame pointer in one and the return address in the other, so each is a
/// read of machine state rather than a carry between two of the guest's own
/// registers.
#[inline]
pub const fn moves(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::Xmov | Opcode::Fmov | Opcode::Vmov)
}
