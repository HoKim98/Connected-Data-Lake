//! Which opcodes put a value into a register without computing one.
//!
//! Two families, and every stage that lowers PolyASM has to tell them from
//! everything else: a row that places a constant, and a row that carries one
//! register's bits into another. A machine writes each as one instruction and
//! reads no operand to decide, which is exactly why the question gets asked
//! by whatever table the lowering consults next instead of being asked.
//!
//! It was asked three times in this tree and the three answers differed.
//! `polytime-backend-jit`'s walk called `Xpcadd` a constant and `Vconst128`
//! not one; `polytime-machine-wasm`'s selection called `Vconst128` a constant
//! and `Xpcadd` not one; and every machine's `emit_const` directive asked
//! nothing at all, reading [`crate::bank::Bank::of`] for the destination file
//! and writing a constant for any row that has a destination. A big-endian
//! load handed to `emit_const` came out as a constant, on all three machines,
//! and the walk over the selection road could not see it because the
//! selection road never reaches that directive.
//!
//! So the registry answers it here, the way [`crate::transfer`] answers what
//! moves the program counter.
//!
//! # Two readings, and the rows they part on
//!
//! [`places_constant`] names its rows and [`places_constant_by_schema`] reads
//! the operand schema each row declares. Neither is derived from the other,
//! and the three rows they disagree about are named below with the reason,
//! so a row added to the registry that belongs to one reading and not the
//! other is heard here rather than in a machine that wrote the wrong
//! instruction for it.
//!
//! The schema reading has to ask [`Opcode::access`] as well, and that is not
//! an ornament: `Fload32LeG32` and `Fload64LeG32` are guarded floating-point
//! loads carrying `RegisterU32`, which is `FConst32`'s own schema. A schema
//! reading that did not exclude the rows touching memory would call both of
//! them constants, which is the exact fault the registry's own doc for
//! [`Opcode::access`] writes down as the reason `access` is declared per row
//! and never derived.

use crate::executable::{Opcode, OperandLayout};

/// Answers whether one opcode puts a constant into a register.
///
/// The named reading. A machine writes one instruction for every row here
/// and reads no operand of the step to decide which, so the set is a fact
/// about the instruction registry and belongs beside it.
///
/// `Xzero` and `Xone` carry their value in the opcode and have no immediate
/// field at all, which is why a lowering that read the immediate turned
/// every `Xone` into an `Xzero`. `Xpcadd` carries an address the linker
/// resolved: what its target field holds by the time anything lowers it is a
/// number, so a stage directing it as a transfer would be resolving a
/// relocation that is resolved. Both are constants and neither is spelled in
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
/// The second reading, off [`Opcode::operand_layout`] and
/// [`Opcode::access`], sharing no statement with the one above: this knows no
/// opcode name and that one knows no schema.
///
/// Six schemas name one register and one immediate beside it, at every width
/// the registry carries a constant at. A row touching memory is excluded
/// because the two guarded floating-point loads are written in one of those
/// six, and a constant reads no memory by construction.
#[inline]
pub const fn places_constant_by_schema(opcode: Opcode) -> bool {
    if opcode.access().is_some() {
        return false;
    }
    matches!(
        opcode.operand_layout(),
        OperandLayout::RegisterI8
            | OperandLayout::RegisterI16
            | OperandLayout::RegisterI32
            | OperandLayout::RegisterI64
            | OperandLayout::RegisterU32
            | OperandLayout::RegisterU128
    )
}

/// Answers whether one opcode carries one register's bits into another of the
/// same file.
///
/// Three rows, one per register file, and what separates them from every
/// other two-register row is that neither the width nor the precision of the
/// value is read: the bits arrive as they left. `Fmov` is not a conversion
/// and `Vmov` is not a splat.
///
/// There is no second reading of this one and the test beside it says why:
/// `TwoRegisters` is the schema of every unary row in the registry, so a
/// schema reading would call a negate a move. What is held against the names
/// instead is that all three carry that schema and name one file in both
/// slots, which is the shape a move has and an intra-file conversion has not.
///
/// `XmovFp` and `XmovLr` are spelled like moves and are not these. Each names
/// one register and reads a site the guest never wrote to — the frame pointer
/// and the return address — so each is a read of machine state and not a
/// carry between two of the guest's own registers.
#[inline]
pub const fn moves(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::Xmov | Opcode::Fmov | Opcode::Vmov)
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use crate::bank::Bank;

    use super::*;

    /// Answers every opcode the registry holds, in wire order.
    ///
    /// Walked over the whole tag space rather than read from a list, because
    /// a list is a second statement of the registry and is short by exactly
    /// the rows added since anybody last looked.
    fn registry() -> Vec<Opcode> {
        (u16::MIN..=u16::MAX).filter_map(Opcode::from_tag).collect()
    }

    /// The rows the named reading and the schema reading part on.
    ///
    /// All three are constants the named reading holds and the schema reading
    /// cannot see, and each is spelled in some other family's schema.
    ///
    /// `Xzero` and `Xone` carry `Register`, which is `XJump`'s and
    /// `CallIndirect`'s schema: one register and nothing beside it. Their
    /// value is in the opcode, so there is no field for a schema to read.
    ///
    /// `Xpcadd` carries `RegisterTarget`, which is `BrIf`'s schema. It is the
    /// same row [`crate::transfer`] names as the one place the branch run and
    /// the branch schemas part, and for the same reason: the field a branch
    /// spends on a landing is spent here on an address, and no reading of the
    /// schema can tell the two apart.
    ///
    /// Nothing goes the other way. A row carrying a constant's schema and
    /// placing no constant would be a row some machine writes an `i64.const`
    /// for, and the emptiness of that direction is asserted below rather than
    /// left to this list being short.
    const APART: [Opcode; 3] =
        [Opcode::Xzero, Opcode::Xone, Opcode::Xpcadd];

    /// The two readings of the constant family name one set, apart from the
    /// rows written down.
    ///
    /// A row added to the registry with a constant's schema joins the schema
    /// reading and not the named one, and turns this red; a row named here
    /// and given some other family's schema turns it red the other way.
    /// Neither can happen quietly, which is the whole of why there are two
    /// readings.
    #[test]
    fn the_named_constants_and_the_constant_schemas_agree() {
        let apart: Vec<Opcode> = registry()
            .into_iter()
            .filter(|opcode| {
                places_constant(*opcode) != places_constant_by_schema(*opcode)
            })
            .collect();
        assert_eq!(
            apart,
            Vec::from(APART),
            "the named constants and the constant schemas name different \
             sets, and the rows they part on are not the ones written down",
        );
    }

    /// Every row the schema reading holds is a row the named reading holds.
    ///
    /// The direction [`APART`] leaves open, said as its own claim because the
    /// two are not the same failure. A named constant the schema cannot see
    /// is `Xzero`'s shape and is written down; a *schema* constant nobody
    /// named is a row every machine will refuse to place, and a reader of
    /// [`APART`] alone would not know which of the two had happened.
    #[test]
    fn no_row_carries_a_constants_schema_without_being_one() {
        let unnamed: Vec<Opcode> = registry()
            .into_iter()
            .filter(|opcode| {
                places_constant_by_schema(*opcode) && !places_constant(*opcode)
            })
            .collect();
        assert!(
            unnamed.is_empty(),
            "{} rows are written in a constant's schema and are named as \
             none: {unnamed:?}",
            unnamed.len(),
        );
    }

    /// The constant family is the ten rows both readings reach.
    ///
    /// The claim the agreement above leaves open: two readings that both
    /// answered `false` everywhere would agree with each other and with
    /// [`APART`] being empty. This says how many rows the set has, so a
    /// reading collapsed to nothing fails here rather than passing quietly.
    #[test]
    fn the_constant_family_is_the_ten_rows_the_registry_declares() {
        let named = registry().into_iter().filter(|o| places_constant(*o));
        let schema = registry()
            .into_iter()
            .filter(|o| places_constant_by_schema(*o));
        assert_eq!(
            (named.count(), schema.count()),
            (10, 7),
            "the constant family is not the size the two readings reach",
        );
    }

    /// A constant places into a register and reaches nothing and no memory.
    ///
    /// Three registry tables asked of one set, and each of the three is a
    /// place a stage could otherwise direct a row twice. A constant that also
    /// transferred would be planned as a branch and written as an
    /// `i64.const`; a constant that also touched memory would be planned as a
    /// load and written as one too.
    #[test]
    fn a_constant_transfers_nothing_and_touches_no_memory() {
        let wrong: Vec<Opcode> = registry()
            .into_iter()
            .filter(|opcode| places_constant(*opcode))
            .filter(|opcode| {
                crate::transfer::branches(*opcode)
                    || crate::transfer::calls(*opcode)
                    || opcode.access().is_some()
            })
            .collect();
        assert!(
            wrong.is_empty(),
            "{} rows place a constant and also transfer or address memory: \
             {wrong:?}",
            wrong.len(),
        );
    }

    /// Every constant names exactly one register, and it is its destination.
    ///
    /// What lets a machine write one instruction and one store. A row naming
    /// a second slot would have an operand the constant's spelling reads
    /// nowhere, and the machine would place the immediate and drop it.
    #[test]
    fn every_constant_names_one_register_and_no_more() {
        let wrong: Vec<Opcode> = registry()
            .into_iter()
            .filter(|opcode| places_constant(*opcode))
            .filter(|opcode| opcode.banks().named() != 1)
            .collect();
        assert!(
            wrong.is_empty(),
            "{} rows place a constant and name a slot beside the register it \
             lands in: {wrong:?}",
            wrong.len(),
        );
    }

    /// A move carries two slots of one file and is spelled as a unary row.
    ///
    /// The reading held against the three names, and the reason there is no
    /// schema reading of a move: `TwoRegisters` is shared with every unary
    /// row in the registry, so this says what a move has *inside* that schema
    /// and never that the schema is a move's.
    #[test]
    fn every_move_carries_two_slots_of_one_file() {
        let wrong: Vec<Opcode> = registry()
            .into_iter()
            .filter(|opcode| moves(*opcode))
            .filter(|opcode| {
                let banks = opcode.banks();
                let [first, second, ..] = *banks.slots();
                !matches!(opcode.operand_layout(), OperandLayout::TwoRegisters)
                    || banks.named() != 2
                    || first.is_none()
                    || first != second
            })
            .collect();
        assert!(
            wrong.is_empty(),
            "{} rows are named as moves and are not two slots of one file: \
             {wrong:?}",
            wrong.len(),
        );
    }

    /// The move family is one row per register file and no more.
    ///
    /// Three files and three moves. A fourth move would be a second spelling
    /// of one file's carry, and a machine choosing between them by name is
    /// the shape this module exists to remove.
    #[test]
    fn the_move_family_is_one_row_for_each_register_file() {
        let moved: Vec<Opcode> =
            registry().into_iter().filter(|o| moves(*o)).collect();
        let mut files: Vec<Bank> = Vec::new();
        for file in moved
            .iter()
            .filter_map(|opcode| *opcode.banks().slots().first()?)
        {
            if !files.contains(&file) {
                files.push(file);
            }
        }
        assert_eq!(
            (moved.len(), files.len()),
            (3, 3),
            "the moves are not one row for each of the three register files: \
             {moved:?}",
        );
    }

    /// No row both places a constant and moves.
    ///
    /// The two families are directed as different instructions and a row in
    /// both would be written twice or written as whichever the lowering
    /// happened to ask about first.
    #[test]
    fn no_row_is_both_a_constant_and_a_move() {
        let both: Vec<Opcode> = registry()
            .into_iter()
            .filter(|opcode| places_constant(*opcode) && moves(*opcode))
            .collect();
        assert!(
            both.is_empty(),
            "{} rows place a constant and move at once: {both:?}",
            both.len(),
        );
    }
}
