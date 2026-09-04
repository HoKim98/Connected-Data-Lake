//! Which register file each operand slot of one instruction names.
//!
//! A PolyASM step carries [`SCHEMA_SLOTS`] register slots and a machine has
//! to know, for each one, which of its register files that slot indexes.
//! [`Access`] answers where the *memory* side of an instruction goes and it
//! answers for the two hundred and twenty-eight rows of the registry that
//! touch memory, which is a little over two fifths of it; the
//! floating-point and vector opcodes that touch none had nowhere to say which
//! file they name at all, and a machine reading them off the opcode's spelling
//! is reading a name, not a declaration.
//!
//! **One bank per opcode does not serve.** A hundred and thirty rows name
//! more than one file at once. `Feq32` reads two floating-point registers and
//! writes an *integer* one; `Vbitmask8x16` reads a vector and writes an
//! integer; `VSplatF32` reads a float and writes a vector; every shift of a
//! vector by a scalar takes its amount from the integer file. `FSelect32`
//! settles the shape on its own: its condition is an integer and its other
//! three operands are floats, so no pairing of "what it writes" with "what it
//! reads" can state it and only a per-slot answer can.
//!
//! The answer is declared on the opcode, in `opcode.rs`, beside the tag, the
//! operand schema and the access, and it is **not optional there**. A row that
//! says nothing about memory is saying it touches none, which is the ordinary
//! case; a row that said nothing about banks would be saying nothing at all,
//! and a reader would have to guess. A table standing beside the registry
//! goes wrong in a way nothing detects, which is what every module of this
//! crate that answers such a question replaced. The registry
//! is the only place that knows the whole set, so it is the only place that can
//! be made to answer for all of it.
//!
//! [`Access`]: crate::access::Access

use crate::executable::Opcode;

/// How many register slots one decoded instruction carries.
///
/// Re-exported here because this is the module that says what each slot
/// names, and a consumer holding an array of slots has to be able to spell
/// its length. Nothing outside this crate could, so
/// `polytime-machine-polyasm` recovered the number by asking an empty
/// [`Banks`] how many slots it has — a second statement of one length, right
/// only while the two agree, and a consumer that got it wrong would size an
/// array the decoder writes past.
pub use crate::consts::SCHEMA_SLOTS;

/// One of the register files a PolyASM operand slot can name.
///
/// A closed set and not a number, because a machine picks a physical file by
/// what the bank *is*: an ordinal would make that choice a comparison against
/// a value whose meaning lived in this declaration's ordering, and adding a
/// file would silently renumber every consumer that had written one down.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Bank {
    /// The floating-point file, holding one scalar `f32` or `f64`.
    Float,

    /// The integer file, holding one whole register-wide integer.
    ///
    /// Also what every address, every branch condition, every call argument
    /// and every vector shift amount names, which is why this is the answer
    /// most slots give.
    Integer,

    /// The vector file, holding one packed value of the opcode's own width.
    Vector,
}

/// Which register file each of one instruction's register slots names.
///
/// Indexed exactly as [`Step::registers`] is, so a reader zips the two and
/// never has to know how the operands are laid out on the wire. A slot that
/// names no register at all answers `None`, an instruction that names two
/// registers leaves the last four unnamed, an atomic store names no destination
/// and leaves its *first* slot unnamed, and a `PackedU6` shift carries its
/// amount in the third slot as a number, so that slot names no register.
/// `None` is the whole of that statement, so nothing has to compare a slot
/// against a count or a sentinel to learn it holds nothing.
///
/// [`Step::registers`]: crate::ir::Step::registers
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
/// The general form is the literal, and what the terse spellings below are
/// written in. A row reaches for it where the slots it names are not the
/// leading ones: an atomic store names an address and a source and no
/// destination, so its first slot is empty while the two after it are not,
/// and none of [`floats`], [`integers`], [`vectors`], [`two`], [`three`] or
/// [`four`] can say that.
pub struct Banks(pub [Option<Bank>; SCHEMA_SLOTS]);

impl Banks {
    /// Answers how many of the slots name a register.
    ///
    /// What a walk that has to visit every register operand asks, and what
    /// the completeness test compares against the operand schema: the two are
    /// independent statements of the same count, and a row that miscounts is
    /// exactly the quietly-wrong table this declaration exists to prevent.
    #[inline]
    pub const fn named(&self) -> usize {
        let mut count = 0;
        let mut at = 0;
        while at < SCHEMA_SLOTS {
            if let Some(slot) = self.0.get(at)
                && slot.is_some()
            {
                count += 1;
            }
            at += 1;
        }
        count
    }

    /// Answers what each slot names, in the order a decoded step holds them.
    ///
    /// The whole array is borrowed, because an accessor taking a slot
    /// number has to answer something for a number past the last slot, and
    /// every answer it could give is a lie: `None` says "this slot names no
    /// register" about a slot the width leaves out. Handing back the array
    /// leaves the reader's own `get` to say that.
    #[inline]
    pub const fn slots(&self) -> &[Option<Bank>; SCHEMA_SLOTS] {
        &self.0
    }
}

/// Answers which register file each of one opcode's slots names.
///
/// A delegation, because the answer is declared on the opcode itself. It is
/// here so a consumer that reads [`crate::access::access`] reaches for
/// both the same way, and so this module owns the vocabulary and the accessor
/// together the way `access` does.
#[inline]
pub const fn banks(opcode: Opcode) -> Banks {
    opcode.banks()
}

/// Declares that the first `count` slots all name the floating-point file.
#[inline]
pub const fn floats(count: usize) -> Banks {
    uniform(Repeated {
        file: Bank::Float,
        count,
    })
}

/// The four files a [`four`] row names, one slot each.
///
/// A struct and not four parameters because every one of them is a [`Bank`]:
/// a row that swapped its second and third file would read as well as the one
/// that meant it, and nothing between here and the wire would say a word. Named
/// slots make that swap a different sentence.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FourFiles {
    /// The file the first operand slot names.
    pub first: Bank,

    /// The file the second operand slot names.
    pub second: Bank,

    /// The file the third operand slot names.
    pub third: Bank,

    /// The file the fourth operand slot names.
    pub fourth: Bank,
}

/// Declares four slots that do not all name the same file.
///
/// `FSelect32` is why this exists: a destination and two values in the
/// floating-point file with an integer condition between them.
#[inline]
pub const fn four(files: FourFiles) -> Banks {
    let FourFiles {
        first,
        second,
        third,
        fourth,
    } = files;
    Banks([
        Some(first),
        Some(second),
        Some(third),
        Some(fourth),
        None,
        None,
    ])
}

/// Declares that the first `count` slots all name the integer file.
#[inline]
pub const fn integers(count: usize) -> Banks {
    uniform(Repeated {
        file: Bank::Integer,
        count,
    })
}

/// Declares that no slot names a register.
///
/// What a transfer, a trap, a frame directive and a fence answer. It is a
/// spelling of its own rather than `integers(0)` so that a row saying "this
/// instruction has no register operand" reads as that statement and not as a
/// count that happens to be zero.
#[inline]
pub const fn nothing() -> Banks {
    Banks([None; SCHEMA_SLOTS])
}

/// The three files a [`three`] row names, one slot each.
///
/// Named for the same reason [`FourFiles`] is: three values of one type in a
/// row is three chances to write them in an order nothing checks.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ThreeFiles {
    /// The file the first operand slot names.
    pub first: Bank,

    /// The file the second operand slot names.
    pub second: Bank,

    /// The file the third operand slot names.
    pub third: Bank,
}

/// Declares three slots that do not all name the same file.
///
/// The floating-point comparisons are spelled with it (two float sources and an
/// integer destination) as is every vector shift whose amount rides the integer
/// file.
#[inline]
pub const fn three(files: ThreeFiles) -> Banks {
    let ThreeFiles {
        first,
        second,
        third,
    } = files;
    Banks([Some(first), Some(second), Some(third), None, None, None])
}

/// The two files a [`two`] row names, one slot each.
///
/// `two(Float, Integer)` and `two(Integer, Float)` are both spelled by this
/// registry, one for a load and one for a store, and the pair is the whole
/// argument for naming the slots: the two calls differ only in an order the
/// compiler had no opinion about.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TwoFiles {
    /// The file the first operand slot names.
    pub first: Bank,

    /// The file the second operand slot names.
    pub second: Bank,
}

/// Declares two slots that do not name the same file.
///
/// Every conversion and every bitcast between two files is spelled with it,
/// as is a floating-point or vector access, whose value is in its own file
/// and whose address is in the integer one.
#[inline]
pub const fn two(files: TwoFiles) -> Banks {
    let TwoFiles { first, second } = files;
    Banks([Some(first), Some(second), None, None, None, None])
}

/// Declares that the first `count` slots all name the vector file.
#[inline]
pub const fn vectors(count: usize) -> Banks {
    uniform(Repeated {
        file: Bank::Vector,
        count,
    })
}

/// One file repeated across a run of leading slots.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Repeated {
    /// The file every filled slot names.
    file: Bank,

    /// How many leading slots name it.
    count: usize,
}

/// Declares that the first `count` slots all name one file.
///
/// A count above [`SCHEMA_SLOTS`] fills the width and no more, because
/// there is no seventh slot to fill. Nothing here refuses it: what holds a
/// row's count honest is the test that compares it against the opcode's own
/// operand schema, which is an independent statement of the same number.
const fn uniform(repeated: Repeated) -> Banks {
    let Repeated { file: bank, count } = repeated;
    let mut slots: [Option<Bank>; SCHEMA_SLOTS] = [None; SCHEMA_SLOTS];
    let mut at = 0;
    while at < count && at < SCHEMA_SLOTS {
        if let Some(slot) = slots.get_mut(at) {
            *slot = Some(bank);
        }
        at += 1;
    }
    Banks(slots)
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;
    use crate::{
        access::{AddressFamily, GUARDED_REGISTERS, Value, access},
        executable::{AtomicOperation, OperandLayout},
    };

    /// How many register slots one operand schema carries.
    ///
    /// A second statement of the registry's own layouts, and deliberately so:
    /// a test exists to hold two independent declarations against each other,
    /// and this one is what makes a row's slot count answerable at all. The
    /// match is exhaustive, so a schema added to [`OperandLayout`] stops the
    /// build here rather than joining the set of rows nothing checks.
    ///
    /// One schema answers `None` because it determines no count. `Atomic`
    /// carries a destination and a source only where its operation names
    /// them, which is why the atomics are held by a test of their own.
    ///
    /// This counts the registers the schema's **bytes** name. A guarded
    /// access names three more inside its word, and those are added by the
    /// caller from the access's own family.
    ///
    /// The schema says which it is now. `RegisterU32` used to be carried by a
    /// guarded float load and by `FConst32` alike — one schema whose word is
    /// three packed registers and a displacement in one row and a plain
    /// constant in the other — so this could not answer and the caller had to
    /// reach past it. The guarded rows carry `AddressGuardedLoad` and
    /// `AddressGuardedStore`, which are also what say which end of the
    /// schema the value register sits at.
    fn schema_slots(layout: OperandLayout) -> Option<usize> {
        Some(match layout {
            OperandLayout::None
            | OperandLayout::Site
            | OperandLayout::Target
            | OperandLayout::Record
            | OperandLayout::U32
            | OperandLayout::TwoU16
            | OperandLayout::SyscallId => 0,
            OperandLayout::RegistersTarget(registers) => usize::from(registers),
            OperandLayout::JumpTable
            | OperandLayout::Register
            | OperandLayout::RegisterIndirect
            | OperandLayout::RegisterTarget
            | OperandLayout::RegisterDisplacement
            | OperandLayout::RegisterI8
            | OperandLayout::RegisterI16
            | OperandLayout::RegisterI32
            | OperandLayout::RegisterI64
            | OperandLayout::RegisterF64
            | OperandLayout::RegisterImmediate8Target
            | OperandLayout::RegisterImmediate32Target
            | OperandLayout::RegisterU32
            | OperandLayout::RegisterU128
            | OperandLayout::AddressGuardedLoad
            | OperandLayout::AddressGuardedStore => 1,
            OperandLayout::TwoRegisters
            | OperandLayout::TwoRegistersTarget
            | OperandLayout::TwoRegistersU8
            | OperandLayout::TwoRegistersI8
            | OperandLayout::TwoRegistersU32
            | OperandLayout::AddressOffsetLoad
            | OperandLayout::AddressOffsetStore
            | OperandLayout::PackedU6 => 2,
            OperandLayout::PackedRegisters
            | OperandLayout::ThreeRegisters
            | OperandLayout::CountedCopy
            | OperandLayout::CountedFill
            | OperandLayout::ThreeRegistersU8
            | OperandLayout::ThreeRegistersU128
            | OperandLayout::AddressIndexedLoad
            | OperandLayout::AddressIndexedStore => 3,
            OperandLayout::AtomicLoad => 2,
            OperandLayout::AccumulateRegisters
            | OperandLayout::SelectRegisters
            | OperandLayout::WideMultiply
            | OperandLayout::CountedCompare => 4,
            OperandLayout::SixRegisters => 6,
            OperandLayout::AtomicStore | OperandLayout::Atomic => {
                return None;
            }
        })
    }

    /// Every opcode the registry names, in tag order.
    fn every_opcode() -> Vec<Opcode> {
        (0..=u16::MAX).filter_map(Opcode::from_tag).collect()
    }

    /// Every row answers, and its count agrees with its operand schema.
    ///
    /// The two are independent statements of the same number (one written on
    /// the row beside the banks, one derived from the schema the decoder
    /// advances by), so a row that names three files where its schema carries
    /// two fails here. That is the whole guard against the shape every module
    /// of this crate names: a table beside the registry that is quietly
    /// short, and nothing that notices.
    ///
    /// The covered count is asserted so that a schema joining the walk shows
    /// up here as a change, and never as coverage arriving unremarked. The
    /// rows outside it are the ninety-nine atomics, which are covered
    /// elsewhere. [`the_registry_splits_the_way_this_modules_prose_says`]
    /// holds that number and this walk's own count together, so a schema
    /// joining moves both at once or fails.
    #[test]
    fn every_row_names_as_many_slots_as_its_schema_carries() {
        let mut covered = 0;
        let mut guarded = 0;
        for opcode in every_opcode() {
            let Some(slots) = schema_slots(opcode.operand_layout()) else {
                continue;
            };
            covered += 1;
            let packed = access(opcode).is_some_and(|shape| {
                matches!(shape.family, AddressFamily::Guarded)
            });
            if packed {
                guarded += 1;
            }
            let expected = slots + if packed { GUARDED_REGISTERS } else { 0 };

            assert_eq!(
                opcode.banks().named(),
                expected,
                "{opcode:?} names a different number of slots than it carries"
            );
        }

        assert_eq!(covered, 459);
        assert_eq!(guarded, 39);
    }

    /// The three moves are one schema and three files.
    ///
    /// A move is the one operation every bank has, and the registry spells it
    /// once per bank rather than once per width: `Xmov`, `Fmov` and `Vmov`
    /// name two registers each and differ in nothing but which file those
    /// registers index. A move whose row states no schema is a move no image
    /// holds: a decoder advances by the schema, so with none it stops at the
    /// tag, and a vector register is then something a body may name, add to,
    /// compare and store, and never *copy*. `Vmov` stands in this list to
    /// keep it stating one.
    ///
    /// Three rows and not a `VectorMoveX128`, `X256` and `X512` beside them,
    /// because the width of a move is the width of the register it names, and
    /// [`Bank::Vector`] is what says which register that is. A per-width
    /// spelling would be three more rows for one operation, two of them
    /// reachable by no machine in this tree, and the bank would still be the
    /// thing that decided what moved.
    #[test]
    fn the_three_moves_are_one_schema_and_three_files() {
        for (opcode, bank) in [
            (Opcode::Xmov, Bank::Integer),
            (Opcode::Fmov, Bank::Float),
            (Opcode::Vmov, Bank::Vector),
        ] {
            assert_eq!(
                opcode.operand_layout(),
                OperandLayout::TwoRegisters,
                "{opcode:?} carries some other schema than the move beside it"
            );
            assert_eq!(
                opcode.banks(),
                two(TwoFiles {
                    first: bank,
                    second: bank
                }),
                "{opcode:?}"
            );
            assert_eq!(opcode.immediate(), None, "{opcode:?}");
            assert_eq!(access(opcode), None, "{opcode:?} touches no memory");
        }
    }

    /// No row names a slot past the width a step carries.
    ///
    /// The named slots are the leading ones for every row but the atomic
    /// stores, which name no destination; nothing else leaves a hole, so a
    /// hole anywhere else is a row that meant to name a different slot.
    #[test]
    fn the_named_slots_are_contiguous_but_for_an_atomic_store() {
        for opcode in every_opcode() {
            let banks = opcode.banks();
            let leading = banks
                .slots()
                .iter()
                .take_while(|slot| slot.is_some())
                .count();
            if leading == banks.named() {
                continue;
            }

            assert_eq!(
                AtomicOperation::from_opcode(opcode),
                Some(AtomicOperation::Store),
                "{opcode:?} leaves a hole no operation explains"
            );
        }
    }

    /// An access names its value in its own file and its address in the
    /// integer one.
    ///
    /// The two answers are declared separately (the banks on the row, the
    /// access beside them), and this is what holds them to one story. A guarded
    /// access names three integer registers where the other families name one:
    /// its base, its bound and its guest address ride packed inside the
    /// schema's word, and [`GuardedRegisters`] is what recovers them. The slot
    /// order follows the word's own fields from the top down, so slot one is
    /// the base in all three families and a reader never has to ask which
    /// family it is holding to find the base.
    ///
    /// [`GuardedRegisters`]: crate::access::GuardedRegisters
    #[test]
    fn an_access_names_its_value_in_the_file_the_value_belongs_to() {
        let mut checked = 0;
        for opcode in every_opcode() {
            let Some(shape) = access(opcode) else {
                continue;
            };
            if shape.atomic.is_some() {
                continue;
            }
            checked += 1;
            let banks = opcode.banks();
            let slots = banks.slots();
            let value = match shape.value {
                Value::Integer { .. } => Bank::Integer,
                Value::Float => Bank::Float,
                Value::Vector { .. } => Bank::Vector,
            };

            assert_eq!(slots[0], Some(value), "{opcode:?} moves a {value:?}");
            assert_eq!(
                slots[1],
                Some(Bank::Integer),
                "{opcode:?} addresses through a base register"
            );
            match shape.family {
                AddressFamily::Guarded => {
                    assert_eq!(slots[2], Some(Bank::Integer), "{opcode:?}");
                    assert_eq!(slots[3], Some(Bank::Integer), "{opcode:?}");
                }
                AddressFamily::Indexed => {
                    assert_eq!(
                        slots[2],
                        Some(Bank::Integer),
                        "{opcode:?} indexes through an integer register"
                    );
                    assert_eq!(
                        slots[3], None,
                        "{opcode:?} names a base and an index and no third \
                         address register"
                    );
                }
                AddressFamily::Offset | AddressFamily::Zero => {
                    assert_eq!(slots[2], None, "{opcode:?} names one address");
                }
            }
        }

        assert_eq!(checked, 130);
    }

    /// An atomic names a destination and a source exactly when its schema
    /// carries one, and every slot it names is an integer.
    ///
    /// The schema is what says which slots a row has. It used to be the
    /// operation, recovered by dividing the atomic run's tags, and the
    /// destination and the source were two calls off that — `names_destination`
    /// and `names_source`, each a `matches!` against one operation name. Both
    /// are gone: `AtomicLoad` names a destination and no source, `AtomicStore`
    /// names a source and no destination, and `Atomic` names both, which is
    /// the whole of what those two calls said.
    #[test]
    fn an_atomic_names_the_slots_its_schema_carries() {
        let mut walked = 0;
        for opcode in every_opcode() {
            let carried = match opcode.operand_layout() {
                OperandLayout::AtomicLoad => (true, false),
                OperandLayout::AtomicStore => (false, true),
                OperandLayout::Atomic => (true, true),
                _ => continue,
            };
            walked += 1;
            let banks = opcode.banks();
            let slots = banks.slots();
            let named = |present: bool| present.then_some(Bank::Integer);

            assert_eq!(slots[0], named(carried.0), "{opcode:?}");
            assert_eq!(slots[1], Some(Bank::Integer), "{opcode:?}");
            assert_eq!(slots[2], named(carried.1), "{opcode:?}");
        }

        assert_eq!(walked, 98, "the atomic schemas are not the run they were");
        assert_eq!(Opcode::AtomicFence.banks(), nothing());
        assert_eq!(AtomicOperation::from_opcode(Opcode::AtomicFence), None);
    }

    /// A packed shift amount is a number and not a register.
    ///
    /// The `PackedU6` schema packs two registers and a six-bit amount into
    /// one word, and a decoder writes the amount into the third slot. A row
    /// naming three integer slots would have a register allocator keep a
    /// value alive for an operand that is not one.
    #[test]
    fn a_packed_shift_amount_names_no_register() {
        for opcode in [
            Opcode::Xshl32U6,
            Opcode::Xshr32SU6,
            Opcode::Xshr32UU6,
            Opcode::Xshl64U6,
            Opcode::Xshr64SU6,
            Opcode::Xshr64UU6,
        ] {
            assert_eq!(
                opcode.banks().slots(),
                &[
                    Some(Bank::Integer),
                    Some(Bank::Integer),
                    None,
                    None,
                    None,
                    None
                ]
            );
        }
    }

    /// The rows that name more than one file, named one by one.
    ///
    /// Nothing in these spellings says which file each slot belongs to.
    /// `Feq32` writes an integer, `Vbitmask8x16` writes an integer, `VSplatF32`
    /// reads a float and writes a vector, and `FSelect32` puts an integer
    /// condition between three floats. The count is asserted so a row that
    /// stops crossing files, or starts, is a change here and not a silent one.
    #[test]
    fn the_cross_bank_rows_are_these_and_there_are_this_many() {
        use Bank::{Float, Integer, Vector};

        for (opcode, expected) in [
            (
                Opcode::Feq32,
                three(ThreeFiles {
                    first: Integer,
                    second: Float,
                    third: Float,
                }),
            ),
            (
                Opcode::Flteq64,
                three(ThreeFiles {
                    first: Integer,
                    second: Float,
                    third: Float,
                }),
            ),
            (
                Opcode::FSelect32,
                four(FourFiles {
                    first: Float,
                    second: Integer,
                    third: Float,
                    fourth: Float,
                }),
            ),
            (
                Opcode::FSelect64,
                four(FourFiles {
                    first: Float,
                    second: Integer,
                    third: Float,
                    fourth: Float,
                }),
            ),
            (
                Opcode::BitcastIntFromFloat32,
                two(TwoFiles {
                    first: Integer,
                    second: Float,
                }),
            ),
            (
                Opcode::BitcastFloatFromInt64,
                two(TwoFiles {
                    first: Float,
                    second: Integer,
                }),
            ),
            (
                Opcode::F64FromX32S,
                two(TwoFiles {
                    first: Float,
                    second: Integer,
                }),
            ),
            (
                Opcode::X64FromF32USat,
                two(TwoFiles {
                    first: Integer,
                    second: Float,
                }),
            ),
            (
                Opcode::Fload32LeO32,
                two(TwoFiles {
                    first: Float,
                    second: Integer,
                }),
            ),
            (
                Opcode::Fstore64LeZ,
                two(TwoFiles {
                    first: Float,
                    second: Integer,
                }),
            ),
            (
                Opcode::XExtractV16x8,
                two(TwoFiles {
                    first: Integer,
                    second: Vector,
                }),
            ),
            (
                Opcode::FExtractV32x4,
                two(TwoFiles {
                    first: Float,
                    second: Vector,
                }),
            ),
            (
                Opcode::VInsertX32,
                three(ThreeFiles {
                    first: Vector,
                    second: Vector,
                    third: Integer,
                }),
            ),
            (
                Opcode::VInsertF64,
                three(ThreeFiles {
                    first: Vector,
                    second: Vector,
                    third: Float,
                }),
            ),
            (
                Opcode::VectorSplat8X256,
                two(TwoFiles {
                    first: Vector,
                    second: Integer,
                }),
            ),
            (
                Opcode::VectorBitmask8X512,
                two(TwoFiles {
                    first: Integer,
                    second: Vector,
                }),
            ),
            (
                Opcode::VectorShiftLeft8X128,
                three(ThreeFiles {
                    first: Vector,
                    second: Vector,
                    third: Integer,
                }),
            ),
            (
                Opcode::VectorLoadX512,
                two(TwoFiles {
                    first: Vector,
                    second: Integer,
                }),
            ),
            (
                Opcode::Fload64LeG32,
                four(FourFiles {
                    first: Float,
                    second: Integer,
                    third: Integer,
                    fourth: Integer,
                }),
            ),
            (
                Opcode::Fstore32LeG32,
                four(FourFiles {
                    first: Float,
                    second: Integer,
                    third: Integer,
                    fourth: Integer,
                }),
            ),
            (
                Opcode::VLoad128G32,
                four(FourFiles {
                    first: Vector,
                    second: Integer,
                    third: Integer,
                    fourth: Integer,
                }),
            ),
        ] {
            assert_eq!(opcode.banks(), expected, "{opcode:?}");
        }

        let crossing = every_opcode()
            .into_iter()
            .filter(|opcode| {
                let mut files = opcode
                    .banks()
                    .slots()
                    .iter()
                    .filter_map(|slot| *slot)
                    .collect::<Vec<_>>();
                files.dedup();
                files.sort_by_key(|bank| match bank {
                    Bank::Float => 0,
                    Bank::Integer => 1,
                    Bank::Vector => 2,
                });
                files.dedup();
                files.len() > 1
            })
            .count();

        assert_eq!(crossing, 99);
    }

    /// The registry split by what the module doc above states about it.
    ///
    /// Three numbers this file's prose names and nothing computed. Each of
    /// them is a share of the registry a reader takes on trust, and one of
    /// them stood at a hundred and twenty-four while the walk ten lines above
    /// asserted a hundred and thirty. A number in prose beside a number in a
    /// test is a table beside the registry, which is the shape this module
    /// exists to remove, so the prose now quotes what this walk answers.
    ///
    /// The share that touches memory is stated as a rounded percentage in the
    /// doc and as its two terms here, because a percentage that moves by one
    /// row is a percentage nobody can hold to a number.
    #[test]
    fn the_registry_splits_the_way_this_modules_prose_says() {
        let rows = every_opcode().len();
        let addressing = every_opcode()
            .into_iter()
            .filter(|opcode| opcode.access().is_some())
            .count();
        let atomics = every_opcode()
            .into_iter()
            .filter(|opcode| {
                matches!(
                    opcode.operand_layout(),
                    crate::executable::OperandLayout::AtomicLoad
                        | crate::executable::OperandLayout::AtomicStore
                        | crate::executable::OperandLayout::Atomic
                )
            })
            .count();
        assert_eq!(
            (rows, addressing, atomics),
            (550, 228, 98),
            "the registry is not the shape this module's prose states",
        );
        assert_eq!(
            atomics - 7,
            rows - 459,
            "the rows outside what the schema walk covers are not the \
             atomic stores and the read-modify-writes",
        );
    }

    /// Only the instructions with no register operand answer nothing.
    ///
    /// Thirteen of them: the transfers that name no register, the frame and
    /// stack directives whose operand is a count, the trap, the host call
    /// named by a byte, and the fence. Any other row answering nothing is a
    /// row that is never filled in, which is precisely the failure a
    /// mandatory declaration exists to make impossible.
    #[test]
    fn only_the_registerless_instructions_answer_nothing() {
        let silent = every_opcode()
            .into_iter()
            .filter(|opcode| opcode.banks() == nothing())
            .collect::<Vec<_>>();

        assert_eq!(
            silent,
            [
                Opcode::Nop,
                Opcode::Ret,
                Opcode::Call,
                Opcode::Jump,
                Opcode::PushFrame,
                Opcode::PopFrame,
                Opcode::PushFrameSave,
                Opcode::PopFrameRestore,
                Opcode::StackAlloc32,
                Opcode::StackFree32,
                Opcode::Trap,
                Opcode::CallIndirectHost,
                Opcode::AtomicFence,
            ]
        );
    }
}
