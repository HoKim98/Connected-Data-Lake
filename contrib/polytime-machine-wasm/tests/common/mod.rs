//! The walk that puts one registry row to the method that row carries.
//!
//! [`::polytime_core::machine::Emitter`] holds one method per row and no
//! method that takes an opcode tag, which is the whole point of it: a machine
//! that spells three rows of a family and declines the fourth says exactly
//! that, and a walk cannot hand a machine a tag it never expected. A *test*
//! that means to ask every row the same question therefore has to name every
//! row, and naming them by hand would be this crate keeping a second list of
//! the instruction set beside the registry's own.
//!
//! So the list is the registry's. [`::polyasm_format::opcode_registry`] hands
//! the rows here and the macro below writes one match arm per row, choosing
//! the row's parameters out of [`Operands`] by the same operand schema the
//! trait's own methods are derived from. A row added to the registry is
//! walked by every fixture in this directory without an edit, and a row whose
//! schema changes stops compiling here rather than being asked the wrong
//! question.
//!
//! # What this is not
//!
//! It is not a directive road. Nothing the machine holds takes a tag; this
//! turns a tag into a row so that a *walk over the whole tag space* can be
//! written at all, and every call it makes is the row's own method with the
//! row's own parameters. A fixture reaching for a particular row calls that
//! row's method directly and has no business here.

// Three test binaries compile this module and each reaches for a different
// part of it: `roads.rs` and `registry.rs` walk the whole tag space through
// `directed` alone, and `emission.rs` names the shapes it writes. An
// `expect` would go unfulfilled in whichever binary uses the item, so the
// permission is the blunt one.
#![allow(dead_code)]

use ::polyasm_format::executable::Opcode;
use ::polytime_core::{Result, machine::Emitter};
use ::wasm_direct_core::error::bail;

/// The operands one walk hands whichever row it is asking about.
///
/// Every field a schema can name, filled once by the caller and read by
/// whichever of them the row's own schema calls for. It is one struct rather
/// than one argument list per shape because the point of the walk is to ask
/// *every* row the same question, and a walk that had to know each row's
/// shape before it could ask would be the tag dispatch this trait exists to
/// remove.
#[derive(Copy, Clone, Debug)]
pub struct Operands {
    /// The registers a schema names, in schema order.
    pub registers: [u8; 6],

    /// The signed constant a schema names.
    pub immediate: i64,

    /// The unsigned word a schema names.
    pub word: u32,

    /// The byte a schema names, as a lane index, a shift amount, a host
    /// ordinal or a byte-wide constant.
    pub byte: u8,

    /// The signed displacement an addressed access names.
    pub displacement: i32,

    /// The hundred-and-twenty-eight-bit constant a schema names.
    pub mask: u128,

    /// The step a transfer reaches.
    pub target: u32,

    /// The step a refusal names as the site it was written at.
    ///
    /// Apart from [`Operands::target`] because the two are two numbers: a
    /// transfer reaches a step it names and a refusal stands at the step it
    /// is, and the registry declares them as two sources.
    pub site: u32,

    /// The bank a frame save promises to preserve.
    ///
    /// Apart from [`Operands::word`] for the reason the registry declares
    /// `PushFrameSave` as two parameters: the extent a row reserves and the
    /// bank it preserves are two numbers packed into one wire word, and a
    /// walk handed one of them would have to pack them itself.
    pub preserved: u32,

    /// The landings a jump table names.
    pub arms: &'static [u32],
}

impl Default for Operands {
    #[inline]
    fn default() -> Self {
        Self {
            registers: [0; 6],
            immediate: 0,
            word: 0,
            byte: 0,
            displacement: 0,
            mask: 0,
            target: 0,
            site: 0,
            preserved: 0,
            arms: &[],
        }
    }
}

impl Operands {
    /// Answers the register one schema slot names.
    ///
    /// Six is the widest a schema names, so no arm below asks for a seventh;
    /// the fallback exists because a slice read answers an `Option` and this
    /// walk has nothing to say about a slot no row has.
    #[inline]
    fn at(&self, slot: usize) -> u8 {
        self.registers.get(slot).copied().unwrap_or_default()
    }

    /// Answers the signed byte one schema reads out of its constant.
    #[inline]
    fn narrow(&self) -> i8 {
        let [low, ..] = self.immediate.to_le_bytes();
        low.cast_signed()
    }

    /// Answers the signed half-word one schema reads out of its constant.
    #[inline]
    fn half(&self) -> i16 {
        let [low, high, ..] = self.immediate.to_le_bytes();
        i16::from_le_bytes([low, high])
    }

    /// Answers the signed word one schema reads out of its constant.
    #[inline]
    fn word_of(&self) -> i32 {
        let [a, b, c, d, ..] = self.immediate.to_le_bytes();
        i32::from_le_bytes([a, b, c, d])
    }
}

/// Writes one match arm per registry row, reading the row's own schema.
macro_rules! walked_rows {
    (
        $($name:ident = $tag:literal => $layout:ident $(($named:tt))?
            => $banks:expr => $immediate:expr
            $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+
    ) => {
        /// Puts one walk's operands to the method the named row carries.
        ///
        /// A row the registry declares no operand list for answers a refusal
        /// naming itself: `polytime_core::portable::decode` refuses such a
        /// row, so no step carries one and the trait declares no method for
        /// it, and a walk over the whole tag space still has to say
        /// something about it.
        pub fn directed<M: Emitter>(
            machine: &mut M,
            operation: u32,
            held: Operands,
        ) -> Result<()> {
            let Some(opcode) =
                u16::try_from(operation).ok().and_then(Opcode::from_tag)
            else {
                bail!(InvalidInput, "{operation} names no PolyASM opcode")
            };
            match opcode {
                $(Opcode::$name => walked_rows!(
                    @row machine held $name $layout $(($named))?
                    $([$family $($declared)*])?
                ),)+
            }
        }
    };

    (@row $m:ident $h:ident Trap None $($rest:tt)*) => {
        Emitter::emit_Trap($m, $h.site)
    };
    (@row $m:ident $h:ident Call Target $($rest:tt)*) => {
        Emitter::emit_Call($m, $h.target)
    };
    (@row $m:ident $h:ident PushFrameSave U32 $($rest:tt)*) => {
        Emitter::emit_PushFrameSave($m, $h.word, $h.preserved)
    };
    (@row $m:ident $h:ident PopFrameRestore U32 $($rest:tt)*) => {
        Emitter::emit_PopFrameRestore($m, $h.word, $h.preserved)
    };

    (@row $m:ident $h:ident $name:ident Atomic
        [atomic AtomicOperation::Load, $($rest:tt)*]) => {
        Emitter::${concat(emit_, $name)}(
            $m, $h.at(0), $h.at(1), $h.displacement
        )
    };
    (@row $m:ident $h:ident $name:ident Atomic
        [atomic AtomicOperation::Store, $($rest:tt)*]) => {
        Emitter::${concat(emit_, $name)}(
            $m, $h.at(0), $h.displacement, $h.at(1)
        )
    };
    (@row $m:ident $h:ident $name:ident Atomic
        [atomic $($rest:tt)*]) => {
        Emitter::${concat(emit_, $name)}(
            $m, $h.at(0), $h.at(1), $h.displacement, $h.at(2)
        )
    };
    (@row $m:ident $h:ident $name:ident Atomic) => {
        Emitter::${concat(emit_, $name)}($m)
    };

    (@row $m:ident $h:ident $name:ident RegisterU32
        [$shape:ident $direction:ident, Guarded, $($rest:tt)*]) => {
        Emitter::${concat(emit_, $name)}(
            $m, $h.at(0), $h.at(1), $h.at(2), $h.at(3), $h.word
        )
    };
    (@row $m:ident $h:ident $name:ident RegisterU32 $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m, $h.at(0), $h.word)
    };
    (@row $m:ident $h:ident $name:ident U32Register $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}(
            $m, $h.at(0), $h.at(1), $h.at(2), $h.at(3), $h.word
        )
    };
    (@row $m:ident $h:ident $name:ident AddressGuarded $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}(
            $m, $h.at(0), $h.at(1), $h.at(2), $h.at(3), $h.word
        )
    };
    (@row $m:ident $h:ident $name:ident AddressOffset $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}(
            $m, $h.at(0), $h.at(1), $h.displacement
        )
    };

    (@row $m:ident $h:ident $name:ident None $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m)
    };
    (@row $m:ident $h:ident $name:ident Target $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m, $h.target)
    };
    (@row $m:ident $h:ident $name:ident RegistersTarget(1)
        $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m, $h.at(0), $h.target)
    };
    (@row $m:ident $h:ident $name:ident RegistersTarget(2)
        $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m, $h.at(0), $h.at(1), $h.target)
    };
    (@row $m:ident $h:ident $name:ident RegistersTarget(3)
        $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}(
            $m, $h.at(0), $h.at(1), $h.at(2), $h.target
        )
    };
    (@row $m:ident $h:ident $name:ident RegistersTarget(4)
        $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}(
            $m, $h.at(0), $h.at(1), $h.at(2), $h.at(3), $h.target
        )
    };
    (@row $m:ident $h:ident $name:ident Register $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m, $h.at(0))
    };
    (@row $m:ident $h:ident $name:ident RegisterTarget $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m, $h.at(0), $h.target)
    };
    (@row $m:ident $h:ident $name:ident TwoRegistersTarget
        $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m, $h.at(0), $h.at(1), $h.target)
    };
    (@row $m:ident $h:ident $name:ident RegisterImmediate8Target
        $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m, $h.at(0), $h.byte, $h.target)
    };
    (@row $m:ident $h:ident $name:ident RegisterImmediate32Target
        $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m, $h.at(0), $h.word, $h.target)
    };
    (@row $m:ident $h:ident $name:ident JumpTable $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m, $h.at(0), $h.arms)
    };
    (@row $m:ident $h:ident $name:ident TwoRegisters $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m, $h.at(0), $h.at(1))
    };
    (@row $m:ident $h:ident $name:ident RegisterI8 $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m, $h.at(0), $h.narrow())
    };
    (@row $m:ident $h:ident $name:ident RegisterI16 $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m, $h.at(0), $h.half())
    };
    (@row $m:ident $h:ident $name:ident RegisterI32 $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m, $h.at(0), $h.word_of())
    };
    (@row $m:ident $h:ident $name:ident RegisterI64 $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m, $h.at(0), $h.immediate)
    };
    (@row $m:ident $h:ident $name:ident PackedRegisters $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m, $h.at(0), $h.at(1), $h.at(2))
    };
    (@row $m:ident $h:ident $name:ident PackedU6 $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m, $h.at(0), $h.at(1), $h.byte)
    };
    (@row $m:ident $h:ident $name:ident TwoRegistersU8 $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m, $h.at(0), $h.at(1), $h.byte)
    };
    (@row $m:ident $h:ident $name:ident TwoRegistersI8 $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m, $h.at(0), $h.at(1), $h.narrow())
    };
    (@row $m:ident $h:ident $name:ident TwoRegistersU32 $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m, $h.at(0), $h.at(1), $h.word)
    };
    (@row $m:ident $h:ident $name:ident ThreeRegisters $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m, $h.at(0), $h.at(1), $h.at(2))
    };
    (@row $m:ident $h:ident $name:ident ThreeRegistersU8 $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}(
            $m, $h.at(0), $h.at(1), $h.at(2), $h.byte
        )
    };
    (@row $m:ident $h:ident $name:ident ThreeRegistersU128 $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}(
            $m, $h.at(0), $h.at(1), $h.at(2), $h.mask
        )
    };
    (@row $m:ident $h:ident $name:ident FourRegisters $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}(
            $m, $h.at(0), $h.at(1), $h.at(2), $h.at(3)
        )
    };
    (@row $m:ident $h:ident $name:ident SixRegisters $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}(
            $m, $h.at(0), $h.at(1), $h.at(2), $h.at(3), $h.at(4), $h.at(5)
        )
    };
    (@row $m:ident $h:ident $name:ident RegisterU128 $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m, $h.at(0), $h.mask)
    };
    (@row $m:ident $h:ident $name:ident U32 $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m, $h.word)
    };
    (@row $m:ident $h:ident $name:ident Byte $($rest:tt)*) => {
        Emitter::${concat(emit_, $name)}($m, $h.byte)
    };
}

::polyasm_format::opcode_registry!(walked_rows);

/// Puts one row the constant it places.
pub fn constant<M: Emitter>(
    machine: &mut M,
    operation: u32,
    register: u8,
    value: u128,
) -> Result<()> {
    let Ok(held) = u64::try_from(value) else {
        return directed(
            machine,
            operation,
            Operands {
                registers: [register, 0, 0, 0, 0, 0],
                mask: value,
                ..Operands::default()
            },
        );
    };
    directed(
        machine,
        operation,
        Operands {
            registers: [register, 0, 0, 0, 0, 0],
            immediate: held.cast_signed(),
            word: u32::try_from(held & u64::from(u32::MAX)).unwrap_or_default(),
            mask: value,
            ..Operands::default()
        },
    )
}

/// Puts one row the two registers a carry names.
pub fn moved<M: Emitter>(
    machine: &mut M,
    operation: u32,
    into: u8,
    from: u8,
) -> Result<()> {
    directed(
        machine,
        operation,
        Operands {
            registers: [into, from, 0, 0, 0, 0],
            ..Operands::default()
        },
    )
}

/// Puts one row the two registers a one-operand step names.
pub fn unary<M: Emitter>(
    machine: &mut M,
    operation: u32,
    into: u8,
    from: u8,
) -> Result<()> {
    moved(machine, operation, into, from)
}

/// Puts one row the three registers a two-operand step names.
pub fn binary<M: Emitter>(
    machine: &mut M,
    operation: u32,
    into: u8,
    left: u8,
    right: u8,
) -> Result<()> {
    directed(
        machine,
        operation,
        Operands {
            registers: [into, left, right, 0, 0, 0],
            ..Operands::default()
        },
    )
}

/// Puts one row the two registers and the constant it folds.
pub fn binary_constant<M: Emitter>(
    machine: &mut M,
    operation: u32,
    into: u8,
    left: u8,
    immediate: i64,
) -> Result<()> {
    directed(
        machine,
        operation,
        Operands {
            registers: [into, left, 0, 0, 0, 0],
            immediate,
            word: u32::try_from(immediate).unwrap_or_default(),
            byte: u8::try_from(immediate).unwrap_or_default(),
            ..Operands::default()
        },
    )
}

/// Puts one row the register, base and displacement an access names.
pub fn access<M: Emitter>(
    machine: &mut M,
    operation: u32,
    register: u8,
    base: u8,
    offset: i64,
) -> Result<()> {
    let displacement =
        i32::try_from(offset).expect("a walk's offset is a displacement");
    directed(
        machine,
        operation,
        Operands {
            registers: [register, base, 0, 0, 0, 0],
            immediate: offset,
            displacement,
            ..Operands::default()
        },
    )
}

/// Puts one row the operands and the landing a transfer names.
pub fn branch<M: Emitter>(
    machine: &mut M,
    operation: u32,
    left: u8,
    right: u8,
    immediate: i64,
    target: u32,
) -> Result<()> {
    directed(
        machine,
        operation,
        Operands {
            registers: [left, right, 0, 0, 0, 0],
            immediate,
            word: u32::try_from(immediate).unwrap_or_default(),
            byte: u8::try_from(immediate).unwrap_or_default(),
            target,
            ..Operands::default()
        },
    )
}

/// Puts one row the four registers a conditional move names.
pub fn quartet<M: Emitter>(
    machine: &mut M,
    operation: u32,
    first: u8,
    second: u8,
    third: u8,
    fourth: u8,
) -> Result<()> {
    directed(
        machine,
        operation,
        Operands {
            registers: [first, second, third, fourth, 0, 0],
            ..Operands::default()
        },
    )
}

/// Puts one row the six registers a doubled-width sum names.
#[expect(
    clippy::too_many_arguments,
    reason = "the six are the row's own operand schema, in the order it \
              states them"
)]
pub fn sextet<M: Emitter>(
    machine: &mut M,
    operation: u32,
    first: u8,
    second: u8,
    third: u8,
    fourth: u8,
    fifth: u8,
    sixth: u8,
) -> Result<()> {
    directed(
        machine,
        operation,
        Operands {
            registers: [first, second, third, fourth, fifth, sixth],
            ..Operands::default()
        },
    )
}

/// Puts one row the operands and the lane constant a shuffle names.
pub fn shuffle<M: Emitter>(
    machine: &mut M,
    operation: u32,
    into: u8,
    left: u8,
    right: u8,
    mask: u128,
) -> Result<()> {
    directed(
        machine,
        operation,
        Operands {
            registers: [into, left, right, 0, 0, 0],
            mask,
            ..Operands::default()
        },
    )
}

/// Puts one row the registers and the lane index a lane access names.
pub fn lane<M: Emitter>(
    machine: &mut M,
    operation: u32,
    into: u8,
    vector: u8,
    value: u8,
    index: u32,
) -> Result<()> {
    directed(
        machine,
        operation,
        Operands {
            registers: [into, vector, value, 0, 0, 0],
            byte: u8::try_from(index).unwrap_or_default(),
            word: index,
            ..Operands::default()
        },
    )
}

/// Puts one row the registers, displacement and operand an atomic names.
pub fn atomic<M: Emitter>(
    machine: &mut M,
    operation: u32,
    into: u8,
    base: u8,
    offset: i64,
    operand: u8,
) -> Result<()> {
    let displacement =
        i32::try_from(offset).expect("a walk's offset is a displacement");
    directed(
        machine,
        operation,
        Operands {
            registers: [into, base, operand, 0, 0, 0],
            immediate: offset,
            displacement,
            ..Operands::default()
        },
    )
}

/// Puts one row the registers a counted run names, in schema order.
pub fn counted<M: Emitter>(
    machine: &mut M,
    operation: u32,
    carried: &[u8],
) -> Result<()> {
    let mut registers = [0_u8; 6];
    for (slot, held) in registers.iter_mut().zip(carried) {
        *slot = *held;
    }
    directed(
        machine,
        operation,
        Operands {
            registers,
            ..Operands::default()
        },
    )
}

/// Puts one row the extent a frame directive names.
pub fn framed<M: Emitter>(
    machine: &mut M,
    operation: u32,
    word: u32,
) -> Result<()> {
    directed(
        machine,
        operation,
        Operands {
            word,
            ..Operands::default()
        },
    )
}
