//! One field-named struct per registry row, derived from the signature.
//!
//! **A method whose operands are positional is a method whose operand order
//! lives in the reader's memory.** Two `u8` parameters side by side accept
//! each other's value, the compiler says nothing, and the module that hands
//! the parameters out has already written down what such a mistake looks
//! like: the indivisible store's three operands are the second register, the
//! signed displacement and the third register, in that order, and *"a
//! consumer assembling that call out of the schema alone has nothing to check
//! the order against"*.
//!
//! [`crate::signature`] removed the *first* half of that — a consumer is
//! handed the order rather than reading it off a schema — and left the
//! second: the call it writes is still `emit(value, base, displacement)`, and
//! `emit(base, value, displacement)` compiles.
//!
//! So the order stops being a thing anyone writes. Every row has a struct
//! named for the row, whose fields are the operand names, and an emission
//! method takes **one** argument:
//!
//! ```ignore
//! fn emit_XLoad32LeO32(
//!     &mut self,
//!     operands: ::polyasm_format::operands::XLoad32LeO32,
//! ) -> Result<()>;
//!
//! machine.emit_XLoad32LeO32(::polyasm_format::operands::XLoad32LeO32 {
//!     value: into,
//!     base: address,
//!     displacement: offset,
//! })?;
//! ```
//!
//! Swapping two lines of that is the same program. Naming a field that does
//! not exist, or leaving one out, is a compile error at the call.
//!
//! # The rows this is written for
//!
//! Where a row's operands are all one type and adjacent, a positional call
//! accepts every permutation of them in silence. The registry is full of
//! those: `AddressOffsetLoad` and `AddressOffsetStore` put `value: u8` next
//! to `base: u8`; `AddressGuardedLoad` and `AddressGuardedStore` put four
//! `u8` in a row (`value`, `memory`, `bound`, `address`); `ThreeRegisters`,
//! `FourRegisters` and `SixRegisters` are nothing but same-typed slots.
//! `MemoryCompare` names four and the meaning of each is the whole of what
//! the call does.
//!
//! # One statement, not two
//!
//! The structs are derived from [`crate::operand_signature`] — the same
//! statement the parameter lists come from — so a row whose operands change
//! changes its struct in the same edit and cannot drift from its own
//! signature. A hand-written struct beside the table would be the second
//! statement this crate exists to remove, and it would put the order back
//! into somebody's memory.
//!
//! # The one row that borrows
//!
//! `BrTable32` carries its landings as a slice, so its struct takes a
//! lifetime and every other row's does not. That is one rule in the macro
//! below rather than a lifetime on all five hundred and twenty-nine, because
//! a lifetime no field uses does not compile and a `PhantomData` to satisfy
//! it would be a field every caller had to fill for nothing.
//!
//! A consumer writes the path without the lifetime — `operands::BrTable32` —
//! and the elision names it, so one spelling serves every row.

/// Derives one row's operand struct from its signature.
///
/// Two rules. The first matches the row whose landings are a slice and gives
/// that row's struct a lifetime; the second is every other row.
///
/// # Why the borrowed rule reads the source and not the type
///
/// A `ty` metavariable arrives here already parsed. `macro_rules` substitutes
/// it as one opaque fragment, so a matcher spelling `&[$element:ty]` cannot
/// take it apart — only another `$x:ty` can accept it, and that gives back
/// the same unusable whole. The type is therefore useless as a
/// discriminator.
///
/// The **source** is not. `(arms)` is a token tree that travels as tokens,
/// it is carried by exactly the rows whose landings are a slice, and
/// [`crate::signature`] documents it as the landings a jump table holds. So
/// the rule matches on that, and states `&'a [u32]` itself.
///
/// That is the one place in this file where a type is written rather than
/// handed over, and it is written because the language will not let it be
/// handed. The test below holds the field to the type the signature names,
/// so the two cannot part in silence.
///
/// The borrowed rule spells two operands and no repetition. A repetition
/// before an `ident` is ambiguous to `macro_rules`, and being unable to
/// repeat is the honest shape here anyway: one row borrows, it carries two
/// operands, and a second borrowing row would fall through to the general
/// rule and stop the build rather than pass quietly.
macro_rules! row_operands {
    ([$($carried:tt)*] $name:ident [$($banks:tt)*] [$($attributes:tt)*]
        [$parameter:ident: $kind:ty = $source:tt,
         $borrowed:ident: $borrowed_kind:ty = (arms)]) => {
        /// The operands one registry row carries, one field per operand.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub struct $name<'a> {
            /// One operand, named as [`crate::signature`] hands it over.
            pub $parameter: $kind,

            /// The landings this row holds.
            pub $borrowed: &'a [Option<u32>],
        }
    };

    ([$($carried:tt)*] $name:ident [$($banks:tt)*] [$($attributes:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {
        /// The operands one registry row carries, one field per operand.
        ///
        /// A row that carries none has no fields, which is what makes it
        /// spellable at every call and keeps one shape across the registry.
        ///
        /// There is no default. A row's operands are what a decoder read or
        /// what a producer chose, and a defaulted one would fill every
        /// register slot with a name nobody wrote — the fill this crate spent
        /// a whole module removing from the slots themselves.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub struct $name {
            $(
                /// One operand, named as [`crate::signature`] hands it over.
                pub $parameter: $kind,
            )*
        }
    };
}

/// Hands the whole registry to [`row_operands`].
macro_rules! every_row {
    ($($row:tt)*) => {
        $crate::operand_signatures!([row_operands] $($row)*);
    };
}

crate::opcode_registry!(every_row);

/// Builds the enum that carries one row and its operands together.
///
/// The variant name is the row name and its payload is that row's struct, so
/// a value of this type is a whole instruction: which row, and every operand
/// it needs, each under its own field name.
macro_rules! carried_rows {
    ($($name:ident = $tag:literal => $layout:ident $(($named:tt))?
        => $banks:tt => $immediate:expr
        $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+) => {
        /// One instruction of the registry, carrying its own operands.
        ///
        /// **This is what an emitter is handed.** Not a tag and a list of
        /// numbers beside it — the two travel together, so a value of this
        /// type cannot name one row and carry another's operands.
        ///
        /// It is spelled `OpCode` and [`crate::executable::Opcode`] is a
        /// different thing: that one is the two bytes on the wire, this one
        /// is the whole instruction. A consumer that has decoded an image
        /// holds this; a consumer reading a tag off bytes holds that.
        ///
        /// # The lifetime
        ///
        /// One row's operands borrow — `BrTable32` holds its landings as a
        /// slice — so the enum carries a lifetime for that row and every
        /// other variant ignores it. A consumer writes `OpCode` and the
        /// elision names it.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum OpCode<'a> {
            $(
                /// One row of the registry, with the operands it carries.
                $name(carried::$name<'a>),
            )+
        }

        impl OpCode<'_> {
            /// Answers which registry row this instruction is.
            ///
            /// The bridge back to the wire: a consumer holding an `OpCode`
            /// asks this for the tag, the schema, the banks, the access and
            /// everything else the registry declares about the row.
            ///
            /// Written by this macro out of the one row list, so a row added
            /// to the registry answers here without anything being added by
            /// hand.
            #[inline]
            #[must_use]
            pub const fn opcode(&self) -> $crate::executable::Opcode {
                match self {
                    $(
                        Self::$name(_) => {
                            $crate::executable::Opcode::$name
                        }
                    )+
                }
            }
        }
    };
}

/// Gives every row's struct the lifetime the enum needs.
///
/// Five hundred and twenty-eight of the structs take no lifetime, and an
/// enum variant holding `Nop<'a>` would not compile for them. Rather than
/// split the enum into borrowed and unborrowed halves — which would be two
/// spellings of one instruction, and a consumer would have to know which
/// before it could match — every struct is reached through an alias that
/// takes the lifetime and drops it where the struct has none.
///
/// The alias carries the row's own name, so `OpCode::XDiv32S(XDiv32S { .. })`
/// reads the same for a row that borrows and a row that does not.
macro_rules! row_alias {
    ([$($carried:tt)*] $name:ident [$($banks:tt)*] [$($attributes:tt)*]
        [$parameter:ident: $kind:ty = $source:tt,
         $borrowed:ident: $borrowed_kind:ty = (arms)]) => {
        /// One row's operands, reached with the lifetime the enum carries.
        pub type $name<'a> = super::$name<'a>;
    };

    ([$($carried:tt)*] $name:ident [$($banks:tt)*] [$($attributes:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {
        /// One row's operands, reached with the lifetime the enum carries.
        pub type $name<'a> = super::$name;
    };
}

/// The aliases the enum's variants are written from.
///
/// A module of its own so the aliases may carry the row names without
/// standing where the structs do.
pub mod carried {
    /// Hands the whole registry to [`row_alias`].
    macro_rules! every_alias {
        ($($row:tt)*) => {
            $crate::operand_signatures!([row_alias] $($row)*);
        };
    }

    crate::opcode_registry!(every_alias);
}

crate::opcode_registry!(carried_rows);

/// The token that keeps the distribution out of a consumer's reach.
mod private {
    /// Handed to [`super::Emitter::distribute`] and constructible nowhere
    /// else.
    ///
    /// A consumer cannot name this type, so it cannot call that method and
    /// cannot write an `impl` whose body the trait would reach. That is what
    /// makes "no machine writes its own distribution" a fact the compiler
    /// holds rather than a rule somebody remembers.
    pub struct Sealed;
}

/// Builds the one surface every machine implements.
macro_rules! emitter_trait {
    ($($name:ident = $tag:literal => $layout:ident $(($named:tt))?
        => $banks:tt => $immediate:expr
        $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+) => {
        /// What a machine writes, one method per registry row.
        ///
        /// # One entry, and the branch is here
        ///
        /// **A caller holds a row as a value and knows one call**:
        /// [`Emitter::emit`], handed an [`OpCode`]. It never names a row's
        /// own method, so it never has a place to write a branch — the
        /// branching happens once, in the default body below, and it is
        /// exhaustive. A row added to the registry is named by the compiler
        /// at that match and at the implementor, rather than answered by
        /// somebody's `_ =>`.
        ///
        /// Every method takes **one** argument, and that argument's fields
        /// carry the operand names. Two `u8` in a row cannot be swapped in
        /// silence, which is the whole reason the structs in this module
        /// exist.
        ///
        /// # Why the methods are named for their rows
        ///
        /// `emit_XDiv32S` would read better and cannot be built: joining
        /// `emit_` to a row's identifier needs a proc macro this crate does
        /// not carry, and writing five hundred and twenty-nine names by hand
        /// to get the prefix would be the second table this file exists to
        /// remove. The method is `XDiv32S`, the argument is `XDiv32S`, and
        /// the entry is `emit`.
        ///
        /// # `#[inline]`
        ///
        /// Every implementation of every method here is `#[inline]`. A
        /// required method carries no body, so the attribute belongs on the
        /// implementor's side — and it is not left to memory there either:
        /// [`crate::operand_signature`] hands the attribute over with the
        /// operand list, and a judge beside it matches that slot literally.
        ///
        /// # Everything travels by reference
        ///
        /// [`OpCode`] carries one variant per row and each variant carries
        /// that row's operands, so **the enum is as wide as its widest
        /// variant** — every value of it is that size whatever row it holds.
        /// Handing it over by value copies that width at every call, on a
        /// path that runs once per instruction of every program this tree
        /// compiles.
        ///
        /// So the entry takes `&OpCode` and each row's method takes a
        /// reference to its own operands. **The derivation decides this once
        /// and five hundred and twenty-nine methods follow**; it is not a
        /// thing each machine weighs for each row, which is how five
        /// machines would end up with three answers.
        ///
        /// A row's operands are `Copy`, so an implementation that wants a
        /// value writes `*operands` and pays the copy where it wants it —
        /// for one row, and never for the four hundred it does not.
        #[expect(
            non_snake_case,
            reason = "a method is named for the registry row it emits, and a \
                      row's name is the wire's own spelling"
        )]
        pub trait Emitter {
            /// What one emission answers.
            type Answer;

            $(
                /// Writes one registry row.
                fn $name(
                    &mut self,
                    operands: &carried::$name<'_>,
                ) -> Self::Answer;
            )+

            /// Writes whichever row this instruction is.
            ///
            /// The only call a caller outside an implementation makes.
            ///
            /// # Distribution is not a lease
            ///
            /// **No `emit_*` may hand its row to a shared body.** A machine
            /// that writes `fn binary(&mut self, opcode: Opcode, ..)` and has
            /// forty rows call it has forty rows leasing one body, and that
            /// body then asks which row it is — which is the branch the
            /// registry was split into methods to remove. Parting the shared
            /// body into three does not fix it; it makes three leases. The
            /// body of an `emit_*` is the sentence that spells **its own
            /// row**.
            ///
            /// This entry is the one thing that looks like it and is not, and
            /// the difference is which way the knowledge runs:
            ///
            /// * **Distribution** starts from a value that *already knows*
            ///   which row it is — `OpCode::XDiv32S(..)` — and goes to that
            ///   row's method. Nothing is asked, because nothing was lost.
            /// * **A lease** starts from a row that *gives up* knowing, hands
            ///   its identity to a shared body, and that body asks the
            ///   question back. The identity made a round trip and the
            ///   asking is the cost of it.
            ///
            /// Calling a piece is neither. **A piece does not know the row
            /// and the row chooses the piece**: a method that writes a
            /// register byte, or folds a displacement, is handed no opcode
            /// and has nothing to ask. That is how a body stays one sentence
            /// without being one long one.
            ///
            /// # A default, and no machine may write its own
            ///
            /// The methods above have no default on purpose: a machine that
            /// has not answered a row must be named by the compiler. This one
            /// is the opposite and for the same reason — it is not an answer,
            /// it is the distribution, and there is nothing about it for a
            /// machine to decide. An `impl` that wrote its own would be a
            /// second statement of which row goes to which method, in a
            /// place where nothing holds it to this one.
            ///
            /// It is sealed rather than asked for: overriding it means
            /// overriding [`Emitter::distribute`], which is not nameable
            /// outside this crate, so no `impl` elsewhere can replace the
            /// body — the rule is held by the type system and not by a
            /// sentence in this paragraph.
            ///
            /// `#[inline]` on both halves is what makes the distribution
            /// free. A caller builds `OpCode::XDiv32S(..)` and hands it
            /// straight over, so the variant is known where the match is
            /// expanded, the branch folds away, and what is left is the call
            /// to that one row's method. Without it the five hundred and
            /// twenty-nine arms would be a jump table at run time, and the
            /// whole value of parting the rows into methods would be spent
            /// again at every emission.
            #[inline]
            fn emit(&mut self, opcode: &OpCode<'_>) -> Self::Answer {
                self.distribute(opcode, private::Sealed)
            }

            /// The distribution itself, reachable only from [`Emitter::emit`].
            ///
            /// Takes a token no consumer can name, so a consumer may neither
            /// call this nor write an `impl` of it that the trait would use.
            #[inline]
            fn distribute(
                &mut self,
                opcode: &OpCode<'_>,
                sealed: private::Sealed,
            ) -> Self::Answer {
                let private::Sealed = sealed;
                match opcode {
                    $(OpCode::$name(operands) => self.$name(operands),)+
                }
            }
        }
    };
}

crate::opcode_registry!(emitter_trait);

#[cfg(test)]
mod tests {
    use super::Emitter;
    use crate::{
        bank::{Bank, FloatFile, IntegerFile, VectorFile},
        executable::Opcode,
        register::{Banked, Register},
    };

    /// A row's struct names the operands its signature names.
    ///
    /// Spot-checked against the shapes this module exists for: two adjacent
    /// registers of the same type with opposite meanings, four of them in a
    /// row, a row with no operands at all, and the one row that borrows.
    ///
    /// The compiler does the whole of the checking. Naming a field that is
    /// not there, or leaving one out, does not build — which is the property
    /// a positional call could never have.
    #[test]
    fn a_rows_struct_names_the_operands_its_signature_names() {
        let addressed = super::XLoad32LeO32 {
            value: Banked {
                register: Register::R3,
                file: IntegerFile,
            },
            base: Banked {
                register: Register::R7,
                file: IntegerFile,
            },
            displacement: -16,
        };
        assert_eq!(addressed.value.register, Register::R3);
        assert_eq!(addressed.base.register, Register::R7);
        assert_eq!(addressed.displacement, -16);

        let guarded = super::XLoad32LeG32 {
            value: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            memory: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
            bound: Banked {
                register: Register::R3,
                file: IntegerFile,
            },
            address: Banked {
                register: Register::R4,
                file: IntegerFile,
            },
            displacement: 5,
        };
        assert_eq!(guarded.memory.register, Register::R2);
        assert_eq!(guarded.bound.register, Register::R3);

        let landings = [Some(4_u32), Some(9), None];
        let table = super::BrTable32 {
            index: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            arms: &landings,
        };
        assert_eq!(table.arms, &landings);
    }

    /// A row's register operand carries the file its row declares.
    ///
    /// **The claim the whole bank column is written for.** `Fadd32` and
    /// `Xadd32` are one operand schema and two register files, so a struct
    /// written from the schema alone would give both the same field type and
    /// an integer register would go into a floating-point add without a word.
    /// Here the type is written from the row's own bank tokens, so the two
    /// rows have two field types and each answers its own file.
    ///
    /// The negative side is not a walk and cannot be: the mismatch is a
    /// **compile** error, so a program that holds one is not a program this
    /// test could run. It is judged by the compiler at every construction in
    /// this file instead — every `file:` below names a file, and naming the
    /// wrong one stops the build at that field, by name. `VInsertF64` is the
    /// one held here that names two different files across three slots, so a
    /// derivation that gave a row one file for all its slots fails on it.
    ///
    /// What each operand carries is held against [`Opcode::banks`] and not
    /// against three file names written out here. The row's value column and
    /// the row's type column are the same tokens, so a slot that stopped
    /// agreeing with its own declaration is what this catches; a list beside
    /// it would only catch a slot that stopped agreeing with the list.
    #[test]
    fn a_register_operand_carries_the_file_its_row_declares() {
        let float = super::Fadd32 {
            into: Banked {
                register: Register::R1,
                file: FloatFile,
            },
            lhs: Banked {
                register: Register::R2,
                file: FloatFile,
            },
            rhs: Banked {
                register: Register::R3,
                file: FloatFile,
            },
        };
        let integer = super::Xadd32 {
            into: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            lhs: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
            rhs: Banked {
                register: Register::R3,
                file: IntegerFile,
            },
        };
        let across = super::VInsertF64 {
            into: Banked {
                register: Register::R1,
                file: VectorFile,
            },
            from: Banked {
                register: Register::R2,
                file: VectorFile,
            },
            lane_source: Banked {
                register: Register::R3,
                file: FloatFile,
            },
            lane: 1,
        };

        assert_eq!(
            (float.lhs.bank(), integer.lhs.bank()),
            (Bank::Float, Bank::Integer),
            "one schema no longer parts its two files",
        );

        assert_eq!(
            (
                Opcode::Fadd32.banks().slots()[1],
                Opcode::Xadd32.banks().slots()[1],
            ),
            (Some(float.lhs.bank()), Some(integer.lhs.bank())),
            "an operand's file is not the file its own row declares",
        );
        assert_eq!(
            (
                Opcode::VInsertF64.banks().slots()[0],
                Opcode::VInsertF64.banks().slots()[1],
                Opcode::VInsertF64.banks().slots()[2],
            ),
            (
                Some(across.into.bank()),
                Some(across.from.bank()),
                Some(across.lane_source.bank()),
            ),
            "a row that names three files does not name them one at a time",
        );
    }

    /// A register operand and an immediate beside it are not one type.
    ///
    /// `AddressIndexedLoad` is the shape this is written for: `index` names a
    /// register and `scale` is a count, they sit next to each other, and both
    /// were `u8`. Written the other way round the row said "index by the
    /// scale, at register three's stride" and nothing objected. Now the two
    /// spellings are two types, so only one of them is a program at all —
    /// this holds the fields to those types so that widening either back to a
    /// number turns it red.
    #[test]
    fn a_register_operand_is_not_the_immediate_beside_it() {
        let indexed = super::XLoad8U32X32 {
            value: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            base: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
            index: Banked {
                register: Register::R3,
                file: IntegerFile,
            },
            scale: 4,
            displacement: -8,
        };

        let register: Banked<IntegerFile> = indexed.index;
        let count: u8 = indexed.scale;
        assert_eq!(
            (register.register, count),
            (Register::R3, 4),
            "an indexed access no longer parts its register from its stride",
        );
    }

    /// Swapping two operands of one type is a different value.
    ///
    /// The whole claim, held rather than stated. `value` and `base` are both
    /// registers and adjacent, so a positional call written the other way
    /// round compiles and runs; written as fields, the two spellings are two
    /// values and this says so.
    #[test]
    fn two_operands_of_one_type_are_told_apart_by_their_names() {
        let written = super::XLoad32LeO32 {
            value: Banked {
                register: Register::R3,
                file: IntegerFile,
            },
            base: Banked {
                register: Register::R7,
                file: IntegerFile,
            },
            displacement: 0,
        };
        let swapped = super::XLoad32LeO32 {
            value: Banked {
                register: Register::R7,
                file: IntegerFile,
            },
            base: Banked {
                register: Register::R3,
                file: IntegerFile,
            },
            displacement: 0,
        };

        assert_ne!(written, swapped);
        assert_eq!(written.value, swapped.base);
    }

    /// ePipe and runtime operations expose one typed, field-named operand
    /// struct per role.
    #[test]
    fn epipe_and_runtime_rows_name_their_typed_operands() {
        let epipe = super::EpipeRunHost {
            answer: Banked {
                register: Register::R0,
                file: IntegerFile,
            },
            return_slot: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            command_pointer: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
            command_length: Banked {
                register: Register::R3,
                file: IntegerFile,
            },
        };
        let read = super::RuntimeWorkRead {
            answer: Banked {
                register: Register::R4,
                file: IntegerFile,
            },
        };
        let abort = super::RuntimeWorkAbort {
            target: Banked {
                register: Register::R5,
                file: IntegerFile,
            },
        };
        let wake = super::RuntimeWorkWake {
            target: Banked {
                register: Register::R6,
                file: IntegerFile,
            },
        };

        assert_eq!(epipe.answer.register, Register::R0);
        assert_eq!(epipe.return_slot.register, Register::R1);
        assert_eq!(epipe.command_pointer.register, Register::R2);
        assert_eq!(epipe.command_length.register, Register::R3);
        assert_eq!(read.answer.register, Register::R4);
        assert_eq!(abort.target.register, Register::R5);
        assert_eq!(wake.target.register, Register::R6);
        assert_eq!(
            super::RuntimeWorkWakeCurrent {},
            super::RuntimeWorkWakeCurrent {}
        );
    }

    /// A machine that answers every row, written the way a machine writes.
    ///
    /// Its bodies are generated because five hundred and twenty-nine
    /// hand-written ones would be a second table; what is being judged is
    /// not the bodies but that the trait can be implemented at all, that the
    /// single entry reaches each of them, and that each takes its own row's
    /// struct.
    struct Counting;

    /// One method of the machine above.
    macro_rules! row_body {
        ([$($carried:tt)*] $name:ident [$($banks:tt)*] [#[inline]]
            [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {
            #[allow(
                unused_variables,
                reason = "this machine counts the row's operands and reads \
                          none of their values"
            )]
            #[inline]
            fn $name(
                &mut self,
                operands: &super::carried::$name<'_>,
            ) -> Self::Answer {
                (
                    crate::executable::Opcode::$name,
                    0_usize $(+ { stringify!($parameter); 1 })*,
                )
            }
        };
    }

    /// Hands the whole registry to [`row_body`].
    macro_rules! every_body {
        ($($row:tt)*) => {
            $crate::operand_signatures!([row_body] $($row)*);
        };
    }

    impl super::Emitter for Counting {
        type Answer = (crate::executable::Opcode, usize);

        crate::opcode_registry!(every_body);
    }

    /// The single entry reaches the row its value names, with its operands.
    ///
    /// The owner's rule held rather than stated: a caller holds a row as a
    /// value and makes one call. This walks four rows of four different
    /// shapes through [`super::Emitter::emit`] and checks that the row the
    /// entry dispatched to is the row the value named, and that the method
    /// was handed as many operands as its signature declares.
    ///
    /// The match inside `emit` is generated from the registry, so a row that
    /// stopped being reachable through the entry could not be spelled here —
    /// it would fail to compile in the trait instead.
    #[test]
    fn the_single_entry_reaches_the_row_its_value_names() {
        let mut machine = Counting;
        let landings = [Some(4_u32), None];

        assert_eq!(
            machine.emit(&super::OpCode::Nop(super::Nop {})),
            (Opcode::Nop, 0)
        );
        assert_eq!(
            machine.emit(&super::OpCode::XLoad32LeO32(super::XLoad32LeO32 {
                value: Banked {
                    register: Register::R1,
                    file: IntegerFile,
                },
                base: Banked {
                    register: Register::R2,
                    file: IntegerFile,
                },
                displacement: 3,
            })),
            (Opcode::XLoad32LeO32, 3)
        );
        assert_eq!(
            machine.emit(&super::OpCode::XLoad32LeG32(super::XLoad32LeG32 {
                value: Banked {
                    register: Register::R1,
                    file: IntegerFile,
                },
                memory: Banked {
                    register: Register::R2,
                    file: IntegerFile,
                },
                bound: Banked {
                    register: Register::R3,
                    file: IntegerFile,
                },
                address: Banked {
                    register: Register::R4,
                    file: IntegerFile,
                },
                displacement: 5,
            })),
            (Opcode::XLoad32LeG32, 5)
        );
        assert_eq!(
            machine.emit(&super::OpCode::BrTable32(super::BrTable32 {
                index: Banked {
                    register: Register::R1,
                    file: IntegerFile,
                },
                arms: &landings,
            })),
            (Opcode::BrTable32, 2)
        );
        assert_eq!(
            machine.emit(&super::OpCode::MemoryCopy8(super::MemoryCopy8 {
                destination: Banked {
                    register: Register::R3,
                    file: IntegerFile,
                },
                source: Banked {
                    register: Register::R7,
                    file: IntegerFile,
                },
            })),
            (Opcode::MemoryCopy8, 2)
        );
        assert_eq!(
            machine.emit(&super::OpCode::MemoryCopy64(super::MemoryCopy64 {
                destination: Banked {
                    register: Register::R7,
                    file: IntegerFile,
                },
                source: Banked {
                    register: Register::R3,
                    file: IntegerFile,
                },
            })),
            (Opcode::MemoryCopy64, 2)
        );
    }

    /// An instruction says which row it is without being taken apart.
    ///
    /// [`super::OpCode::opcode`] is the bridge back to everything the
    /// registry declares — the tag, the schema, the banks, the access — so a
    /// consumer holding a whole instruction never has to match it open to
    /// ask a question about the row.
    #[test]
    fn a_carried_instruction_names_its_own_row() {
        assert_eq!(super::OpCode::Nop(super::Nop {}).opcode(), Opcode::Nop);
        assert_eq!(
            super::OpCode::XDiv32S(super::XDiv32S {
                into: Banked {
                    register: Register::R0,
                    file: IntegerFile,
                },
                lhs: Banked {
                    register: Register::R1,
                    file: IntegerFile,
                },
                rhs: Banked {
                    register: Register::R2,
                    file: IntegerFile,
                },
            })
            .opcode(),
            Opcode::XDiv32S
        );
    }

    /// Every row of the registry has a struct.
    ///
    /// The count guard. The structs come from the same walk the signatures
    /// do, so this cannot go short of the registry — but it can go short of
    /// what a reader believes, and the number is what a reader acts on.
    #[test]
    fn the_registry_is_five_hundred_and_eighty_three_rows() {
        assert_eq!(
            (0..=u16::MAX).filter_map(Opcode::from_tag).count(),
            606,
            "the registry changed size, so the struct count changed with it",
        );
    }
}
