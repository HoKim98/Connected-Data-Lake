//! One field-named struct per registry row, derived from the signature.
//!
//! **A method whose operands are positional is a method whose operand order
//! lives in the reader's memory.** Two `u8` parameters side by side accept
//! each other's value, the compiler stays silent, and the module that hands
//! the parameters out has already written down what such a mistake looks
//! like: the indivisible store's three operands are the second register, the
//! signed displacement and the third register, in that order, and *"a
//! consumer assembling that call out of the schema alone has zero facts to
//! check the order against"*.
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
//! Swapping two lines of that is the same program. Naming a field the row
//! lacks, or leaving one out, is a compile error at the call.
//!
//! # The rows this is written for
//!
//! Where a row's operands are all one type and adjacent, a positional call
//! accepts every permutation of them in silence. The registry is full of
//! those: `AddressOffsetLoad` and `AddressOffsetStore` put `value: u8` next
//! to `base: u8`; `AddressGuardedLoad` and `AddressGuardedStore` put four
//! `u8` in a row (`value`, `memory`, `bound`, `address`); `ThreeRegisters`,
//! `FourRegisters` and `SixRegisters` are same-typed slots alone.
//! `MemoryCompare` names four and the meaning of each is the whole of what
//! the call does.
//!
//! # One statement
//!
//! The structs are derived from [`crate::operand_signature`] — the same
//! statement the parameter lists come from — so a row whose operands change
//! changes its struct in the same edit and stays one with its own
//! signature. A hand-written struct beside the table would be the second
//! statement this crate exists to remove, and it would put the order back
//! into somebody's memory.
//!
//! # The one row that borrows
//!
//! `BrTable32` carries its landings as a slice, so its struct alone takes a
//! lifetime. That is one rule in the macro below rather than a lifetime on
//! every row, because the compiler stops on a lifetime every field leaves
//! unused and a `PhantomData` to satisfy it would be a field every caller had
//! to fill for zero gain.
//!
//! A consumer writes the path minus the lifetime — `operands::BrTable32` —
//! and the elision names it, so one spelling serves every row.

/// Derives one row's operand struct from its signature.
///
/// Two rules. The first matches the row whose landings are a slice and gives
/// that row's struct a lifetime; the second is every other row.
///
/// # Why the borrowed rule reads the source over the type
///
/// A `ty` metavariable arrives here already parsed. The macro substitutes it
/// as one opaque fragment, so a matcher spelling `&[$element:ty]` leaves it
/// whole — only another `$x:ty` accepts it, and that gives back the same
/// unusable whole. The type is therefore useless as a discriminator.
///
/// The **source** serves. `(arms)` is a token tree that travels as tokens,
/// it is carried by exactly the rows whose landings are a slice, and
/// [`crate::signature`] documents it as the landings a jump table holds. So
/// the rule matches on that, and states `&'a [u32]` itself.
///
/// That is the one place in this file where a type is written rather than
/// handed over, and it is written because the language keeps it from being
/// handed, and it is the type the signature names.
///
/// The borrowed rule spells two operands and zero repetitions. A repetition
/// before an `ident` is ambiguous to the macro matcher, and a fixed shape is
/// the honest one here anyway: one row borrows, it carries two operands, and
/// a second borrowing row would fall through to the general rule and stop
/// the build rather than pass quietly.
#[rustc_macro_transparency = "semiopaque"]
pub(crate) macro row_operands {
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
    },

    ([$($carried:tt)*] $name:ident [$($banks:tt)*] [$($attributes:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {
        /// The operands one registry row carries, one field per operand.
        ///
        /// A row that carries zero operands has zero fields, which is what makes it
        /// spellable at every call and keeps one shape across the registry.
        ///
        /// The type offers zero defaults. A row's operands are what a decoder
        /// read or what a producer chose, and a defaulted one would fill every
        /// register slot with a name every producer left unwritten — the fill this crate spent
        /// a whole module removing from the slots themselves.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub struct $name {
            $(
                /// One operand, named as [`crate::signature`] hands it over.
                pub $parameter: $kind,
            )*
        }
    },
}

/// Hands the whole registry to [`row_operands`].
#[rustc_macro_transparency = "semiopaque"]
pub(crate) macro every_row {
    ($($row:tt)*) => {
        $crate::operand_signatures!([row_operands] $($row)*);
    },
}

crate::opcode_registry!(every_row);

/// Builds the enum that carries one row and its operands together.
///
/// The variant name is the row name and its payload is that row's struct, so
/// a value of this type is a whole instruction: which row, and every operand
/// it needs, each under its own field name.
#[rustc_macro_transparency = "semiopaque"]
pub(crate) macro carried_rows {
    ($($name:ident = $tag:literal => $layout:ident $(($named:tt))?
        => $banks:tt => $immediate:expr
        $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+) => {
        /// One instruction of the registry, carrying its own operands.
        ///
        /// **This is what an emitter is handed.** The tag and its operands
        /// travel together, so a value of this type names one row and
        /// carries exactly that row's operands.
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
            /// to the registry answers here with zero additions by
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
    },
}

/// Gives every row's struct the lifetime the enum needs.
///
/// Every struct but `BrTable32`'s takes zero lifetimes, and the compiler stops
/// on an enum variant holding `Nop<'a>` for them. Rather than split the enum
/// into borrowed and unborrowed halves — which would be two
/// spellings of one instruction, and a consumer would have to know which
/// before it matched — every struct is reached through an alias that takes
/// the lifetime and drops it where the struct takes zero lifetimes.
///
/// The alias carries the row's own name, so `OpCode::XDiv32S(XDiv32S { .. })`
/// reads the same for a row that borrows and a row that owns its operands.
#[rustc_macro_transparency = "semiopaque"]
pub(crate) macro row_alias {
    ([$($carried:tt)*] $name:ident [$($banks:tt)*] [$($attributes:tt)*]
        [$parameter:ident: $kind:ty = $source:tt,
         $borrowed:ident: $borrowed_kind:ty = (arms)]) => {
        /// One row's operands, reached with the lifetime the enum carries.
        pub type $name<'a> = super::$name<'a>;
    },

    ([$($carried:tt)*] $name:ident [$($banks:tt)*] [$($attributes:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {
        /// One row's operands, reached with the lifetime the enum carries.
        pub type $name<'a> = super::$name;
    },
}

/// The aliases the enum's variants are written from.
///
/// A module of its own so the aliases carry the row names while standing
/// apart from the structs.
pub mod carried {
    use super::row_alias;

    /// Hands the whole registry to [`row_alias`].
    #[rustc_macro_transparency = "semiopaque"]
    pub(crate) macro every_alias {
        ($($row:tt)*) => {
            $crate::operand_signatures!([row_alias] $($row)*);
        },
    }

    crate::opcode_registry!(every_alias);
}

crate::opcode_registry!(carried_rows);

/// The token that keeps the distribution out of a consumer's reach.
mod private {
    /// Handed to [`super::Emitter::distribute`] and constructible inside this
    /// crate alone.
    ///
    /// The type is private to this crate, so a consumer stays clear of calling
    /// that method and of writing an `impl` whose body the trait would reach.
    /// That is what makes "every machine reads the one distribution" a fact the
    /// compiler holds rather than a rule somebody remembers.
    pub struct Sealed;
}

/// Builds the one surface every machine implements.
#[rustc_macro_transparency = "semiopaque"]
pub(crate) macro emitter_trait {
    ($($name:ident = $tag:literal => $layout:ident $(($named:tt))?
        => $banks:tt => $immediate:expr
        $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+) => {
        /// What a machine writes, one method per registry row.
        ///
        /// # One entry, and the branch is here
        ///
        /// **A caller holds a row as a value and knows one call**:
        /// [`Emitter::emit`], handed an [`OpCode`]. It names zero row
        /// methods, so it holds zero places to write a branch — the
        /// branching happens once, in the default body below, and it is
        /// exhaustive. A row added to the registry is named by the compiler
        /// at that match and at the implementor, rather than answered by
        /// somebody's `_ =>`.
        ///
        /// Every method takes **one** argument, and that argument's fields
        /// carry the operand names. Swapping two `u8` in a row is a compile
        /// error at the call, which is the whole reason the structs in this module
        /// exist.
        ///
        /// # Why the methods are named for their rows
        ///
        /// `emit_XDiv32S` would read better and stays out of reach: joining
        /// `emit_` to a row's identifier needs a proc macro, this crate
        /// carries zero, and writing every row's name by hand to get the
        /// prefix would be the second table this file exists to remove. The
        /// method is `XDiv32S`, the argument is `XDiv32S`, and the entry is
        /// `emit`.
        ///
        /// # `#[inline]`
        ///
        /// Every implementation of every method here is `#[inline]`. A
        /// required method carries zero bodies, so the attribute belongs on the
        /// implementor's side — and there too it rests on code over memory:
        /// [`crate::operand_signature`] hands the attribute over with the
        /// operand list.
        ///
        /// # Everything travels by reference
        ///
        /// [`OpCode`] carries one variant per row and each variant carries
        /// that row's operands, so **the enum is as wide as its widest
        /// variant** — every value of it is that size whatever row it holds.
        /// Handing it over by value copies that width at every call, on a
        /// path that runs once per instruction of every program.
        ///
        /// So the entry takes `&OpCode` and each row's method takes a
        /// reference to its own operands. **The derivation decides this once
        /// and every row's method follows**; it stays out of each machine's
        /// weighing for each row, which is how five machines would end up
        /// with three answers.
        ///
        /// A row's operands are `Copy`, so an implementation that wants a
        /// value writes `*operands` and pays the copy where it wants it —
        /// for one row, and skips it for the four hundred it leaves by
        /// reference.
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
            /// # Distribution differs from a lease
            ///
            /// **Each `emit_*` keeps its row in its own body.** A machine
            /// that writes `fn binary(&mut self, opcode: Opcode, ..)` and has
            /// forty rows call it has forty rows leasing one body, and that
            /// body then asks which row it is — which is the branch the
            /// registry was split into methods to remove. Parting the shared
            /// body into three keeps the fault; it makes three leases. The
            /// body of an `emit_*` is the sentence that spells **its own
            /// row**.
            ///
            /// This entry is the one thing that looks like it and differs, and
            /// the difference is which way the knowledge runs:
            ///
            /// * **Distribution** starts from a value that *already knows*
            ///   which row it is — `OpCode::XDiv32S(..)` — and goes to that
            ///   row's method. Zero questions arise, because every fact is kept.
            /// * **A lease** starts from a row that *gives up* knowing, hands
            ///   its identity to a shared body, and that body asks the
            ///   question back. The identity made a round trip and the
            ///   asking is the cost of it.
            ///
            /// Calling a piece is a third thing. **A piece knows zero rows and the
            /// row chooses the piece**: a method that writes a
            /// register byte, or folds a displacement, is handed zero opcodes
            /// and asks zero questions. That is how a body stays one sentence
            /// while staying short.
            ///
            /// # A default, and the one every machine keeps
            ///
            /// The methods above carry zero defaults on purpose: the compiler
            /// names a machine that leaves a row unanswered. This one is the
            /// opposite and for the same reason — it is the distribution
            /// rather than an answer, and it leaves zero choices for a
            /// machine to make. An `impl` that wrote its own would be a
            /// second statement of which row goes to which method, in a
            /// place where every check leaves it apart from this one.
            ///
            /// It is sealed rather than asked for: overriding it means
            /// overriding [`Emitter::distribute`], which is nameable inside
            /// this crate alone, so the body stays the one this crate writes
            /// — the rule is held by the type system rather than by a
            /// sentence in this paragraph.
            ///
            /// `#[inline]` on both halves is what makes the distribution
            /// free. A caller builds `OpCode::XDiv32S(..)` and hands it
            /// straight over, so the variant is known where the match is
            /// expanded, the branch folds away, and what is left is the call
            /// to that one row's method. Absent it, the arms, one per row,
            /// would be a jump table at run time, and the whole value of
            /// parting the rows into methods would be spent again at every
            /// emission.
            #[inline]
            fn emit(&mut self, opcode: &OpCode<'_>) -> Self::Answer {
                self.distribute(opcode, private::Sealed)
            }

            /// The distribution itself, reachable only from [`Emitter::emit`].
            ///
            /// Takes a token private to this crate, so a consumer stays clear of
            /// calling this and of writing an `impl` of it that the trait would use.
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
    },
}

crate::opcode_registry!(emitter_trait);
