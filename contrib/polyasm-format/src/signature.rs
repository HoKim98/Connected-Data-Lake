//! What operands one registry row carries, stated once for every consumer.
//!
//! The registry says a row's operand schema and the memory column narrows it,
//! and between them they decide three things every consumer needs: how many
//! operands the row has, what each one is called, and **where the decoder put
//! it**. Until this file existed each consumer read those three off the schema
//! itself, so the reading was written once per crate: `polytime-core` wrote it
//! to declare one emission method per row, `polytime-backend-jit` wrote it
//! twice more (once as the parameters of a body, once as the arguments of a
//! call), and each of the twelve crates that has yet to answer the trait would
//! have written it again.
//!
//! Those readings are copies of one table, and a copy is short by exactly the
//! row somebody added since it was made. The store form of the indivisible
//! access is the shape of the mistake: its three operands are the second
//! register, the signed displacement and the third register, in that order,
//! and a consumer assembling that call out of the schema alone has nothing to
//! check the order against.
//!
//! So the table is here, in the crate that owns the registry, and a consumer
//! names [`crate::operand_signature`] or [`crate::operand_signatures`] and is
//! handed the row's parameter list. One statement answers a declaration and a
//! call alike: the declaration is written from the names and the types, and the
//! call is written from the names and the **sources**, which are the same list
//! read the other way round.
//!
//! # What a consumer is handed
//!
//! Both macros expand to an invocation of a macro the consumer names, once per
//! row, in one shape:
//!
//! ```text
//! shape! {
//!     [carried] RowName [banks] [attributes]
//!     [name: type = (source), ...]
//! }
//! ```
//!
//! `carried` is whatever the consumer handed in, passed through untouched, so
//! a call site with a machine and a step to name can reach both from inside
//! the expansion. There is no second shape: every row of the registry carries
//! an operand list, so a consumer writes one rule and the compiler holds it to
//! every row.
//!
//! # Why the banks come through
//!
//! `banks` is the row's own bank declaration, the same tokens the registry
//! spells — `integers(2)`, `two(Float, Integer)`, a whole `Banks([..])`.
//! It was matched and dropped, and dropping it is what forced a consumer to
//! ask [`crate::bank::banks`] at run time from inside a body it had already
//! generated. A body that has to be handed an opcode to find out which
//! register file its own operands name is one body five hundred and
//! twenty-nine rows share, and the tag it is handed is what parts them again
//! — the shape this whole module exists to stop.
//!
//! With the tokens in hand a consumer decides per row at expansion time, and
//! the row it writes for `Fadd32` never mentions the integer file.
//!
//! A consumer that wants nothing from them writes `[$($banks:tt)*]` and never
//! names the binding; it costs one metavariable.
//!
//! # Why the attributes come through
//!
//! **Every emission method is `#[inline]`.** That is a standing rule about
//! all five hundred and twenty-nine of them, and a rule about every row is a
//! rule this file states once — the alternative is each of the twelve
//! consumers writing the attribute on its own method and one of them
//! forgetting, which is the hand table this whole module replaced, in its
//! smallest possible form.
//!
//! So the attributes arrive as a bracketed run of tokens and a consumer
//! splats them where its method's attributes go:
//!
//! ```text
//! $($attributes)* fn $name(&mut self, $($parameter: $kind),*) -> Result<()>
//! ```
//!
//! A consumer that writes them nowhere is not obeying the rule and is not
//! failing either, which is why the judge at the bottom of this file matches
//! the slot against `#[inline]` **literally**: it is one consumer, written
//! here, that stops compiling the moment the format hands over anything else.
//! The rule is held by a thing that runs rather than by a sentence.
//!
//! `$shape` is a `path` and not an `ident`, so a consumer may hand in a macro
//! that lives somewhere other than the calling scope.
//!
//! Every expansion is one braced macro call and carries no semicolon of its
//! own, so the same statement stands where a method is declared and where a
//! match arm calls one.
//!
//! # The sources
//!
//! A source names the field of the decoded step the operand was read into, and
//! nothing else. It is the half of this table a schema cannot supply, because
//! two rows sharing a schema and a parameter type read different fields:
//! `BrIfXeq32I8` takes its byte out of the unsigned immediate and `Xband32S8`
//! takes its byte out of the signed one.
//!
//! | source | the field it names |
//! | --- | --- |
//! | `(register n)` | operand slot `n`, in schema order |
//! | `(signed)` | the step's signed immediate |
//! | `(unsigned)` | the step's unsigned immediate |
//! | `(spill_slot)` | the private slot identity carried in the auxiliary field |
//! | `(wide)` | the step's hundred-and-twenty-eight-bit immediate |
//! | `(target)` | the ordinal of the step a transfer lands on |
//! | `(record)` | the record a direct call enters |
//! | `(address)` | the image address a relocation resolved |
//! | `(arms)` | the landings a jump table holds |
//! | `(pc)` | the counter the step itself sits at |
//!
//! `(address)` is spelled in the same four wire bytes a landing is and is not
//! a landing. [`crate::place::Placement::Relocation`] is the reading that
//! separates them: what a linker wrote there is an address of the image, and
//! `RegisterDisplacement` is the one schema that carries one. Written as
//! `(target)` the row said two things — a consumer resolving landings rebased
//! the address against the record and handed `Xpcadd` a step of its own body,
//! which is a well-formed number and the wrong one. One source per number is
//! what stops a consumer from having to know which rows are relocated before
//! it can fill either.
//!
//! `(pc)` is carried by the `Site` schema and is not on the wire. `Trap`
//! spells a refusal at the place it is written, and a machine handed nothing
//! had to emit the refusal at whichever counter it last heard about — the row
//! not knowing its own site. The decoder knows the site (it is where the row
//! was read), the step carries it, and this is the row asking for it rather
//! than a machine remembering it.
//!
//! `(target)` and `(record)` are two sources and not one because they are two
//! numbers. A transfer within a body reaches a step and a call reaches a
//! record, nothing converts one into the other, and a consumer handed one
//! `target` for both has to know which rows are calls before it can fill it.
//! It does not have to know: the schema says so, and
//! [`crate::transfer::calls_direct`] is the same answer read off the opcode,
//! which is what the test beside that function holds this against.
//!
//! # Every rule here reads a schema and no rule reads a name
//!
//! Four rules used to name a row: `Trap`, `Call`, `PushFrameSave` and
//! `PopFrameRestore` each stood as its own rule because their schemas —
//! `None`, `Target` and `U32` — were carried by other rows that meant
//! something else by them. A rule that matches a name is the same defect a
//! machine's `match opcode` is: the schema had two roles and the reading
//! separated them again at every consumer.
//!
//! The registry states four schemas instead. `Site` is a row that refuses at
//! the counter it sits at, against `None`, which is a row with no operands at
//! all. `Record` is a landing in the record table, against `Target`, which is
//! a landing among the steps of this body. `TwoU16` is a word read as two
//! sixteen-bit halves, against `U32`, which is one whole number.
//!
//! That last one is why `PushFrameSave` and `PopFrameRestore` hand over two
//! parameters: the extent the row reserves and the bank it preserves are two
//! numbers, and a method taking one word makes the consumer pack them back
//! together with [`crate::saved::carried`] and every machine take them apart
//! again with [`crate::saved::extent`]. Seven readers of that word were
//! written before this, and each halved it itself.

/// Hands one registry row's operand signature to a macro of the caller's
/// naming.
///
/// The row is given in the reduced form a consumer's own walk over
/// [`crate::opcode_registry`] already holds: the row's name, its operand
/// schema, and the memory column bracketed where the row declares one. What
/// comes back is one invocation of `$shape`, in the shape this module's
/// documentation states.
///
/// [`crate::operand_signatures`] is this over a whole registry, and is what a
/// consumer writing one method per row wants. This one is for a consumer that
/// walks the rows itself because it is building something a row at a time,
/// such as one match arm per row.
#[macro_export]
macro_rules! operand_signature {
    (@carry [$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident
        [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {
        $($shape)* ! {
            [$($carried)*] $name [$($banks)*] [#[inline]]
            [$($parameter: $kind = $source),*]
        }
    };

    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident Site $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name
            [site: u32 = (pc)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident Record $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name
            [record: u32 = (record)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident TwoU16 $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name
            [extent: ::core::option::Option<::core::num::NonZeroU32> = (extent),
             preserved: u32 = (unsigned)] }
    };

    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident SteppedTarget $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            lhs: $crate::register::Banked<$crate::bank_file!($($banks)* 0)>
                = (register 0),
            by: i32 = (step),
            rhs: u32 = (unsigned),
            landing: u32 = (target)
        ] }
    };

    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident AtomicLoad
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            into: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            base: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            displacement: i32 = (signed)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident AtomicStore
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            base: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            displacement: i32 = (signed),
            operand: $crate::register::Banked<$crate::bank_file!($($banks)* 2)> = (register 2)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident Atomic $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            into: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            base: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            displacement: i32 = (signed),
            operand: $crate::register::Banked<$crate::bank_file!($($banks)* 2)> = (register 2)
        ] }
    };

    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident AccumulateU32
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name
            [lhs: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0), rhs: u32 = (unsigned)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident RegisterU32
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name
            [into: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0), value: u32 = (unsigned)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident AddressGuardedLoad
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            value: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            memory: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            bound: $crate::register::Banked<$crate::bank_file!($($banks)* 2)> = (register 2),
            address: $crate::register::Banked<$crate::bank_file!($($banks)* 3)> = (register 3),
            displacement: u32 = (unsigned)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident AddressGuardedStore
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            value: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            memory: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            bound: $crate::register::Banked<$crate::bank_file!($($banks)* 2)> = (register 2),
            address: $crate::register::Banked<$crate::bank_file!($($banks)* 3)> = (register 3),
            displacement: u32 = (unsigned)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident AddressOffsetLoad
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            value: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            base: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            displacement: i32 = (signed)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident AddressOffsetStore
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            value: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            base: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            displacement: i32 = (signed)
        ] }
    };

    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident AddressIndexedLoad
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            value: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            base: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            index: $crate::register::Banked<$crate::bank_file!($($banks)* 2)> = (register 2),
            scale: u8 = (unsigned),
            displacement: i32 = (signed)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident AddressIndexedStore
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            value: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            base: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            index: $crate::register::Banked<$crate::bank_file!($($banks)* 2)> = (register 2),
            scale: u8 = (unsigned),
            displacement: i32 = (signed)
        ] }
    };

    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident None $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident Target $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name
            [target: u32 = (target)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident OneRegisterRecord
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name
            [argument0: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0), record: u32 = (record)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident TwoRegistersRecord
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            argument0: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            argument1: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            record: u32 = (record)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident ThreeRegistersRecord
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            argument0: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            argument1: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            argument2: $crate::register::Banked<$crate::bank_file!($($banks)* 2)> = (register 2),
            record: u32 = (record)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident FourRegistersRecord
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            argument0: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            argument1: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            argument2: $crate::register::Banked<$crate::bank_file!($($banks)* 2)> = (register 2),
            argument3: $crate::register::Banked<$crate::bank_file!($($banks)* 3)> = (register 3),
            record: u32 = (record)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident Register $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name
            [into: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident RegisterIndirect $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name
            [target: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident RegisterTarget
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name
            [condition: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0), target: u32 = (target)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident RegisterDisplacement
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name
            [into: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0), address: u32 = (address)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident RegisterRelocation
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            into: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            target_index: u32 = (target_index),
            target_offset: u32 = (target_offset)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident TwoRegistersTarget
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            lhs: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            rhs: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            target: u32 = (target)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident RegisterImmediate8Target
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            lhs: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            rhs: u8 = (unsigned),
            target: u32 = (target)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident RegisterImmediate32Target
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            lhs: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            rhs: u32 = (unsigned),
            target: u32 = (target)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident JumpTable $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name
            [index: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0), arms: &[Option<u32>] = (arms)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        MemoryCopy8 TwoRegisters
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] MemoryCopy8
            [destination: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0), source: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        MemoryCopy64 TwoRegisters
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] MemoryCopy64
            [destination: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0), source: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident TwoRegisters
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name
            [into: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0), from: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident RegisterI8 $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name
            [into: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0), immediate: i8 = (signed)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident RegisterI16 $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name
            [into: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0), immediate: i16 = (signed)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident RegisterI32 $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name
            [into: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0), immediate: i32 = (signed)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident RegisterI64 $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name
            [into: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0), immediate: i64 = (signed)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident RegisterF64 $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name
            [into: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0), immediate: i64 = (signed)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident PackedRegisters
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            into: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            lhs: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            rhs: $crate::register::Banked<$crate::bank_file!($($banks)* 2)> = (register 2)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident PackedU6 $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            into: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            from: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            by: u8 = (unsigned)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident TwoRegistersU8
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            into: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            from: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            immediate:u8 = (signed)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident TwoRegistersI8
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            into: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            from: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            immediate:i8 = (signed)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident TwoRegistersU32
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            into: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            from: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            immediate:u32 = (unsigned)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident ThreeRegisters
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            into: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            lhs: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            rhs: $crate::register::Banked<$crate::bank_file!($($banks)* 2)> = (register 2)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident ThreeRegistersU8
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            into: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            from: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            lane_source: $crate::register::Banked<$crate::bank_file!($($banks)* 2)> = (register 2),
            lane: u8 = (unsigned)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident ThreeRegistersU128
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            into: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            lhs: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            rhs: $crate::register::Banked<$crate::bank_file!($($banks)* 2)> = (register 2),
            mask: u128 = (wide)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident AccumulateRegisters
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            into: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            lhs: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            rhs: $crate::register::Banked<$crate::bank_file!($($banks)* 2)> = (register 2),
            addend: $crate::register::Banked<$crate::bank_file!($($banks)* 3)> = (register 3)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident SelectRegisters
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            into: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            condition: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            if_true: $crate::register::Banked<$crate::bank_file!($($banks)* 2)> = (register 2),
            if_false: $crate::register::Banked<$crate::bank_file!($($banks)* 3)> = (register 3)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident WideMultiply
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            into_low: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            into_high: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            lhs: $crate::register::Banked<$crate::bank_file!($($banks)* 2)> = (register 2),
            rhs: $crate::register::Banked<$crate::bank_file!($($banks)* 3)> = (register 3)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident CountedCopy
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            destination: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            source: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            count: $crate::register::Banked<$crate::bank_file!($($banks)* 2)> = (register 2)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident CountedFill
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            destination: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            fill: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            count: $crate::register::Banked<$crate::bank_file!($($banks)* 2)> = (register 2)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident CountedCompare
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            answer: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            lhs: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            rhs: $crate::register::Banked<$crate::bank_file!($($banks)* 2)> = (register 2),
            count: $crate::register::Banked<$crate::bank_file!($($banks)* 3)> = (register 3)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident SixRegisters
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            into_low: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            into_high: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            lhs_low: $crate::register::Banked<$crate::bank_file!($($banks)* 2)> = (register 2),
            lhs_high: $crate::register::Banked<$crate::bank_file!($($banks)* 3)> = (register 3),
            rhs_low: $crate::register::Banked<$crate::bank_file!($($banks)* 4)> = (register 4),
            rhs_high: $crate::register::Banked<$crate::bank_file!($($banks)* 5)> = (register 5)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident RegisterU128
        $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name
            [into: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0), value: u128 = (wide)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident U32 $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name
            [word: u32 = (unsigned)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident SyscallId $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name
            [syscall: u8 = (unsigned)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident EpipeRunHost $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            answer: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            return_slot: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            command_pointer: $crate::register::Banked<$crate::bank_file!($($banks)* 2)> = (register 2),
            command_length: $crate::register::Banked<$crate::bank_file!($($banks)* 3)> = (register 3)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident PacketAbsolute $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            answer: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            context: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            displacement: i32 = (signed)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident PacketIndirect $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            answer: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            context: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            offset: $crate::register::Banked<$crate::bank_file!($($banks)* 2)> = (register 2)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident IntegerSpill $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            slot: $crate::spill::Slot = (spill_slot),
            value: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident IntegerRestore $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            answer: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            slot: $crate::spill::Slot = (spill_slot)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident PacketRange $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            answer: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            start: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1),
            end: $crate::register::Banked<$crate::bank_file!($($banks)* 2)> = (register 2),
            length: u32 = (unsigned)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident PacketBoundary $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [
            answer: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0),
            context: $crate::register::Banked<$crate::bank_file!($($banks)* 1)> = (register 1)
        ] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident RuntimeWorkRead $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name
            [answer: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident RuntimeWorkAbort $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name
            [target: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident RuntimeWorkWake $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name
            [target: $crate::register::Banked<$crate::bank_file!($($banks)* 0)> = (register 0)] }
    };
    ([$($shape:tt)*] [$($carried:tt)*] [$($banks:tt)*]
        $name:ident RuntimeWorkWakeCurrent $($rest:tt)*) => {
        $crate::operand_signature! {
            @carry [$($shape)*] [$($carried)*] [$($banks)*] $name [] }
    };
}

/// Hands every registry row's operand signature to a macro of the caller's
/// naming.
///
/// [`crate::operand_signature`] once per row, with the reduction of a row to
/// the three columns that decide its operands stated here rather than in each
/// consumer. The rows arrive from [`crate::opcode_registry`], which names the
/// macro it hands them to and hands it nothing else, so a consumer writes one
/// line to carry its own shape in:
///
/// ```ignore
/// macro_rules! rows {
///     ($($row:tt)*) => {
///         ::polyasm_format::operand_signatures!([mine] $($row)*);
///     };
/// }
/// ::polyasm_format::opcode_registry!(rows);
/// ```
///
/// The shape macro is handed as a bracketed run of tokens rather than as one
/// name, so a consumer may point at a macro that lives somewhere other than
/// the calling scope — `[$crate::mine]` is as good as `[mine]`. It cannot be
/// a `path` fragment: a `path` is an assembled node and the transcriber has
/// to write `!` after it, which no fragment but `tt` may be followed by.
///
/// Item position, because the whole registry expands at once; a consumer
/// wanting one row inside an expression names [`crate::operand_signature`] from
/// inside its own walk.
///
/// # The shape is caught as one token tree
///
/// `$shape:tt` and not `[$($shape:tt)*]`, and the difference is the whole
/// macro. The rows are matched under a `$(...)+`, and a transcriber that
/// writes `[$($shape)*]` inside that repetition asks `macro_rules` to pair a
/// metavariable that repeated once with one that repeated five hundred and
/// twenty-nine times. It refuses, at the consumer, with
/// `meta-variable 'shape' repeats 1 time, but 'banks' repeats 529 times`.
///
/// Catching the bracketed group as one token keeps the shape at depth zero,
/// so it may stand inside the repetition and be written out once per row. A
/// consumer still writes `[mine]` or `[$crate::rows::mine]` and sees no
/// difference.
///
/// This macro had exactly one caller in the tree and this crate's own tests
/// reached it through [`crate::operand_signature`] instead, so nothing here
/// expanded the transcriber and nothing here could fail. A definition with no
/// live caller has not been judged. The const block below is the caller.
#[macro_export]
macro_rules! operand_signatures {
    (
        $shape:tt
        $($name:ident = $tag:literal => $layout:ident $(($named:tt))?
            => $banks:tt => $immediate:expr
            $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+
    ) => {
        $($crate::operand_signature! {
            $shape [] [$banks] $name $layout $(($named))?
            $([$family $($declared)*])?
        })+
    };
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use crate::{
        bank::{Bank, Banks},
        executable::Opcode,
        register::Register,
    };

    /// Reads the file one parameter's declared type names, where it names one.
    ///
    /// Two rules and no third. The first matches a parameter whose source is a
    /// register slot and asks the **type** which file it carries; the second
    /// is every other source and answers nothing, which is what makes the
    /// count below a count of register operands and not of operands.
    ///
    /// The file comes out of the type by making one operand of it and asking:
    /// there is no way to name a type's file except through a value of it, and
    /// no table here pairing the two. A parameter typed as a bare register
    /// would match the first rule and fail to compile at the call, which is
    /// the point.
    macro_rules! parameter_file {
        ($registers:ident, $others:ident, $opcode:expr, $kind:ty,
            (register $slot:literal)) => {
            $registers.push(Named {
                opcode: $opcode,
                slot: $slot,
                file: <$kind>::holding(Register::R0).bank(),
            });
        };
        ($registers:ident, $others:ident, $opcode:expr, $kind:ty,
            $source:tt) => {
            $others += 1;
        };
    }

    /// One register operand, with the slot it came from and the file its type
    /// names.
    struct Named {
        opcode: Opcode,
        slot: usize,
        file: Bank,
    }

    /// One row's register operands, read off their own declared types.
    macro_rules! row_files {
        ([$registers:ident $others:ident] $name:ident [$($banks:tt)*]
            [$($attributes:tt)*]
            [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {
            $(parameter_file!(
                $registers, $others, Opcode::$name, $kind, $source
            );)*
        };
    }

    /// Walks the registry through [`row_files`], one row at a time.
    macro_rules! gather_files {
        ($($name:ident = $tag:literal => $layout:ident $(($named:tt))?
            => $banks:tt => $immediate:expr
            $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+) => {
            fn named_registers() -> (Vec<Named>, usize) {
                let mut registers = Vec::new();
                let mut others = 0_usize;
                $($crate::operand_signature! {
                    [row_files] [registers others] [$banks] $name $layout
                    $(($named))? $([$family $($declared)*])?
                })+
                (registers, others)
            }
        };
    }

    crate::opcode_registry!(gather_files);

    /// One row, as this module hands it over.
    ///
    /// Written as a consumer writes it, so the expansion is exercised rather
    /// than only parsed. Every part of the call shape is read here: the
    /// carried tokens name the collection to push into, the banks are
    /// evaluated as the expression the registry spells, and the parameter
    /// list is counted and named.
    macro_rules! row_shape {
        ([$rows:ident] $name:ident [$($banks:tt)*] [$($attributes:tt)*]
            [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {
            $rows.push(Handed {
                opcode: Opcode::$name,
                banks: $crate::bank_slots!($($banks)*),
                parameters: &[$(stringify!($parameter)),*],
                sources: &[$(stringify!($source)),*],
            });
        };
    }

    /// What one row's signature says, gathered at expansion time.
    struct Handed {
        opcode: Opcode,
        banks: Banks,
        parameters: &'static [&'static str],
        sources: &'static [&'static str],
    }

    /// Walks the registry through [`crate::operand_signature`], one row at a
    /// time.
    macro_rules! gather {
        ($($name:ident = $tag:literal => $layout:ident $(($named:tt))?
            => $banks:tt => $immediate:expr
            $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+) => {
            fn handed() -> Vec<Handed> {
                let mut rows = Vec::new();
                $($crate::operand_signature! {
                    [row_shape] [rows] [$banks] $name $layout $(($named))?
                    $([$family $($declared)*])?
                })+
                rows
            }
        };
    }

    crate::opcode_registry!(gather);

    /// One row, taken through the whole-registry entry.
    ///
    /// An item and not a statement, because that is the position
    /// [`crate::operand_signatures`] expands in. The body binds each of the
    /// three things the call shape carries to the type it claims to be, so
    /// the row fails to compile if the banks are not a [`Banks`], if the
    /// name is not an [`Opcode`], or if a parameter's declared type is not
    /// a type.
    ///
    /// A `const` block because it needs no name: five hundred and twenty-nine
    /// of them stand side by side and none of them is referred to.
    macro_rules! row_const {
        ([$($carried:tt)*] $name:ident [$($banks:tt)*] [$($attributes:tt)*]
            [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {
            const _: () = {
                let _banks: Banks = $crate::bank_slots!($($banks)*);
                let _opcode: Opcode = Opcode::$name;
                $(let _parameter: Option<$kind> = None;)*
            };
        };
    }

    /// Hands the whole registry to [`crate::operand_signatures`].
    ///
    /// The live caller this crate did not have. `polytime-core` was the only
    /// one in the tree, so the transcriber was reached by nothing that could
    /// judge it and a repetition fault in it stood until a consumer met it.
    macro_rules! every_row {
        ($($row:tt)*) => {
            $crate::operand_signatures!([row_const] $($row)*);
        };
    }

    crate::opcode_registry!(every_row);

    /// One emission method, written the way a machine writes one.
    ///
    /// The judge for the standing rule that **every emission method is
    /// `#[inline]`**. The attribute slot is matched **literally** — the rule
    /// is `[#[inline]]` and nothing else parses — so the day this file hands
    /// over an empty slot, or some other attribute, five hundred and
    /// twenty-nine rows stop compiling at once and name the file that
    /// changed.
    ///
    /// It also splats the slot into a real method, which is the other half of
    /// the claim: the tokens are not merely equal to `#[inline]`, they are
    /// tokens that stand where a method's attributes stand. A slot that
    /// matched but could not be placed would pass a comparison and fail every
    /// consumer.
    macro_rules! row_method {
        ([$($carried:tt)*] $name:ident [$($banks:tt)*] [#[inline]]
            [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {
            const _: () = {
                #[allow(
                    unused_variables,
                    reason = "the method counts its own parameters and reads \
                              none of their values"
                )]
                #[inline]
                fn emitted($($parameter: $kind),*) -> usize {
                    0_usize $(+ { stringify!($parameter); 1 })*
                }
                let _emitted: fn($($kind),*) -> usize = emitted;
            };
        };
    }

    /// Hands the whole registry over as methods.
    macro_rules! every_method {
        ($($row:tt)*) => {
            $crate::operand_signatures!([row_method] $($row)*);
        };
    }

    crate::opcode_registry!(every_method);

    /// The banks this module hands over are the banks the row declares.
    ///
    /// The whole reason the tokens come through. They were matched and
    /// dropped, and a consumer that wanted them had to call
    /// [`crate::bank::banks`] from inside a body it had already written —
    /// which is a body every row shares, parted again by the opcode it is
    /// handed. This holds the tokens against the registry's own accessor over
    /// every row, so a forwarding that dropped or reordered them fails here.
    #[test]
    fn the_banks_handed_over_are_the_banks_the_row_declares() {
        let rows = handed();

        assert_eq!(rows.len(), 606, "the walk did not reach every row");
        for row in rows {
            assert_eq!(
                row.banks,
                row.opcode.banks(),
                "{:?} is handed banks its row does not declare",
                row.opcode
            );
        }
    }

    /// A row names as many sources as it names parameters.
    ///
    /// The two halves of one line — `name: type = (source)` — are read apart
    /// by the two consumers this exists for, a declaration from the names and
    /// a call from the sources. A rule that spelled one and not the other
    /// would hand a consumer a call with the wrong arity, which is the defect
    /// the whole table replaced.
    #[test]
    fn every_parameter_is_handed_with_a_source() {
        for row in handed() {
            assert_eq!(
                row.parameters.len(),
                row.sources.len(),
                "{:?} names a different count of sources and parameters",
                row.opcode
            );
        }
    }

    /// No operand is handed over under a name that only counts its position.
    ///
    /// **A field called `first` is a positional argument that changed
    /// clothes.** The structs in [`crate::operands`] exist so an operand's
    /// meaning travels with it, and they are written from these names — so a
    /// table spelling `first`, `second`, `third` puts the hole straight back:
    /// the caller writing `XDiv32S { first, second, third }` has learned
    /// nothing the positional call did not already tell it, and swapping two
    /// still compiles.
    ///
    /// Held by **whole-name equality against a list written out in full**,
    /// not by a prefix or a substring. A counter that asked "does the name
    /// contain `first`" would fail `if_false` and pass `firstly`, and the
    /// tree has already paid for exactly that kind of net: a sibling crate
    /// counted fifty-four instruction kinds of another compiler as PolyASM
    /// rows because its match was a substring.
    ///
    /// `argument0` through `argument3` are not counting a position for want
    /// of a name. A call's arguments *are* ordered — the ordinal is the
    /// meaning, and the ABI assigns by it — so the name says what the operand
    /// is and which one it is, which is the whole of what there is to say.
    ///
    /// # The net is held against itself before it is used
    ///
    /// A judge built on a written-out list goes wrong in a way the judge
    /// cannot see: the list stops naming anything real and the walk stays
    /// green because it finds nothing, which is what "clean" looks like from
    /// the inside. A sibling crate's list of four names had three that were
    /// not in its source at all, and it had been answering zero.
    ///
    /// `first` is the name fifty-five operands carried until they were
    /// renamed, so it is the one this list must certainly hold: if it stops
    /// holding it, the list has been emptied and everything after is passing
    /// for the wrong reason.
    ///
    /// # Why the walk is then run a second time with a wrong net
    ///
    /// The bounded net answering nothing is worth exactly as much as the
    /// proof that it *would* have answered — a net over an empty walk, or
    /// over a list that names nothing, is silent in the same way as a net
    /// over clean data.
    ///
    /// So the same walk runs again without the boundary, asking whether a
    /// name merely *contains* a banned one. That net is wrong, and its
    /// wrongness is the point: it fires on `base`, `lane`, `count`, `address`
    /// and every other honest name holding an `a` or a `b`. A non-zero answer
    /// there says the data reaches the net and the net fires; the zero above
    /// is therefore the boundary's doing and not the walk's.
    #[test]
    fn no_operand_is_named_for_its_position_alone() {
        let banned = [
            "a", "b", "c", "d", "first", "second", "third", "fourth", "fifth",
            "sixth", "one", "two", "three", "lhs0", "rhs0",
        ];

        assert!(
            banned.contains(&"first"),
            "the net no longer holds the name this walk was written to catch",
        );
        assert!(
            !banned.contains(&"if_false"),
            "the net holds a name the registry legitimately uses, so it is \
             catching by shape rather than by whole name",
        );

        let mut checked = 0;
        for row in handed() {
            for parameter in row.parameters {
                checked += 1;
                assert!(
                    !banned.contains(parameter),
                    "{:?} hands over an operand called {parameter}, which \
                     names its position and not what it is",
                    row.opcode
                );
            }
        }

        assert_eq!(
            checked, 1911,
            "the registry hands over a different count of operands, so this \
             walk no longer covers what it claims to"
        );

        let loose = handed()
            .into_iter()
            .flat_map(|row| row.parameters)
            .filter(|parameter| {
                banned.iter().any(|name| parameter.contains(name))
            })
            .count();

        assert!(
            loose > 0,
            "the unbounded net catches nothing either, so the clean answer \
             above is an empty walk and not a boundary",
        );
        assert_eq!(
            loose, 1002,
            "the unbounded net catches a different count, so the walk it \
             shares with the bounded one has moved",
        );
    }

    /// A row is handed no register slot its banks leave unnamed.
    ///
    /// [`crate::bank::banks`] says which slots a row's schema carries, and
    /// the sources say which of the handed parameters come out of them. A
    /// signature reading `(register 2)` for a row whose banks leave slot two
    /// empty is reading an array cell the decoder never wrote, which is the
    /// shape one backend was found doing across twenty-six schemas.
    ///
    /// Held slot by slot and never against a count, because the slots a row
    /// names are not always the first few: an atomic store leaves its
    /// destination slot empty and names the two after it, so a count would
    /// pass every row this is written to catch and fail that one.
    ///
    /// It caught `PackedU6` the first time it ran. That schema packs two
    /// registers and a six-bit amount into one word, the registry declares
    /// two integer slots for it, and this module handed the amount over as
    /// `(register 2)` — a third slot no row of that schema names.
    #[test]
    fn no_row_is_handed_a_register_slot_its_banks_leave_empty() {
        let mut checked = 0;
        for row in handed() {
            let slots = row.banks.slots();
            for source in row.sources {
                let Some(slot) = source
                    .strip_prefix("(register ")
                    .and_then(|rest| rest.strip_suffix(")"))
                    .and_then(|digits| digits.trim().parse::<usize>().ok())
                else {
                    continue;
                };
                checked += 1;

                assert!(
                    slots.get(slot).is_some_and(Option::is_some),
                    "{:?} is handed register slot {slot} and its banks leave \
                     it empty",
                    row.opcode
                );
            }
        }

        assert_eq!(
            checked, 1462,
            "the registry hands over a different count of register slots"
        );
    }

    /// Every register operand's **type** names the file its row declares.
    ///
    /// The claim the bank column is written for, held at the only place it
    /// can go wrong: a row's operand struct is written from its schema, which
    /// is shared across files — `Fadd32` and `Xadd32` are both
    /// `PackedRegisters` — so the file has to reach the field from the row's
    /// own tokens, and a derivation that lost them would give five hundred
    /// and fifty rows one file and nothing would say so.
    ///
    /// Both sides are independent. The file on the left comes out of the
    /// **type** the signature declares, by making one operand of it and
    /// asking it; the file on the right comes out of [`Opcode::banks`], which
    /// is the same tokens read as a value. A slot where the two part is a row
    /// whose field would accept a register of a file the row does not name.
    ///
    /// The denominator is the whole of it:
    /// [`no_row_is_handed_a_register_slot_its_banks_leave_empty`]
    /// counts the register operands the registry hands over by reading the
    /// **sources**, and this counts them by reading the **types**. The two
    /// walks are written from the same rows and read different halves of
    /// them, so the counts agreeing is what says every register operand was
    /// reached and none was skipped.
    ///
    /// The operands that are not registers are counted too, and asserted
    /// non-zero. A rule that answered a file for everything would put them in
    /// the numerator; a rule that answered for nothing would leave the
    /// numerator empty and the walk would pass by finding nothing.
    #[test]
    fn every_register_operands_type_names_the_file_its_row_declares() {
        let (registers, others) = named_registers();
        let mut checked = 0;

        for named in &registers {
            let declared = named.opcode.banks();
            checked += 1;

            assert_eq!(
                declared.slots().get(named.slot).copied(),
                Some(Some(named.file)),
                "{:?} carries slot {} as {:?} and its row declares another \
                 file there",
                named.opcode,
                named.slot,
                named.file,
            );
        }

        assert_eq!(
            (checked, registers.len()),
            (1462, 1462),
            "the types name a different count of register operands than the \
             sources hand over",
        );
        assert_eq!(
            others,
            1911 - 1462,
            "the operands that are not registers are a different count, so \
             the rule telling the two apart has moved",
        );
        assert!(
            others > 0,
            "no operand was told apart as something other than a register, \
             so the count above is one rule answering everything",
        );
    }
}
