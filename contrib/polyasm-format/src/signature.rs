//! What operands one registry row carries, stated once for every consumer.
//!
//! The registry says a row's operand schema and the memory column narrows it,
//! and between them they decide three things every consumer needs: how many
//! operands the row has, what each one is called, and **where the decoder put
//! it**. Every consumer reads those three here: `polytime-core` declares one
//! emission method per row from it, and `polytime-backend-jit` writes the
//! parameters of a body and the arguments of a call from it. The store form of
//! the indivisible access shows why: its three operands are the second
//! register, the signed displacement and the third register, in that order,
//! and this table states that order.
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
//! `(pc)` is carried by the `Site` schema and stays off the wire. `Trap`
//! spells a stop at the place it is written. The decoder knows the site (it
//! is where the row was read), the step carries it, and this is the row
//! asking for it, so every machine emits the stop at the row's own site.
//!
//! `(target)` and `(record)` are two sources and not one because they are two
//! numbers. A transfer within a body reaches a step and a call reaches a
//! record, nothing converts one into the other, and a consumer handed one
//! `target` for both has to know which rows are calls before it can fill it.
//! It does not have to know: the schema says so, and
//! [`crate::transfer::calls_direct`] is the same answer read off the opcode.
//!
//! # Every rule here reads a schema
//!
//! Each rule matches a schema, the way a machine reads a schema instead of a
//! `match opcode`. The registry states four schemas for the rows whose roles
//! part: `Site` is a row that stops at
//! the counter it sits at, against `None`, which is a row with no operands at
//! all. `Record` is a landing in the record table, against `Target`, which is
//! a landing among the steps of this body. `TwoU16` is a word read as two
//! sixteen-bit halves, against `U32`, which is one whole number.
//!
//! That last one is why `PushFrameSave` and `PopFrameRestore` hand over two
//! parameters: the extent the row reserves and the bank it preserves are two
//! numbers, and a method taking one word makes the consumer pack them back
//! together with [`crate::saved::carried`] and every machine take them apart
//! again with [`crate::saved::extent`].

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
/// twenty-nine times. It stops, at the consumer, with
/// `meta-variable 'shape' repeats 1 time, but 'banks' repeats 529 times`.
///
/// Catching the bracketed group as one token keeps the shape at depth zero,
/// so it may stand inside the repetition and be written out once per row. A
/// consumer still writes `[mine]` or `[$crate::rows::mine]` and sees no
/// difference.
///
/// [`crate::decode`] expands it for the row reader.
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
