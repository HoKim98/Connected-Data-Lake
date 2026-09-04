//! Every registry row reached through the method that row is.
//!
//! The trait carries one method per row and no method takes a tag, so a
//! fixture that wants to ask *every* row the same question has no directive
//! to hand it: `emit_binary` and its dozen siblings are gone, and what stands
//! in their place is five hundred and twenty-nine names. Writing the walk out
//! by hand would be a second spelling of the registry, short by exactly the
//! row added since anybody last looked.
//!
//! So the walk is written out of the registry itself. [`attempted`] is one
//! match arm per row, each arm calling that row's own method, and the
//! parameter list of every call comes from
//! [`::polyasm_format::operand_signature`] — the same statement the trait
//! declares the method from. A row that gains an operand reaches the call
//! here by expansion, and a row that leaves the registry leaves this file.
//!
//! # What a fixture supplies and what the registry supplies
//!
//! The registry says how many operands a row has, what each is called and
//! which field of the step it was read out of. What it cannot say is which
//! *value* a fixture wants there, so that is [`Stand`]'s: a register is
//! answered from the slot the decoder filled, and an immediate from the type
//! the parameter carries, because two rows sharing a source do not share a
//! width.

#![allow(dead_code)]

use ::polyasm_format::executable::Opcode;
use ::polytime_core::{Result, machine::Emitter};
use ::polytime_machine_host::NativeMachine;

/// How many guest registers the machines these fixtures build carry.
pub const REGISTERS: usize = 32;

/// The lane order that names every output lane the first source's first byte.
///
/// A real order and not an absent one, which is what makes it usable as the
/// stand-in: a shuffle handed it writes a broadcast, which is an answer, and
/// what a walk is asking is whether the row answers at all.
pub const ORDER: u128 = 0;

/// The operands a walk lends the row it is asking about.
///
/// One place every generated call fills its parameters from, so a row that
/// gains an operand is filled here and not at each fixture.
#[derive(Copy, Clone, Debug)]
pub struct Stand {
    /// The lane index every byte-wide immediate is filled with.
    pub lane: u8,
}

impl Stand {
    /// The guest register one operand slot is filled with.
    ///
    /// One apiece and never the same number twice, so a row that reads and
    /// writes through one register is not what a fixture measures. The slot
    /// ordinal is the answer, stepped past the register a machine seats a
    /// body's own answer in.
    pub const fn register(&self, slot: u8) -> u8 {
        slot.wrapping_add(1)
    }
}

/// What one operand of one width is filled with.
///
/// Type-directed, because the source a signature names does not say the
/// width: a lane index and a branch displacement are both read out of an
/// immediate, and the parameter's type is the whole of what tells them apart.
pub trait Filled {
    /// The value a walk lends an operand of this type.
    fn filled(stand: &Stand) -> Self;
}

/// A byte-wide immediate is a lane index in every row that carries one.
impl Filled for u8 {
    fn filled(stand: &Stand) -> Self {
        stand.lane
    }
}

/// A displacement of no bytes, which is an address every row may carry.
impl Filled for i8 {
    fn filled(_stand: &Stand) -> Self {
        0
    }
}

/// A displacement of no bytes, which is an address every row may carry.
impl Filled for i16 {
    fn filled(_stand: &Stand) -> Self {
        0
    }
}

/// A displacement of no bytes, which is an address every row may carry.
impl Filled for i32 {
    fn filled(_stand: &Stand) -> Self {
        0
    }
}

/// A constant every row carrying one may name.
impl Filled for i64 {
    fn filled(_stand: &Stand) -> Self {
        0
    }
}

/// The body's first step, which is a landing every transfer may reach.
impl Filled for u32 {
    fn filled(_stand: &Stand) -> Self {
        0
    }
}

/// The lane order that broadcasts the first source's first byte.
impl Filled for u128 {
    fn filled(_stand: &Stand) -> Self {
        ORDER
    }
}

/// Fills one operand out of the stand, by the field the decoder read it into.
///
/// The sources are `polyasm-format`'s own vocabulary, so a row whose operand
/// moves from one field to another is filled from the field it moved to
/// without a word here.
macro_rules! filled {
    ($stand:ident (register $slot:literal)) => {
        $stand.register($slot)
    };
    ($stand:ident (arms)) => {
        &[]
    };
    ($stand:ident $source:tt) => {
        $crate::row::Filled::filled(&$stand)
    };
}

/// Writes one registry row through the row's own method.
///
/// The parameter list is the signature's and the arguments are the same list
/// read through its sources, so nothing here states a row's operands.
macro_rules! called {
    ([$machine:ident $stand:ident] $name:ident [$($banks:tt)*]
        [$($attribute:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {
        $machine.${concat(emit_, $name)}($(filled!($stand $source)),*)
    };
}

/// Reaches every registry row through the method that row is.
///
/// # Why one method per row and never one directive for many
///
/// Offering every directive to every row and counting a row reached if any of
/// them answered is what these fixtures did first, and it answered that this
/// machine writes nearly every row and refuses almost none. That number was
/// false in the way this tree keeps meeting: a directive that folded an
/// immediate for any tag at all said nothing whatever about a byte shuffle,
/// and every row it was handed counted as reached for a reason that had
/// nothing to do with the row.
///
/// The trait carries one method per row now, so the question has one honest
/// form: call the row's own method. Nothing here chooses a directive, and a
/// row this machine has not answered is a failure to compile rather than a
/// census that quietly stopped seeing it.
macro_rules! attempts {
    (
        $($name:ident = $tag:literal => $layout:ident $(($named:tt))?
            => $banks:expr => $immediate:expr
            $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+
    ) => {
        /// Writes the row `opcode` names, with the operands the stand lends.
        pub fn attempted(
            machine: &mut NativeMachine<'_, REGISTERS>,
            stand: Stand,
            opcode: Opcode,
        ) -> Result<()> {
            match opcode {
                $(Opcode::$name => ::polyasm_format::operand_signature! {
                    [called] [machine stand] [$banks] $name $layout
                    $(($named))? $([$family $($declared)*])?
                },)+
            }
        }
    };
}

::polyasm_format::opcode_registry!(attempts);
