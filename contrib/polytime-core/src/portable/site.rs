//! The place in a guest program that a machine is acting for.
//!
//! Every refusal a machine raises names the body and the instruction it came
//! from, and the two numbers travelled as a loose `function: u32, pc: u32`
//! pair through more than a hundred signatures. A pair that wide is a pair
//! that gets swapped: both halves are `u32`, so an argument list written in
//! the wrong order type-checks and reports the wrong instruction. Binding
//! them into one value makes the order a property of the type.
//!
//! A host-originated access carries no site at all. Runtime allocation and
//! the stepped switch loop reach guest memory on their own behalf, with no
//! guest instruction responsible for the access, and they spelled that
//! absence as `u32::MAX` and as `u32::MIN`. Absence is `Option<Site>` here,
//! so a machine reads a missing site by matching it.

/// The body and the instruction a machine is executing for.
///
/// Both halves are record indices into the decoded image: `function` numbers
/// the body, and `pc` numbers the instruction within the whole program. They
/// are the two numbers [`crate::portable::error::Error`] reports a refusal
/// by, and the type keeps them in the order that error expects.
/// The fields are named at every construction and read by name everywhere,
/// because a constructor taking `(u32, u32)` re-opens the very hole this type
/// was written to close: `Site::new(pc, function)` type-checks and reports the
/// wrong instruction, which is the loose pair again wearing the type's name. A
/// struct literal has to spell `function:` and `pc:`, so an order written
/// wrongly is a field named twice and a field left out, and the compiler says
/// both.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Site {
    /// The body the machine is executing.
    pub function: u32,
    /// The instruction within the program the machine is executing.
    pub pc: u32,
}
