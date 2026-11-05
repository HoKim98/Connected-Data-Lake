//! The place in a guest program that a machine is acting for.
//!
//! Every stop a machine raises names the body and the instruction it came
//! from. Both halves are `u32`, so as a loose `function: u32, pc: u32` pair an
//! argument list written in the wrong order type-checks and reports the wrong
//! instruction. Binding them into one value makes the order a property of the
//! type.
//!
//! A host-originated access carries `None` for its site. Runtime allocation
//! and the stepped switch loop reach guest memory on their own behalf, with no
//! guest instruction responsible for the access, and `Option<Site>` spells
//! that absence, so a machine reads a missing site by matching it.

/// The body and the instruction a machine is executing for.
///
/// Both halves are record indices into the decoded image: `function` numbers
/// the body, and `pc` numbers the instruction within the whole program. They
/// are the two numbers [`crate::portable::error::Error`] reports a stop
/// by, and the type keeps them in the order that error expects.
///
/// The struct literal is the one constructor, and it spells `function:` and
/// `pc:`, so a swapped order is a field named twice and a field left out, and
/// the compiler reports both. Every read goes by name as well.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Site {
    /// The body the machine is executing.
    pub function: u32,
    /// The instruction within the program the machine is executing.
    pub pc: u32,
}
