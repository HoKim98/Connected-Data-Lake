//! Every constant this crate defines.
//!
//! Two values, and both are properties of the bytecode this machine writes
//! rather than choices anyone tunes: the sentinel a transfer parks in place
//! of a landing it has not seen yet, and the width of the scratch buffer one
//! instruction's operands are spelled into. [`NO_STEP`] is re-exported from
//! `emit`, so its public path is unchanged.

/// The step ordinal that names no landing.
///
/// A transfer is written before the step it names has been directed, so the
/// note it leaves behind has to hold a "not yet known" ordinal in the same
/// `u32` a real ordinal occupies. `u32::MAX` is that value: a record would
/// have to hold 2^32 directed steps to reach it, which the format's own
/// limits already forbid, so no real landing can be mistaken for the
/// sentinel and no extra byte is spent carrying an `Option`.
pub const NO_STEP: u32 = u32::MAX;

/// The operand bytes the widest instruction this machine writes occupies.
///
/// Operands are spelled into one stack buffer and then copied into the
/// caller's arena, so the buffer has to be at least as wide as the widest
/// [`::polyasm_format::executable::OperandLayout`] this machine emits.
/// Twenty-four bytes covers that widest schema; sizing it as a constant
/// rather than per instruction is what keeps the emitter free of a heap,
/// which matters because a machine may be hardware and hardware has none.
pub(crate) const SCRATCH: usize = 24;
