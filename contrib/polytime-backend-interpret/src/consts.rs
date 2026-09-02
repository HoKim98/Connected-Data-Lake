//! Every constant this crate defines.
//!
//! The tuning an interpreted run is bounded by. Each is a default an option
//! points at rather than a limit compiled in, so a caller that wants another
//! says so on the command line and a refusal names a number the caller chose.

/// How many registers one host call is handed by default.
///
/// Eight, which is what the PolyASM calling convention passes integer
/// arguments in. A host call reads that many of the lowest registers and
/// writes its answers back over them, which is the convention spelled rather
/// than a marshalling this crate invented.
pub const HOST_ARGUMENTS: u32 = 8;

/// How deep a run may call by default.
///
/// A thousand and twenty-four. The frames are this process's and not the
/// guest's, so a run that recurses without end would take the interpreter's
/// own stack down with it; this is where that becomes a refusal instead.
pub const MAX_CALL_DEPTH: u32 = 1 << 10;

/// How many steps one run may take by default.
///
/// Sixteen million, which is large enough that no terminating body in this
/// tree reaches it and small enough that one that does not terminate is
/// refused in well under a second. A compiled body that loops forever is the
/// operating system's problem; an interpreted one is this loop's, which is why
/// the bound exists here and in no other backend.
pub const MAX_STEPS: u64 = 1 << 24;

/// How this backend names the way it reaches a body.
///
/// It steps one, which is the whole of the difference between it and every
/// other backend: nothing is opened, nothing is emitted, and the body is
/// performed where it stands.
pub const NAME: &str = "stepped";

/// How many arguments one host call may carry at once.
///
/// Sixteen, which is past what any calling convention in this tree passes in
/// registers. It bounds a buffer on the stack so that a host call allocates
/// nothing, and a request past it is refused rather than truncated.
pub const WIDEST_HOST_CALL: usize = 16;
