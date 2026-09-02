//! Every constant this crate defines.
//!
//! Isolated here so that a value has one declaration and one place to read why
//! it holds. Each is re-exported from the module that owns its subject, so no
//! public path changes by living here.

/// The constant a materialised immediate is written under.
///
/// `Xconst64`, because a walk that cannot fold an immediate into the
/// instruction that combines it must first put it in a register, and the
/// directive that does so carries an opcode tag saying which bank and which
/// width it writes. Every step this arises for is an integer step whose
/// immediate is widened to a signed word, so the sixty-four-bit
/// integer constant is the one that names it. It is spelled here rather than
/// at the site because it is the walk's own choice of spelling and not the
/// step's.
pub const MATERIALISED_CONSTANT: ::polyasm_format::executable::Opcode =
    ::polyasm_format::executable::Opcode::Xconst64;

/// The bytes the metric counts occupy in an image header.
///
/// Every count is a four-byte little-endian field, so the block is exactly
/// [`FIELDS`] times four. It is derived rather than written out so that
/// adding a count cannot leave the reader and the writer disagreeing about
/// how far to advance.
pub const BYTES: usize = FIELDS * 4;

/// The number of counts one image header carries.
///
/// A generator that answers only a length has nowhere to report what it
/// removed, so the counts travel in the emitted image's own header. Fourteen
/// is the number of counters the passes in this crate publish, and the reader
/// and the writer both size their block from this one declaration so a
/// mismatch is impossible.
pub const FIELDS: usize = 14;

/// How many cells one straight run remembers the contents of by default.
///
/// The table is walked on every access, so this is a tuning choice and not a
/// fact: sixteen is the width at which the walk still costs less than the
/// reloads it removes on the bodies this crate is measured against.
pub const FORWARD_CELLS: usize = 16;

/// The fewest times the pass list is run over one body.
///
/// A pass list that never ran would leave [`::crate::analysis::passes::run`]
/// answering the counts of a program nothing looked at, which reads as a
/// program that had nothing to remove. One sweep is the floor, and
/// [`SWEEPS`] is what a caller that has not chosen asks for.
pub const MINIMUM_SWEEPS: usize = 1;

/// The frame width of a frame opcode that names none.
///
/// PolyASM's plain `PushFrame` and `PopFrame` open and close a frame without
/// moving the stack pointer, so the width they name is genuinely zero rather
/// than a width nobody wrote down. Naming it keeps the four frame shapes
/// reading alike, the same reason [`SAVES_NOTHING`] is named.
pub const NO_FRAME_BYTES: u32 = 0;

/// The bytes one instruction's opcode tag occupies ahead of its operands.
///
/// `polyasm_format`'s instruction stream writes the opcode tag as a
/// little-endian `u16` and the operands directly after it, so every program
/// counter advance is the operand length plus this. It is named because it is
/// an encoding fact and not a tuning choice.
pub const OPCODE_BYTES: u32 = 2;

/// [`OPCODE_BYTES`] in the width the record constructor takes.
///
/// `InstructionRecord::new` takes the advance and the operand offset as
/// `u16`, so the same encoding fact is declared once in each width rather
/// than converted at every call site.
pub const OPCODE_BYTES_U16: u16 = 2;

/// The trap code a site the check would not admit is directed as by default.
///
/// A refused site still emits a trap, and the guest is shown this code as the
/// reason. One rather than zero so that a refusal is distinguishable from a
/// trap whose code is never written.
pub const REFUSAL: u32 = 1;

/// The saved-register set of a frame that preserves nothing.
///
/// An empty bit set, which is a value and not an absence: PolyASM's plain
/// `PushFrame` and `StackAlloc32` open a frame that saves no register, and
/// that is a thing they say aloud. Naming it
/// keeps the four frame shapes reading alike instead of one of them carrying
/// a bare zero whose meaning a reader would have to reconstruct.
pub const SAVES_NOTHING: u32 = 0;

/// How many times every pass is run over one body by default.
///
/// One pass opens work for another (a dropped frame leaves a body a leaf, a
/// threaded jump leaves a step unreachable), so a single sweep leaves some of
/// what it made findable unfound. Three is where the passes in this crate stop
/// finding more on the bodies they are measured against.
pub const SWEEPS: usize = 3;

/// How many arms of one jump table are read at a time.
///
/// A table's length is the program's to decide and the trait writes into a
/// buffer the caller owns, so a caller has to name a bound. This one is the
/// widest table a `switch` over a byte can produce, which is the widest thing
/// a frontend in this tree emits; a table past it is refused rather than
/// truncated, because a truncated table is a transfer that reaches the wrong
/// body.
pub const TABLE_ARMS: usize = 256;

/// How many transfers one retargeting may walk through by default.
///
/// A chain can close on itself, and a bound is what makes walking one
/// terminate without first proving it does not. Thirty-two is far past any
/// chain a frontend emits and still short enough to be walked at every
/// transfer.
pub const THREAD_LIMIT: usize = 32;

/// How many registers a whole-vector step names.
///
/// Three: two read and one written. It is a count and not a kind, which is
/// why it stays a number: what it answers is how many slots of the registry's
/// bank list have to name the vector file before a step is one of these, and
/// the answer is the arity itself.
pub const VECTOR_OPERANDS: usize = 3;

/// How many registers the widest call that carries its own arguments names.
///
/// Four, which is the widest `RegistersTarget` the format spells for a call.
/// It is a ceiling on a fixed array and never a count of anything: how many
/// registers one call names is read off that call's own operand schema.
pub const ARGUMENT_WINDOW: usize = 4;

/// The address width this pass's cell model reasons about.
///
/// Four. A cell is named by a base register and a displacement, and two
/// accesses through the same base at the same displacement are the same cell
/// only if they form the address the same way; an eight-byte address through
/// that base is a different address this model has no way to tell apart. It
/// is named here so the restriction reads as a decision, with no bare
/// number in a filter.
pub const UNGUARDED_ADDRESS_BYTES: u8 = 4;
