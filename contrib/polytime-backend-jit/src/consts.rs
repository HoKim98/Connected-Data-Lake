//! Every constant this crate defines.
//!
//! Isolated here so that a value has one declaration and one place to read why
//! it holds. Each is re-exported from the module that owns its subject, so no
//! public path changes by living here.

/// The constant a materialised immediate is written under.
///
/// `Xconst64`, because a walk that cannot fold an immediate into the
/// instruction that combines it must first put it in a register, and the row
/// it is directed as is what says which bank and which width it writes. Every
/// step this arises for is an integer step whose immediate is widened to a
/// signed word, so the sixty-four-bit integer constant is the row that names
/// it. It is spelled here rather than at the site because it is the walk's own
/// choice of spelling and not the step's.
pub const MATERIALISED_CONSTANT: ::polyasm_format::executable::Opcode =
    ::polyasm_format::executable::Opcode::Xconst64;

/// The row a frame that opens is directed as.
///
/// `PushFrameSave`, because it is the one row that carries both halves of what
/// an opening frame says: the extent it reserves and the callee-saved bank it
/// preserves, which its signature names as two operands. A body spells the
/// opening three ways (a bare push, a push and a reservation beside it, a push
/// that names a bank), the walk folds all three into one extent and one bank,
/// and this is the row that holds that pair. Spelled here rather
/// than at the site because it is the walk's own choice of spelling and not
/// the step's, the same reason [`MATERIALISED_CONSTANT`] is.
pub const FRAME_OPENED: ::polyasm_format::executable::Opcode =
    ::polyasm_format::executable::Opcode::PushFrameSave;

/// The row a frame that closes is directed as.
///
/// `PopFrameRestore`, which answers [`FRAME_OPENED`] half for half.
pub const FRAME_CLOSED: ::polyasm_format::executable::Opcode =
    ::polyasm_format::executable::Opcode::PopFrameRestore;

/// The row one arm of an expanded jump table is tested by.
///
/// A table becomes one equality test per arm but the last, because a machine
/// with no table instruction still has every branch. The index is compared
/// against the arm's own ordinal, which is a word-wide unsigned constant, and
/// `BrIfXeq32I32` is the row that spells that comparison.
pub const TABLE_ARM_TEST: ::polyasm_format::executable::Opcode =
    ::polyasm_format::executable::Opcode::BrIfXeq32I32;

/// The row the last arm of an expanded jump table is reached by.
///
/// The last arm is the default, because that is what the format says an index
/// outside the table reaches, so the arm that ends the chain needs no test and
/// is reached unconditionally.
pub const TABLE_DEFAULT: ::polyasm_format::executable::Opcode =
    ::polyasm_format::executable::Opcode::Jump;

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
/// removed, so the counts travel in the emitted image's own header. Twenty is
/// the number of counters the passes in this crate publish, and the reader
/// and the writer both size their block from this one declaration so a
/// mismatch is impossible.
pub const FIELDS: usize = 20;

/// How many cells one straight run remembers the contents of by default.
///
/// The table is walked on every access, so this is a tuning choice and not a
/// fact: sixteen is the width at which the walk still costs less than the
/// reloads it removes on the bodies this crate is measured against.
#[cfg(feature = "clap")]
pub const FORWARD_CELLS: usize = 16;

/// How many rounds one register's liveness may take to settle.
///
/// The answer grows only from false to true, so the walk settles on its own;
/// the bound is what makes a body whose transfers form a long chain cost a
/// fixed amount rather than the body's length squared. A walk that has not
/// settled within it answers that the register escapes, which stops the
/// rewrite rather than resting on a half-computed answer — an unsettled walk
/// under-states liveness, and under-stated liveness is the one direction that
/// deletes a value something still reads.
pub const LIVENESS_ROUNDS: usize = 16;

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

/// How many guest registers one record may offer a machine to keep resident.
///
/// A resident register is one a machine holds in a host register for the
/// whole of a record instead of reading it out of the file wherever control
/// can arrive: the assignment is the record's and not a point's, so every
/// edge into a landing agrees about it by construction and the landing needs
/// no write-back at all.
///
/// Offer up to eight registers so a host can use its full resident bank.
/// The native x86 machine reserves its arithmetic and address scratch
/// registers separately, leaving eight seats when private storage is absent.
/// A machine with fewer seats still takes only what it can hold.
pub const RESIDENT_BANK: usize = 8;

/// The saved-register set of a frame that preserves nothing.
///
/// An empty set, which is a value and not an absence: PolyASM's plain
/// `PushFrame` and `StackAlloc32` open a frame that saves no register, and
/// that is a thing they say aloud. Naming it
/// keeps the four frame shapes reading alike instead of one of them carrying
/// a bare zero whose meaning a reader would have to reconstruct.
///
/// It stood as a bare `u32` beside [`NO_FRAME_BYTES`], which is also zero and
/// also a `u32`, so the two constants were interchangeable at every site that
/// spells a frame. `RegisterSet::EMPTY` is the file's own answer and the two
/// can no longer stand in for one another.
pub const SAVES_NOTHING: ::polyasm_format::register::RegisterSet =
    ::polyasm_format::register::RegisterSet::EMPTY;

/// How many times every pass is run over one body by default.
///
/// One pass opens work for another (a dropped frame leaves a body a leaf, a
/// threaded jump leaves a step unreachable), so a single sweep leaves some of
/// what it made findable unfound.
///
/// **A floor and not a count.** Three was where the passes stopped finding
/// more, and it stopped being so the moment
/// [`::crate::analysis::passes::coalesce_carried_copies`] began reaching the
/// bodies that copy a run: that pass closes one turn per body per sweep, so a
/// body carrying four turns needs four sweeps. A fixed three then left a form
/// a fourth sweep still changed, which is a compilation whose answer depends
/// on how many times somebody happened to ask.
#[cfg(feature = "clap")]
pub const SWEEPS: usize = 3;

/// The most times the pass list is run over one body.
///
/// The sweeps stop at the first one that changes no count, so this is reached
/// only by a program the passes never settle on. A bound and not a policy: a
/// caller asking for more sweeps than this gets this, and one asking for
/// fewer still gets every sweep up to the one that changes nothing.
pub const SWEEP_CEILING: usize = 64;

/// How many transfers one retargeting may walk through by default.
///
/// A chain can close on itself, and a bound is what makes walking one
/// terminate without first proving it does not. Thirty-two is far past any
/// chain a frontend emits and still short enough to be walked at every
/// transfer.
#[cfg(feature = "clap")]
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

pub(crate) mod schema {
    use crate::schema::{Constant, Schema};

    /// Nothing this backend asks about is true of this schema.
    pub(crate) const NOTHING: Schema = Schema {
        unary: false,
        three_registers: false,
        combines: false,
        combines_constant: false,
        shuffle: false,
        wide_constant: false,
        halved_word: false,
        selects: false,
        accumulates: false,
        wide_multiply: false,
        compares_immediate: false,
        names_a_landing: false,
        enters_a_record: false,
        constant: Constant::Immediate,
    };
}

pub(crate) mod walk {
    /// Every guest register at once, which is what this walk answers where it
    /// surrenders.
    pub(crate) const EVERY_REGISTER: u32 = u32::MAX;

    /// How many rounds the liveness fixpoint is given before it surrenders.
    ///
    /// The equations are monotone over a lattice of one bit per guest register,
    /// so a walk backwards over the plan settles in a handful of rounds for
    /// every body a compiler emits. A body that has not settled by here is
    /// answered with every register live rather than with whatever the last
    /// round held: a set that is still growing is a set that is too small,
    /// and too small is the one direction this analysis may never err in.
    pub(crate) const LIVENESS_ROUNDS: usize = 64;
}
