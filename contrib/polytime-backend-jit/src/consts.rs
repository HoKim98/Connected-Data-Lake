//! Every constant this crate defines.
//!
//! Isolated here so that a value has one declaration and one place to read why
//! it holds. Each is re-exported from the module that owns its subject, so no
//! public path changes by living here.

/// The record name every scenario's helper allocator is published under.
///
/// A scenario is assembled from separately named records so a pass can be
/// pointed at one of them, and the allocator is the record the yield lane
/// calls into. The name is what the guest's relocation resolves against, so
/// it is spelled once here and shared by every scenario that installs an
/// allocator rather than being retyped per scenario.
pub const ALLOCATOR: &str = "shape/allocator";

/// The constant a materialised immediate is written under.
///
/// `Xconst64`, because a walk that cannot fold an immediate into the
/// instruction that combines it must first put it in a register, and the
/// directive that does so carries an opcode tag saying which bank and which
/// width it writes. Every step this arises for is an integer step whose
/// immediate is already widened to a signed word, so the sixty-four-bit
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

/// The guest linear address every scenario writes its output to.
///
/// It sits a full 64 KiB page above [`SRC`], which is far enough that no
/// scenario's copy can have its source and destination ranges overlap, so a
/// measured copy is never quietly turned into an aliasing one. Fixing the
/// address also keeps two scenarios comparable: the addresses are not part of
/// what varies between them.
pub const DST: i64 = 65536;

/// The record name every scenario's empty allocator is published under.
///
/// This is the do-nothing counterpart to [`ALLOCATOR`]: same call shape, no
/// work in the body. Measuring against it is how the cost of the allocator
/// body is separated from the cost of reaching it.
pub const EMPTY: &str = "shape/allocator-empty";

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

/// The source-record count every scenario's image header carries.
///
/// A scenario is written as records and transfers directly rather than
/// compiled from a source, so the image genuinely carries no source table.
/// An empty count read honestly is a value, not an absence, so it is a
/// constant here, with no `Option` around it.
pub const NO_SOURCES: u32 = 0;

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

/// The linear memory every scenario's image header asks for.
///
/// One WebAssembly page, which is enough for every body here: [`SRC`] and
/// [`DST`] name addresses a scenario never actually dereferences on the paths
/// under measurement, and asking for more would make the image's demand
/// differ between scenarios that are meant to be comparable. It is declared
/// in bytes because the container header is.
pub const SCENARIO_MEMORY_BYTES: u64 = 64 << 10;

/// The guest linear address every scenario reads its input from.
///
/// It is one 4 KiB page in, so the region never starts at zero (a null guest
/// pointer stays distinguishable from a valid one), and it is page aligned, so
/// a copy out of it is not measuring an unaligned head. Fixing the address
/// keeps scenarios comparable to each other.
pub const SRC: i64 = 4096;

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

/// The bytes one transfer's displacement field occupies.
///
/// Every reaching form in this crate's scenarios carries its displacement as
/// a trailing little-endian `i32`, so a resolved target is written over
/// exactly this many bytes at the end of the operand block.
pub const TARGET_BYTES: usize = 4;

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

/// The record name every scenario's trampoline is published under.
///
/// The trampoline is the indirect thunk a scenario calls through rather than
/// calling [`ALLOCATOR`] directly, which is what makes the call site
/// unresolvable at compile time. It is named separately so a pass can be
/// aimed at the thunk without touching the allocator behind it.
pub const TRAMPOLINE: &str = "shape/allocator-thunk";

/// The iteration count every thousandfold scenario runs its body for.
///
/// The paired scenarios in this crate come as a single-turn body and a
/// repeated one, and a thousand turns is what lifts the repeated body clear
/// of measurement noise while still finishing fast enough to run in a test.
/// Sharing one count keeps every pair scaled by the same factor, so the two
/// measurements divide cleanly.
pub const TURNS: u32 = 1000;

/// The address width this pass's cell model reasons about.
///
/// Four. A cell is named by a base register and a displacement, and two
/// accesses through the same base at the same displacement are the same cell
/// only if they form the address the same way; an eight-byte address through
/// that base is a different address this model has no way to tell apart. It
/// is named here so the restriction reads as a decision, with no bare
/// number in a filter.
pub const UNGUARDED_ADDRESS_BYTES: u8 = 4;

/// The bytes one guest machine word occupies.
///
/// PolyASM's registers are 64 bits, so a body stepping through words steps by
/// eight. Named because the stride is a property of the register width and
/// not a number a scenario chose.
pub const WORD_BYTES: u32 = 8;
