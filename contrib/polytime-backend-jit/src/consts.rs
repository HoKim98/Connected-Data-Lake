//! Every constant this crate defines.
//!
//! Isolated here so that a value has one declaration and one place to read why
//! it holds. The module that owns a subject reads its constants from here.

/// The constant a materialised immediate is written under.
///
/// `Xconst64`, because a walk that leaves an immediate outside the instruction
/// that combines it first puts it in a register, and the row it is directed as
/// says which bank and which width it writes. Every step this arises for is an
/// integer step whose immediate is widened to a signed word, so the
/// sixty-four-bit integer constant is the row that names it. It is spelled here
/// because it is the walk's own choice of spelling, apart from the step's.
pub const MATERIALISED_CONSTANT: ::polyasm_format::executable::Opcode =
    ::polyasm_format::executable::Opcode::Xconst64;

/// The row a frame that opens is directed as.
///
/// `PushFrameSave`, because it is the one row that carries both halves of what
/// an opening frame says: the extent it reserves and the callee-saved bank it
/// preserves, which its signature names as two operands. A body spells the
/// opening three ways (a bare push, a push and a reservation beside it, a push
/// that names a bank), the walk folds all three into one extent and one bank,
/// and this is the row that holds that pair. Spelled here because it is the
/// walk's own choice of spelling, apart from the step's, the same reason
/// [`MATERIALISED_CONSTANT`] is.
pub const FRAME_OPENED: ::polyasm_format::executable::Opcode =
    ::polyasm_format::executable::Opcode::PushFrameSave;

/// The row a frame that closes is directed as.
///
/// `PopFrameRestore`, which answers [`FRAME_OPENED`] half for half.
pub const FRAME_CLOSED: ::polyasm_format::executable::Opcode =
    ::polyasm_format::executable::Opcode::PopFrameRestore;

/// The row one arm of an expanded jump table is compared by.
///
/// A table becomes one equality comparison per arm but the last, because a
/// machine with no table instruction still has every branch. The index is
/// compared against the arm's own ordinal, which is a word-wide unsigned
/// constant, and `BrIfXeq32I32` is the row that spells that comparison.
pub const TABLE_ARM_COMPARE: ::polyasm_format::executable::Opcode =
    ::polyasm_format::executable::Opcode::BrIfXeq32I32;

/// The row the last arm of an expanded jump table is reached by.
///
/// The last arm is the default, because that is what the format says an index
/// outside the table reaches, so the arm that ends the chain is reached
/// unconditionally.
pub const TABLE_DEFAULT: ::polyasm_format::executable::Opcode =
    ::polyasm_format::executable::Opcode::Jump;

/// The bytes the metric counts occupy in an image header.
///
/// Every count is a four-byte little-endian field, so the block is exactly
/// [`FIELDS`] times four. It is derived from that count, so the reader and the
/// writer advance by the same distance whatever count joins the block.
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
/// The table is walked on every access, so this is a tuning choice: sixteen is
/// the width at which the walk still costs less than the reloads it removes on
/// the bodies this crate is measured against.
#[cfg(feature = "clap")]
pub const FORWARD_CELLS: usize = 16;

/// The most rounds one register's liveness takes to settle.
///
/// The answer grows only from false to true, so the walk settles on its own;
/// the bound is what makes a body whose transfers form a long chain cost a
/// fixed amount, well under the body's length squared. A walk still moving at
/// the bound answers that the register escapes, which stops the rewrite in
/// place of resting on a half-computed answer: an unsettled walk under-states
/// liveness, and under-stated liveness is the one direction that deletes a
/// value something still reads.
pub const LIVENESS_ROUNDS: usize = 16;

/// The fewest times the pass list is run over one body.
///
/// A pass list that ran zero times would leave
/// [`::crate::analysis::passes::run`] answering the counts of an untouched
/// program, which reads as a program with nothing to remove. One sweep is the
/// floor, and [`SWEEPS`] is what a caller asks for when it leaves the count
/// unset.
pub const MINIMUM_SWEEPS: usize = 1;

/// The frame width of a frame opcode that names none.
/// PolyASM's plain `PushFrame` and `PopFrame` open and close a frame and leave
/// the stack pointer in place, so the width they name is genuinely zero, a
/// width the format states. Naming it keeps the four frame shapes reading
/// alike, the same reason [`SAVES_NOTHING`] is named.
/// reading alike, the same reason [`SAVES_NOTHING`] is named.
pub const NO_FRAME_BYTES: u32 = 0;

/// The most guest registers one record offers a machine to keep resident.
///
/// A resident register is one a machine holds in a host register for the whole
/// of a record in place of reading it out of the file wherever control arrives:
/// the assignment is the record's and covers every point, so every edge into a
/// landing agrees about it by construction and the landing skips every
/// write-back.
///
/// Offer up to eight registers so a host fills its full resident bank. The
/// native x86 machine reserves its arithmetic and address scratch registers
/// separately, leaving eight seats when private storage is absent. A machine
/// with fewer seats takes what it holds.
pub const RESIDENT_BANK: usize = 8;

/// The saved-register set of a frame that preserves zero registers.
///
/// An empty set, which is a value in its own right: PolyASM's plain `PushFrame`
/// and `StackAlloc32` open a frame that saves zero registers, and they say so
/// aloud. Naming it keeps the four frame shapes reading alike, each spelling
/// its meaning by name in place of a bare zero.
///
/// `RegisterSet::EMPTY` is the file's own answer, typed apart from
/// [`NO_FRAME_BYTES`], which is also zero, so each frame site names the one it
/// means and the type keeps the two apart.
pub const SAVES_NOTHING: ::polyasm_format::register::RegisterSet =
    ::polyasm_format::register::RegisterSet::EMPTY;

/// How many times every pass is run over one body by default.
///
/// One pass opens work for another (a dropped frame leaves a body a leaf, a
/// threaded jump leaves a step unreachable), so a single sweep leaves some of
/// what it made findable unfound.
///
/// **A floor for the sweep count.**
/// [`::crate::analysis::passes::coalesce_carried_copies`] reaches the bodies
/// that copy a run and closes one turn per body per sweep, so a body carrying
/// four turns takes four sweeps, and the sweeps continue past this floor until
/// one changes zero counts. Three is the floor the remaining passes settle
/// within.
#[cfg(feature = "clap")]
pub const SWEEPS: usize = 3;

/// The most times the pass list is run over one body.
///
/// The sweeps stop at the first one that changes zero counts, so a program
/// reaches this only where the passes keep changing it. A bound for the sweeps:
/// a caller asking for more sweeps than this gets this, and one asking for
/// fewer gets every sweep up to the one that changes zero counts.
pub const SWEEP_CEILING: usize = 64;

/// The most transfers one retargeting walks through by default.
///
/// A chain closes on itself at times, and a bound is what makes walking one
/// terminate with zero analysis beforehand. Thirty-two is far past every
/// chain a frontend emits and still short enough to be walked at every
/// transfer.
#[cfg(feature = "clap")]
pub const THREAD_LIMIT: usize = 32;

/// How many registers a whole-vector step names.
///
/// Three: two read and one written. It is a count, which is why it stays a
/// number: what it answers is how many slots of the registry's bank list name
/// the vector file before a step is one of these, and the answer is the arity
/// itself.
pub const VECTOR_OPERANDS: usize = 3;

/// How many registers the widest call that carries its own arguments names.
///
/// Four, which is the widest `RegistersTarget` the format spells for a call. It
/// is the length of a fixed array: how many registers one call names is read
/// off that call's own operand schema.
pub const ARGUMENT_WINDOW: usize = 4;

/// Names how this backend reaches a body.
///
/// "lazy", the policy, because a backend is hardware-neutral and the target
/// stays with the machine. It is the one word that tells this policy apart from
/// the eager one built on it.
pub const NAME: &str = "lazy";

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

    /// The schema of which every question this backend asks answers false.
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

#[cfg(all(feature = "std", target_arch = "x86_64", target_os = "linux"))]
pub(crate) mod target {
    /// Bytes one global offset table slot holds: one 64-bit word, an address
    /// or an offset from the thread pointer.
    pub(crate) const GOT_BYTES: usize = 8;

    /// Bytes one page of this process holds, the unit a protection changes
    /// over.
    pub(crate) const PAGE_BYTES: usize = 4096;

    /// Bytes one stub takes: the jump, the address it jumps through, and the
    /// filling up to the next fetch boundary.
    pub(crate) const STUB_BYTES: usize = 16;

    /// `jmp qword ptr [rip + 0]`: the jump through the address the eight
    /// bytes after it hold.
    pub(crate) const STUB_JUMP: [u8; 6] = [0xff, 0x25, 0, 0, 0, 0];

    /// `int3`, which fills a stub past its address.
    pub(crate) const STUB_PADDING: u8 = 0xcc;

    /// The symbol the general-dynamic thread-local sequence calls, which
    /// answers a thread-local symbol's address on the calling thread.
    pub(crate) const TLS_GET_ADDR: &str = "__tls_get_addr";

    /// Bytes of the general-dynamic sequence ahead of its `R_X86_64_TLSGD`
    /// field: `data16 lea rdi, [rip + disp32]` up to its displacement.
    pub(crate) const TLS_GD_LEAD: [u8; 4] = [0x66, 0x48, 0x8d, 0x3d];

    /// Bytes of the general-dynamic sequence after its `R_X86_64_TLSGD`
    /// field and ahead of the call's displacement: `data16 data16 rex.W
    /// call`.
    pub(crate) const TLS_GD_CALL: [u8; 4] = [0x66, 0x66, 0x48, 0xe8];

    /// The initial-exec sequence the general-dynamic one is relaxed into, up
    /// to its displacement: `mov rax, fs:[0]` and `add rax, [rip + disp32]`.
    /// Sixteen bytes in all with the displacement, exactly the span of the
    /// general-dynamic sequence.
    pub(crate) const TLS_IE: [u8; 12] = [
        0x64, 0x48, 0x8b, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00, 0x48, 0x03, 0x05,
    ];

    /// Slots one thread-local index takes: the image whose thread-local
    /// block it names and the offset inside that block, one word each.
    pub(crate) const TLS_INDEX_SLOTS: usize = 2;

    /// Bytes one line of a thread-local block holds, the widest alignment a
    /// block stands at.
    pub(crate) const TLS_LINE_BYTES: usize = 64;
}

pub(crate) mod walk {
    /// Every guest register at once, which is what this walk answers where it
    /// stops settling.
    pub(crate) const EVERY_REGISTER: u32 = u32::MAX;

    /// How many rounds the liveness fixpoint takes before it stops settling.
    ///
    /// The equations are monotone over a lattice of one bit per guest register,
    /// so a walk backwards over the plan settles in a handful of rounds for
    /// every body a compiler emits. A body still moving at this bound is
    /// answered with every register live in place of whatever the last round
    /// held: a set still growing is a set too small, and this analysis errs
    /// only toward too large.
    pub(crate) const LIVENESS_ROUNDS: usize = 64;
}
