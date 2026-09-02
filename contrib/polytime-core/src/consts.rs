//! Every constant this crate defines.
//!
//! Isolated here so that a value the whole pipeline agrees on has one
//! declaration and one place to read why it holds. Each is re-exported from
//! the module that owns its subject, so no public path changes by living
//! here.

//! The constants below `DEFAULT_MACHINE` came from `polytime-portable`'s own
//! `consts.rs` with the linker and the decoder they serve. They are the wire
//! format's numbers and the guest address space's, so they keep the values
//! and the reasons they are given there.

/// How many opcodes one ordinary access block holds.
///
/// Ten: six loads then four stores, and every addressing mode repeats the
/// same block. Folding an access ordinal by this figure names its position
/// inside whichever mode it belongs to, which is the position the width and
/// the direction are both read off.
pub const ACCESS_GROUP: u32 = 10;

/// How many bucket entries the index carries past the highest counter's own.
///
/// Two: one for the bucket the last instruction sits in, and one past it so a
/// lookup for a counter above every instruction finds an end rather than
/// running off the table.
pub const BUCKETS_PAST_THE_LAST: usize = 2;

/// Program counter bits one bucket of [`Program::buckets`] covers.
///
/// A PolyASM instruction occupies a handful of bytes, so a bucket this wide
/// holds a few instructions: the index answers where to start reading and the
/// flat vector answers the rest by walking forward over adjacent memory.
pub const BUCKET_SHIFT: u32 = 6;

/// The bits of a register one byte-wide ABI argument occupies.
///
/// A caller may leave anything in the bits above an argument's own width, so
/// the canonical form of a narrow argument is the argument masked to it. The
/// mask says that where a pair of casts would only truncate and widen again.
pub const BYTE_MASK: u64 = 0xff;

/// The machine index every caller offers first, and the one a placement
/// answers when it declines to move a record.
///
/// Zero, because the machine set is a slice and the first element is the one a
/// caller can always supply: the target it is going to build for anyway. A
/// caller must make that machine accept every record, which is what lets
/// [`crate::placement::Placement::machine_for`] be total, a record no
/// accelerator will take is not a failed compilation, only one that stayed
/// home.
pub const DEFAULT_MACHINE: u16 = 0;

/// The first primary ordinal of the ordinary access group.
///
/// The four addressing modes follow contiguously from here, each an
/// [`ACCESS_GROUP`]-wide block, so an access's distance from this ordinal
/// names its mode and its position together.
pub const FIRST_ACCESS: u32 = 128;

/// The alignment the guest-work layout descriptor block is allocated at.
///
/// Four, because every field of the block is a `u32`. It is named apart from
/// [`GUEST_LAYOUT_BYTES`] because the two are handed to the guest's own
/// allocator as separate arguments (`heap_alloc` takes a size and an
/// alignment), and the ABI that pairing has to match is verified in
/// [`crate::portable::link`].
pub const GUEST_LAYOUT_ALIGN: usize = 4;

/// The bytes the guest-work layout descriptor block occupies.
///
/// A guest reports three `Layout`s (its future, its parameters and its return)
/// as six `u32` fields, a size and an alignment each, so the block is six words
/// wide. It is written as a multiple of the field width, and never as
/// twenty-four so the block cannot be sized apart from the fields it holds.
///
/// Both the compiled lane and the switch loop allocate this block through the
/// guest's own `heap_alloc` and read it back, so the two have to agree on its
/// size exactly; that is why it lives in the crate they both depend on rather
/// than in either of them.
pub const GUEST_LAYOUT_BYTES: usize = 6 * ::core::mem::size_of::<u32>();

/// The bits of a register one two-byte ABI argument occupies.
///
/// The counterpart of [`BYTE_MASK`] at sixteen bits.
pub const HALF_WORD_MASK: u64 = 0xffff;

/// The register number a packed operand's unused fields carry.
///
/// A packed operand names three registers and a step's register array holds
/// six, so the three the layout does not name are filled with this. Register
/// zero is a real register, and every step that reads one of these positions is
/// refused where its registers are checked, the array is a fixed shape and this
/// is what an unwritten position of it holds.
pub const NO_REGISTER: u8 = 0;

/// The byte a linked image's data region begins every object with.
///
/// Zero, because a `.bss`-like object holds zero before anything writes it
/// and a placed object is copied over this. It is the value the region
/// truthfully holds and not a stand-in for one that is unknown.
pub const NULL_BYTE: u8 = 0;

/// The bytes reserved at guest address zero so that no object can be placed
/// there.
///
/// Placement starts one byte in, above zero, which is what keeps a null
/// guest pointer distinguishable from a pointer to the first data object. One
/// byte is enough because the next object's own alignment moves it further
/// anyway; reserving more would only waste address space.
pub const NULL_DATA_BYTES: u32 = 1;

/// The bits a packed shift-amount field occupies.
///
/// Six, because PolyASM's shift-by-immediate forms name a shift of up to
/// sixty-three, which is one bit wider than a register number. It is an
/// encoding fact of the operand layout.
pub const PACKED_SHIFT_AMOUNT_MASK: u16 = 0x3f;

/// Virtual base used only for the private PolyASM execution stack.
///
/// The stack is placed at the top of the guest's thirty-two-bit space rather
/// than inside the linear extent, so guest code cannot reach it with an
/// ordinary linear address and a runaway stack cannot corrupt guest data. The
/// base is [`PORTABLE_STACK_BYTES`] below [`PORTABLE_STACK_TOP`], and it is a
/// multiple of the widest atomic width, which is what lets an address alone
/// decide an atomic's alignment.
pub const PORTABLE_STACK_BASE: u64 = 0xff7f_0000;

/// Fixed byte length of the private PolyASM execution stack.
///
/// Eight mebibytes, matching the default thread stack a Linux host gives, so
/// a guest that recurses about as deep as native code would gets about as
/// far. It is fixed rather than grown because the stack sits at a fixed
/// virtual base ([`PORTABLE_STACK_BASE`]) directly above the linear extent:
/// growing it would move the boundary that [`PORTABLE_MAX_MEMORY_PAGES`] is
/// derived from.
pub const PORTABLE_STACK_BYTES: usize = 8 * 1024 * 1024;

/// Alignment the guest's non-writable data is grouped and padded to.
///
/// Non-writable data is a property of each data object, and the objects are
/// interleaved with writable ones in the order the image declares them. A
/// page cannot be made non-writable while it still holds a writable object,
/// so the objects are placed rather than taken in order: every non-writable
/// one first, in one extent that begins and ends on this boundary, and every
/// other one after it. That extent is what the host makes non-writable, and
/// it is why the compiled lane emits no read-only test at all.
///
/// The value is the smallest page a supported host uses. A host with larger
/// pages refuses the protection and the instance is answered on the lane that
/// tests in software.
pub const PROTECT_ALIGNMENT: u32 = 4_096;

/// The bits of a register one four-byte ABI argument occupies.
///
/// The counterpart of [`BYTE_MASK`] at thirty-two bits.
pub const WORD_MASK: u64 = 0xffff_ffff;
