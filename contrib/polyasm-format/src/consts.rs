//! Every constant this crate defines.
//!
//! This is the PolyASM bytecode specification's own numbers, and this crate
//! is where they live: a lane that needs one imports it rather than restating
//! it. Three groups. The container and executable record widths, each of which
//! is what its fields sum to, so a writer and a reader advance by the same
//! stride. The module limits, each of which is the largest count the field
//! carrying it expresses. And the parameter signatures of the closed syscall
//! table, built from a handful of shared shapes so two calls that take the
//! same arguments agree about them by construction. Each name is re-exported
//! from the module that owns its subject, so the public paths stay put.

use ::core::num::NonZeroUsize;

use crate::{access::Span, executable::Opcode, register::Register};

/// Stable report bits allowed in serialized `AlwaysScope` metadata.
///
/// This mask bounds the format alone; execution and target admission read
/// the bits through their own analysis.
pub const ALWAYS_CAPABILITY_MASK: u32 = u32::from(u16::MAX);

/// The encoded bytes of one `Always` scope record.
///
/// One kind byte, three bytes of padding that align what follows, then the
/// block, the instruction and the capability mask as three `u32`s: sixteen
/// bytes. The padding is there so every `u32` field lands on a four-byte
/// boundary, which lets a reader take the record as a whole rather than byte
/// at a time. Both the encoder and the reader size the section from this one
/// declaration, so a record is written and measured at one width.
pub const ALWAYS_SCOPE_SIZE: usize = 16;

/// Atomic addresses retain the complete integer register and add a signed
/// thirty-two-bit displacement. Narrow guest pointers arrive zero-extended.
pub const ATOMIC_ADDRESS_BYTES: u8 = 8;

/// The number of width-and-byte-order spellings each atomic operation has.
///
/// One eight-bit form, which has no byte order, and little- and big-endian
/// forms at sixteen, thirty-two and sixty-four bits: seven. Multiplied by
/// `ATOMIC_OPERATIONS` this gives the size of the opcode run the atomics
/// occupy, and the assertions at the end of this file check that the fence
/// closes that run exactly where the two counts say it does and that the run
/// is ordered the way [`FIRST_ATOMIC_OPCODE`] describes.
///
/// This is the divisor that turns an opcode into an operation and a spelling,
/// so the order it divides is a fact a caller has to know; see
/// [`FIRST_ATOMIC_OPCODE`], which states it.
///
/// It is `pub` because it is a bytecode specification number and this crate
/// is its definition site: a machine or a decoder that computes an atomic's
/// opcode from its operation and its spelling reads the stride from here
/// rather than restating a seven of its own.
pub const ATOMIC_SPELLINGS: u16 = 7;

/// The Cranelift shared settings every PolyASM lane compiles under.
///
/// These are the complete set the engine this project is measured against
/// gives its own Cranelift: `enable_verifier` and `opt_level` in
/// `crates/cranelift/src/builder.rs` and `enable_probestack` in
/// `crates/cranelift/src/isa_builder.rs`. Every other shared setting keeps the
/// Cranelift default there, so it keeps the default here too, and one table
/// serves both lanes so the two stay in step.
pub const CLIF_SHARED_SETTINGS: [(&str, &str); 3] = [
    ("enable_probestack", "false"),
    ("enable_verifier", "false"),
    ("opt_level", "speed"),
];

/// Fixed byte size of a `.poly` container header.
///
/// The four magic bytes, the payload length as a `u32`, the linear memory
/// size as a `u64`, then the entry record, the record count and the source
/// count as `u32`s: twenty-eight. Written here rather than in the codec
/// because a writer and a reader have to advance by the same stride, and a
/// header size that lived in one of them would let the two disagree.
pub const CONTAINER_HEADER_SIZE: usize = 28;

/// The encoded bytes of one debug place projection.
///
/// A tag byte, a flags byte, two bytes of padding, then three `u32` value
/// slots: sixteen bytes. Every projection is written at this one width even
/// though most kinds use fewer than three of the slots, because a fixed
/// stride makes the projection list of a variable an indexed array rather
/// than a walk.
pub const DEBUG_PROJECTION_SIZE: usize = 16;

/// The encoded bytes of one debug live range.
///
/// A range is a start and an end instruction index, one `u32` each, so eight
/// bytes and no padding is needed. The ranges of a variable follow its header
/// as a dense array at this stride.
pub const DEBUG_RANGE_SIZE: usize = 8;

/// The encoded bytes of one lexical debug scope.
///
/// A scope carries only its parent's index, so it is a single `u32` and four
/// bytes. A scope with no parent writes `u32::MAX` rather than being omitted,
/// which is what keeps the scope table a flat array addressable by index.
pub const DEBUG_SCOPE_SIZE: usize = 4;

/// The encoded bytes of one debug variable's fixed header.
///
/// Four `u16`s (the name length, the projection count, the range count and the
/// register), then the scope and the local as `u32`s and one reserved `u32`:
/// twenty bytes. A header, because the name,
/// the projections and the ranges follow it at variable length, and the three
/// counts in the header are what say how far.
pub const DEBUG_VARIABLE_HEADER_SIZE: usize = 20;

/// Spells one PolyASM heap symbol.
///
/// The two arms below are the only place either of these names is written. The
/// constants beside this macro read it, and so does every macro that has to
/// put a name where a `#[link_name]` or an `#[export_name]` goes, because an
/// attribute takes a literal and takes no constant. A consumer that spelled
/// one for itself would be a second owner of a name this crate exists to own.
///
/// A third arm spelled `polyasm::heap-bytes` and nothing anywhere read it. The
/// length of the heap is what the two ends already say, so a symbol for it was
/// a second owner of a fact the pair states; [`heap_bytes`] answers it from the
/// pair instead, and there is nothing for a linker to place.
#[macro_export]
macro_rules! heap_symbol {
    (base) => {
        "polyasm::heap-base"
    };
    (end) => {
        "polyasm::heap-end"
    };
}

/// Declares the two heap boundaries a guest allocator reads.
///
/// The allocator names its own statics and this states what they link to, so
/// the spelling stays with the format and the allocator carries none of it.
/// Both are declared together, because an extent is a pair and an allocator
/// handed one half of it has no extent at all.
#[macro_export]
macro_rules! heap_boundaries {
    ($base:ident, $end:ident) => {
        unsafe extern "C" {
            #[link_name = "polyasm::heap-base"]
            static $base: u8;

            #[link_name = "polyasm::heap-end"]
            static $end: u8;
        }
    };
}

/// The symbol the linker places the first byte of the guest heap on.
///
/// PolyASM spells its own boundary. `__heap_base` is wasm-lld's convention and
/// carries wasm-lld's terms with it, and an image linked here has neither:
/// this linker places the heap, this format states where, and a guest that
/// reads the wasm spelling reads a name its owner left unlinked.
///
/// It names an address rather than an object. The linker alone places it,
/// and a definition in an input object stops the link, because two answers
/// to where the heap starts make one heap the allocator and the linker
/// disagree about.
pub const HEAP_BASE_SYMBOL: &str = crate::heap_symbol!(base);

/// The symbol the linker places the byte past the guest heap on.
///
/// The companion of [`HEAP_BASE_SYMBOL`], spelled by the same owner for the
/// same reason. The pair is what an allocator reads to learn the one extent it
/// is given, so the two are stated together or neither is.
pub const HEAP_END_SYMBOL: &str = crate::heap_symbol!(end);

/// One end of the guest heap, as the linker places it.
///
/// A closed name for what [`HEAP_BASE_SYMBOL`] and [`HEAP_END_SYMBOL`] spell.
/// Those two are `&str`, which is the widest type there is: a linker matching
/// a symbol against them writes two string comparisons and a third arm for
/// every other name, and that third arm is the one the compiler stays silent
/// about. A closed set of two tells such a match its members, so a third
/// boundary spelled later surfaces at every match.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Boundary {
    /// The first byte of the guest heap.
    Base,

    /// The byte past the guest heap.
    End,
}

impl Boundary {
    /// Answers the symbol the linker places this boundary on.
    ///
    /// The inverse of [`boundary`], and the reason neither is a table: both
    /// read the same two constants, so a renamed symbol moves both answers at
    /// once.
    #[inline]
    #[must_use]
    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Base => HEAP_BASE_SYMBOL,
            Self::End => HEAP_END_SYMBOL,
        }
    }
}

/// Answers which end of the guest heap one symbol names, or `None` for a
/// symbol that names neither.
///
/// The spec symbol names are this crate's, so the reading of them is too. A
/// linker asking this gets an [`Option`] of a closed name and matches it
/// exhaustively; a linker comparing strings gets a `bool` per comparison and
/// no compiler help at all when a third boundary arrives.
#[must_use]
pub fn boundary(name: &str) -> Option<Boundary> {
    [Boundary::Base, Boundary::End]
        .into_iter()
        .find(|end| end.symbol() == name)
}

/// The grain the guest heap is placed and divided at.
///
/// **PolyASM has no page, and this is what a guest allocator asking for one is
/// answered with.** The format carries WebAssembly's family and none of its
/// instructions, so nothing grows a heap: an image states its memory in bytes
/// ([`crate::container::Header::memory_bytes`] is a length rather than a page
/// count, for the reason stated there), and the linker fixes the one extent a
/// guest gets. What is left to state is how coarse that extent is cut, and
/// this is it.
///
/// It answers a [`Span`] rather than a number, because the grain *is* one: a
/// heap whose first byte sits finer than the widest access this instruction
/// set names has a first byte that every whole-width access misses, and
/// [`Span::SixtyFour`] is that widest access. Read from the scale the registry
/// already carries rather than written again as a byte count, so a scale that
/// grows a wider access moves this with it. A consumer wanting the count asks
/// [`Span::bytes`], which answers a positive count.
///
/// The number a host maps at is a different fact with a different owner: an
/// image is as valid on a host with a wider page as on one with a narrower,
/// and `polytime-core`'s `geometry` answers that from the host it is running
/// on.
#[inline]
#[must_use]
pub const fn heap_grain() -> Span {
    Span::SixtyFour
}

/// The two addresses the linker placed the guest heap between.
///
/// One argument rather than two. Both ends are plain addresses of the same
/// width, so a positional pair let a caller hand them over the other way
/// round and still compile: the difference is then a number the allocator
/// reads as a length, and it is the length of nothing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HeapExtent {
    /// The first byte of the heap, where [`Boundary::Base`] was placed.
    pub base: usize,

    /// The byte past the heap, where [`Boundary::End`] was placed.
    pub end: usize,
}

/// Answers how many bytes the linker gave the guest heap, or `None` where the
/// pair names no heap at all.
///
/// The length is the linker's answer rather than this format's, so it is a
/// function rather than a constant: an allocator reads the two boundary
/// symbols and asks this what they come to. Absence is an [`Option`] rather
/// than a zero, and it is the case that actually arrives — an image linked by
/// something that placed neither boundary leaves both symbols at the same
/// address, and the subtraction answers zero for an absent heap as much as
/// for an empty one.
#[inline]
#[must_use]
pub const fn heap_bytes(extent: HeapExtent) -> Option<NonZeroUsize> {
    let HeapExtent { base, end } = extent;
    match end.checked_sub(base) {
        Some(bytes) => NonZeroUsize::new(bytes),
        None => None,
    }
}

/// First PolyASM-owned atomic instruction.
///
/// The run this opens is **operation-major and spelling-minor**: all seven
/// spellings of `Load`, then all seven of `Store`, and so on through the
/// fourteen operations, with [`crate::executable::Opcode::AtomicFence`]
/// closing it.
///
/// Within one operation the spellings run in
/// [`crate::executable::AtomicSpelling`]'s own order, which is **ascending
/// width, little-endian before big**: `I8`, `I16Little`, `I16Big`, `I32Little`,
/// `I32Big`, `I64Little`, `I64Big`. That differs from alphabetical order, and
/// the difference carries meaning: alphabetical would put `I16Big` at index
/// one and `I8` at index six, so a table built in alphabetical order and
/// indexed by this arithmetic pairs an eight-bit operation with a sixteen-bit
/// big-endian opcode and every access after it is wrong by a lane, silently at
/// run time.
///
/// A consumer names the opcode of each pair rather than computing it, so the
/// compiler checks the pairing. The order is stated here because a consumer
/// that reads the registry to learn it is a consumer that reaches for the
/// arithmetic instead.
pub const FIRST_ATOMIC_OPCODE: Opcode = Opcode::AtomicLoadI8;

/// How many floating registers one guest register bank names.
///
/// The same [`REGISTER_SET_WIDTH`] the integer bank uses, because a register
/// set is one machine word of bits whichever bank it describes. It is named
/// apart from the width so that a lane addressing the floating bank says
/// which bank it means, and so the two diverge in one edit when they diverge.
///
/// Every lane sizes its bank from this, so a difference between two lanes
/// would be a guest reading a register the other lane left unwritten; that is
/// why the bank width is the specification's rather than each lane's.
pub const FLOATING_REGISTERS: usize = REGISTER_SET_WIDTH;

/// How many float arguments one call lands in registers.
///
/// Source: `compute_arg_locs` in cranelift-codegen
/// `src/isa/pulley_shared/abi.rs`, `f_end = 15`. It sits beside
/// [`INTEGER_ARGUMENT_REGISTERS`] here for the same reason: a caller and a
/// callee compiled by different engines have to agree on the ceiling.
pub const FLOAT_ARGUMENT_REGISTERS: usize = 16;

/// Where the guest address sits inside a guarded address word.
///
/// `OperandLayout::AddressGuarded` and the two guarded floating-point
/// schemas carry no base register byte of their own. Three register numbers
/// and a displacement ride packed inside the schema's `u32`, and this is the
/// lowest of the three shifts: the guest address the access names, the value
/// a bounds check is performed on.
///
/// The three shifts are the same in the `G32` and `G32Bne` families, which
/// differ only in what the low sixteen bits mean, so unpacking the registers
/// needs no knowledge of which of the two a word came from. Each field is
/// [`PACKED_REGISTER_BITS`] wide and is recovered with
/// [`PACKED_REGISTER_MASK`], the same five-bit field the packed-register
/// layout uses, because both are naming a register out of the same file.
pub const GUARDED_ADDRESS_SHIFT: u32 = 16;

/// Where the linear memory's base register sits inside a guarded address
/// word.
///
/// The highest of the three, so a word's fields read base, bound, address
/// from the top down. That descent is the order the promoted register slots
/// follow, which keeps the field order one statement.
pub const GUARDED_BASE_SHIFT: u32 = 26;

/// Where the bound register sits inside a guarded address word.
///
/// What the register holds differs between the two guarded families and its
/// position stays: in `G32` it is the byte limit itself, and in `G32Bne` it is
/// the address in host memory the limit is read from. Both are a register of
/// the integer file named at this shift, so a reader recovering registers
/// treats the families alike; a reader asking what the number *means* reads
/// the opcode.
pub const GUARDED_BOUND_SHIFT: u32 = 21;

/// The mask that recovers a guarded address word's immediate half.
///
/// The low sixteen bits, which is everything the three register fields leave.
/// What those bits *mean* differs between the guarded families (one
/// displacement in `G32`, a bound displacement and an access displacement in
/// `G32Bne`), so this recovers them as one number and leaves the reading to the
/// opcode. Derived from `u16::MAX` rather than written out, so the mask and the
/// width the half is carried at agree. The widening is infallible, so every
/// arm here answers a real value.
pub const GUARDED_IMMEDIATE_MASK: u32 = u32::from(u16::MAX);

/// How many registers one guarded address word packs beside its value.
///
/// Three: the base of the linear memory, the bound the access is held to and
/// the guest address. They are named by the word rather than by an operand
/// byte, so a reader sizing a guarded access's register slots adds this to the
/// one register its schema's bytes carry. It is stated here because two
/// separate readings need the same number (the decode that promotes them into
/// slots and the check that a row's bank count matches its schema), and a
/// second spelling of it is how the two would drift.
pub const GUARDED_REGISTERS: usize = 3;

/// The mask that recovers one register from a guarded address word.
///
/// [`PACKED_REGISTER_MASK`] in the width a guarded word is read at, derived
/// from it so the two stay one number: the guarded families and the
/// packed-register layout name registers out of the same file and mask the
/// same five bits. The mask is carried at `u16` and read at `u32`, so the
/// widening is infallible and this states one number with every arm
/// answering a real value.
pub const GUARDED_REGISTER_MASK: u32 = u32::from(PACKED_REGISTER_MASK);

/// The encoded bytes of one optimization hint.
///
/// A kind byte, three bytes of padding, the start and end instruction indices
/// as `u32`s, and a `u64` value: twenty bytes. The padding buys the `u64` its
/// natural alignment inside the record, which is what lets a reader load the
/// value directly rather than reassembling it.
pub const HINT_SIZE: usize = 20;

/// Number of timing classes in one board ABI profile.
///
/// A count rather than an enum: what it sizes is the cycle table each board
/// carries, and a table is an array. It equals the arity of
/// [`InstructionClass`], and the compiler holds it there because
/// [`FpgaBoard::cycles`] destructures the array against the variants instead
/// of indexing it, so a ninth class stops the build until the width follows.
///
/// [`InstructionClass`]: crate::board::InstructionClass
/// [`FpgaBoard::cycles`]: crate::board::FpgaBoard::cycles
pub const INSTRUCTION_CLASS_COUNT: usize = 8;

/// The encoded size of one PolyASM instruction.
///
/// An opcode byte, a value-type byte, three `u16` register operands and an
/// `i64` immediate: sixteen bytes, and a power of two, so instruction `n` of a
/// function is found by shifting rather than multiplying and each instruction
/// sits inside one cache line. `polyasm`'s own `consts.rs` holds its in-memory
/// `Instruction` to this size with a compile-time assertion, so the decoded
/// form and the wire form stay one size. The `Instruction` of this crate is a
/// different shape and stays free of that size: it borrows its operands, so
/// what it occupies is a pointer and a length rather than the bytes it
/// names.
pub const INSTRUCTION_SIZE: usize = 16;

/// How many integer arguments one call lands in registers.
///
/// Source: `compute_arg_locs` in cranelift-codegen
/// `src/isa/pulley_shared/abi.rs`, which allocates x0 through `x_end = 14`
/// and reserves x15 as the caller-saved register `ReturnCallIndirect` jumps
/// through. The rule reads nothing about the host, so it is the same on every
/// machine and inside every virtual machine.
///
/// A caller and a callee compiled by different engines have to place the same
/// argument in the same register, so the ceiling is part of the bytecode
/// specification and is defined here rather than in either engine.
pub const INTEGER_ARGUMENT_REGISTERS: usize = 15;

/// How many integer registers one guest register bank names.
///
/// The counterpart of [`FLOATING_REGISTERS`], and equal to it: both banks are
/// [`REGISTER_SET_WIDTH`] wide because a register set is one machine word of
/// bits either way.
pub const INTEGER_REGISTERS: usize = REGISTER_SET_WIDTH;

/// Last PolyASM-owned atomic instruction.
pub const LAST_ATOMIC_OPCODE: Opcode = Opcode::AtomicFence;

/// The encoded bytes of one debug location.
///
/// Four `u32`s (the program counter, the source index, the line and the
/// column), and nothing else, so sixteen bytes with no padding. Locations are
/// the most numerous debug record a function carries, which is why the layout
/// is kept to four aligned words with no tag.
pub const LOCATION_SIZE: usize = 16;

/// Maximum functions in one canonical executable section.
///
/// The one count this format states as a number. A bound that stops a body
/// belongs to a plugin, so the plugin owns the stop and this owns only the
/// number it counts against.
///
/// Every other count this format carries is bounded by what encodes it. A
/// count goes through a `try_from` into the field that holds it, so a count
/// is bounded by what that field spells, answered as a value at the one place
/// it is written. A decoder bounds a count by the bytes in front of it.
/// Neither is a ceiling, and a ceiling on top of either would be a policy
/// this format leaves to a plugin.
pub const MAX_EXECUTABLE_FUNCTIONS: usize = usize::from(u16::MAX);

/// Maximum bytes of linear memory one image declares, per guest.
///
/// Two to the forty-eighth, which is where the userspace virtual address
/// range stops on every supported host, x86-64's canonical low half, AArch64
/// at a 48-bit VA and RISC-V Sv48. This is a property of the machine that
/// maps it, so the check lives with the mapping, in `polytime-machine-host`,
/// and the decoders leave it there. Declared in bytes because the header is:
/// a memory's size has one unit.
pub const MAX_MEMORY_BYTES: u64 = 1 << 48;

/// The entry ordinal a header carries where an image names no entry.
///
/// The container header and the executable section both spell the entry as a
/// fixed four-byte record ordinal, so the absent case has to have a value in
/// those four bytes; `u32::MAX` is it, because the function count is bounded
/// far below it. This constant is the **encoding's** and nothing else: every
/// decoded form turns it into `None` at its boundary
/// ([`crate::ir::Program::entry`] answers an `Option`), so no walk downstream
/// ever compares against it.
pub const NO_ENTRY: u32 = u32::MAX;

/// The record index a work role keeps clear of.
///
/// Every one of a lifecycle's five roles is a `u32` record index and all five
/// are required, so unlike the other reserved spellings in this file this one
/// stays off the wire: [`crate::work::verify`] stops on a role that holds it.
/// It is reserved rather than merely out of range because `u32::MAX` is what
/// the container's entry field spells absence with, and a role resolved
/// against a table that had a record there would enter whatever the absent
/// entry happened to sit beside.
///
/// It is public because a producer needs it as much as a reader does: a
/// linker reads here which index a role keeps clear of, before load time.
pub const NO_FUNCTION: u32 = u32::MAX;

/// The parent field a root debug scope is encoded as.
///
/// A scope index is a position in the function's own scope table, and a table
/// that reaches this many entries stops at the section limits, so the
/// reserved spelling names a real scope in zero cases. It stops at the
/// decoder: the model carries `Option<u32>`.
pub const NO_PARENT_SCOPE: u32 = u32::MAX;

/// The one spelling every absent register field is encoded as.
///
/// A function's register count is written through a `u16`, so it is at most
/// `u16::MAX` and its highest index is one below that. The reserved spelling
/// therefore names a register outside every function's file. It stops at the
/// decoder: the model carries an `Option` of whatever names a register.
///
/// # Why one spelling serves every field
///
/// Two fields carry an absent register — an instruction's unused operand slot
/// and a debug variable that lives in no register — and both take this one
/// number. One field shape has one spelling, so a reader and a writer agree
/// by construction.
pub const NO_REGISTER: u16 = u16::MAX;

/// The result-type byte a function with no result is encoded as.
///
/// A fixed-width field carries something for a function that answers
/// nothing, and the type table has no member at this tag, so the reserved
/// spelling stays apart from every real type. It stops at the decoder: the
/// model carries `Option<ValueType>`.
pub const NO_RESULT_TYPE: u8 = u8::MAX;

/// The block and instruction fields a root `Always` scope is encoded as.
///
/// A root scope covers a whole callable and sits at no block and no
/// instruction, and the record is fixed width, so both fields carry
/// something. A block or instruction ordinal is written through a `u32`, so
/// the highest a real site takes is one below this and the reserved spelling
/// names a site outside every body. It stops at the decoder: the model carries
/// `Option<u32>` for each.
pub const NO_SCOPE_SITE: u32 = u32::MAX;

/// The source field a function with no recorded source unit is encoded as.
///
/// A module's source count is written through a `u32`, so its highest index
/// is one below this and the reserved spelling names a source outside every
/// module. It stops at the decoder: the model carries `Option<u32>`.
pub const NO_SOURCE: u32 = u32::MAX;

/// The struct size a parameter that describes no struct is encoded as.
///
/// The fourth through eighth bytes of a parameter record are its struct size
/// and every parameter writes them, so a parameter other than a struct
/// argument puts something there. Zero is that something, and it stays apart
/// from every real size because a struct argument of no bytes stops at the
/// same check that reads this. It stops at the decoder: the model carries
/// `Option<u32>`.
pub const NO_STRUCT_SIZE: u32 = 0;

/// The syscall ID a function record carries where it names no syscall.
///
/// A function record spells its syscall ID in a fixed `u16`, so a locally
/// defined function (which names none) still occupies those two bytes;
/// `u16::MAX` is the value, because the syscall namespace is a single byte. It
/// is the **encoding's** and nothing else: `Function::syscall_id` answers an
/// `Option<u8>`, and both codecs convert here rather than passing the sentinel
/// on.
pub const NO_SYSCALL_ID: u16 = u16::MAX;

/// The relocation target index a self-relative relocation carries.
///
/// A relocation spells its target index in a fixed `u32`, and the target that
/// is relative to the function holding it
/// ([`crate::executable::RelocationTarget::FunctionOffset`]) names no index at
/// all. `u32::MAX` is what those four bytes carry, and verification requires
/// exactly it, so a relocation that left a stale index behind stops instead
/// of resolving against whatever the index happened to name.
pub const NO_TARGET_INDEX: u32 = u32::MAX;

/// How many registers one packed-register operand carries.
///
/// Three, because `OperandLayout::PackedRegisters` spells them in one `u16` at
/// [`PACKED_REGISTER_BITS`] each and a fourth would overflow it. It is the
/// count both the reader and the writer of that layout walk, so it is stated
/// once here rather than being a literal three in each of them.
pub const PACKED_REGISTERS: usize = 3;

/// The bits one register occupies in a packed-register operand.
///
/// `OperandLayout::PackedRegisters` spells three register numbers in one
/// `u16`, so each gets five bits and one bit of the word is left over. Five
/// is what [`REGISTER_SET_WIDTH`] needs: thirty-two registers is exactly the
/// range five bits name, so the packing is tight by construction. Every
/// reader of that layout shifts by this and masks with
/// [`PACKED_REGISTER_MASK`].
pub const PACKED_REGISTER_BITS: u16 = 5;

/// The mask that recovers one register from a packed-register operand.
///
/// The low [`PACKED_REGISTER_BITS`] bits, so 0x1f. It is declared beside the
/// shift rather than derived at each site because the two have to agree
/// exactly: a mask one bit wide of the shift would silently read a
/// neighbouring register's high bit.
pub const PACKED_REGISTER_MASK: u16 = 0x1f;

/// The mask that recovers one shift amount from a packed operand.
///
/// Six bits, so 0x3f, and it is a different number from
/// [`PACKED_REGISTER_MASK`] on purpose: `OperandLayout::PackedU6` spells two
/// register numbers and one shift amount in the same `u16`, and a shift names
/// a distance of up to sixty-three where a register number stops one bit
/// below that. A reader masking the third field five bits wide answers a
/// shift by thirty-three as a shift by one, and nothing downstream says so.
///
/// It stands here because it is the encoding of an operand layout this crate
/// declares, and a spec number written down anywhere else is a second
/// statement of it. It was `polytime-core`'s once, which meant the format's
/// own decoder and the machine that reads the same field off a wire were
/// reading a number neither of them declared.
pub const PACKED_SHIFT_AMOUNT_MASK: u16 = 0x3f;

/// The four bytes a `.poly` container file begins with.
///
/// `POLY`, so a reader stops on another file before it trusts any length in
/// the header. Named for the bytes it spells, because `PXE2_MAGIC` is also a
/// magic in this crate, and a bare `MAGIC` in either module would leave the
/// file it opened unnamed.
pub const POLY_MAGIC: [u8; 4] = *b"POLY";

/// The encoded bytes of one function's fixed header.
///
/// Name length and parameter count as `u16`s, the result type and one reserved
/// byte, the register count as a `u16`, then seven `u32`s: the instruction,
/// scope, hint and location counts, the source index, and the debug scope and
/// variable counts. That sums to thirty-six. Everything of variable length (the
/// name, the parameter types, the instructions) follows, and the counts in this
/// header are the only thing that says how much.
pub const RECORD_FUNCTION_HEADER_BYTES: usize = 36;

/// How many registers one packed operand field names in each bank.
///
/// A set of registers (the ones a call clobbers, the ones a body touches) is
/// carried as one `u32` of bits, so exactly thirty-two registers per bank are
/// named. The width is written as `u32::BITS`, so that it stays tied to the
/// type that actually bounds it: widening the mask widens this in the same
/// edit.
///
/// This is the PolyASM bytecode specification's own number, so this crate is
/// its one definition site; a machine that needs a register count reads it
/// from here rather than restating a literal beside the mask.
///
/// A target whose index is narrower than this file names zero registers, so
/// the second arm answers zero: every name is then out of range and stops
/// where a name is checked.
pub const REGISTER_SET_WIDTH: usize = match usize::try_from(u32::BITS) {
    Ok(width) => width,
    Err(_) => 0,
};

/// Fixed byte size of one section-table record header.
///
/// The kind as a `u16` and the content length as a `u32`: six. A section
/// carries no version of its own, so the record is the kind, the length and
/// the bytes, and nothing that says which reading of them to expect.
pub const SECTION_HEADER_SIZE: usize = 6;

/// The encoded bytes of one source record's fixed header.
///
/// A language byte, one reserved byte, the path length as a `u16` and the
/// contents length as a `u32`: eight bytes. The path and the contents follow
/// it, and their two lengths are what a reader advances by, which is why the
/// header is fixed while the record varies.
pub const SOURCE_HEADER_SIZE: usize = 8;

/// The integer register holding the guest stack pointer.
///
/// [`Register::R30`], near the top of the thirty-two-register file, so the
/// low-numbered registers stay available to argument passing and to a
/// lowering that allocates upward. It is fixed rather than chosen per body
/// because every call, return and frame adjustment in the machine agrees on
/// which register the stack lives in.
///
/// Which register the stack lives in is part of the PolyASM calling convention
/// rather than one machine's choice, so it is defined here: two machines that
/// disagreed about it would hand the same body different frames.
///
/// # Why a name rather than the number thirty
///
/// [`crate::register`] declares that a register is a name instead of an
/// integer, and the stack pointer follows: `register == STACK_POINTER`
/// compares two names inside the closed set, and thirty stays in the file's
/// own list.
pub const STACK_POINTER: Register = Register::R30;

/// Bytes one pushed machine word occupies on the guest stack.
///
/// Eight, because a PolyASM register is sixty-four bits and the stack holds
/// registers. Every push and pop moves the stack pointer by this much, so it
/// is also the alignment the stack maintains, which is what lets an atomic
/// access of the widest width be performed on a stack address without a
/// separate alignment check.
///
/// It is a stack stride rather than an address width. How wide a guest
/// address is, is named by the opcode that forms it (the `O32` and `G32`
/// families address thirty-two bits and the `O64` and `G64` families
/// sixty-four), so one number here would be wrong for one of them. What this
/// follows from is the register file, which the specification fixes at
/// sixty-four bits for every target.
pub const STACK_SLOT_BYTES: usize = 8;

/// How many registers one decoded instruction names at most.
///
/// Six, because [`SixRegisters`](crate::executable::OperandLayout) is the
/// widest register schema any opcode in the registry carries. Fixing it here,
/// once for every reader, is what lets a decoded instruction be a `Copy`
/// value of known size, which is what a stage that allocates nothing needs in
/// order to read one out and write one back.
pub const SCHEMA_SLOTS: usize = 6;

/// How many bytes one transfer's relative distance takes.
///
/// Four, a signed thirty-two-bit displacement measured from the first byte of
/// the transfer to the first byte of the step it reaches. It is the tail of
/// every schema that names a target, so a writer computing an instruction's
/// length and a reader recovering the distance both need it, and a
/// disagreement between the two would land every branch in a body one
/// instruction away from where it is meant to.
pub const TRANSFER_BYTES: usize = 4;

/// How many vector arguments one call lands in registers.
///
/// Source: `compute_arg_locs` in cranelift-codegen
/// `src/isa/pulley_shared/abi.rs`, `v_end = 15`. The third ceiling of the
/// same convention, defined here so all three move together.
pub const VECTOR_ARGUMENT_REGISTERS: usize = 16;

/// The access width at or above which a load fills the whole register.
///
/// Four. A PolyASM register is sixty-four bits and a narrower load leaves the
/// remainder defined by the opcode rather than by the memory, so a machine
/// that must clear or extend the rest compares against this instead of
/// against the register width, which would be the wrong question for the
/// four-byte forms.
pub const WHOLE_REGISTER_BYTES: u8 = 4;

/// The encoded bytes of one ABI parameter in a `.poly` executable.
///
/// The scalar type, the extension and the purpose as one byte each, one
/// reserved byte, and the struct size as a `u32`: eight bytes, so a
/// parameter list is an indexed array.
pub(crate) const ABI_PARAM_BYTES: usize = 8;

/// The encoded bytes of one data object's fixed header in a `.poly` executable.
///
/// The name length as a `u16`, a linkage byte, a flags byte carrying the
/// present, writable and thread-local bits, then the alignment, the byte length
/// and the relocation count as `u32`s: sixteen bytes. The name, the bytes and
/// the relocations follow at the lengths this header gives.
pub(crate) const DATA_HEADER_BYTES: usize = 16;

/// The encoded bytes preceding one instruction's operands in a `.poly`
/// executable.
///
/// The opcode, the operand length, the program counter advance and the
/// operand offset as four `u16`s, then the placement request's property and
/// architecture bytes: ten bytes. The operand length in the frame lets a
/// reader walk a code section without any opcode's schema, so a decoder
/// steps over instructions outside its registry.
pub(crate) const FRAME_HEADER_BYTES: usize = 10;

/// Where the placement request begins inside one instruction frame header.
///
/// The four `u16` fields before it take eight bytes, and the request's two
/// bytes close the header at [`FRAME_HEADER_BYTES`].
pub(crate) const FRAME_REQUEST_OFFSET: usize = 8;

/// The architecture a function record carries where it requests none.
///
/// A function record spells the architecture its offload request names in a
/// fixed byte, so a record that asks for nothing still occupies that byte;
/// zero is the value, because [`crate::ir::Architecture`] numbers its rows
/// from one for exactly this reason. It is the **encoding's** spelling alone:
/// [`crate::ir::Request::architecture`] answers an `Option<Architecture>`, and
/// both codecs convert here rather than passing the sentinel on, so every
/// reader downstream indexes the architecture table by a real architecture.
pub const NO_ARCHITECTURE: u8 = 0;

/// The encoded bytes of one function's fixed header in a `.poly` executable.
///
/// The name length as a `u16`, then linkage, defined, call convention, the
/// requested claims and the requested architecture as one byte each, the
/// parameter and return counts as `u16`s, the alignment, the code length, the
/// code size and the relocation count as `u32`s, and the syscall id as a
/// `u16`: twenty-nine bytes. `code_size` is carried beside the code length
/// because the two differ once a body is linked, and the length alone leaves
/// the room the body occupies unknown.
///
/// The byte at offset 5 holds the offload request's claims:
/// [`crate::ir::Attributes`] is what a producer claims of one body, and every
/// declared claim fits in a byte. A claim outside this build's names stops at
/// the decoder.
///
/// The byte at offset 6 is the other half of the same request: a guest's
/// marker names a property **and** a target,
/// `offload::<Accelerator, arch::Npu, _>`. The two bytes are adjacent because
/// they are one value, [`crate::ir::Request`], and a reader takes both.
pub(crate) const FUNCTION_HEADER_BYTES: usize = 32;

/// The encoded bytes of a `.poly` executable section's own header.
///
/// The four magic bytes, then the function count, the data count and the
/// entry record as `u32`s: sixteen bytes. Everything else in the section is
/// found by walking from here, so this is the one offset a reader assumes.
pub(crate) const HEADER_BYTES: usize = 16;

/// The four bytes a `.poly` executable section begins with.
///
/// `PXE2`, spelling the PolyASM eXecutable at its second revision, so a reader
/// stops on a section whose framing it leaves unwalked before it trusts any
/// length inside. Named for the bytes it spells, because `POLY_MAGIC` is also
/// a magic in this crate, and a bare `MAGIC` in either module would leave the
/// thing it opened unnamed.
pub(crate) const PXE2_MAGIC: [u8; 4] = *b"PXE2";

/// The encoded bytes of one relocation's fixed header in a `.poly` executable.
///
/// The offset and the place offset as `u32`s, a kind byte, a target byte, the
/// name length as a `u16`, the addend as an `i64`, then the target offset and
/// target index as `u32`s: twenty-eight bytes. `place_offset` is carried
/// beside `offset` because they distinguish where the fixup is written from
/// what it is computed relative to, and a relative kind needs both.
pub(crate) const RELOCATION_HEADER_BYTES: usize = 28;

/// The encoded bytes of one work record's fixed header.
///
/// The seven `u32` fields a work lifecycle names (its id, the records that
/// begin, step and end it, and the counts that follow) at four bytes each. The
/// JSON payload follows at the length the header gives.
pub(crate) const WORK_HEADER_SIZE: usize = 28;

/// Fixed byte size of the work table's own header.
///
/// The version, the work count and the entry the table declares, summing to
/// twelve. Distinct from [`WORK_HEADER_SIZE`], which is the twenty-eight-byte
/// header of one work *record* inside the table: `work.rs` reads both, and
/// while this one is spelled `HEADER_SIZE` the file named two different
/// headers with one obvious name between them.
pub(crate) const WORK_TABLE_HEADER_SIZE: usize = 12;

/// The number of distinct atomic operations the PolyASM ISA spells.
///
/// Load, store, compare-and-swap, add, sub, and, nand, or, xor, exchange, and
/// the four signed and unsigned minimum and maximum forms. Together with
/// [`ATOMIC_SPELLINGS`] it is what sizes the opcode run the registry lays the
/// atomics out in, so the count is written here rather than derived from the
/// enum: a fifteenth operation added without widening the run would silently
/// overlap whatever follows it.
const ATOMIC_OPERATIONS: u16 = 14;

/// Holds the atomic run to the order [`FIRST_ATOMIC_OPCODE`] describes.
///
/// The arithmetic that recovers an operation and a spelling from an opcode is
/// only correct while the registry numbers them operation-major and
/// spelling-minor, in ascending width with little-endian before big. Nothing
/// else states that; the registry is a list of names and numbers, and a
/// reordering of it would leave every atomic decoding as its neighbour with
/// no test failing, because the arithmetic and the reordered table would
/// agree with each other and with nothing else.
///
/// The opcodes are named rather than computed here on purpose. Computing them
/// would check the arithmetic against itself. Naming the first spelling of
/// the first two operations, the last spelling of the first operation, and
/// the fence pins the stride, the order within an operation and the end of
/// the run, which is every degree of freedom the layout has.
const _: () = {
    let first = FIRST_ATOMIC_OPCODE.tag();
    assert!(Opcode::AtomicLoadI8.tag() == first);
    assert!(Opcode::AtomicLoadI16Little.tag() == first + 1);
    assert!(Opcode::AtomicLoadI16Big.tag() == first + 2);
    assert!(Opcode::AtomicLoadI32Little.tag() == first + 3);
    assert!(Opcode::AtomicLoadI32Big.tag() == first + 4);
    assert!(Opcode::AtomicLoadI64Little.tag() == first + 5);
    assert!(Opcode::AtomicLoadI64Big.tag() == first + ATOMIC_SPELLINGS - 1);
    assert!(Opcode::AtomicStoreI8.tag() == first + ATOMIC_SPELLINGS);
    assert!(LAST_ATOMIC_OPCODE.tag() == Opcode::AtomicFence.tag());
};

/// Holds the atomic opcode block to the product the two counts declare.
///
/// The opcode of an atomic is its operation and its spelling read off one
/// contiguous run, and [`crate::executable::AtomicOperation::from_opcode`]
/// divides by [`ATOMIC_SPELLINGS`] to recover them. The fence closes the run,
/// so the distance from the first atomic to it is exactly the product of the
/// two counts. If the registry ever grew a spelling without the count moving,
/// that division would answer a neighbouring operation instead of failing.
const _: () = assert!(
    LAST_ATOMIC_OPCODE.tag() - FIRST_ATOMIC_OPCODE.tag()
        == ATOMIC_OPERATIONS * ATOMIC_SPELLINGS
);

/// Holds the byte-vector rows to one span of tags per register width.
///
/// The three widths of the byte-vector family are laid out as three equal
/// spans, one after another, and the span is read off the distance between
/// two of them rather than written here: a number of its own would be a
/// second statement of the registry's numbering, which is the shape every
/// declaration in this crate exists to remove.
///
/// The span for the narrow width names a row at every tag it holds, and that
/// is the whole reason this assertion exists: the tag after the narrow span's
/// last is the first of the next width's, so a seventeenth narrow row would
/// be numbered as that width's splat. This assertion stops that build.
///
/// [`Opcode::VectorXorX128`] is the row that overflowed. It stands at a tag
/// aligned to the span and past the last of the three, so it opens a span of
/// its own rather than squatting inside a span some other family numbers, and
/// nothing else is numbered in it. That is what the last walk below says: the
/// one tag its span names is the row itself.
const _: () = {
    let narrow = Opcode::VectorSplat8X128.tag();
    let middle = Opcode::VectorSplat8X256.tag();
    let wide = Opcode::VectorSplat8X512.tag();
    let span = middle - narrow;
    assert!(wide - middle == span);
    assert!(Opcode::VectorCompareUlteq8X128.tag() == narrow + span - 1);

    let mut tag = narrow;
    while tag < middle {
        assert!(Opcode::from_tag(tag).is_some());
        tag += 1;
    }

    let overflow = Opcode::VectorXorX128.tag();
    assert!(overflow.is_multiple_of(span));
    assert!(overflow >= wide + span);
    let mut tag = overflow;
    while tag < overflow + span {
        if tag == overflow {
            assert!(Opcode::from_tag(tag).is_some());
        } else {
            assert!(Opcode::from_tag(tag).is_none());
        }
        tag += 1;
    }
};

pub(crate) mod always {

    /// The record is reached by a portable trusted accelerator lane.
    pub const ACCELERATOR: u32 = 1 << 9;

    /// The record lowers through CUDA.
    pub const CUDA: u32 = 1 << 11;

    /// The record lowers onto a data-path accelerator.
    pub const DPA: u32 = 1 << 12;

    /// The record is spellable in the eBPF instruction set.
    pub const EBPF: u32 = 1 << 2;

    /// Every lane a hardware lowering owns, the ones a backward branch or an
    /// unbounded clock takes away together.
    pub const HARDWARE: u32 =
        EBPF | XDP | VERILOG | LINUX_SAFE | ACCELERATOR | CUDA | DPA | PTX | P4;

    /// The record is safe to run in Linux kernel space.
    pub const LINUX_SAFE: u32 = 1 << 7;

    /// The record crosses into LLVM through the bridge lane.
    pub const LLVM_BRIDGE: u32 = 1 << 15;

    /// The record runs on the host's native lowering.
    pub const NATIVE: u32 = 1 << 10;

    /// How many capabilities an `Always` report names, one bit each below
    /// [`crate::record::ALWAYS_CAPABILITY_MASK`].
    pub const NAMED: usize = 16;

    /// The record lowers onto a P4 pipeline.
    pub const P4: u32 = 1 << 14;

    /// Every accelerator lane that addresses through pointers.
    pub const POINTER_ACCELERATORS: u32 = ACCELERATOR | CUDA | DPA | PTX | P4;

    /// The record lowers through PTX.
    pub const PTX: u32 = 1 << 13;

    /// The record stays a Rust body.
    pub const RUST: u32 = 1 << 1;

    /// The record's timing is fixed at compile time.
    pub const STATIC_CLOCK: u32 = 1 << 8;

    /// The record addresses only memory fixed before it runs.
    pub const STATIC_MEMORY: u32 = 1 << 5;

    /// The record addresses only memory below a fixed bound.
    pub const STATIC_MEMORY_UPPER: u32 = 1 << 6;

    /// The record lowers to Verilog.
    pub const VERILOG: u32 = 1 << 4;

    /// The record lowers to WebAssembly.
    pub const WASM: u32 = 1 << 0;

    /// The record runs as an XDP program.
    pub const XDP: u32 = 1 << 3;
}

pub(crate) mod board {
    use crate::board::{AtomicImplementation, FpgaBoard};

    /// Writes one constant per board and the two tables over them from
    /// [`crate::polyasm_for_each_fpga_board!`].
    macro_rules! define_boards {
        ($(
            $architecture:ident, $constant:ident => {
                diagnostic_item: $diagnostic_item:literal,
                target: $target:literal,
                clock_hz: $clock_hz:literal,
                atomic: $atomic:ident,
                cycles: $cycles:expr
            }
        ),+ $(,)?) => {
            $(
                #[doc = concat!("Immutable board ABI for `", $target, "`.")]
                pub const $constant: FpgaBoard = FpgaBoard {
                    atomic: AtomicImplementation::$atomic,
                    clock_hz: $clock_hz,
                    cycles: $cycles,
                    diagnostic_item: $diagnostic_item,
                    target: $target,
                };
            )+

            /// Every registered FPGA board in stable target order.
            pub const FPGA_BOARDS: &[FpgaBoard] = &[$($constant),+];

            /// Stable FPGA target names accepted by compiler and runtime layers.
            pub const FPGA_TARGET_NAMES: &[&str] = &[$($target),+];
        };
    }

    crate::polyasm_for_each_fpga_board!(define_boards);
}

pub(crate) mod executable {

    /// What the wire writes where a data object asks no alignment of a
    /// placement.
    ///
    /// Zero, which is the one figure no object asks for: an alignment is a
    /// modulus and zero falls outside the moduli. The in-memory type is
    /// [`Option<u32>`] and this spelling exists between the encoder and the
    /// decoder alone, so a reader that takes the field as a number sees a
    /// modulus it divides by.
    pub(crate) const NO_ALIGNMENT: u32 = 0;
}

pub(crate) mod library {

    /// The prefix of every instruction symbol a codegen backend calls.
    pub const PREFIX: &str = "__polyasm_";
}

pub(crate) mod operator {
    use crate::executable::Opcode;

    /// Words one operand record of a descriptor spans.
    pub const OPERAND_WORDS: usize = 16;

    /// Axes one operand names at most.
    pub const RANK: usize = 6;

    /// Operand records one descriptor carries at most.
    pub const OPERANDS: usize = 8;

    /// Attribute words one descriptor carries at most.
    pub const ATTRIBUTES: usize = 16;

    /// Words the longest descriptor spans.
    pub const WORDS: usize = 1 + OPERANDS * OPERAND_WORDS + ATTRIBUTES;

    /// Writes [`ROWS`] from [`crate::operator_table!`].
    macro_rules! rows {
        ($($method:ident => $row:ident;)+) => {
            /// Every operator row, in registry order.
            pub const ROWS: [Opcode; [$(Opcode::$row),+].len()] =
                [$(Opcode::$row),+];
        };
    }

    crate::operator_table!(rows);

    /// Where each field of an operand record sits, from the record's first
    /// word.
    pub mod field {
        /// The guest byte address of element `(0, .., 0)`.
        pub const ADDRESS: usize = 0;
        /// The encoding word: code, scale slot, rounding and zero slot.
        pub const ENCODING: usize = 1;
        /// How many axes the operand names.
        pub const RANK: usize = 2;
        /// The first of six extents, outermost first.
        pub const EXTENTS: usize = 3;
        /// The first of six signed strides, in elements.
        pub const STRIDES: usize = 9;
        /// What the row does with the operand.
        pub const ROLE: usize = 15;
    }
}

pub(crate) mod packet {
    use crate::executable::Opcode;

    /// The prefix every packet intrinsic symbol opens with.
    pub const SYMBOL_PREFIX: &str = "__polyasm_packet_";

    /// The intrinsic symbol each packet row is declared under, by symbol.
    ///
    /// `core::polyasm::packet` declares one intrinsic per row, and a codegen
    /// backend lowers a call of it to a call of the symbol here. Every
    /// frontend reads a packet site through this one table.
    pub const SYMBOLS: [(&str, Opcode); 21] = [
        ("__polyasm_packet_data_end", Opcode::PacketDataEnd),
        (
            "__polyasm_packet_data_load16be_abs",
            Opcode::PacketDataLoad16BeAbs,
        ),
        (
            "__polyasm_packet_data_load16be_ind",
            Opcode::PacketDataLoad16BeInd,
        ),
        (
            "__polyasm_packet_data_load32be_abs",
            Opcode::PacketDataLoad32BeAbs,
        ),
        (
            "__polyasm_packet_data_load32be_ind",
            Opcode::PacketDataLoad32BeInd,
        ),
        (
            "__polyasm_packet_data_load8_abs",
            Opcode::PacketDataLoad8Abs,
        ),
        (
            "__polyasm_packet_data_load8_ind",
            Opcode::PacketDataLoad8Ind,
        ),
        ("__polyasm_packet_data_range", Opcode::PacketDataRange),
        ("__polyasm_packet_data_start", Opcode::PacketDataStart),
        (
            "__polyasm_packet_mac_load16be_abs",
            Opcode::PacketMacLoad16BeAbs,
        ),
        (
            "__polyasm_packet_mac_load16be_ind",
            Opcode::PacketMacLoad16BeInd,
        ),
        (
            "__polyasm_packet_mac_load32be_abs",
            Opcode::PacketMacLoad32BeAbs,
        ),
        (
            "__polyasm_packet_mac_load32be_ind",
            Opcode::PacketMacLoad32BeInd,
        ),
        ("__polyasm_packet_mac_load8_abs", Opcode::PacketMacLoad8Abs),
        ("__polyasm_packet_mac_load8_ind", Opcode::PacketMacLoad8Ind),
        (
            "__polyasm_packet_network_load16be_abs",
            Opcode::PacketNetworkLoad16BeAbs,
        ),
        (
            "__polyasm_packet_network_load16be_ind",
            Opcode::PacketNetworkLoad16BeInd,
        ),
        (
            "__polyasm_packet_network_load32be_abs",
            Opcode::PacketNetworkLoad32BeAbs,
        ),
        (
            "__polyasm_packet_network_load32be_ind",
            Opcode::PacketNetworkLoad32BeInd,
        ),
        (
            "__polyasm_packet_network_load8_abs",
            Opcode::PacketNetworkLoad8Abs,
        ),
        (
            "__polyasm_packet_network_load8_ind",
            Opcode::PacketNetworkLoad8Ind,
        ),
    ];
}

pub(crate) mod runtime {

    /// The official eDMA builtin a host-owned ePipe command enters.
    ///
    /// `wasm-direct-core` declares it in `src/builtins/epipe.rs`, serves it
    /// through `EPipeModule::__run_host_raw` and starts it with
    /// `EDMABuilder::boot`. The sanctuary crates stay the sole authority for
    /// every host operation: a dedicated instruction lives exactly as long as
    /// its operation stands there.
    pub const EPIPE_RUN_HOST_SYMBOL: &str =
        "wasm-direct::interface::e-pipe::run-host-raw";

    /// The runtime builtin that answers the current work's identifier.
    pub const WORK_READ_SYMBOL: &str = "wasm-direct::runtime::current::id";

    /// The runtime builtin that aborts one work.
    pub const WORK_ABORT_SYMBOL: &str = "wasm-direct::runtime::abort";

    /// The runtime builtin that wakes one work.
    pub const WORK_WAKE_SYMBOL: &str = "wasm-direct::runtime::wake";

    /// The runtime builtin that wakes the current work.
    pub const WORK_WAKE_CURRENT_SYMBOL: &str =
        "wasm-direct::runtime::current::wake";
}

pub(crate) mod syscall {
    use crate::{
        executable::{AbiParam, Extension, Purpose, ScalarType},
        syscall::{Descriptor, Id, Param},
    };

    /// An argument list of eight machine words.
    ///
    /// The widest all-word signature in the table. Eight is also the number of
    /// integer argument registers the host ABI passes in, so a call of this
    /// shape is still made without touching the stack.
    const EIGHT_I64: &[Param] = &[
        Param::Scalar(I64),
        Param::Scalar(I64),
        Param::Scalar(I64),
        Param::Scalar(I64),
        Param::Scalar(I64),
        Param::Scalar(I64),
        Param::Scalar(I64),
        Param::Scalar(I64),
    ];

    /// An argument list of four machine words.
    ///
    /// The shape of the eDMA transfers: source, destination, length and flags.
    const FOUR_I64: &[Param] = &[
        Param::Scalar(I64),
        Param::Scalar(I64),
        Param::Scalar(I64),
        Param::Scalar(I64),
    ];

    /// One ordinary thirty-two-bit ABI parameter.
    ///
    /// The shape of every descriptor, count, and status in the table. `normal`
    /// means no extension and no special purpose, which is what a value
    /// narrower than a register gets when the ABI leaves its upper bits
    /// open.
    const I32: AbiParam = AbiParam::normal(ScalarType::I32);

    /// A return list of one thirty-two-bit value.
    ///
    /// The shape of a call that answers a status or a descriptor and nothing
    /// else.
    const I32_RESULT: &[Param] = &[Param::Scalar(I32)];

    /// One ordinary sixty-four-bit ABI parameter.
    ///
    /// The shape of every guest address, length and timestamp in the table, a
    /// full machine word, so no extension question arises.
    const I64: AbiParam = AbiParam::normal(ScalarType::I64);

    /// A return list of one sixty-four-bit value.
    ///
    /// The shape of a call that answers a length, an address or a time.
    const I64_RESULT: &[Param] = &[Param::Scalar(I64)];

    /// The plain return list: one status.
    ///
    /// Almost every call in the table answers exactly this, so it is the
    /// default shape and the longer `RET_*` lists are the exceptions that
    /// carry an out-value alongside the status.
    const RET: &[Param] = &[Param::Address];

    /// A return list of a status and one guest address.
    const RET_ADDR: &[Param] = &[Param::Address, Param::Scalar(I64)];

    /// A return list of a status and one descriptor.
    const RET_FD: &[Param] = &[Param::Address, Param::Scalar(I32)];

    /// A return list of a status, a descriptor and a backlog depth.
    const RET_FD_BACKLOG: &[Param] =
        &[Param::Address, Param::Scalar(I32), Param::Scalar(I32)];

    /// A return list of a status, a descriptor and a path address.
    const RET_PATH: &[Param] =
        &[Param::Address, Param::Address, Param::Scalar(I64)];

    /// A return list of a status, a descriptor and a lock operation word.
    const RET_FD_OPERATION: &[Param] =
        &[Param::Address, Param::Scalar(I32), Param::Scalar(I32)];

    /// A return list of a status and one host process handle.
    const RET_HANDLE: &[Param] = &[Param::Address, Param::Scalar(I64)];

    /// A return list of a status, one host process handle and a deadline in
    /// milliseconds.
    const RET_HANDLE_DEADLINE: &[Param] =
        &[Param::Address, Param::Scalar(I64), Param::Scalar(I32)];

    /// A return list of a status and two path spans, each an address and a
    /// length: the source and destination of a rename, or a link path and the
    /// buffer its target is read into.
    const RET_PATH_PAIR: &[Param] = &[
        Param::Address,
        Param::Address,
        Param::Scalar(I64),
        Param::Address,
        Param::Scalar(I64),
    ];

    /// A return list of a status, a descriptor, a path address, a mode and a
    /// recursive flag.
    ///
    /// The flag is [`I8_U`] rather than `I32` because it is a boolean and the
    /// ABI says that its upper bits are zero rather than sign.
    const RET_PATH_MODE_RECURSIVE: &[Param] = &[
        Param::Address,
        Param::Address,
        Param::Scalar(I64),
        Param::Scalar(I32),
        Param::Scalar(I8_U),
    ];

    /// A return list of a status, a descriptor, a path address and an options
    /// word.
    const RET_PATH_OPTIONS: &[Param] = &[
        Param::Address,
        Param::Address,
        Param::Scalar(I64),
        Param::Scalar(I32),
    ];

    /// A return list for a pipe copy: a status, the two descriptors and offsets
    /// it names, and the byte count moved.
    const RET_PIPE_COPY: &[Param] = &[
        Param::Address,
        Param::Scalar(I32),
        Param::Scalar(I64),
        Param::Scalar(I32),
        Param::Scalar(I64),
        Param::Scalar(I64),
    ];

    /// A return list for a pipe read: a status, a descriptor, a buffer address,
    /// a length, an offset and a blocking flag.
    const RET_PIPE_READ: &[Param] = &[
        Param::Address,
        Param::Scalar(I32),
        Param::Scalar(I64),
        Param::Address,
        Param::Scalar(I64),
        Param::Scalar(I8_U),
    ];

    /// A return list for a sequential pipe read: a status, the source
    /// descriptor, the destination buffer address, a length and a blocking
    /// flag.
    const RET_PIPE_READ_SEQUENTIAL: &[Param] = &[
        Param::Address,
        Param::Scalar(I32),
        Param::Address,
        Param::Scalar(I64),
        Param::Scalar(I8_U),
    ];

    /// A return list for a sequential pipe write: a status, the source buffer
    /// address, the destination descriptor, a length and a blocking flag.
    const RET_PIPE_WRITE_SEQUENTIAL: &[Param] = &[
        Param::Address,
        Param::Address,
        Param::Scalar(I32),
        Param::Scalar(I64),
        Param::Scalar(I8_U),
    ];

    /// A return list for a pipe write: a status, a descriptor, a length, a
    /// buffer address, an offset and a blocking flag.
    const RET_PIPE_WRITE: &[Param] = &[
        Param::Address,
        Param::Address,
        Param::Scalar(I32),
        Param::Scalar(I64),
        Param::Scalar(I64),
        Param::Scalar(I8_U),
    ];

    /// A return list for a process spawn: a status and five spans, each an
    /// address and a length, naming the program, the NUL-separated arguments,
    /// the working directory and the two output paths.
    const RET_PROCESS_SPAWN: &[Param] = &[
        Param::Address,
        Param::Address,
        Param::Scalar(I64),
        Param::Address,
        Param::Scalar(I64),
        Param::Address,
        Param::Scalar(I64),
        Param::Address,
        Param::Scalar(I64),
        Param::Address,
        Param::Scalar(I64),
    ];

    /// A return list for a random fill: a status, a length and a buffer
    /// address.
    const RET_RANDOM_FILL: &[Param] =
        &[Param::Address, Param::Address, Param::Scalar(I64)];

    /// A return list for a sleep: a status, the nanoseconds requested and the
    /// remaining count.
    const RET_SLEEP: &[Param] =
        &[Param::Address, Param::Scalar(I64), Param::Scalar(I32)];

    /// A return list for a socket receive: a status, a descriptor, a length, a
    /// buffer address and a blocking flag.
    const RET_SOCKET_READ: &[Param] = &[
        Param::Address,
        Param::Scalar(I32),
        Param::Address,
        Param::Scalar(I64),
        Param::Scalar(I8_U),
    ];

    /// A return list for a socket send: a status, a descriptor, a length, a
    /// buffer address and a blocking flag.
    const RET_SOCKET_WRITE: &[Param] = &[
        Param::Address,
        Param::Address,
        Param::Scalar(I32),
        Param::Scalar(I64),
        Param::Scalar(I8_U),
    ];

    /// An argument list of three machine words.
    ///
    /// The shape of the ePipe transfers: a buffer address, a length and an
    /// endpoint.
    const THREE_I64: &[Param] =
        &[Param::Scalar(I64), Param::Scalar(I64), Param::Scalar(I64)];

    /// One unsigned eight-bit ABI parameter.
    ///
    /// The only sub-word parameter the syscall table uses, and it is explicitly
    /// unsigned because an eight-bit value passed in a machine register has to
    /// say how the upper bits are filled; a signed spelling would
    /// sign-extend a boolean flag into all ones. It is the shape every
    /// boolean syscall argument takes.
    const I8_U: AbiParam = AbiParam {
        extension: Extension::Unsigned,
        purpose: Purpose::Normal,
        struct_size: None,
        ty: ScalarType::I8,
    };

    /// Writes [`DESCRIPTORS`] from one line per syscall: its id, its name, its
    /// parameter list and its return list.
    macro_rules! descriptors {
        ($($id:ident, $name:literal, $params:ident, $returns:ident;)+) => {
            /// Complete closed syscall table in numeric-ID order.
            pub const DESCRIPTORS: &[Descriptor] = &[
                $(Descriptor {
                    id: Id::$id,
                    name: $name,
                    params: $params,
                    returns: $returns,
                },)+
            ];
        };
    }

    descriptors! {
        EdmaRead, "polyasm::edma::read", FOUR_I64, I64_RESULT;
        EdmaWrite, "polyasm::edma::write", FOUR_I64, I64_RESULT;
        EpipeReceive, "polyasm::epipe::receive", THREE_I64, I64_RESULT;
        EpipeSend, "polyasm::epipe::send", THREE_I64, I64_RESULT;
        PipePreadRaw, "wasm-direct::interface::pipe::pread-raw", RET_PIPE_READ, I32_RESULT;
        PipePwriteRaw, "wasm-direct::interface::pipe::pwrite-raw", RET_PIPE_WRITE, I32_RESULT;
        PipeCopyPiped, "wasm-direct::interface::pipe::copy-piped", RET_PIPE_COPY, I32_RESULT;
        PipeClose, "wasm-direct::interface::pipe::close", RET_FD, I32_RESULT;
        PipeGetMaxPipeSize, "wasm-direct::interface::pipe::get-max-pipe-size", RET, I32_RESULT;
        PipeGetPipeSize, "wasm-direct::interface::pipe::get-pipe-size", RET_FD, I32_RESULT;
        PipeReadRaw, "wasm-direct::interface::pipe::read-raw", RET_PIPE_READ_SEQUENTIAL, I32_RESULT;
        PipeWriteRaw, "wasm-direct::interface::pipe::write-raw", RET_PIPE_WRITE_SEQUENTIAL, I32_RESULT;
        SocketRecvRaw, "wasm-direct::interface::socket::recv-raw", RET_SOCKET_READ, I32_RESULT;
        SocketSendRaw, "wasm-direct::interface::socket::send-raw", RET_SOCKET_WRITE, I32_RESULT;
        SocketAcceptMultishotRaw, "wasm-direct::interface::socket-stream::accept-multishot-raw", RET_FD, I32_RESULT;
        SocketBindTcpRaw, "wasm-direct::interface::socket::bind-tcp-raw", RET_ADDR, I32_RESULT;
        SocketConnectTcpRaw, "wasm-direct::interface::socket::connect-tcp-raw", RET_ADDR, I32_RESULT;
        SocketListen, "wasm-direct::interface::socket::listen", RET_FD_BACKLOG, I32_RESULT;
        SocketConnectUnixRaw, "wasm-direct::interface::socket::connect-unix-raw", RET_PATH, I32_RESULT;
        SocketBindUdpRaw, "wasm-direct::interface::socket::bind-udp-raw", RET_ADDR, I32_RESULT;
        SocketConnectUdpRaw, "wasm-direct::interface::socket::connect-udp-raw", RET_ADDR, I32_RESULT;
        FilesystemOpenFileRaw, "wasm-direct::interface::filesystem::open-file-raw", RET_PATH_OPTIONS, I32_RESULT;
        FilesystemOpenFileWithStatxRaw, "wasm-direct::interface::filesystem::open-file-with-statx-raw", RET_PATH_OPTIONS, I32_RESULT;
        FilesystemStatxRaw, "wasm-direct::interface::filesystem::statx-raw", RET_PATH, I32_RESULT;
        FilesystemMkdirRaw, "wasm-direct::interface::filesystem::mkdir-raw", RET_PATH_MODE_RECURSIVE, I32_RESULT;
        FilesystemUnlinkRaw, "wasm-direct::interface::filesystem::unlink-raw", RET_PATH, I32_RESULT;
        FilesystemFsync, "wasm-direct::interface::filesystem::fsync", RET_FD, I32_RESULT;
        FilesystemRmdirRaw, "wasm-direct::interface::filesystem::rmdir-raw", RET_PATH, I32_RESULT;
        FilesystemFlock, "wasm-direct::interface::filesystem::flock", RET_FD_OPERATION, I32_RESULT;
        FilesystemReadLinkRaw, "wasm-direct::interface::filesystem::read-link-raw", RET_PATH_PAIR, I32_RESULT;
        FilesystemRenameRaw, "wasm-direct::interface::filesystem::rename-raw", RET_PATH_PAIR, I32_RESULT;
        FilesystemStreamListdirRaw, "wasm-direct::interface::filesystem-stream::listdir-raw", RET_PATH, I32_RESULT;
        ClockWallClockNowRaw, "wasm-direct::interface::clock::wall-clock-now-raw", RET, I32_RESULT;
        TimeSleepRaw, "wasm-direct::interface::time::sleep-raw", RET_SLEEP, I32_RESULT;
        ClockFillRandomRaw, "wasm-direct::interface::clock::fill-random-raw", RET_RANDOM_FILL, I32_RESULT;
        EpipeHostSubmit, "epipe_host::submit", EIGHT_I64, I64_RESULT;
        ProcessSpawnRaw, "wasm-direct::interface::process::spawn-raw", RET_PROCESS_SPAWN, I32_RESULT;
        ProcessStatus, "wasm-direct::interface::process::status", RET_HANDLE, I32_RESULT;
        ProcessWait, "wasm-direct::interface::process::wait", RET_HANDLE_DEADLINE, I32_RESULT;
        ProcessTerminate, "wasm-direct::interface::process::terminate", RET_HANDLE, I32_RESULT;
        ProcessRelease, "wasm-direct::interface::process::release", RET_HANDLE, I32_RESULT;
    }
}

pub(crate) mod width {
    use crate::executable::Opcode;

    /// The six rows that state a seating and nothing else.
    ///
    /// [`crate::width::extension`] states what an extension reads, and this is
    /// the list of rows it answers for. Six entries so
    /// [`crate::width::seating_row`] searches six rows instead of sixty-five
    /// thousand.
    pub(crate) const EXTENSION_ROWS: [Opcode; 6] = [
        Opcode::Zext8,
        Opcode::Zext16,
        Opcode::Zext32,
        Opcode::Sext8,
        Opcode::Sext16,
        Opcode::Sext32,
    ];
}

pub(crate) mod work {

    /// What every lifecycle record of a guest work is named under.
    ///
    /// The compiler names the five records of a work
    /// `wasm-direct::guest::<namespace>::<name>::<role>`, the spelling
    /// `wasm_direct_core::dylib::get_symbol` writes.
    pub const GUEST_SYMBOL_PREFIX: &str = "wasm-direct::guest::";

    /// What separates the namespace, the name and the role in a work symbol.
    pub const SYMBOL_SEPARATOR: &str = "::";

    /// The symbol kind a guest library publishes a work's manifest length
    /// under.
    ///
    /// A host reads the manifest through this reader and
    /// [`MANIFEST_POINTER_KIND`], beside the five lifecycle roles of
    /// [`crate::work::Work::kind`].
    pub const MANIFEST_LENGTH_KIND: &str = "manifest-len";

    /// The symbol kind a guest library publishes a work's manifest address
    /// under.
    pub const MANIFEST_POINTER_KIND: &str = "manifest-ptr";

    /// The guest heap allocator every lifecycle table names.
    ///
    /// A work's memory comes from the guest's own heap, so the table carries
    /// the record that allocates it beside the works, under this symbol.
    pub const HEAP_ALLOC_SYMBOL: &str = "wasm-direct::alloc::alloc";

    /// The guest heap deallocator every lifecycle table names.
    pub const HEAP_DEALLOC_SYMBOL: &str = "wasm-direct::alloc::dealloc";
}
