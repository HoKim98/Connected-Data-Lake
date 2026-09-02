//! Every constant this crate defines.
//!
//! Almost all of it is one thing: the byte layout of the register-file record
//! a compiled body is handed. `lower` addresses every field of that record by
//! offset, and the record's Rust declaration lives in
//! [`crate::portable::native`], so the offsets and the layout are one contract
//! in two places. Keeping the offsets here, each derived from the one before
//! it rather than written out, means a field cannot be moved without the
//! offsets moving with it -- and the compile-time assertions at the end of
//! this file check the two against each other so a mismatch fails the build
//! rather than silently mis-addressing the guest.
//!
//! The rest is the status codes a compiled body returns through, the ELF
//! relocation numbers the ahead-of-time lane emits, and a handful of values
//! imported from `polytime-portable` and narrowed to the width Cranelift
//! wants. Each name is re-exported from the module that owns its subject, so
//! the paths its users know are unchanged.

/// The register bank widths, taken from the crate that owns the ABI.
///
/// Both lanes size their banks from one declaration in
/// [`::polytime_portable::portable::abi`]; deriving a second copy here
/// would let the compiled lane and the switch loop drift apart on the one
/// number the register record and the interpreter array must share.
pub(crate) use ::polytime_portable::portable::abi::{
    FLOATING_REGISTERS, INTEGER_REGISTERS,
};
use ::polytime_portable::portable::memory::PORTABLE_STACK_BASE;

/// The byte offset of the call-depth counter.
///
/// Directly after the fuel counter, whose width is itself conditional, so the
/// offset follows whichever guards are on. Under `guard-call-depth` a body
/// increments this on entry and compares it against the word above.
pub(crate) const CALL_DEPTH_OFFSET: i32 = FUEL_OFFSET + FUEL_BYTES;

/// The byte offset of the call-depth limit.
///
/// One word above the depth it bounds, so the check is two adjacent loads and a
/// comparison.
pub(crate) const CALL_LIMIT_OFFSET: i32 = CALL_DEPTH_OFFSET + 8;

/// The CPUID leaf carrying the extended feature bits this lane reads.
///
/// One past [`CPUID_EXTENDED_LEAF`]. It is the leaf that reports `lzcnt`,
/// which is the only extended feature Cranelift is told about here.
/// What the register file holds where a caller named no call-depth ceiling.
///
/// `Limits::call_depth` is an `Option` because absence is not a number, but
/// [`Registers`](crate::portable::native::Registers) is `#[repr(C)]` and
/// emitted machine code reads this slot at a fixed offset -- an `Option` has
/// no place a compiled comparison could index. So absence is saturated here,
/// at one boundary, rather than being spelled `u64::MAX` wherever a ceiling is
/// installed.
///
/// The cost is real and worth naming: past this point the compiled lane cannot
/// tell "no ceiling" from "a ceiling of `u64::MAX`". Nothing reaches that
/// depth, so the two behave alike -- but they are no longer distinguishable,
/// which is why the distinction is kept in `Limits` and given up only here.
pub(crate) const NO_CALL_DEPTH_CEILING: u64 = u64::MAX;

/// What the register file holds where a caller named no instruction budget.
///
/// The same saturation as [`NO_CALL_DEPTH_CEILING`], and the same cost: the
/// emitted counter decrements towards zero either way, so an unmetered guest
/// runs against a budget it cannot exhaust rather than against none. A guest
/// that genuinely retired `u64::MAX` instructions would be wrongly trapped,
/// which no run reaches and which the `Limits` type now records as a real
/// difference even though this lane cannot carry it.
pub(crate) const NO_FUEL_CEILING: u64 = u64::MAX;

pub(crate) const CPUID_EXTENDED_FEATURES_LEAF: u32 = 0x8000_0001;

/// The CPUID leaf that answers the highest extended leaf this processor has.
///
/// The extended leaves are a separate numbering that starts at 0x8000_0000,
/// and a processor that does not implement them answers a value below that
/// leaf number rather than faulting. Asking this one first is what makes
/// reading [`CPUID_EXTENDED_FEATURES_LEAF`] safe.
pub(crate) const CPUID_EXTENDED_LEAF: u32 = 0x8000_0000;

/// The byte offset of the reported refusal kind under `guard-stat`.
///
/// The last of the three fault-report fields. The kind travels here rather than
/// in the return status because several opcodes raise several kinds each, and a
/// status per kind would grow with every opcode lowered.
pub(crate) const FAULT_KIND_OFFSET: i32 = FAULT_RECORD_OFFSET + 8;

/// The byte offset of the faulting program counter under `guard-stat`.
///
/// The first of the three fault-report fields; together they are what
/// [`STAT_BYTES`] measures. They are written only on the refusal path, so they
/// sit past everything a successful body touches.
pub(crate) const FAULT_PC_OFFSET: i32 = LR_OFFSET + 8;

/// The byte offset of the faulting record number under `guard-stat`.
///
/// One word after the faulting program counter, so a refusal writes the two as
/// an adjacent pair.
pub(crate) const FAULT_RECORD_OFFSET: i32 = FAULT_PC_OFFSET + 8;

/// The byte offset of the floating register bank in the record.
///
/// Directly after the integer bank, so it is that bank's width. Deriving it
/// rather than writing it means a change to the integer bank's width carries
/// the floating bank with it, and the assertion at the end of this file checks
/// the result against the record's real layout.
pub(crate) const FLOATING_OFFSET: i32 =
    INTEGER_OFFSET + (INTEGER_REGISTERS * REGISTER_BYTES) as i32;

/// The byte offset of the saved frame pointer.
///
/// Eight words past the argument block, which is that block's full width. It is
/// saved in the record rather than on the host stack because a compiled body
/// does not keep a host frame.
pub(crate) const FP_OFFSET: i32 = HOSTCALL_ARGS_OFFSET + 8 * 8;

/// The byte offset of the fuel counter.
///
/// Computed as the end of the saved link register plus [`STAT_BYTES`], so it
/// lands directly after the fault fields when they exist and directly after the
/// link register when they do not. This is the point where the record's layout
/// starts depending on which guards are compiled in.
pub(crate) const FUEL_OFFSET: i32 = LR_OFFSET + 8 + STAT_BYTES;

/// The byte offset of the host call argument block.
///
/// Directly after the result word. The block is eight `u64`s, which is the
/// widest argument list the closed syscall table has, so no host call ever
/// needs to spill past it.
pub(crate) const HOSTCALL_ARGS_OFFSET: i32 = HOSTCALL_RESULT_OFFSET + 8;

/// The byte offset of the word a host call's result is returned in.
///
/// One word, written by the host shim and read by the body immediately after
/// the call, so it sits adjacent to the argument block rather than in the
/// register banks.
pub(crate) const HOSTCALL_RESULT_OFFSET: i32 = MEMORY_OFFSET + 8;

/// The Cranelift name of the architecture this process runs on.
///
/// `isa::lookup_by_name` is what the graph lane already selects an ISA with,
/// so the same spelling is used here rather than a second target description.
pub(crate) const HOST_ISA: &str = if cfg!(target_arch = "x86_64") {
    "x86_64"
} else if cfg!(target_arch = "aarch64") {
    "aarch64"
} else {
    "riscv64"
};

/// The alignment the read-only record index and count are placed at.
///
/// Eight, because both are arrays of `u64` and eight is what a `u64` load
/// needs; asking for more would only pad the section.
pub(crate) const INDEX_ALIGNMENT: u64 = 8;

/// The bits the record index packs a record number above its slot in.
///
/// Each index entry is one `u64` holding the record number in the high half
/// and the slot in the low half, so that sorting the array by its raw `u64`
/// value sorts it by record number -- which is what lets the lookup be a
/// binary search with no comparator. Thirty-two is that split, and
/// [`INDEX_SLOT_MASK`] is its other half.
pub(crate) const INDEX_KEY_SHIFT: i64 = 32;

/// The mask that recovers a slot from one packed record index entry.
///
/// The low half of the `u64` the entry is packed into, so the mask is
/// exactly the bits [`INDEX_KEY_SHIFT`] leaves below the record number.
/// Naming the two together is what keeps the writer and the emitted reader
/// from splitting the word at different places.
pub(crate) const INDEX_SLOT_MASK: i64 = 0xffff_ffff;

/// The byte offset of the integer register bank in the record.
///
/// Zero: the integer bank is first because it is the bank every body touches,
/// and a zero offset is one that folds into the addressing mode for free.
pub(crate) const INTEGER_OFFSET: i32 = 0;

/// The byte offset of the guest linear-memory base pointer.
///
/// The first of the four memory-window fields, placed after both register
/// banks. `lower` reads all four once at entry rather than per access, which is
/// what makes those loads loop-invariant and lets them hoist.
pub(crate) const LINEAR_BASE_OFFSET: i32 =
    FLOATING_OFFSET + (FLOATING_REGISTERS * REGISTER_BYTES) as i32;

/// The byte offset of the guest linear-memory length.
///
/// One machine word after [`LINEAR_BASE_OFFSET`], so a bounds check loads the
/// base and the length from adjacent words and usually from one cache line.
pub(crate) const LINEAR_LEN_OFFSET: i32 = LINEAR_BASE_OFFSET + 8;

/// The absent link register, narrowed to what Cranelift compares against.
///
/// The same value
/// [`::polytime_portable::portable::abi::LINK_REGISTER_SENTINEL`]
/// declares, cast to `i64` because that is the width the emitted comparison is
/// built at. It is imported rather than restated so the compiled lane and the
/// interpreting lane cannot come to disagree about which return ends a call.
pub(crate) const LINK_REGISTER_SENTINEL: i64 =
    ::polytime_portable::portable::abi::LINK_REGISTER_SENTINEL as i64;

/// The byte offset of the saved link register.
///
/// Immediately after the frame pointer, so a body's entry and exit sequences
/// touch the two as one adjacent pair.
pub(crate) const LR_OFFSET: i32 = FP_OFFSET + 8;

/// The external-name namespace the record index is declared in.
///
/// The index is the sorted array of packed record-and-slot entries that
/// [`INDEX_KEY_SHIFT`] describes, searched to turn a record number into a
/// slot.
pub(crate) const NAMESPACE_INDEX: u32 = 3;

/// The external-name namespace the indirect-call shim is declared in.
///
/// The shim is what performs the index search when the lane is compiled
/// ahead of time and the search cannot be a call to a known address.
pub(crate) const NAMESPACE_INDIRECT: u32 = 4;

/// The external-name namespace the jump table is declared in.
///
/// The table of one absolute address per counter that a computed transfer
/// indexes, at [`TRAMPOLINE_STRIDE`] bytes an entry.
pub(crate) const NAMESPACE_JUMP: u32 = 7;

/// The external-name namespace a record-to-record call is declared in.
///
/// The index is the callee's slot, so a record reference carries everything
/// the relocation needs without a lookup.
pub(crate) const NAMESPACE_RECORD: u32 = 1;

/// The external-name namespace the register-file image is declared in.
///
/// The image is the initialised [`REGISTERS_BYTES`] record a compiled entry
/// is handed, placed in the object rather than built at run time.
pub(crate) const NAMESPACE_REGISTERS: u32 = 6;

/// The external-name namespace the guest stack ceiling is declared in.
///
/// A single word of data rather than code, referenced by the emitted bounds
/// check, which is why it needs a namespace of its own rather than sharing
/// the record one.
pub(crate) const NAMESPACE_STACK: u32 = 5;

/// The external-name namespace a syscall reference is declared in.
///
/// Cranelift identifies an external name by a namespace and an index, so the
/// namespace is how the ahead-of-time relocation pass tells one kind of
/// reference from another without a symbol table of its own. Zero is the
/// syscall namespace, and the index is the syscall's own id.
pub(crate) const NAMESPACE_SYSCALL: u32 = 0;

/// The external-name namespace the record address table is declared in.
///
/// The table is one address per slot, which an indirect call indexes after
/// [`NAMESPACE_INDEX`] has answered which slot a record number is at.
pub(crate) const NAMESPACE_TABLE: u32 = 2;

/// Width of one pushed machine word on the guest stack.
pub(crate) const POINTER_BYTES: i64 =
    ::polytime_portable::portable::abi::POINTER_BYTES as i64;

/// The total bytes of the register-file record.
///
/// The vector bank's offset plus its full width, which is the last field, so
/// this is the whole record. The assertion at the end of this file checks it
/// against `size_of` of the real declaration, so a field added without an
/// offset fails the build.
pub(crate) const REGISTERS_BYTES: usize =
    VECTOR_OFFSET as usize + VECTOR_REGISTERS * VECTOR_SLOT_BYTES;

/// The bytes one guest register occupies in the register-file record.
///
/// Written as the size of a `u64` rather than as eight, so it stays tied to the
/// type the banks are actually declared as. Every offset into a bank is an
/// index scaled by this.
pub(crate) const REGISTER_BYTES: usize = size_of::<u64>();

/// The ELF relocation type for a full sixty-four-bit absolute address.
///
/// The System V x86-64 ABI's own number. The ahead-of-time lane writes real ELF
/// objects, so these are the linker's values and not this crate's; they are
/// named here only so the emitter reads as relocation kinds rather than as bare
/// integers.
pub(crate) const R_X86_64_64: u32 = 1;

/// The ELF relocation type for a program-counter-relative reference to a global
/// offset table entry.
///
/// The System V x86-64 ABI's own number. Emitted where the address of a symbol
/// is needed rather than a call to it, so the reference resolves through the
/// table the loader fills in.
pub(crate) const R_X86_64_GOTPCREL: u32 = 9;

/// The ELF relocation type for a thirty-two-bit program-counter-relative
/// address.
///
/// The System V x86-64 ABI's own number. Used where the target is known to be
/// within two gibibytes of the reference, which is every intra-image reference
/// the lane emits.
pub(crate) const R_X86_64_PC32: u32 = 2;

/// The ELF relocation type for a call through the procedure linkage table.
///
/// The System V x86-64 ABI's own number. Emitted for calls rather than
/// [`R_X86_64_PC32`] so the link editor is free to route the call through a
/// stub when the target ends up out of range.
pub(crate) const R_X86_64_PLT32: u32 = 4;

/// The byte offset of the guest stack base pointer.
///
/// The third memory-window field, one word past the linear length.
pub(crate) const STACK_BASE_OFFSET: i32 = LINEAR_LEN_OFFSET + 8;

/// Highest address the guest stack pointer may name.
pub(crate) const STACK_CEILING: i64 = PORTABLE_STACK_BASE as i64
    + ::polytime_portable::portable::memory::PORTABLE_STACK_BYTES as i64;

/// Lowest address the guest stack pointer may name.
pub(crate) const STACK_FLOOR: i64 = PORTABLE_STACK_BASE as i64;

/// The byte offset of the stack-scrub watermark.
///
/// After the call-depth pair, whose width is [`DEPTH_BYTES`] and therefore
/// conditional. A body lowers this mark as it writes the stack, so the next
/// reset zeroes only what was actually dirtied.
pub(crate) const STACK_FLOOR_OFFSET: i32 = CALL_DEPTH_OFFSET + DEPTH_BYTES;

/// The byte offset of the guest stack length.
///
/// The last of the four memory-window fields, paired with the stack base
/// exactly as the linear length is paired with the linear base.
pub(crate) const STACK_LEN_OFFSET: i32 = STACK_BASE_OFFSET + 8;

/// The integer register holding the guest stack pointer.
pub(crate) const STACK_POINTER: u8 =
    ::polytime_portable::portable::abi::STACK_POINTER as u8;

/// The status a compiled body returns when its instruction budget ran out.
pub(crate) const STATUS_FUEL_EXHAUSTED: i64 = 3;

/// The status a compiled body returns when a host operation refused.
///
/// The shim leaves the refusal's own kind in `hostcall_result`, so the caller
/// reports what the provider reported rather than one blanket kind.
pub(crate) const STATUS_HOST: i64 = 4;

/// The status a compiled body returns when it names its own refusal kind.
///
/// The frame and call opcodes raise five different kinds between them, so
/// the kind is written into the record and the status says only that one is
/// waiting there. A status per kind would grow with every opcode lowered.
pub(crate) const STATUS_KIND: i64 = 5;

/// The status a compiled body returns when an access left every window.
pub(crate) const STATUS_MEMORY_OUT_OF_BOUNDS: i64 = 1;

/// The status a compiled body returns when every instruction retired.
pub(crate) const STATUS_OK: i64 = 0;

/// The status a compiled callee returns when it resumed its caller.
///
/// A return through a link register is not the end of the entered call: the
/// caller that placed the link register continues at it. Only a return
/// through the absent link register ends the call, and that one is
/// [`STATUS_OK`].
pub(crate) const STATUS_RETURN: i64 = 6;

/// The status a compiled body returns when it retired a `Trap`.
pub(crate) const STATUS_TRAP: i64 = 2;

/// The bytes the fault-report fields add to the register-file record.
///
/// Three `u64`s -- the faulting program counter, record and kind -- when
/// `guard-stat` is on, and nothing at all when it is off. Every offset above it
/// in the record is computed from this, so turning the feature off does not
/// leave twenty-four dead bytes in a record every compiled body loads through.
pub(crate) const STAT_BYTES: i32 =
    if cfg!(feature = "guard-stat") { 24 } else { 0 };

/// The alignment the shared stubs and the jump table are placed at.
///
/// Sixteen bytes, the alignment the host ABI already requires of a call
/// boundary, so a stub entered by an ordinary call needs no adjustment. It
/// is below [`TEXT_ALIGNMENT`] because a stub is entered from code that was
/// just executing, not jumped to cold.
pub(crate) const STUB_ALIGNMENT: u64 = 16;

/// The alignment compiled record bodies are placed at in the text section.
///
/// Thirty-two bytes, half a cache line on every host this lane targets, so a
/// record's entry sequence is never split across two lines. It is the
/// widest alignment this object asks for, and it is asked for only here,
/// because a record entry is the one address that is jumped to cold.
pub(crate) const TEXT_ALIGNMENT: u64 = 32;

/// The bytes one entry of the ahead-of-time jump table occupies.
///
/// One slot per counter holds one absolute address, which is what the
/// lowering indexes it by: `jump_base + counter * 8`. Eight because the
/// address is one machine word, so the index is a shift rather than a
/// multiply.
pub(crate) const TRAMPOLINE_STRIDE: usize = 8;

/// The byte offset of the vector register bank.
///
/// Last in the record, after every conditional field, which is what lets the
/// bank keep a fixed sixty-four-byte alignment relative to the record's own
/// alignment regardless of which guards are compiled in.
pub(crate) const VECTOR_OFFSET: i32 = STACK_FLOOR_OFFSET + FLOOR_BYTES;

/// How many vector registers the bank names.
///
/// The same [`::polytime_portable::portable::abi::REGISTER_SET_WIDTH`] the
/// integer and floating banks use, because a register set is one machine word
/// of bits whichever bank it describes.
pub(crate) const VECTOR_REGISTERS: usize =
    ::polytime_portable::portable::abi::REGISTER_SET_WIDTH;

/// First byte of the vector bank, aligned so every lane width lands aligned.
///
/// The widest lane a guest can name is 512 bits, so the bank is indexed in
/// 64-byte slots and a narrower vector occupies the low bytes of its slot.
/// Keeping the bank apart from the integer file is what lets a vector operand
/// name a register number without an alignment rule tying it to a pair.
pub(crate) const VECTOR_SLOT_BYTES: usize = 64;

/// The XCR0 bits that must be set for the upper halves of the vector
/// registers to be preserved across a context switch.
///
/// Bits one and two: the SSE state and the AVX upper state. A processor may
/// report AVX in CPUID while the operating system has not enabled saving its
/// state, in which case using AVX would silently corrupt registers -- so the
/// feature is only reported when both the processor and this mask agree.
pub(crate) const XCR0_YMM_STATE: u64 = 0b110;

/// The XCR0 bits that must be set for the AVX-512 register state to be
/// preserved across a context switch.
///
/// Bits five, six and seven: the opmask registers, the upper halves of ZMM0
/// through ZMM15, and ZMM16 through ZMM31. The same reasoning as
/// [`XCR0_YMM_STATE`] applies, one level wider.
pub(crate) const XCR0_ZMM_STATE: u64 = 0b1110_0000;

/// The bytes the call-depth guard adds to the register-file record.
///
/// Two `u64`s -- the current depth and the limit it is checked against -- under
/// `guard-call-depth`, nothing without it. Sixteen rather than eight because a
/// depth without the limit beside it would still need a second load to check.
const DEPTH_BYTES: i32 = if cfg!(feature = "guard-call-depth") {
    16
} else {
    0
};

/// The bytes the stack-scrub watermark adds to the register-file record.
///
/// One `u64` under `guard-scrub`, nothing without it. It is the lowest stack
/// offset a body reached, reported once on the way out so the next reset knows
/// what to zero.
const FLOOR_BYTES: i32 = if cfg!(feature = "guard-scrub") { 8 } else { 0 };

/// The bytes the fuel counter adds to the register-file record.
///
/// One `u64` under `guard-fuel`, nothing without it, for the same reason
/// [`STAT_BYTES`] is conditional: the record is on the hot path of every body,
/// so a field nobody reads does not get to occupy it.
const FUEL_BYTES: i32 = if cfg!(feature = "guard-fuel") { 8 } else { 0 };

/// The byte offset of the host context pointer.
///
/// What a compiled body passes back to the runtime when it makes a host call.
/// It follows the memory windows because it is read on the host-call path only,
/// not on the access path.
const HOST_OFFSET: i32 = STACK_LEN_OFFSET + 8;

/// The byte offset of the guest memory object pointer.
///
/// The second half of what a host call needs, kept beside [`HOST_OFFSET`] so
/// the host-call prologue reads two adjacent words.
const MEMORY_OFFSET: i32 = HOST_OFFSET + 8;

/// Holds every declared offset against the record's real field layout.
///
/// The offsets above are what `lower` addresses the record by; the
/// [`crate::portable::native::Registers`] declaration is what the record
/// actually is. `offset_of!` is the only thing that can tell the two apart,
/// and a field moved without its offset moving would otherwise not be a
/// compile error but a guest reading someone else's word.
const _: () = {
    use ::core::mem::offset_of;

    use crate::portable::native::Registers;

    assert!(
        offset_of!(Registers<{ INTEGER_REGISTERS }, { FLOATING_REGISTERS }, { VECTOR_REGISTERS }>, integer)
            == INTEGER_OFFSET as usize
    );
    assert!(
        offset_of!(Registers<{ INTEGER_REGISTERS }, { FLOATING_REGISTERS }, { VECTOR_REGISTERS }>, floating)
            == FLOATING_OFFSET as usize
    );
    assert!(
        offset_of!(Registers<{ INTEGER_REGISTERS }, { FLOATING_REGISTERS }, { VECTOR_REGISTERS }>, linear_base)
            == LINEAR_BASE_OFFSET as usize
    );
    assert!(
        offset_of!(Registers<{ INTEGER_REGISTERS }, { FLOATING_REGISTERS }, { VECTOR_REGISTERS }>, linear_len)
            == LINEAR_LEN_OFFSET as usize
    );
    assert!(
        offset_of!(Registers<{ INTEGER_REGISTERS }, { FLOATING_REGISTERS }, { VECTOR_REGISTERS }>, stack_base)
            == STACK_BASE_OFFSET as usize
    );
    assert!(
        offset_of!(Registers<{ INTEGER_REGISTERS }, { FLOATING_REGISTERS }, { VECTOR_REGISTERS }>, stack_len)
            == STACK_LEN_OFFSET as usize
    );
    assert!(
        offset_of!(Registers<{ INTEGER_REGISTERS }, { FLOATING_REGISTERS }, { VECTOR_REGISTERS }>, host)
            == HOST_OFFSET as usize
    );
    assert!(
        offset_of!(Registers<{ INTEGER_REGISTERS }, { FLOATING_REGISTERS }, { VECTOR_REGISTERS }>, memory)
            == MEMORY_OFFSET as usize
    );
    assert!(
        offset_of!(Registers<{ INTEGER_REGISTERS }, { FLOATING_REGISTERS }, { VECTOR_REGISTERS }>, hostcall_result)
            == HOSTCALL_RESULT_OFFSET as usize
    );
    assert!(
        offset_of!(Registers<{ INTEGER_REGISTERS }, { FLOATING_REGISTERS }, { VECTOR_REGISTERS }>, hostcall_args)
            == HOSTCALL_ARGS_OFFSET as usize
    );
    assert!(
        offset_of!(Registers<{ INTEGER_REGISTERS }, { FLOATING_REGISTERS }, { VECTOR_REGISTERS }>, fp)
            == FP_OFFSET as usize
    );
    assert!(
        offset_of!(Registers<{ INTEGER_REGISTERS }, { FLOATING_REGISTERS }, { VECTOR_REGISTERS }>, lr)
            == LR_OFFSET as usize
    );
    assert!(
        offset_of!(Registers<{ INTEGER_REGISTERS }, { FLOATING_REGISTERS }, { VECTOR_REGISTERS }>, vector)
            == VECTOR_OFFSET as usize
    );
};

/// Holds the declared record size against the record's real size.
///
/// [`REGISTERS_BYTES`] is derived by summing the offsets; this checks that
/// the sum is what the type actually occupies, which also catches padding the
/// offsets did not account for.
const _: () = {
    use crate::portable::native::Registers;

    assert!(
        ::core::mem::size_of::<
            Registers<
                { INTEGER_REGISTERS },
                { FLOATING_REGISTERS },
                { VECTOR_REGISTERS },
            >,
        >() == REGISTERS_BYTES
    );
};

/// Holds the guest memory base clear of the stack, and to a single bit.
///
/// A single set bit is what lets the compiled lane fold the linear base into
/// an address with a bitwise operation rather than an addition, and the base
/// has to sit above [`STACK_CEILING`] or a linear address and a stack address
/// could name the same host byte. Both are properties the emitted code
/// depends on silently, so they are checked here.
const _: () = {
    assert!((::polyasm::LINEAR_MEMORY_BASE as u64).count_ones() == 1);
    assert!((::polyasm::LINEAR_MEMORY_BASE as u64) >= STACK_CEILING as u64);
};

/// optimized -- swept, do not change without a sweep that beats it.
/// Re-swept once the guest gained MIR inlining, which moved the optimum
/// from 8: copy-8-1000x 6.807 / 4.527 / 2.850 us and regex-stage-1
/// 172.37 / 158.93 / 155.83 us at 8 / 12 / 16. 20 and 24 are faster
/// still on the copy loops and SIGSEGV on regex and epipe-stage-1,
/// which is the wall that also breaks 32.
pub(crate) const PROMOTED_INTEGER_REGISTERS: usize = 16;

/// Lowering default, carried here because every constant lives in this module.
pub(crate) const FRAME_PROMOTION_LIMIT: usize = 0;

/// Lowering default, carried here because every constant lives in this module.
pub(crate) const PROMOTION_BY_REFERENCE: bool = false;

/// Lowering default, carried here because every constant lives in this module.
pub(crate) const PROMOTED_FLOATING_REGISTERS: usize = FLOATING_REGISTERS;

/// optimized -- swept, do not change without a sweep that beats it.
/// Re-swept after the guest gained MIR inlining. 1000 is better on
/// copy-8-1000x and regex-stage-1 and 11.8% worse on malloc-8-uninit,
/// which outranks regex.
pub(crate) const INLINE_INSTRUCTION_LIMIT: usize = 9000;

/// optimized -- swept, do not change without a sweep that beats it.
/// 0 / 16 / 32 / 64 give regex-stage-2 276.40 / 222.71 / 218.68 / 227.38
/// us and regex-stage-1 149.60 / 144.63 / 144.91 / 154.72, with malloc
/// and copy flat until 64 costs them.
pub(crate) const INLINE_FREE_INSTRUCTION_LIMIT: usize = 32;

/// optimized -- swept, do not change without a sweep that beats it.
/// 128 measures no better.
pub(crate) const MEMORY_INLINE_CEILING: u64 = 64;

/// optimized -- swept, do not change without a sweep that beats it.
/// 128 and 1024 give a byte-identical image, so nothing is bound by it.
pub(crate) const MEMORY_SCAN_CEILING: usize = 32;

/// optimized -- swept, do not change without a sweep that beats it.
/// 8 and 24 both measure worse: 8 recovers copy-8-1000x and gives back
/// copy-64-1000x and epipe-stage-1, 24 wins nothing. The two copy losses
/// sum the same either way and unbounded wins regex-stage-1 and
/// epipe-stage-1.
pub(crate) const FRAME_FORWARD_REACH: usize = usize::MAX;

/// optimized -- swept, do not change without a sweep that beats it.
/// Re-swept after the guest gained MIR inlining, at 1000, 3000 and 8000.
/// The image runs 71.5 / 86.7 / 103.0 / 148.9 MB across them and copy is
/// flat throughout; 1000 wins regex-stage-1 by 6.6% and loses
/// malloc-8-uninit by 10.8%, and 3000 and 8000 lose both.
pub(crate) const INLINE_GROWTH_BUDGET: usize = 2000;

/// optimized -- swept, do not change without a sweep that beats it.
/// 12 grows the image 86.7 -> 89.9 MB for nothing: copy-64-1000x +1.8%
/// and epipe-stage-1 +2.5%, everything else flat.
pub(crate) const INLINE_DEPTH_LIMIT: u8 = 6;

/// Lowering default, carried here because every constant lives in this module.
pub(crate) const JUMP_TRAMPOLINE_CEILING: usize = 128 << 20;
