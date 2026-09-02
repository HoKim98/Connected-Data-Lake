//! Every constant this crate defines.
//!
//! Most of what is here is one register assignment: which host register the
//! guest register file is entered through, which one carries linear memory,
//! which ones a guest register can be held in, and which ones the body
//! shapes use for their cursors and counters. That assignment is a
//! property of the host ABI this crate emits against, not a tuning choice,
//! and it is gathered here so the whole allocation can be read at once rather
//! than reconstructed from the emitter. Each name is re-exported from the
//! module that owns its subject, so the public paths are unchanged.

use wasm_direct_core::{
    atomic::AccessMode,
    primitive::{Primitive, SignedPrimitive},
};

use core::mem;

use ::polyasm_format::syscall;

use crate::scenario::{Named, Scenario};

::polyasm_format::polyasm_supported_host! { all()
    /// Every system call number this lane issues.
    ///
    /// Linux gives each architecture its own numbering, so a number is read off
    /// the kernel's own table for the target being built and never derived. The
    /// host lane issues raw system calls with no libc between it and the
    /// kernel, which is why the numbers appear in this crate at all.
    ///
    /// `cfg_select!` and no pair of `#[cfg]` blocks, because two independent
    /// gates can both be false and leave a constant undefined, and the failure
    /// then lands at whatever tries to use it. A selection names every arm in
    /// one place and its wildcard refuses a target this crate carries no table
    /// for.
    cfg_select! {
        target_arch = "x86_64" => {
            /// The `clock_gettime` system call number.
            pub const CLOCK_GET_TIME: usize = 228;

            /// The `close` system call number.
            pub const CLOSE: usize = 3;

            /// The `exit_group` system call number.
            ///
            /// `exit_group` and no `exit`, because the whole process goes rather
            /// than the calling thread alone.
            pub const EXIT_GROUP: usize = 231;

            /// The `openat` system call number.
            ///
            /// `openat` and no `open`, because the generic numbering the other
            /// architectures use carries no `open`; passing [`AT_FDCWD`] as the
            /// directory gives it the same meaning.
            pub const OPEN_AT: usize = 257;

            /// The `read` system call number.
            ///
            /// Zero, because `read` is the first entry of the x86-64 table.
            pub const READ: usize = 0;

            /// The `write` system call number.
            pub const WRITE: usize = 1;
        },
        any(target_arch = "aarch64", target_arch = "riscv64") => {
            /// The `clock_gettime` system call number.
            ///
            /// Both architectures use the generic `asm-generic/unistd.h`
            /// numbering, so they share one value where x86-64 takes its own.
            pub const CLOCK_GET_TIME: usize = 113;

            /// The `close` system call number.
            pub const CLOSE: usize = 57;

            /// The `exit_group` system call number.
            pub const EXIT_GROUP: usize = 94;

            /// The `openat` system call number.
            pub const OPEN_AT: usize = 56;

            /// The `read` system call number.
            pub const READ: usize = 63;

            /// The `write` system call number.
            pub const WRITE: usize = 64;
        },
            _ => {
                ::core::compile_error!(
                    "this crate carries no system call table for this target"
                );
            }
        }
}

::polyasm_format::polyasm_supported_host! { all()
    /// The directory descriptor that means "resolve relative to the current
    /// directory".
    ///
    /// Linux spells it as the negative sentinel -100 in a signed descriptor
    /// field, so it is written as a negative `isize` reinterpreted rather than
    /// as the large unsigned number it becomes. Passing it to [`OPEN_AT`] is
    /// what makes `openat` behave as `open`, which is the only way to open a
    /// path on the architectures whose table has no `open`.
    pub(crate) const AT_FDCWD: usize = (-100_isize).to_unsigned();

    /// The Linux clock id for the monotonic clock.
    ///
    /// Monotonic and not `CLOCK_REALTIME`, because what this lane measures is
    /// elapsed time and a realtime clock can be stepped backwards by an
    /// administrator or by NTP. One is the kernel's own value for it.
    pub(crate) const CLOCK_MONOTONIC: usize = 1;

    /// The `mmap` flag for a mapping backed by no file.
    ///
    /// Every extent this crate reserves is anonymous: the guest's address space is
    /// zero-filled memory, never a view of a file, so no descriptor is ever passed
    /// to `mmap`. The value is the kernel's, and it is x86-64's rather than the
    /// generic one, which is why it is spelled here as a literal from the kernel
    /// table.
    pub(crate) const MAP_ANONYMOUS: usize = 0x20;

    /// The `mmap` flag that demands the requested address and fails if it is taken.
    ///
    /// Plain `MAP_FIXED` would silently unmap whatever already held the address,
    /// which would let a reservation destroy live memory; this flag fails instead.
    /// That failure is what makes reserving the guest's fixed address space safe to
    /// attempt at all.
    pub(crate) const MAP_FIXED_NOREPLACE: usize = 0x10_0000;

    /// The `mmap` flag that declines to reserve swap for the mapping.
    ///
    /// The guest address space is reserved whole and only a fraction of it is ever
    /// touched, so committing backing store for all of it up front would fail on any
    /// host with a strict overcommit policy. This asks the kernel for address space
    /// rather than for memory.
    pub(crate) const MAP_NORESERVE: usize = 0x4000;

    /// The `mmap` flag for a copy-on-write mapping visible to this process alone.
    ///
    /// Guest memory is never shared with another process, so the mapping is private;
    /// the alternative would publish the guest's address space to anything that
    /// mapped the same object.
    pub(crate) const MAP_PRIVATE: usize = 0x02;

    /// The nanoseconds in one second.
    ///
    /// `clock_gettime` answers a `timespec` of separate seconds and nanoseconds, and
    /// this lane reports one nanosecond count, so the two fields are folded with
    /// this factor. It is named rather than written inline because the same factor
    /// has to be used by every conversion in the lane and a mistyped zero would be
    /// invisible.
    pub(crate) const NANOSECONDS_PER_SECOND: u64 = 1_000_000_000;

    /// The `openat` flag that closes the descriptor across an `exec`.
    ///
    /// Set on every descriptor this lane opens, so a descriptor cannot leak into a
    /// child process that is never meant to have it. Written in octal because the
    /// kernel's own header does, which keeps it comparable to that header by eye.
    pub(crate) const O_CLOEXEC: usize = 0o2_000_000;

    /// The `openat` flag that creates the file if it does not exist.
    ///
    /// Paired with [`WRITE_MODE`], which supplies the permissions a newly created
    /// file is given.
    pub(crate) const O_CREAT: usize = 0o100;

    /// The `openat` access mode for reading only.
    ///
    /// Zero, because the access mode occupies the low two bits of the flag word and
    /// read-only is the absence of both. It is named rather than left as a bare zero
    /// so an open's intent is legible at the call site.
    pub(crate) const O_RDONLY: usize = 0;

    /// The `openat` flag that truncates an existing file to zero length.
    ///
    /// Used with [`O_WRONLY`] so that writing a path replaces its contents rather
    /// than overwriting a prefix of them and leaving an older tail behind.
    pub(crate) const O_TRUNC: usize = 0o1_000;

    /// The `openat` access mode for writing only.
    ///
    /// One, the second of the two low bits of the flag word.
    pub(crate) const O_WRONLY: usize = 1;

    /// The `mmap` protection bit that permits instruction fetch.
    ///
    /// Four, the third of the protection bits. Only the lane that generates
    /// host instructions maps anything with it, and it is compiled
    /// unconditionally because `DESIGN.md` leaves the one `cfg` branch to the
    /// facade: what a crate carries is its own statement, and when it is
    /// linked in is the facade's.
    pub(crate) const PROT_EXEC: usize = 0x04;

    /// The `mmap` protection word that permits nothing.
    ///
    /// Zero, and it is the protection the guest's address space is first reserved
    /// with: the whole extent is claimed unreadable and unwritable, and only the
    /// part the guest actually owns is then made accessible. Reserving inaccessible
    /// first is what makes an out-of-range guest address fault rather than land on
    /// some other mapping.
    pub(crate) const PROT_NONE: usize = 0x00;

    /// The `mmap` protection bit that permits reading.
    pub(crate) const PROT_READ: usize = 0x01;

    /// The `mmap` protection bit that permits writing.
    ///
    /// Withheld from the extent described by [`PROTECT_ALIGNMENT`], which is how the
    /// guest's non-writable data is enforced by the hardware rather than by a test
    /// in the compiled lane.
    pub(crate) const PROT_WRITE: usize = 0x02;

    /// The permission bits a file created by this lane is given.
    ///
    /// Octal 666 is read and write for everyone, which the process umask then
    /// narrows; it is the mode a plain `creat` uses, so a file this lane creates is
    /// indistinguishable from one any other tool created. No execute bit is offered,
    /// because nothing this lane writes is a program.
    pub(crate) const WRITE_MODE: usize = 0o666;
}

/// The address width this backend's addressing modes form.
///
/// Four. A guest address is added to the memory base in a four-byte form, and
/// nothing here widens it, so an eight-byte access is refused at
/// [`crate::native::access`] rather than emitted as an addressing mode that
/// would drop the upper half.
///
/// It is named here so the restriction reads as a decision about this
/// machine and not as a number sitting in a filter.
pub const ADDRESSED_BYTES: u8 = 4;

/// The opcode extension digit that spells an add with a constant.
///
/// Zero, which is what the x86-64 group-1 encoding reserves for `add` in the
/// `/digit` field of its ModRM byte. It is the encoding's number and not a
/// choice, so it is named rather than written into the instruction stream as
/// a bare digit no reader could place.
pub const ADD_EXTENSION: u8 = 0;

/// The opcode extension digit that spells a bitwise and with a constant.
///
/// Four, from the same group-1 table as [`ADD_EXTENSION`].
pub const AND_EXTENSION: u8 = 4;

/// The host alignment one indivisible access of the widest PolyASM atomic width
/// needs, and therefore the alignment both memory bases already carry.
///
/// Eight bytes, written as the size of the widest atomic type, and never as
/// a literal so that widening that type carries the alignment with it. Both
/// guest memory bases are multiples of it, which is asserted at compile time
/// further down this file; that is what lets the guest address alone decide
/// whether an atomic is aligned, with no run-time test of the host base.
pub const ATOMIC_ALIGNMENT: usize = mem::size_of::<u64>();

/// How many bytes the displacement at the tail of a transfer occupies.
///
/// Four, written as the size of the type the distance is spelled in so that
/// widening that type carries the patch site with it. A branch is emitted
/// before its target has an address, and the patch reaches back exactly this
/// far from the end of the instruction, so the number the encoder subtracts
/// and the number [`crate::encode::Assembler::resolve`] writes are one
/// statement rather than two literals that could drift apart.
pub const DISPLACEMENT_BYTES: usize = mem::size_of::<i32>();

/// The host register a doubled-width step reads its second operand out of.
///
/// One, which is the second of [`HELD`]. A division and a widening multiply
/// both spend the accumulator and the register above it on their doubled
/// operand, so neither can name either of those as its other operand; this is
/// a third that is neither, and every body has already spilled it by the time
/// one of those steps is reached.
pub const PAIRED_OPERAND: u8 = 1;

/// The host register a doubled-width step leaves its high half in.
///
/// Two. It is the encoding's own answer and not a choice: the pair is the
/// accumulator and this one, so a division's remainder and a multiply's high
/// half are both read back from here.
pub const PAIRED_HIGH_HALF: u8 = 2;

/// The byte offset of the floating bank in the guest register file.
///
/// Read off [`crate::file::Region`] rather than derived a second time here.
/// The file's regions is four constants that had to agree with each
/// other by hand, and the one time they did not the host's dispatch pointer
/// is given the slot floating register zero already held. The map is a type
/// now: each region begins where the one before it ends, so this is a
/// question with one answer and this constant is where the encoder reads it.
///
/// The unreachable arm answers [`i32::MAX`], which is the same refusal
/// [`POINTER_BYTES`] makes of a stride no displacement could hold: an offset
/// that far out of range is refused by the encoder rather than quietly taken
/// for a reachable one.
pub const FLOATING_BANK_OFFSET: i32 =
    match crate::file::Region::Floating.offset().try_to_i32() {
        Some(offset) => offset,
        None => i32::MAX,
    };

/// The floating host register a second operand is read into.
///
/// One. Nothing is held in a floating host register across a step: the bank
/// is read out of the file and written back to it every time, which is what
/// lets a floating step run beside the integer cache without either knowing
/// about the other.
pub const FLOAT_OPERAND: u8 = 1;

/// The floating host register a mask or a third operand is built in.
///
/// Two. A sign mask has no place in the file and no constant pool to sit in,
/// so it is materialised through an integer register and moved here.
pub const FLOAT_MASK: u8 = 2;

/// The floating host register a step computes in.
///
/// Zero, and it is the one every floating step writes its answer into before
/// storing it back to the bank.
pub const FLOAT_SCRATCH: u8 = 0;

/// The sign bit of a double-precision value, as the mask that names it.
///
/// A negation exclusive-ors this in and an absolute value clears it, so the
/// one number serves both and neither writes a bit pattern nothing named.
pub const DOUBLE_SIGN_MASK: u64 = 1 << 63;

/// The sign bit of a single-precision value, as the mask that names it.
///
/// The bank keeps a single-precision value in the low half of a slot, so the
/// mask is the low half's sign bit and the half above it is left alone.
pub const SINGLE_SIGN_MASK: u64 = 1 << 31;

/// How many numbers one body descriptor carries.
///
/// Three: the byte the record's frames start at, how many bytes they take,
/// and the virtual size its program counters advance over. A caller hands
/// this machine a table of them, so the arity is part of the boundary rather
/// than an implementation detail.
pub const BODY_WORDS: usize = 3;

/// The host register the guest register file is entered through.
///
/// Seven is `rdi`, the first integer argument in the host calling
/// convention, so a compiled body receives the pointer to the guest register
/// file already in place and spends no instruction moving it. Pairing it
/// with [`MEMORY`] in the second argument register is what lets a body be
/// entered by an ordinary host call with no shim in between.
pub const FILE: u8 = 7;

/// The host register a kept frame stands in.
///
/// Five is `rbp`, the frame pointer the host ABI already reserves for this,
/// so a body that keeps a frame is walkable by an ordinary host unwinder and
/// a profiler can attribute its samples. It is callee-saved, which is why it
/// is not in [`HELD`]: a body that keeps a frame pays a prologue for it, and
/// a body that keeps none pays nothing.
pub const FRAME: u8 = 5;

/// Byte size of the whole PolyASM guest address space.
///
/// Every address a guest can name lies below this: the private stack ends at
/// [`PORTABLE_STACK_TOP`], the linear extent ends where the stack begins, and
/// the second spelling of a linear cell only sets one high bit that the
/// compiled lane masks off. Reserving the whole of it and admitting only what
/// the guest owns is what lets an address be resolved by addition alone.
pub const GUEST_ADDRESS_BYTES: usize = 1 << 32;

/// Byte size of one PolyASM guest page.
///
/// Sixty-four kibibytes. It is the unit this crate's own linear extent is
/// counted in: [`PORTABLE_MAX_MEMORY_PAGES`] is a page count and
/// [`crate::fixed::MemoryLayout`] captures an allocation by one. The wire
/// format no longer carries a page, having moved to a byte count that needs
/// no second unit to agree with, so the page survives here as the host's own
/// allocation unit and is named here rather than read out of a crate that no
/// longer declares it.
///
/// It is not [`::wasm_direct_core::page::PAGE_SIZE`], which is the host's
/// four-kibibyte virtual page. Substituting one for the other would size
/// every guest memory sixteen times too small.
pub const GUEST_PAGE_BYTES: usize = 65_536;

/// The guest register PolyASM's stack pointer lives in, as a register name.
///
/// `polyasm-format` states the number as a `usize` and a directive names a
/// register by a byte, so the spec's value is narrowed here to that width
/// rather than restated at it. [`Primitive::try_to_u8`] answers in a `const`
/// context, so the specification's constant is the only place the number is
/// written.
///
/// A name that did not fit a byte would be past the end of a bank only
/// [`REGISTER_NAME_WIDTH`] wide, so the unreachable arm answers that width:
/// it names no register, and a directive carrying it names nothing the guest
/// register file holds.
pub const GUEST_STACK_POINTER: u8 =
    match ::polyasm_format::executable::STACK_POINTER.try_to_u8() {
        Some(name) => name,
        None => REGISTER_NAME_WIDTH,
    };

/// The host registers a guest register can be held in.
///
/// Every one is caller-saved, so a body that enters nothing owes its caller
/// nothing and can be emitted with no prologue at all. That is the whole
/// reason the set is this one and not a wider one.
pub const HELD: [u8; 6] = [1, 2, 8, 9, 10, 11];

/// The widest argument or answer list any registered host call names.
///
/// Read from the closed syscall table rather than named again here, so a
/// call the table grows a longer signature for is still served by a fixed
/// array.
pub const HOST_CALL_WIDTH: usize = {
    let mut widest = 0;
    let mut index = 0;
    while index < syscall::DESCRIPTORS.len() {
        let descriptor = syscall::DESCRIPTORS[index];
        if descriptor.params().len() > widest {
            widest = descriptor.params().len();
        }
        if descriptor.returns().len() > widest {
            widest = descriptor.returns().len();
        }
        index += 1;
    }
    widest
};

/// The host register the host dispatcher is handed its ordinal in.
///
/// Two, the second of [`HELD`]. It is not one of [`INDIRECT_ARGUMENT`]'s
/// neighbours by accident: a body enters the host dispatcher with the file in
/// the first argument register and the guest memory in the second, so this is
/// the third, and the dispatcher is therefore an ordinary `extern "C"`
/// function of three arguments rather than something that has to be written in
/// assembly to reach a register the C convention does not name. The indirect
/// shim is written in assembly and so is free to take the first of [`HELD`]
/// instead; the two must differ, because that shim uses this register to
/// index the table it searches.
pub const HOST_CALL_ORDINAL: u8 = HELD[1];

/// The host register the indirect dispatcher is handed a counter in.
///
/// One, which is the first of [`HELD`]. Any of them serves: the shim is
/// entered with the cache already spilled, so no guest register stands in a
/// host one and every caller-saved register is free. One of [`HELD`] is named
/// here, and no register of its own, so that the shim's contract costs the
/// cache nothing.
pub const INDIRECT_ARGUMENT: u8 = HELD[0];

/// The host register the guest linear memory is entered through.
///
/// Six is `rsi`, the second integer argument in the host calling convention,
/// so the base of guest linear memory arrives alongside [`FILE`] with no
/// setup. Every guest load and store is emitted relative to this register,
/// which is what keeps guest addressing a base-plus-offset form rather than
/// an absolute one.
pub const MEMORY: u8 = 6;

/// The opcode extension digit that spells a two's-complement negation.
///
/// Three, from the x86-64 group-3 table, which is a different table from the
/// one [`ADD_EXTENSION`] names: group three holds the one-operand forms, so a
/// digit from it is never interchangeable with a group-one digit even though
/// both ride in the same ModRM field.
pub const NEGATE_EXTENSION: u8 = 3;

/// The opcode extension digit that spells a rotation towards the high bits.
///
/// Zero, from the same group-2 table as [`SHIFT_LEFT_EXTENSION`]. It shares a
/// digit with [`ADD_EXTENSION`] and means nothing like it, which is why the
/// two are named apart.
pub const ROTATE_LEFT_EXTENSION: u8 = 0;

/// The opcode extension digit that spells a rotation towards the low bits.
///
/// One, from the same group-2 table as [`SHIFT_LEFT_EXTENSION`].
pub const ROTATE_RIGHT_EXTENSION: u8 = 1;

/// The host register a shift reads its count out of.
///
/// One, which is the second of [`HELD`]. The variable-count shift encoding
/// reads its count from the low byte of this register and from nowhere else,
/// so every caller fills it first.
pub const SHIFT_COUNT: u8 = 1;

/// The opcode extension digit that spells a bitwise complement.
///
/// Two, from the same group-3 table as [`NEGATE_EXTENSION`].
pub const NOT_EXTENSION: u8 = 2;

/// The position a bit scan is made to answer when its operand is zero.
///
/// Minus one, and it is arithmetic: the
/// leading-zero count is `width - 1` minus the position of the highest set bit,
/// and minus one is the position that makes that subtraction answer the full
/// width, which is what a word with no set bit has to count. A scan writes
/// nothing at all for a zero operand, so this is moved in by the conditional
/// move that follows it.
pub const SCAN_ANSWER_FOR_ZERO: i64 = -1;

/// The opcode extension digit that spells a bitwise or with a constant.
///
/// One, from the same group-1 table as [`ADD_EXTENSION`].
pub const OR_EXTENSION: u8 = 1;

/// Bytes one preserved register occupies in a frame.
///
/// Eight, the width of a guest register, narrowed to the width a
/// displacement is spelled in. It is the specification's own stride and not
/// a literal, so the width a frame steps by is written in one place.
///
/// A stride past a displacement's range would be a frame no instruction
/// could address, so the unreachable arm answers [`i32::MAX`]: a
/// displacement that far out of range is refused by the encoder rather than
/// silently taken for a small one.
pub const POINTER_BYTES: i32 =
    match ::polyasm_format::executable::STACK_SLOT_BYTES.try_to_i32() {
        Some(bytes) => bytes,
        None => i32::MAX,
    };

/// Largest linear-memory page count that leaves the private stack disjoint.
///
/// The linear extent begins at zero and the stack begins at
/// [`PORTABLE_STACK_BASE`], so the linear extent may hold exactly as many
/// pages as fit below that base: 0xff7f_0000 divided by the guest page size.
/// That is 65,407 rather than the full 65,536 a thirty-two-bit space would
/// hold, and the difference is precisely the eight mebibytes the stack takes.
/// The identity is asserted at compile time just below, so the three values
/// cannot be changed out of step.
pub const PORTABLE_MAX_MEMORY_PAGES: u32 = 65_407;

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

/// Exclusive stack end, with one virtual page left above it as a guard.
///
/// 0xffff_0000 rather than 0x1_0000_0000: the last sixty-four kibibytes of
/// the thirty-two-bit space are deliberately left out, so a stack that runs
/// past its top lands in unmapped space and faults instead of wrapping to
/// address zero. Keeping it below `u32::MAX` is asserted at compile time
/// further down this file.
pub const PORTABLE_STACK_TOP: u64 = 0xffff_0000;

/// The width a guest register name is spelled in.
///
/// Thirty-two, the register-set width `polyasm-format` publishes, narrowed to
/// the byte a directive names a register by. Every register name this machine
/// handles fits in a byte because the bank is this wide, and stating that here
/// is what lets [`GUEST_STACK_POINTER`] be derived rather than restated.
pub const REGISTER_NAME_WIDTH: u8 = 32;

/// The first guest register of PolyASM's callee-saved bank.
///
/// Sixteen. The bank is the upper half of the register set, and the saved-set
/// bit `n` a frame carries names register `SAVED_BANK_FIRST + n`. It is the
/// specification's split and not a choice made here.
pub const SAVED_BANK_FIRST: u8 = 16;

/// How many registers the callee-saved bank holds.
///
/// Sixteen, the upper half of the thirty-two-register set, which is also how
/// many bits of a saved set can ever be meaningful. A walk over more bits
/// would read past the bank the specification names.
pub const SAVED_BANK_WIDTH: u8 = 16;

/// The saved-register set of a frame that preserves nothing.
///
/// An empty bit set, which is a value and not an absence: PolyASM's plain
/// `PushFrame` and `StackAlloc32` open a frame that saves no register, and
/// that is something they say rather than something they leave unsaid.
pub const SAVES_NOTHING: u32 = 0;

/// Every body this crate writes, in record order.
///
/// The order is the one the executable format requires of a name table:
/// strictly ascending by name, so a record number is the position of its name
/// in that order. Each body is named for the shape it exercises (a copy of one
/// word, an allocation of one page, a call that yields) rather than for
/// anything a separate harness measures, because what this crate writes is
/// machine code for a shape and nothing here depends on what is timed
/// elsewhere.
pub const SCENARIOS: &[Named] = &[
    Named {
        name: "allocate-one-cache-line-uninitialized",
        scenario: Scenario::Malloc {
            bytes: 64,
            repeats: 1,
            zeroed: false,
        },
    },
    Named {
        name: "allocate-one-cache-line-uninitialized-in-loop",
        scenario: Scenario::Malloc {
            bytes: 64,
            repeats: 1000,
            zeroed: false,
        },
    },
    Named {
        name: "allocate-one-cache-line-zeroed",
        scenario: Scenario::Malloc {
            bytes: 64,
            repeats: 1,
            zeroed: true,
        },
    },
    Named {
        name: "allocate-one-cache-line-zeroed-in-loop",
        scenario: Scenario::Malloc {
            bytes: 64,
            repeats: 1000,
            zeroed: true,
        },
    },
    Named {
        name: "allocate-one-page-uninitialized",
        scenario: Scenario::Malloc {
            bytes: 4096,
            repeats: 1,
            zeroed: false,
        },
    },
    Named {
        name: "allocate-one-page-uninitialized-in-loop",
        scenario: Scenario::Malloc {
            bytes: 4096,
            repeats: 1000,
            zeroed: false,
        },
    },
    Named {
        name: "allocate-one-page-zeroed",
        scenario: Scenario::Malloc {
            bytes: 4096,
            repeats: 1,
            zeroed: true,
        },
    },
    Named {
        name: "allocate-one-page-zeroed-in-loop",
        scenario: Scenario::Malloc {
            bytes: 4096,
            repeats: 1000,
            zeroed: true,
        },
    },
    Named {
        name: "allocate-one-word-uninitialized",
        scenario: Scenario::Malloc {
            bytes: 8,
            repeats: 1,
            zeroed: false,
        },
    },
    Named {
        name: "allocate-one-word-uninitialized-in-loop",
        scenario: Scenario::Malloc {
            bytes: 8,
            repeats: 1000,
            zeroed: false,
        },
    },
    Named {
        name: "allocate-one-word-zeroed",
        scenario: Scenario::Malloc {
            bytes: 8,
            repeats: 1,
            zeroed: true,
        },
    },
    Named {
        name: "allocate-one-word-zeroed-in-loop",
        scenario: Scenario::Malloc {
            bytes: 8,
            repeats: 1000,
            zeroed: true,
        },
    },
    Named {
        name: "allocate-zero-bytes-uninitialized",
        scenario: Scenario::Malloc {
            bytes: 0,
            repeats: 1,
            zeroed: false,
        },
    },
    Named {
        name: "allocate-zero-bytes-uninitialized-in-loop",
        scenario: Scenario::Malloc {
            bytes: 0,
            repeats: 1000,
            zeroed: false,
        },
    },
    Named {
        name: "allocate-zero-bytes-zeroed",
        scenario: Scenario::Malloc {
            bytes: 0,
            repeats: 1,
            zeroed: true,
        },
    },
    Named {
        name: "allocate-zero-bytes-zeroed-in-loop",
        scenario: Scenario::Malloc {
            bytes: 0,
            repeats: 1000,
            zeroed: true,
        },
    },
    Named {
        name: "constant-return",
        scenario: Scenario::Noop,
    },
    Named {
        name: "copy-one-cache-line",
        scenario: Scenario::Copy {
            bytes: 64,
            repeats: 1,
        },
    },
    Named {
        name: "copy-one-cache-line-in-loop",
        scenario: Scenario::Copy {
            bytes: 64,
            repeats: 1000,
        },
    },
    Named {
        name: "copy-one-page",
        scenario: Scenario::Copy {
            bytes: 4096,
            repeats: 1,
        },
    },
    Named {
        name: "copy-one-page-in-loop",
        scenario: Scenario::Copy {
            bytes: 4096,
            repeats: 1000,
        },
    },
    Named {
        name: "copy-one-word",
        scenario: Scenario::Copy {
            bytes: 8,
            repeats: 1,
        },
    },
    Named {
        name: "copy-one-word-in-loop",
        scenario: Scenario::Copy {
            bytes: 8,
            repeats: 1000,
        },
    },
    Named {
        name: "host-timed-op-call",
        scenario: Scenario::YieldNowByHost,
    },
];

/// The host register a status is answered in, and the only scratch.
///
/// Zero is `rax`, which the host calling convention already designates as
/// the return register, so a body's status needs no move to reach its
/// caller. It doubles as the emitter's one scratch register: reserving
/// exactly one, and the one that is already clobbered by every call, is what
/// leaves [`HELD`] as wide as it is.
pub const SCRATCH: u8 = 0;

/// Registers one selected step carries.
///
/// Three, the widest register schema this machine's instructions use: a
/// destination and two operands. `polyasm-format`'s own step carries its
/// full schema width and a selection copies only what an instruction here can
/// name, so this is a property of this target rather than of the format.
pub const SELECTED_REGISTERS: usize = 3;

/// Selections one step can produce.
///
/// Two. A step selects to one instruction except an immediate this machine
/// cannot fold, which places the constant and then combines. It is a
/// multiplier for sizing a caller's buffer, so a selection that learns a
/// third form raises this one number rather than every call site.
pub const SELECTIONS_PER_STEP: usize = 2;

/// The single discipline every atomic PolyASM access shares: one sequentially
/// consistent total order over the whole fixed guest memory.
///
/// PolyASM's atomics carry no per-access ordering, so there is one ordering
/// and it is the strongest one. That is what makes a guest's observed
/// interleaving the same on every host: a weaker default would let two hosts
/// disagree about an order the guest never specified, and no guest could then
/// be reasoned about portably. Naming it once means no access site can pick a
/// different one.
pub const SEQ_CST: AccessMode = AccessMode::AtomicSeqCst;

/// The opcode extension digit that spells a left shift by a constant.
///
/// Four, from the x86-64 group-2 table, which is the shift table and neither
/// of the two the other extension digits here come from.
pub const SHIFT_LEFT_EXTENSION: u8 = 4;

/// The opcode extension digit that spells an arithmetic right shift by a
/// constant.
///
/// Seven, from the same group-2 table as [`SHIFT_LEFT_EXTENSION`]. It keeps
/// the sign bit, which is what separates it from
/// [`SHIFT_RIGHT_LOGICAL_EXTENSION`].
pub const SHIFT_RIGHT_ARITHMETIC_EXTENSION: u8 = 7;

/// The opcode extension digit that spells a logical right shift by a constant.
///
/// Five, from the same group-2 table as [`SHIFT_LEFT_EXTENSION`]. It shifts
/// zeroes in.
pub const SHIFT_RIGHT_LOGICAL_EXTENSION: u8 = 5;

/// Bits a thirty-two-bit runtime value carries.
///
/// A [`crate::value::Value`] holds every width in one `u64`, so a narrow type
/// has to say which half of it is its own. The canonical form of a
/// thirty-two-bit value is the low half with the upper half zero, which is
/// what lets two values of the same type be compared as their bits.
///
/// It is written as a mask and not taken by narrowing to `u32` and widening
/// back, because a mask says that the upper half is being dropped on purpose
/// where a narrowing says only that it did not fit.
pub const SINGLE_WIDTH_VALUE_MASK: u64 = 0xffff_ffff;

/// The host register that is the stack pointer.
///
/// Four is `rsp`. It is named here rather than left implicit because the
/// emitter writes push and pop forms by register number like any other
/// instruction, and a mistaken number here would silently corrupt the host
/// stack instead of failing.
pub const STACK: u8 = 4;

/// The bytes one entry of the flat step table occupies.
///
/// Sixteen is what the entry's fields sum to (kind, auxiliary opcode, the
/// register operands and one immediate), and it is a power of two, so the
/// address of step `n` is an index shifted rather than multiplied and no entry
/// straddles a cache line boundary it need not. The table is written into a
/// slice the caller lends, so the writer and every reader have to agree on this
/// stride exactly; naming it once is what makes that agreement structural.
pub const STEP_BYTES: usize = 16;

/// The opcode extension digit that spells a subtract with a constant.
///
/// Five, from the same group-1 table as [`ADD_EXTENSION`]. It is what a frame
/// opening uses to move the guest stack pointer down.
pub const SUBTRACT_EXTENSION: u8 = 5;

/// The byte offset of the vector bank in the guest register file.
///
/// Five hundred and twelve, read off [`crate::file::Region`]: directly above
/// the floating bank, which is directly above the integer bank.
///
/// It sits there and not above the dispatch pointers, and the reason is the
/// one a real collision already taught this file. The banks are guest state
/// and the dispatch pointers are addresses the host installs, and every
/// number a caller may move belongs above every number the format fixes.
/// Putting the vector bank above the pointers would have cost nothing today,
/// because the slot after them is already aligned for it, and it would make
/// the bank's offset depend on the *default* of two options a caller may
/// raise. A caller that raised them would then have moved a host pointer into
/// the middle of a bank the guest writes, which is precisely the failure the
/// host dispatch slot's old default of thirty-two already caused against
/// floating register zero. A constant whose correctness rests on another
/// option's default is not a constant.
///
/// What it costs instead is that the two dispatch slots sit above it, which
/// is a default and not a layout: nothing derives from them.
///
/// The unreachable arm answers [`i32::MAX`] for the same reason
/// [`FLOATING_BANK_OFFSET`] does.
pub const VECTOR_BANK_OFFSET: i32 =
    match crate::file::Region::Vector.offset().try_to_i32() {
        Some(offset) => offset,
        None => i32::MAX,
    };

/// Bytes one register of the vector bank occupies.
///
/// Sixteen, which is the narrowest vector this machine's instruction set
/// names. It is stated apart from [`WORD_BYTES`] because the two are
/// different facts that happen to be powers of the same two: a scalar slot is
/// as wide as a guest word and a vector slot as wide as a vector.
pub const VECTOR_BYTES: u8 = 16;

/// The vector host register a second whole vector is read into.
///
/// The same physical register [`FLOAT_OPERAND`] names, and derived from it
/// for the reason [`VECTOR_SCRATCH`] is derived from [`FLOAT_SCRATCH`]: it is
/// that register named at a different width, and nothing is held in either
/// across a step.
pub const VECTOR_OPERAND: u8 = FLOAT_OPERAND;

/// The vector host register a whole vector is moved through.
///
/// The same physical register [`FLOAT_SCRATCH`] names, and derived from it
/// rather than written again, because it is that register named at a
/// different width. Nothing is held in a vector host register across a step,
/// so a vector move and a scalar float move never want it at once. Naming it
/// twice would let the two drift and leave a vector step reading the half a
/// scalar step wrote.
pub const VECTOR_SCRATCH: u8 = FLOAT_SCRATCH;

/// Bytes one guest register occupies when a frame preserves it.
///
/// Eight, stated as an access width because that is the shape the store and
/// the load that move it are given.
pub const WORD_BYTES: u8 = 8;

/// The opcode extension digit that spells a bitwise exclusive-or with a
/// constant.
///
/// Six, from the same group-1 table as [`ADD_EXTENSION`].
pub const XOR_EXTENSION: u8 = 6;

/// The guest register a counted loop keeps its trip count in.
///
/// It is guest register zero because that is also the register a record
/// answers in: a scenario that counts down to zero leaves its answer where
/// the ABI already expects to find it, so the loop needs no closing move.
pub(crate) const COUNTER: u8 = 0;

/// The guest register a scenario's writing cursor lives in.
///
/// The last of the seven registers the body shapes claim, paired with
/// [`SOURCE`] one below it so a copy reads its two cursors from adjacent
/// numbers. The scenarios take registers 0 through 6 and no more, which
/// keeps every body inside the smallest register file any machine here
/// declares.
pub(crate) const DESTINATION: u8 = 6;

/// The guest register an inner loop compares its byte offset against.
///
/// The byte length of the region being walked, held opposite [`OFFSET`]
/// exactly as [`LIMIT`] is held opposite [`COUNTER`]. Keeping the bound in a
/// register rather than re-materialising it each turn is what makes the
/// inner loop a compare and a branch and nothing else.
pub(crate) const EXTENT: u8 = 3;

/// How a comparison answers when it does not hold.
///
/// Zero. Every comparison this machine executes answers into a guest
/// register, and a branch reads the same register back, so the two ends of
/// that agreement are spelled once here, for both ends.
pub(crate) const FALSE: u64 = 0;

/// The fewest registers a cache can hold and still spell every step.
///
/// A step that reads two registers and writes a third needs three at once:
/// evicting either operand to make room for the destination would spill the
/// value the step is about to read. A machine that answers fewer than this in
/// its capabilities is held to three anyway, because the alternative is
/// refusing every three-operand step, which is to say almost every step. This
/// is a consequence of what a step is, not a limit chosen here.
pub(crate) const FLOOR: usize = 3;

/// The guest register a counted loop compares its trip count against.
///
/// The repeat count the scenario is built with, held next to [`COUNTER`] so
/// the loop's compare reads two adjacent registers. It is a register rather
/// than an immediate because the same emitted body serves every repeat count
/// the scenario table names.
pub(crate) const LIMIT: u8 = 1;

/// The bytes one byte-wide guest access touches.
///
/// One. PolyASM spells a byte load and a byte store as their own opcodes, so
/// the width is fixed by the instruction rather than read off an operand.
pub(crate) const NARROW_ACCESS_BYTES: usize = 1;

/// The guest register an inner loop keeps its byte offset in.
///
/// The distance walked into the region so far, in bytes rather than in
/// elements, so the cursor arithmetic is an addition and the bound check
/// against [`EXTENT`] is a comparison of two byte counts with no scaling in
/// between.
pub(crate) const OFFSET: u8 = 2;

/// The guest register a record answers through.
///
/// Zero, the first of the calling convention's registers: a record that
/// returns leaves its answer there and this machine reads it from there, so a
/// return is a read of one named register rather than of an arbitrary one.
pub(crate) const RETURNED: u8 = 0;

/// The guest register a scenario's reading cursor lives in.
///
/// Held one below [`DESTINATION`] so a copy's two cursors are adjacent
/// register numbers, which keeps the emitted body's register operands
/// readable when the encoding is being checked by hand.
pub(crate) const SOURCE: u8 = 5;

/// The bytes at the top of the private stack that a reset always scrubs.
///
/// `reset_stack` zeroes from the lowest offset the last call dirtied, and
/// this is the floor on that range: even a call that reported dirtying
/// nothing has its top four kibibytes cleared. That covers the frames a
/// shallow call leaves behind without the cost of scrubbing the whole
/// eight-megabyte stack, and it is one host page, so the scrub touches one
/// page worth of lines and no more.
pub(crate) const STACK_RESET_WINDOW: usize = 4 * 1024;

/// The widest register list one decoded instruction names.
///
/// Three, which is the widest operand layout PolyASM spells: a destination
/// and two sources. Every instruction this machine executes is read into a
/// list of this width, so a layout naming a fourth register fails to decode
/// rather than being silently truncated.
pub(crate) const STEP_REGISTERS: usize = 3;

/// How a comparison answers when it holds.
///
/// One, and not "any nonzero": a comparison this machine executes writes
/// exactly this value, so a guest reading the register back sees one of two
/// values rather than one of `2^64`.
pub(crate) const TRUE: u64 = 1;

/// The guest register one copied or stored word passes through.
///
/// A copy loads into this register and stores out of it, so it is the single
/// point where the moved bytes are live. Naming it once keeps the load and
/// the store of a copy from having to agree by coincidence.
pub(crate) const VALUE: u8 = 4;

/// Holds the linear extent, the guest page and the stack base to one
/// arithmetic: the extent is exactly the whole run of pages below the stack.
///
/// The prose above states this identity, and prose alone would let one of the
/// three be changed while the other two stayed as they are. A linear extent
/// one page too long would overlap the private stack, which is the one thing
/// guest code must not be able to reach.
const _: () = assert!(match (
    PORTABLE_MAX_MEMORY_PAGES.try_to_usize(),
    PORTABLE_STACK_BASE.try_to_usize(),
) {
    (Some(pages), Some(base)) => match pages.checked_mul(GUEST_PAGE_BYTES) {
        Some(bytes) => bytes == base,
        None => false,
    },
    _ => false,
});

/// Holds the stack to the top of the guest space, one guard page below the
/// end, so that a runaway stack faults instead of wrapping into page zero.
const _: () = assert!(match (
    PORTABLE_STACK_TOP.try_to_usize(),
    PORTABLE_STACK_BASE.try_to_usize()
) {
    (Some(top), Some(base)) => match base.checked_add(PORTABLE_STACK_BYTES) {
        Some(end) => end == top,
        None => false,
    },
    _ => false,
});
