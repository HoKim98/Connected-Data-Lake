//! The numbers this crate carries that no other statement answers.
//!
//! What is left here is two kinds of thing, and neither of them is a register
//! and neither of them is the kernel's. The widths the guest register file is
//! laid out in, which `polyasm-format` states and this file narrows to the
//! type that holds them; and the two spans a lane scrubs or seats within.
//!
//! # Why no register stands here
//!
//! One register assignment used to be most of this file: which host register
//! the guest file was entered through, which carried linear memory, which ones
//! a guest register could be held in, and which opcode extension digit spelled
//! each arithmetic operation. Every one of those was a `u8`, so a site that
//! wanted the memory base and wrote the file's number instead was a program
//! that compiled and ran wrong.
//!
//! They are [`crate::arch::x86_64`]'s now, where a register is a
//! [`crate::arch::x86_64::Register`] and an extension digit is one of the
//! closed enums beside it. Nothing outside that module can name either by
//! writing a number, because the type that carries the number has no public
//! slot; and a second architecture states its own assignment rather than
//! inheriting x86-64's under a name that never said which chip it meant.
//!
//! # Why no kernel table stands here either
//!
//! The system call numbers, the `mmap` flag words, the protection bits, the
//! `openat` flags, the clock id and the creation mode were all here for the
//! same reason the registers were: they were numbers, and a file of numbers
//! attracts numbers. They are [`crate::sys::linux`]'s now, because every one
//! of them is read off the kernel's own headers and a different system on the
//! same processor answers none of them. A second system states its own table
//! beside that module rather than inheriting Linux's under a name that never
//! said which kernel it meant.

use wasm_direct_core::{atomic::AccessMode, primitive::Primitive};

use core::mem;

use ::polyasm_format::syscall;

/// The host alignment one indivisible access of the widest PolyASM atomic width
/// needs, and therefore the alignment both memory bases carry.
///
/// Eight bytes, written as the size of the widest atomic type, and never as
/// a literal so that widening that type carries the alignment with it. Both
/// guest memory bases are multiples of it, which is what lets the guest
/// address alone decide whether an atomic is aligned, with no run-time test
/// of the host base.
pub const ATOMIC_ALIGNMENT: usize = mem::size_of::<u64>();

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

/// The width a guest register name is spelled in.
///
/// The register-set width `polyasm-format` publishes, narrowed to the byte a
/// directive names a register by. It is read off the specification and never
/// written beside it, so a bank the format widens is a bank this file follows
/// rather than a second number that has to be changed to match.
///
/// A width that did not fit a byte would name registers no directive could
/// reach, so the unreachable arm answers [`u8::MAX`]: a file that wide is
/// refused where it is laid out rather than silently truncated.
pub const REGISTER_NAME_WIDTH: u8 =
    match ::polyasm_format::executable::REGISTER_SET_WIDTH.try_to_u8() {
        Some(width) => width,
        None => u8::MAX,
    };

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

/// The window width at which every address is already at a window head.
///
/// Written as the size of the unit the code buffer is indexed in, so a
/// machine whose code is counted in something wider carries that width here
/// with it, and never as a bare one.
///
/// It is a width and not an off switch. A landing sought at this width is
/// already where it is asked to be and no gap is written, which is the
/// emission this machine made before a window was named; so the handle that
/// carries it has one kind of answer, a number of bytes, and a reader of it
/// never has to hold two.
pub const UNSEATED_WINDOW: usize = mem::size_of::<u8>();

/// Bytes one register of the vector bank occupies.
///
/// Sixteen, which is the narrowest vector PolyASM's packed rows name. It is
/// stated apart from [`WORD_BYTES`] because the two are different facts that
/// happen to be powers of the same two: a scalar slot is as wide as a guest
/// word and a vector slot as wide as a vector.
pub const VECTOR_BYTES: u8 = 16;

/// Bytes one guest register occupies in the file and in a frame.
///
/// The specification's own stack slot, narrowed to the width an access is
/// spelled in. It is read off `polyasm-format` and never written beside it,
/// so the stride a frame steps by and the stride the file is laid out in are
/// one statement.
///
/// A slot too wide to name in a byte would be an access no width here spells,
/// so the unreachable arm answers [`u8::MAX`]: the layout is refused where it
/// is computed rather than quietly folded to a narrower stride.
pub const WORD_BYTES: u8 =
    match ::polyasm_format::executable::STACK_SLOT_BYTES.try_to_u8() {
        Some(bytes) => bytes,
        None => u8::MAX,
    };

/// The bytes at the top of the private stack that a reset always scrubs.
///
/// `reset_stack` zeroes from the lowest offset the last call dirtied, and
/// this is the floor on that range: even a call that reported dirtying
/// nothing has its top four kibibytes cleared. That covers the frames a
/// shallow call leaves behind without the cost of scrubbing the whole
/// eight-megabyte stack, and it is one host page, so the scrub touches one
/// page worth of lines and no more.
pub(crate) const STACK_RESET_WINDOW: usize = 4 * 1024;
