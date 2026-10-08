//! Every constant this crate defines.
//!
//! The instruction set is not defined here: it is
//! [`::polytime_machine_ebpf::consts`], because the words this machine runs are
//! the words that crate writes and the two must not drift. What is here is the
//! other half of that encoding (the masks that read a field back out of an
//! opcode byte) together with the three numbers a userspace run needs and the
//! kernel never states, because in the kernel they are the verifier's to
//! fix, with no caller choosing them.

/// How many registers one eBPF program holds, counting the frame pointer.
///
/// Eleven, which is the instruction set's number and not this machine's: the
/// register field of a word is four bits and `r10` is the last one named. It
/// is [`::polytime_machine_ebpf::consts::REGISTERS`] in the width an index
/// takes, and it is here rather than derived at each site so that no
/// conversion of it can be written differently in two places.
///
/// The independent guest owns all ten writable registers. Native instructions
/// read every operand before writing results and reserve no scratch register.
/// The eleventh register is the immutable frame pointer used by adopted BPF.
pub const MACHINE_REGISTERS: usize = {
    use ::wasm_direct_core::primitive::ShortPrimitive;
    ::polytime_machine_ebpf::consts::REGISTERS.to_usize()
};

/// Fixed native word count of the counted forward-copy expansion.
pub(crate) const COPY_WORDS: usize = 21;
/// Three argument snapshots and four preserved working registers.
pub(crate) const COPY_SCRATCH_BYTES: u32 = 7 * 8;

/// Upper bound for a preserved signed high-product expansion.
pub(crate) const PRODUCT_CAPACITY: usize = 96;
/// Two input snapshots, six working registers and one result.
pub(crate) const PRODUCT_SCRATCH_BYTES: u32 = 9 * 8;

/// How many registers a suspended caller has to have kept for it.
///
/// Four, `r6` through `r9`, and it is the distance between the two ends the
/// instruction set names rather than a number of its own: a count written
/// here would be a third statement of where the register file divides, and
/// the two it is derived from are
/// [`::polytime_machine_ebpf::consts::FIRST_PRESERVED`] and
/// [`::polytime_machine_ebpf::consts::FRAME_POINTER`].
///
/// It is a `usize` for the reason [`MACHINE_REGISTERS`] is: it is the length
/// of the array a frame keeps them in, while the two ends are register names
/// and stay as narrow as a register field.
pub const PRESERVED_REGISTERS: usize = {
    use ::wasm_direct_core::primitive::ShortPrimitive;
    ::polytime_machine_ebpf::consts::FRAME_POINTER
        .saturating_sub(::polytime_machine_ebpf::consts::FIRST_PRESERVED)
        .to_usize()
};

/// Whether a byte swap is the one word that reverses on every runtime.
///
/// True, for the reason [`SIGNED_DIVISION`] is true: the question is which
/// revision the runtime implements and the runtime is [`crate::run`], which
/// reads `bswap` as [`crate::run::Order::Reversed`] and reverses the bytes
/// whatever order this host holds them in.
///
/// Unlike [`SIGN_EXTENDING_LOADS`] this is not only a length. The two words
/// the kernel machine falls back to name the order the bytes are to be left
/// in, so which of them reverses depends on the host; `bswap` names the
/// reversal and depends on nothing.
pub const BYTE_SWAP: bool = true;

/// The mask that reads an opcode's instruction class.
///
/// The low three bits. Every other field of an opcode byte is read only after
/// the class says which fields it has.
pub const CLASS: u8 = 0x07;

/// How many bits one double-word byte-order conversion turns.
///
/// Sixty-four. The eBPF byte-swap family names its width in bits and the
/// width is read in a `match`, where a pattern can only be a constant, so
/// each of the three widths has a name that says what it counts.
pub const DOUBLE_WORD_BITS: u32 = u64::BITS;

/// The bytes one userspace call frame reserves.
///
/// Sixteen kibibytes. The kernel's five hundred and twelve is the verifier's
/// number and nothing in the instruction set asks for it, so a userspace run
/// takes a frame a real body fits in. It is a default a caller may raise or
/// lower, which is the whole difference this machine is here to show.
pub const FRAME_BYTES: u32 = 16 << 10;

/// How many bits one half-word byte-order conversion turns.
pub const HALF_WORD_BITS: u32 = u16::BITS;

/// The widest argument or answer list any registered host call names.
///
/// Read from the closed syscall table rather than chosen, so the fixed array
/// a handshake buffers through is as wide as the table asks and no wider.
pub const HOST_CALL_WIDTH: usize = {
    let mut widest = 0;
    let mut index = 0;
    while index < ::polyasm_format::syscall::DESCRIPTORS.len() {
        let descriptor = ::polyasm_format::syscall::DESCRIPTORS[index];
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

/// The mask that reads an access's addressing mode.
///
/// The high three bits, which is where a plain access and an atomic one
/// differ.
pub const MODE: u8 = 0xe0;

/// The mask that reads an arithmetic or transfer operation.
///
/// The high nibble.
pub const OPERATION: u8 = 0xf0;

/// Whether a narrow load is spelled as the one word that widens it.
///
/// True, for the reason [`SIGNED_DIVISION`] is true: it asks which revision
/// of the instruction set the runtime implements, and the runtime is
/// [`crate::run`], which reads `BPF_MEMSX` and widens by the value's own top
/// bit. The kernel machine leaves it false because it writes for whichever
/// kernel a caller has, and nothing in this crate has to guess.
///
/// It changes no answer. A signed narrow load spelled the long way is the
/// plain load and a shift pair, and the two leave the same sixty-four bits in
/// the same register, which is what
/// `a_signed_narrow_load_answers_the_same_number_at_one_word_and_at_three`
/// reads back out of a run under each policy.
pub const SIGN_EXTENDING_LOADS: bool = true;

/// Whether a signed divide or remainder can be spelled at all.
///
/// True, and this is one of the two places the machines sharing this
/// instruction set answer differently about the same instruction: whether a
/// signed divide exists is a question about which revision of the set the
/// runtime implements, and the runtime is the one in this crate.
pub const SIGNED_DIVISION: bool = true;

/// The mask that reads an access's size.
///
/// Bits three and four.
pub const SIZE: u8 = 0x18;

/// The mask that reads which operand form an instruction chose.
///
/// One bit, set where the right operand is a second register and clear where
/// it is the instruction's own immediate.
pub const SOURCE: u8 = 0x08;

/// How many bits one word byte-order conversion turns.
pub const WORD_BITS: u32 = u32::BITS;

/// The packet envelope of the independent native instruction set.
///
/// One word for the twenty PolyASM packet tags: the offset halfword holds the
/// exact PolyASM opcode tag, the register byte holds answer and context, and
/// the immediate holds an absolute displacement or an indirect register name.
/// The encoding lives outside the Linux eBPF vocabulary and apart from every
/// helper.
pub(crate) const NATIVE_PACKET: u8 = 0xf8;

/// The userspace `PacketDataRange` word, outside Linux's LD vocabulary.
///
/// The register byte names answer/start; the offset is
/// [`PACKET_RANGE_MARKER`]` | end` and the immediate holds the exact unsigned
/// u32 prefix.
pub(crate) const NATIVE_PACKET_RANGE: u8 = 0xe8;

/// The high bits of a `PacketDataRange` word's offset.
///
/// A raw Linux opcode sweep and a malformed word miss this marker and end the
/// run with an error.
pub(crate) const PACKET_RANGE_MARKER: i16 = 0x1500;

/// The native private-load word.
pub(crate) const RESTORE: u8 = 0xc8;

/// How many section headers an adopted eBPF object holds at most.
pub(crate) const SECTION_LIMIT: usize = 32;

/// The native private-store word.
pub(crate) const SPILL: u8 = 0xd8;

/// Registers a host operation writes its answers to, in signature order.
pub(crate) const HOST_ANSWER_REGISTERS: [crate::machine::BpfRegister; 6] = [
    crate::machine::BpfRegister::R0,
    crate::machine::BpfRegister::R1,
    crate::machine::BpfRegister::R2,
    crate::machine::BpfRegister::R3,
    crate::machine::BpfRegister::R4,
    crate::machine::BpfRegister::R5,
];

/// Registers a host operation reads its arguments from, in signature order.
pub(crate) const HOST_ARGUMENT_REGISTERS: [crate::machine::BpfRegister; 5] = [
    crate::machine::BpfRegister::R1,
    crate::machine::BpfRegister::R2,
    crate::machine::BpfRegister::R3,
    crate::machine::BpfRegister::R4,
    crate::machine::BpfRegister::R5,
];

/// Registers an eBPF callee preserves for its caller.
pub(crate) const PRESERVED_REGISTER_NAMES: [crate::machine::BpfRegister;
    PRESERVED_REGISTERS] = [
    crate::machine::BpfRegister::R6,
    crate::machine::BpfRegister::R7,
    crate::machine::BpfRegister::R8,
    crate::machine::BpfRegister::R9,
];
