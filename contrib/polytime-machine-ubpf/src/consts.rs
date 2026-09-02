//! Every constant this crate defines.
//!
//! The instruction set is not defined here: it is
//! [`::polytime_machine_ebpf::consts`], because the words this machine runs are
//! the words that crate writes and the two must not drift. What is here is the
//! other half of that encoding (the masks that read a field back out of an
//! opcode byte) together with the three numbers a userspace run needs and the
//! kernel never states, because in the kernel they are the verifier's to
//! fix, with no caller choosing them.

/// Whether every loop in a body must be shown to end before it is taken.
///
/// False. There is no verifier above a userspace run, so nothing has to be
/// proved before a body is admitted, and a loop that never ends is a question
/// the `loops` plugin answers rather than this machine. It is the
/// counterpart of `polytime-machine-ebpf`'s answer of `true`, and the two
/// answers are now the whole of that difference: both are read into
/// [`::polytime_core::capability::Capabilities::bounded_loops`], so nothing
/// downstream has to know which of the two machines it is looking at.
pub const BOUNDED_LOOPS: bool = false;

/// How many registers one eBPF program holds, counting the frame pointer.
///
/// Eleven, which is the instruction set's number and not this machine's: the
/// register field of a word is four bits and `r10` is the last one named. It
/// is [`::polytime_machine_ebpf::consts::REGISTERS`] in the width an index
/// takes, and it is here rather than derived at each site so that no
/// conversion of it can be written differently in two places.
///
/// The guest file is narrower than this and the difference is the point. The
/// registers between the guest file and the frame pointer are what a directive
/// claims when it needs one of its own, and a runtime that held only the guest
/// file would refuse the very words the emitter writes for a conditional move,
/// a doubled-width sum or a widening multiply. Those words are eBPF, and this
/// runs eBPF, so it holds the eBPF file.
pub const MACHINE_REGISTERS: usize = {
    use ::wasm_direct_core::primitive::ShortPrimitive;
    ::polytime_machine_ebpf::consts::REGISTERS.to_usize()
};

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

/// Whether a signed divide or remainder can be spelled at all.
///
/// True, and this is the one place the two machines sharing this instruction
/// set answer differently about the same instruction: whether a signed divide
/// exists is a question about which revision of the set the runtime
/// implements, and the runtime is the one in this crate.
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

/// The register a program answers its status in.
///
/// Zero, `r0`. It is the register an exit reads and the register a call
/// leaves its answer in, which is the whole of the calling convention eBPF
/// has.
pub const STATUS: u8 = 0;

/// How many steps one userspace run may retire before it is given up on.
///
/// Sixteen million. Userspace BPF admits an unbounded loop, so nothing proves
/// a run ends and something has to stop one that does not. It is a ceiling on
/// the run rather than on the program, which is why it is not
/// [`::polytime_machine_ebpf::consts::INSTRUCTION_LIMIT`]: that number bounds
/// how many instructions can be *written*, and this one bounds how many may
/// be *taken*.

/// How many bits one word byte-order conversion turns.
pub const WORD_BITS: u32 = u32::BITS;
