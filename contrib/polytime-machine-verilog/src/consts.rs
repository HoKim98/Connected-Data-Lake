//! Every constant this crate defines.
//!
//! Isolated here so that a value has one declaration and one place to read why
//! it holds. Each is re-exported from the module that owns its subject, so no
//! public path changes by living here.
//!
//! Nothing here restates a PolyASM number. Every PolyASM constant this machine
//! reads comes from `polyasm-format`, which is where the bytecode
//! specification lives, and [`HOST_CALL_WIDTH`] is computed from that crate's
//! own table rather than written down.

/// The address width this design's memory port drives.
///
/// Four. The port a load or a store is compiled into carries a four-byte
/// address and nothing widens it, so an eight-byte access is refused at
/// [`crate::decode::access`] rather than emitted as an arm that would drop
/// the upper half. It is named here so the restriction reads as a decision
/// about the design and not as a number in a filter.
pub const DRIVEN_ADDRESS_BYTES: u8 = 4;

/// The widest argument or answer list any registered host call names.
///
/// Read from the closed syscall table, so the fixed array the handshake
/// buffers through is as wide as the table asks and no wider.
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

/// How many bits wide an address the emitted design carries by default.
///
/// Thirty-two. It is the width of the `pc` and of the memory port, so it is
/// what a program counter and a driven address are spelled at, and thirty-two
/// bits addresses more block RAM than any design this emits will hold.
pub(crate) const ADDRESS_BITS: u32 = 32;

/// How deep one case arm is indented.
///
/// Four levels: module, always-block, the reset conditional, and the `case`
/// itself. It is a property of the shape [`crate::emit::module_open`] writes
/// and changes only if that shape does.
pub(crate) const ARM: u32 = 4;

/// The first ASCII decimal digit.
///
/// A digit's byte is this plus its value, which is how the sink spells a
/// number without a formatter. Named because a bare `b'0'` in an addition
/// reads as a character where it means an origin.
pub(crate) const ASCII_DIGIT_ZERO: u8 = b'0';

/// The first ASCII lowercase letter.
///
/// A hexadecimal digit above nine is this plus its value less
/// [`DECIMAL_DIGIT_COUNT`]. Verilog literals are spelled in lower case, which
/// is why it is the lowercase letter and not the uppercase one.
pub(crate) const ASCII_LOWER_A: u8 = b'a';

/// How many cycles a taken transfer costs beyond the instruction itself.
///
/// Zero. The emitted arm writes the next program counter in the same clock it
/// decided it, so a taken transfer costs nothing extra unless a caller's
/// design fetches ahead and says so.
pub(crate) const BRANCH_CYCLES: u64 = 0;

/// How many cycles one record may run before it is given up on.
///
/// Sixteen billion, which is `1 << 34`. Nothing proves an emitted design
/// halts, so a run that does not has to be stopped; the number is high enough
/// that no body meant to finish reaches it.

/// How many digits the decimal notation has.
///
/// A hexadecimal letter's value is its distance from [`ASCII_LOWER_A`] plus
/// this, because the letters continue where the digits stop.
pub(crate) const DECIMAL_DIGIT_COUNT: u8 = 10;

/// The radix a decimal number is spelled in.
///
/// Ten, by the definition of the notation rather than by any choice this
/// crate makes.
pub(crate) const DECIMAL_RADIX: u64 = 10;

/// How many characters the widest number the sink spells takes.
///
/// Twenty, which is the decimal width of `u64::MAX`. Every number is spelled
/// into a stack buffer of this size, which is what keeps the writer free of a
/// heap.
pub(crate) const DIGITS: usize = 20;

/// The radix a hexadecimal number is spelled in.
///
/// Sixteen, by the definition of the notation. Verilog sized literals in this
/// emitter are written in hexadecimal, so every constant the design carries
/// goes through it.
pub(crate) const HEXADECIMAL_RADIX: u64 = 16;

/// How many cycles the handshake with the host costs.
///
/// One. The emitted arm drives `host_request` and waits for `host_ready`, so
/// the fastest a host can answer is the next clock, and that is what a design
/// with an eager host charges.
pub(crate) const HOST_CALL_CYCLES: u64 = 1;

/// The number this machine answers when a guest asks which one it is.
///
/// Zero, because a design that is never told is the first one.
pub(crate) const IDENTITY: u32 = 0;

/// How many cycles one instruction takes when nothing stalls it.
///
/// One. Every arm of the emitted `case` settles in a single clock unless it
/// drives a port, so this is the floor the design meets.
pub(crate) const INSTRUCTION_CYCLES: u64 = 1;

/// How many cycles a memory port access stalls the state machine.
///
/// One. The emitted port is registered (the address is driven on one clock and
/// the answer taken on the next), so one stall cycle is what the emitted arm
/// actually costs.
pub(crate) const MEMORY_CYCLES: u64 = 1;

/// What every emitted module name begins with.
///
/// The project's own name, so that an image dropped beside somebody else's
/// Verilog does not collide with it.
pub(crate) const MODULE_PREFIX: &str = "polytime";

/// How many bits one register number takes in a packed operand.
///
/// Five, which names the thirty-two registers PolyASM's file has, so three of
/// them fit one sixteen-bit operand with a bit to spare.
pub(crate) const PACKED_REGISTER_BITS: u32 = 5;

/// The mask that isolates one register out of a packed operand.
///
/// Derived from [`PACKED_REGISTER_BITS`] rather than written out, so widening
/// the register file changes one number and not two.
pub(crate) const PACKED_REGISTER_MASK: u16 = (1 << PACKED_REGISTER_BITS) - 1;

/// The port list every emitted record module declares, in header order.
///
/// Raw Verilog lines, because they are written verbatim into the module
/// header and nothing here reads them back.
/// The order is the header's own, so it is the list's order too.
///
/// The widths are the module's `XLEN` and `ALEN` parameters rather than
/// literals, so one port list serves every register and address width a caller
/// asks for; `[7:0]` is written out where the field is a byte by definition (a
/// trap kind, a memory strobe, a host ordinal), and does not follow either
/// parameter.
///
/// Three of these are inputs the design is driven by (`clk`, `rst`, `start`)
/// and three more are answers driven back into it (`mem_rdata`, `host_ready`,
/// `host_answer`); the rest are outputs, and those are exactly what
/// [`SELECTED`] multiplexes.
pub(crate) const PORTS: &[&str] = &[
    "input wire clk,",
    "input wire rst,",
    "input wire start,",
    "output reg done,",
    "output reg trapped,",
    "output reg [7:0] trap_kind,",
    "output reg [XLEN-1:0] status,",
    "output reg [ALEN-1:0] mem_address,",
    "output reg mem_read,",
    "output reg mem_write,",
    "output reg [7:0] mem_strobe,",
    "output reg [XLEN-1:0] mem_wdata,",
    "input wire [XLEN-1:0] mem_rdata,",
    "output reg host_request,",
    "output reg [7:0] host_ordinal,",
    "input wire host_ready,",
    "input wire [XLEN-1:0] host_answer",
];

/// How many bits wide one register of the emitted file is.
///
/// Sixty-four, because a PolyASM register is sixty-four bits and narrowing it
/// would make a thirty-two-bit step and a sixty-four-bit one
/// indistinguishable.
pub(crate) const REGISTER_BITS: u32 = 64;

/// Whether the emitted reset is asserted high.
///
/// True. Both conventions are in use and neither is more correct, so the one
/// that reads as written (`if (rst)`) is the default and the other is a
/// caller's word.
pub(crate) const RESET_ACTIVE_HIGH: bool = true;

/// The register a record's answer is read out of.
///
/// Register zero, which is where PolyASM's calling convention leaves a
/// return value. Named so that the one place this design reads an answer says
/// which register it means rather than carrying a bare zero.
pub(crate) const RESULT_REGISTER: u8 = 0;

/// The outputs the top level multiplexes across records, with their widths.
///
/// Exactly the `output reg` entries of [`PORTS`] and in the same order. Only
/// outputs appear: an input is driven into every record instance at once,
/// while an output exists once per record and the top level has to choose
/// which record's copy to answer with.
///
/// Each entry is a name and a width because three separate emissions read the
/// same list (the per-record wire arrays, the port connections on each
/// instance, and the top-level `assign` that selects one), and all three need
/// both halves. A signal missing here is a signal the top level leaves
/// floating, which no later check would catch.
pub(crate) const SELECTED: &[(&str, &str)] = &[
    ("done", ""),
    ("trapped", ""),
    ("trap_kind", "[7:0]"),
    ("status", "[XLEN-1:0]"),
    ("mem_address", "[ALEN-1:0]"),
    ("mem_read", ""),
    ("mem_write", ""),
    ("mem_strobe", "[7:0]"),
    ("mem_wdata", "[XLEN-1:0]"),
    ("host_request", ""),
    ("host_ordinal", "[7:0]"),
];

/// How many bytes at the top of linear memory the guest stack may take.
///
/// Eight mebibytes, which is what a hosted process gives a thread. A design
/// with less block RAM than that is held to what it has by the length of the
/// memory it is lent, so this is a ceiling and nothing is reserved.
pub(crate) const STACK_BYTES: u64 = 8 * 1024 * 1024;

/// The kind a refused body reports on its trap port.
///
/// One, because PolyASM's `Trap` carries no operand (its schema names none), so
/// the number a refusal is reported with is this design's to state. One rather
/// than zero because zero is what the port holds while nothing has gone wrong.
pub(crate) const REFUSED_KIND: u32 = 1;

/// The plugins this design's emission stands on.
///
/// One, and the second is named here for why it is *not* required.
///
/// **Bounds**, because the memory port checks nothing. An address this design
/// drives is [`ADDRESS_BITS`] wide, and a guest address wider than that is not
/// refused by the port, it is truncated by the wire and lands on a real
/// location. The guarded family, which is the one bound the format carries
/// inside an instruction, is refused at [`crate::decode::access`] for the
/// reason stated there: this design has no port to check it against. So no
/// bound is spelled anywhere in the emitted module.
///
/// **Not loops.** A GPU launch and a data-path thread cannot be taken back,
/// so both of those machines require a proof that every loop ends. This
/// design can: the module this crate writes declares a reset port, and
/// asserting it returns `pc` to zero and every register to its reset value in
/// one clock, whatever the design was doing. A body that does not end is a
/// design that has to be reset, which is a cost and not a hang, so requiring
/// the proof here would be demanding of a chain what the hardware already
/// answers.
pub const REQUIRES: &[::polyasm_format::plugin::Role] =
    &[::polyasm_format::plugin::Role::Bounds];
