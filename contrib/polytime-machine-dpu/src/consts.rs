//! Every constant this crate defines.
//!
//! All of it is the register convention the emitted assembly holds to, the
//! shape of the text it writes, and the numbers a data-path unit needs that
//! PolyASM leaves unstated. Nothing here restates a PolyASM number; every
//! PolyASM constant this machine reads comes from `polyasm-format`, which is
//! where the bytecode specification lives.

/// The address width the shared O32 lowering forms.
///
/// Four. Eight-byte addresses end with an error at [`crate::emit::access`].
/// `XLoad64LeO64` and `XStore64LeO64` use their dedicated typed emitters,
/// which preserve the full base before adding the registered window.
///
/// It is named here so the restriction reads as a decision about this
/// machine rather than as a number sitting in a filter.
pub const ADDRESSED_BYTES: u8 = 4;

/// The register the linear window's base address is held in.
///
/// `x19`, the first callee-saved register. A guest address is an offset into
/// a window the unit is handed, so every access adds this to it, and it has
/// to survive a call the way the window does.
pub const BASE: u8 = 19;

/// How many bytes of frame one record reserves.
///
/// Four kibibytes. A data-path unit has a small stack per thread and many
/// threads, so this is spent once for every one of them, which is why it is a
/// default a caller lowers, with nothing here insisting on it.
pub const FRAME_BYTES: u32 = 4 << 10;

/// The register a guest's frame pointer is held in.
///
/// `x29`, which is the frame pointer in the procedure call standard, so a
/// debugger and an unwinder read the emitted body the way they read any
/// other.
pub const FRAME_POINTER: u8 = 29;

/// The widest immediate an arithmetic instruction carries.
///
/// Four thousand and ninety-five: an `add` or a `sub` takes twelve unsigned
/// bits. A constant past it is materialised into a scratch register first,
/// which costs an instruction and stays clear of an error.
pub const IMMEDIATE_CEILING: i64 = (1 << 12) - 1;

/// What every emitted procedure and the table that reaches them begin with.
///
/// The project's own name, so that an image linked beside somebody else's
/// object stays clear of it.
pub const MODULE_PREFIX: &str = "polytime";

/// Whether the window a guest addresses is registered for the bus.
///
/// True, because a machine handed an unregistered window addresses nothing in
/// it and emits nothing for it. It is stated here because
/// [`::polytime_core::capability::Windows`] carries a size and a base and
/// nothing about registration, so a placement decision sees the same window
/// whether this unit reaches it or stays outside it.
pub const REGISTERED_WINDOW: bool = true;

/// How many guest registers the convention leaves room for.
///
/// Nineteen, `x0` through `x18`. Everything at [`BASE`] and above is spoken for
/// (the window, the two scratch registers and the frame pointer), so a file
/// wider than this ends with an error rather than overlapped.
pub const REGISTERS: u8 = 19;

/// The first register a directive uses when it needs one of its own.
///
/// `x20`. An address is computed into it before every access, and a constant
/// too wide for an immediate is materialised into it, so it holds nothing
/// across two directives and stays outside the registers a guest names.
pub const SCRATCH: u8 = 20;

/// The second register a directive uses when it needs two.
///
/// `x21`. A remainder is a divide and a multiply-subtract, which is the one
/// step here that needs a second register of its own.
pub const SECOND: u8 = 21;

/// The byte one decimal digit is spelled from.
///
/// ASCII `0`, which every digit `0..10` is added to, because the sink spells
/// a number into bytes rather than through a formatter that would allocate.
pub(crate) const ASCII_DIGIT_ZERO: u8 = b'0';

/// How deep one instruction inside a procedure is indented.
///
/// One level, which is what an assembler reads as the body of a label.
pub(crate) const BODY: u32 = 1;

/// The base every number the sink spells is spelled in.
///
/// Ten, because the assembly this machine writes states its immediates and
/// its register numbers in decimal, so the sink has one radix and takes it as
/// no argument.
pub(crate) const DECIMAL_RADIX: u64 = 10;

/// How many characters the widest number the sink spells takes.
///
/// Twenty, which is the decimal width of `u64::MAX`. Every number is spelled
/// into a stack buffer of this size, which is what keeps the writer free of a
/// heap.
pub(crate) const DIGITS: usize = 20;

/// How many registers the AArch64 floating-point file holds.
///
/// Thirty-two, which is the architecture's number rather than a policy: `v0`
/// through `v31` are what the encoding names, and a guest register past
/// them has no spelling at all.
pub const FLOAT_REGISTERS: u8 = 32;

/// How many register slots the widest floating-point step names.
///
/// Four, which is `FSelect32`: a destination, a general-file condition and
/// the two values chosen between. Every other float row names fewer and
/// leaves the rest unread. It is stated here rather than taken from
/// `polyasm-format`'s step width because it is the width of *this* emitter's
/// argument rather than the width of a step: a six-slot array would carry two
/// slots no float row names.
pub(crate) const FLOAT_SLOTS: usize = 4;

/// The status a stopped body posts before it leaves.
///
/// One, because PolyASM's `Trap` carries no operand (its schema names none), so
/// the number an error is reported with is this machine's to state. Stating it
/// here is what keeps an error distinguishable from a completion at whatever
/// loaded the image, and one rather than zero because zero is what a body that
/// ran to its end reports.
pub(crate) const ERROR_STATUS: u32 = 1;

/// The plugins this machine's emission stands on.
///
/// Two, and both are what the unit lacks in hardware rather than what it
/// lacks in arithmetic.
///
/// **Bounds**, because a data-path unit addresses host memory through a bus
/// and the bus checks nothing. An access this machine writes is an offset
/// added to the base register a body was handed, and the guarded family (the
/// only bound the format spells inside an instruction) ends with an error at
/// [`crate::emit::access`], because no instruction of this convention checks
/// a limit while it addresses. An address past the registered window is a
/// transaction here rather than a fault, so the bound has to be established
/// before the record is emitted.
///
/// **Loops**, because there is no supervisor on the unit to take a thread
/// back. [`crate::machine::DpuMachine`] stops at every host call: reaching the
/// host from here is a doorbell and a completion poll, which a record spells
/// as a work's `poll` that returns. So a body ends from inside alone, and a
/// body that runs forever occupies its execution unit until the whole unit is
/// reset.
pub const REQUIRES: &[::polyasm_format::plugin::Role] = &[
    ::polyasm_format::plugin::Role::Bounds,
    ::polyasm_format::plugin::Role::Loops,
];

/// The PolyASM registers this machine holds natively, in the order a
/// register allocator colours values with them: X0..X18 occupy native
/// x0..x18, x19 holds the window base, x20 and x21 are the directive scratch
/// pair and x29 is the native frame pointer.
pub const ALLOCATED_REGISTERS: &[::polyasm_format::register::Register] = &[
    ::polyasm_format::register::Register::R0,
    ::polyasm_format::register::Register::R1,
    ::polyasm_format::register::Register::R2,
    ::polyasm_format::register::Register::R3,
    ::polyasm_format::register::Register::R4,
    ::polyasm_format::register::Register::R5,
    ::polyasm_format::register::Register::R6,
    ::polyasm_format::register::Register::R7,
    ::polyasm_format::register::Register::R8,
    ::polyasm_format::register::Register::R9,
    ::polyasm_format::register::Register::R10,
    ::polyasm_format::register::Register::R11,
    ::polyasm_format::register::Register::R12,
    ::polyasm_format::register::Register::R13,
    ::polyasm_format::register::Register::R14,
    ::polyasm_format::register::Register::R15,
    ::polyasm_format::register::Register::R16,
    ::polyasm_format::register::Register::R17,
    ::polyasm_format::register::Register::R18,
];

/// How many of [`ALLOCATED_REGISTERS`] carry a record's arguments at entry: a
/// record is entered by `bl`, and its callers place at most the four
/// arguments `Call4` names into x0..x3.
pub const ARGUMENT_REGISTERS: usize = 4;

/// Whether a call crosses a kernel program's boundary: a data-path unit calls
/// records with `bl` over the registers its callers place.
pub const KERNEL_CALLS: bool = false;

/// The integer registers of the machine [`crate::DpuMachine`] holds by
/// default.
pub(crate) const OFFER_REGISTERS: usize = 19;

/// The records the machine [`crate::DpuMachine`] opens by default.
pub(crate) const OFFER_RECORDS: usize = 1024;
