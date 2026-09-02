//! Every constant this crate defines.
//!
//! Every price the cost plugin charges is a tuning choice, so every price
//! is an option, and nothing in this crate reads a number that was not named
//! here first. Naming each default exactly once is what keeps the value a
//! flag falls back to and the value [`Default`] answers from drifting apart.
//! The scale is deliberately relative: [`DEFAULT_SCALAR_PRICE`] is the unit,
//! and every other price says how many register operations that class of
//! work is worth. They are re-exported from `options`, so the public paths
//! are unchanged.

/// The price charged per byte a memory access names.
///
/// A load or store already pays [`DEFAULT_MEMORY_PRICE`] for touching memory
/// at all; this is the part that scales with width, so a wide access costs
/// more than a narrow one. One unit per byte makes an eight-byte access cost
/// the same again as the touch itself, which is roughly how a real machine
/// trades a cache line's worth of transfer against the addressing around it.
pub const DEFAULT_ACCESS_BYTE_PRICE: u64 = 1;

/// The price of one atomic read-modify-write or fence.
///
/// The most expensive class in the table at thirty-two units. An atomic has
/// to take exclusive ownership of a line and a fence has to drain the store
/// pipeline, and neither cost is local to the issuing core, so it is priced
/// well above the twenty units a division costs -- a body that leans on
/// atomics exhausts its budget long before one that leans on arithmetic.
pub const DEFAULT_ATOMIC_PRICE: u64 = 32;

/// The price one body may accrue before the plugin refuses it.
///
/// This is the ceiling every other constant here is spent against. At 2^20
/// units, and with [`DEFAULT_SCALAR_PRICE`] as the unit, a body may do on the
/// order of a million register operations -- ample for any body a compiler
/// emits, and still a bound that a runaway body reaches quickly. The power of
/// two is deliberate: the budget is meant to be read as a magnitude, not as a
/// measured threshold anyone should tune by small amounts.
pub const DEFAULT_BUDGET: u64 = 1 << 20;

/// The price of one transfer into another body.
///
/// Sixteen units, eight times a branch within a body. A call has to set up
/// arguments, spend the entry price at the far end, and give up whatever the
/// caller was holding in registers, so it is priced as the heavyweight form
/// of control transfer that it is; the gap from [`DEFAULT_CONTROL_PRICE`] is
/// what makes an inlined body measurably cheaper than a called one.
pub const DEFAULT_CALL_PRICE: u64 = 16;

/// The price of one transfer inside a body.
///
/// Two units: a branch is more than a register operation, because it may not
/// be predicted, but it stays within one body and touches no memory, so it is
/// priced far under [`DEFAULT_CALL_PRICE`]. This is what a loop pays per
/// turn on top of the work in its body.
pub const DEFAULT_CONTROL_PRICE: u64 = 2;

/// The price charged for one frame of call depth.
///
/// Charged per frame held, not per call made, so deep recursion is priced
/// even when each individual call is cheap. Four units matches
/// [`DEFAULT_MEMORY_PRICE`], because what a live frame costs is the stack
/// memory it keeps resident.
pub const DEFAULT_DEPTH_PRICE: u64 = 4;

/// The price of one quotient or remainder.
///
/// Twenty units, an order of magnitude over an ordinary integer operation.
/// Division is the one integer instruction that is not pipelined on the
/// hardware this targets, so it is the one that has to be priced apart from
/// [`DEFAULT_SCALAR_PRICE`] rather than folded into it.
pub const DEFAULT_DIVISION_PRICE: u64 = 20;

/// The price of entering one body, charged once per record.
///
/// Eight units covers what a body owes before any of its own work begins:
/// establishing a frame, and the fixed dispatch to reach it. Charging it per
/// record rather than per instruction is what stops a program from being made
/// to look cheap by being split into many tiny bodies.
pub const DEFAULT_ENTRY_PRICE: u64 = 8;

/// The price of one floating-point operation.
///
/// Three units against the integer unit's one. Floating-point arithmetic
/// pipelines just as well as integer arithmetic but carries a longer latency
/// per result, and three is the ratio that keeps a float-heavy body honestly
/// more expensive than the same body in integers without pricing it out.
pub const DEFAULT_FLOAT_PRICE: u64 = 3;

/// The price of one touch of linear memory or of the frame.
///
/// Four units, four times a register operation, which is about what a hit in
/// the nearest cache costs against an operation that never leaves the
/// register file. It is the fixed part of an access; the part that grows with
/// width is [`DEFAULT_ACCESS_BYTE_PRICE`].
pub const DEFAULT_MEMORY_PRICE: u64 = 4;

/// The price of one integer operation on registers alone.
///
/// One unit, and it is one because this is the unit: every other price in
/// this module says how many register operations that class of work is worth.
/// Anchoring the scale to the cheapest thing the machine can do keeps the
/// table readable as ratios rather than as absolute cycles, which the
/// plugin could not honestly claim to know.
pub const DEFAULT_SCALAR_PRICE: u64 = 1;

/// Whether a body may run without being charged for its turn.
///
/// False, because metering is the whole point of the plugin and an
/// unmetered default would mean a program that was never priced still passed.
/// Turning it on is an explicit choice a caller makes for a body it already
/// trusts, never something a body inherits by saying nothing.
pub const DEFAULT_UNMETERED: bool = false;

/// The price of one lane-parallel operation.
///
/// Six units: twice a scalar float, far less than the lane count. A vector
/// operation does many lanes of work in one instruction, so pricing it per
/// lane would make vectorising look like a loss; pricing it at a small
/// multiple of a scalar operation is what leaves vectorising a win while
/// still charging for the wider registers and the shuffles around them.
pub const DEFAULT_VECTOR_PRICE: u64 = 6;

/// The price a store pays on top of the bytes it names.
///
/// Two units, charged to stores and not to loads, because a store dirties the
/// line it lands on and eventually pays for writing it back, while a load
/// that misses only pays once. It is the surcharge that makes a
/// read-modify-write loop cost more than a read-only one over the same range.
pub const DEFAULT_WRITE_PRICE: u64 = 2;
