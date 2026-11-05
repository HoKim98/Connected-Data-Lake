//! Every constant this crate defines.
//!
//! Every price the cost plugin charges is a tuning choice, so each default
//! here backs one option of [`crate::options::CostOptions`], and
//! [`DEFAULT_SCALAR_PRICE`] is the unit every other price counts in.

/// The price charged per byte a memory access names.
///
/// A load or store already pays [`DEFAULT_MEMORY_PRICE`] for touching memory
/// at all; this is the part that scales with width, so a wide access costs
/// more than a narrow one. One unit per byte makes a four-byte access pay
/// the touch again and an eight-byte access pay it twice, which is roughly
/// how a real machine trades a cache line's worth of transfer against the
/// addressing around it.
pub(crate) const DEFAULT_ACCESS_BYTE_PRICE: u64 = 1;

/// The price of one atomic read-modify-write or fence.
///
/// The most expensive class in the table at thirty-two units. An atomic takes
/// exclusive ownership of a line and a fence drains the store pipeline, and
/// both costs reach past the issuing core, so it is priced well above the
/// twenty units a division costs: a body that leans on atomics spends its
/// budget long before one that leans on arithmetic.
pub(crate) const DEFAULT_ATOMIC_PRICE: u64 = 32;

/// The price of one transfer into another body.
///
/// Sixteen units, eight times a branch within a body. A call sets up
/// arguments, spends the entry price at the far end, and gives up whatever the
/// caller holds in registers, so it is priced as the heavyweight form of
/// control transfer; the gap from [`DEFAULT_CONTROL_PRICE`] makes an inlined
/// body measurably cheaper than a called one.
pub(crate) const DEFAULT_CALL_PRICE: u64 = 16;

/// The price of one transfer inside a body.
///
/// Two units: a branch is more than a register operation, because a
/// predictor misses some of them, and it stays within one body and its
/// registers, so it is priced far under [`DEFAULT_CALL_PRICE`]. This is what
/// a loop pays per turn on top of the work in its body.
pub(crate) const DEFAULT_CONTROL_PRICE: u64 = 2;

/// The price charged for one frame of call depth.
///
/// Charged per frame held at each call, so deep recursion pays for its depth
/// even when each individual call is cheap. Four units matches
/// [`DEFAULT_MEMORY_PRICE`], because what a live frame costs is the stack
/// memory it keeps resident.
pub(crate) const DEFAULT_DEPTH_PRICE: u64 = 4;

/// The price of one quotient or remainder.
///
/// Twenty units, an order of magnitude over an ordinary integer operation.
/// Division is the one integer instruction left unpipelined on the hardware
/// this targets, so it carries a price of its own apart from
/// [`DEFAULT_SCALAR_PRICE`].
pub(crate) const DEFAULT_DIVISION_PRICE: u64 = 20;

/// The price of entering one body, charged once per record.
///
/// Eight units covers what a body owes before its own work begins:
/// establishing a frame, and the fixed dispatch to reach it. Charging it on
/// every entry makes a program split into many tiny bodies pay for each of
/// them.
pub(crate) const DEFAULT_ENTRY_PRICE: u64 = 8;

/// The price of one floating-point operation.
///
/// Three units against the integer unit's one. Floating-point arithmetic
/// pipelines just as well as integer arithmetic and carries a longer latency
/// per result, and three is the ratio that keeps a float-heavy body moderately
/// more expensive than the same body in integers.
pub(crate) const DEFAULT_FLOAT_PRICE: u64 = 3;

/// The price of one touch of linear memory or of the frame.
///
/// Four units, four times a register operation, which is about what a hit in
/// the nearest cache costs against an operation that stays in the register
/// file. It is the fixed part of an access; the part that grows with width
/// is [`DEFAULT_ACCESS_BYTE_PRICE`].
pub(crate) const DEFAULT_MEMORY_PRICE: u64 = 4;

/// The price of one operator row.
///
/// The price of the call it is, because the row is that call and its body
/// is charged where the body is entered. A plan that prices the operator by
/// its descriptor reads the extents from `polyasm_format::operator::runs`.
pub(crate) const DEFAULT_OPERATOR_PRICE: u64 = DEFAULT_CALL_PRICE;

/// The price of one integer operation on registers alone.
///
/// One unit, because this is the unit: every other price in this module says
/// how many register operations that class of work is worth. Anchoring the
/// scale to the cheapest thing the machine does keeps the table readable as
/// ratios, and ratios are what the plugin knows of a machine.
pub(crate) const DEFAULT_SCALAR_PRICE: u64 = 1;

/// Whether a body takes its turn uncharged.
///
/// False, because metering is the purpose of the plugin, so every program
/// pays its price by default. Turning it on is an explicit choice a caller
/// makes for a body it already trusts.
pub(crate) const DEFAULT_UNMETERED: bool = false;

/// The price of one lane-parallel operation.
///
/// Six units: twice a scalar float, far less than the lane count. A vector
/// operation does many lanes of work in one instruction, so a small multiple
/// of a scalar operation keeps vectorising a win while it charges for the
/// wider registers and the shuffles around them.
pub(crate) const DEFAULT_VECTOR_PRICE: u64 = 6;

/// The price a store pays on top of the bytes it names.
///
/// Two units, charged to stores alone, because a store dirties the line it
/// lands on and eventually pays for writing it back, while a load that misses
/// pays once. It is the surcharge that makes a read-modify-write loop cost
/// more than a read-only one over the same range.
pub(crate) const DEFAULT_WRITE_PRICE: u64 = 2;
