//! Every constant this crate defines.
//!
//! The `.poly` record sizes, the module limits and the reserved spellings are
//! the PolyASM specification's own numbers, so `polyasm-format` declares them
//! once and this crate imports them.
//!
//! This module holds this crate's own: the host-operation parameter lists it
//! lowers against and one unit definition. The compile-time assertions hold
//! the format's declared sizes against the types this crate builds to
//! realise them.

use polyasm_format::record::INSTRUCTION_SIZE;

use crate::instruction::{Instruction, ValueType};

/// Holds the in-memory instruction to the width the wire format declares.
///
/// [`INSTRUCTION_SIZE`] is what every encoder, decoder and checker advances
/// by, and [`Instruction`] is what the decoded form occupies. A field added
/// to one alone stops the build here.
const _: () = assert!(size_of::<Instruction>() == INSTRUCTION_SIZE);

/// How many nanoseconds one second holds.
///
/// A clock schedule is a cycle count over a frequency in hertz, so turning it
/// into nanoseconds scales by this. It is the definition of the unit, named
/// so the checked multiplication reads the scaling factor by name.
pub(crate) const NANOSECONDS_PER_SECOND: u128 = 1_000_000_000;

/// The parameter types of every eDMA syscall.
///
/// Four `u64`s, because an eDMA transfer names an endpoint, a remote offset,
/// a memory offset and a length, and each is a full machine word. Read and
/// write share the one signature, so it is declared once and both name it.
pub(crate) const EDMA_PARAMETERS: [ValueType; 4] = [
    ValueType::U64,
    ValueType::U64,
    ValueType::U64,
    ValueType::U64,
];

/// The parameter types of every ePipe syscall.
///
/// Three `u64`s: the pipe, a memory offset and a length. Send and receive
/// share the one signature the way the eDMA pair does, and every one of them
/// is a guest-address-sized quantity.
pub(crate) const EPIPE_PARAMETERS: [ValueType; 3] =
    [ValueType::U64, ValueType::U64, ValueType::U64];

/// Holds the two host-operation parameter lists apart.
///
/// The arity of each family is its slice's own length. The two families are
/// read through one syscall number, so this holds their lists apart: eDMA's
/// four arguments and ePipe's three.
const _: () = assert!(EDMA_PARAMETERS.len() != EPIPE_PARAMETERS.len());

/// The compiler's relocatable object, `POBJ`, and the Pulley opcode space its
/// interchange records are written in.
pub(crate) mod object {
    /// The object version that brought call-site requests and semantic
    /// hints.
    pub const CALL_REQUEST_VERSION: u16 = 13;

    /// The Pulley opcode byte that introduces an extended instruction.
    ///
    /// Cranelift's interchange ISA spends its first two hundred and twenty
    /// opcode bytes on one-byte instructions and escapes with this one, whose
    /// two-byte little-endian payload names an instruction beyond that space.
    /// The compiler both emits and reads it: a closed atomic helper is
    /// assembled from these bytes directly, and the reframe takes them apart
    /// again.
    pub const ESCAPE: u8 = 220;

    /// The PolyASM tag the interchange's escaped opcode space begins at.
    ///
    /// The escaped payloads continue the one-byte space and keep counting
    /// from its end, so payload zero is the tag one past the last one-byte
    /// opcode. That single rule covers both what Cranelift emits for itself
    /// and what the compiler emits for an atomic, so each side reads an escape
    /// payload through the one mapping, free of a range comparison.
    pub const ESCAPE_BASE: u16 = OPCODE_BASE + u16::from(ESCAPE);

    /// Both callable-kind flags of an interchange function.
    pub const FUNCTION_CALLABLE_FLAGS: u16 =
        FUNCTION_FLAG_CALLABLE_FUNCTION | FUNCTION_FLAG_CALLABLE_CLOSURE;

    /// The flag of a body a closure defines.
    pub const FUNCTION_FLAG_CALLABLE_CLOSURE: u16 = 1 << 2;

    /// The flag of a body a function defines.
    pub const FUNCTION_FLAG_CALLABLE_FUNCTION: u16 = 1 << 1;

    /// The flag of a body the compiler instantiated for one item.
    pub const FUNCTION_FLAG_COMPILER_INSTANCE: u16 = 1 << 0;

    /// Every interchange function flag one object sets.
    pub const FUNCTION_FLAGS: u16 =
        FUNCTION_FLAG_COMPILER_INSTANCE | FUNCTION_CALLABLE_FLAGS;

    /// The four bytes every object opens with.
    pub const MAGIC: [u8; 4] = *b"POBJ";

    /// The largest blob one object carries.
    pub const MAX_BLOB: usize = 512 * 1024 * 1024;

    /// The largest count of records one object table carries.
    pub const MAX_RECORDS: usize = 1_000_000;

    /// The oldest object version the reader takes.
    pub const OLDEST_VERSION: u16 = 12;

    /// The PolyASM tag the interchange's one-byte opcode space begins at.
    pub const OPCODE_BASE: u16 = 0x1000;

    /// The object version the writer spells.
    pub const VERSION: u16 = 14;

    /// The closed atomic helpers the compiler's Cranelift lane defines while
    /// it writes an object.
    pub(crate) mod atomic {
        use polyasm_format::executable::{AtomicOperation, AtomicSpelling};

        /// The interchange registers the ABI gives the first three integer
        /// arguments.
        ///
        /// A helper orders its parameters so that its one atomic instruction
        /// already names these registers and leaves its loaded value in the
        /// result register, which is the first argument register again.
        /// Every helper keeps each register in place: an atomic load reads
        /// the address it was handed and overwrites it with the loaded value,
        /// and a compare-and-swap takes its expected value first because that
        /// operand is also its destination.
        pub const ARGUMENTS: [u8; 3] = [0, 1, 2];

        /// The reserved symbol suffix of the closed fence helper.
        pub const FENCE_SUFFIX: &str = "fence";

        /// The name every atomic operation takes in a closed helper's symbol.
        ///
        /// Read in both directions: a helper's name is spelled from it, and a
        /// reserved symbol splits back into the operation it names.
        pub const OPERATION_NAMES: [(AtomicOperation, &str); 14] = [
            (AtomicOperation::Add, "add"),
            (AtomicOperation::And, "and"),
            (AtomicOperation::CompareAndSwap, "cas"),
            (AtomicOperation::Exchange, "exchange"),
            (AtomicOperation::Load, "load"),
            (AtomicOperation::Nand, "nand"),
            (AtomicOperation::Or, "or"),
            (AtomicOperation::SignedMax, "smax"),
            (AtomicOperation::SignedMin, "smin"),
            (AtomicOperation::Store, "store"),
            (AtomicOperation::Sub, "sub"),
            (AtomicOperation::UnsignedMax, "umax"),
            (AtomicOperation::UnsignedMin, "umin"),
            (AtomicOperation::Xor, "xor"),
        ];

        /// The reserved symbol prefix of every closed atomic helper.
        pub const PREFIX: &str = "__polyasm_internal_atomic_";

        /// The name every atomic spelling takes in a closed helper's symbol.
        ///
        /// Each name is separator-free, so a reserved symbol splits back into
        /// its operation and its spelling at its last separator.
        pub const SPELLING_NAMES: [(AtomicSpelling, &str); 7] = [
            (AtomicSpelling::I8, "i8"),
            (AtomicSpelling::I16Big, "i16be"),
            (AtomicSpelling::I16Little, "i16le"),
            (AtomicSpelling::I32Big, "i32be"),
            (AtomicSpelling::I32Little, "i32le"),
            (AtomicSpelling::I64Big, "i64be"),
            (AtomicSpelling::I64Little, "i64le"),
        ];
    }

    /// The relocatable semantic graph an object carries.
    pub(crate) mod domain {
        /// The closure-environment flag of an elided unit environment.
        pub const FUNCTION_FLAG_CLOSURE_ENV_ELIDED: u16 = 1 << 0;

        /// The closure-environment flag of a retained unit environment.
        pub const FUNCTION_FLAG_CLOSURE_ENV_RETAINED: u16 = 1 << 1;

        /// Every semantic function flag one object sets.
        pub const FUNCTION_FLAGS: u16 = FUNCTION_FLAG_CLOSURE_ENV_ELIDED
            | FUNCTION_FLAG_CLOSURE_ENV_RETAINED;

        /// The compiler-private discriminator of an offload call hint.
        ///
        /// The lower two bytes carry the untrusted request, and the semantic
        /// call at the hint's start names the callee.
        pub const OFFLOAD_CALL_HINT_TAG: u64 = 0x4f46_464c_4f41_0000;
    }
}
