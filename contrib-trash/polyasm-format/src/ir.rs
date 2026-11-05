//! The one interface every stage after a frontend is written against.
//!
//! `.poly -> Frontend -> Plugins -> Backend -> Machine -> emit`. Only the first
//! arrow knows a concrete type. A frontend brings whatever representation suits
//! the language it reads (Rust, C, C++ or PolyASM), and the only thing asked of
//! that representation is that it implements [`Program`]. Everything downstream
//! reads this trait alone, which is what makes every frontend and machine
//! pairing compile: a `.poly` frontend against a wasm machine, a Rust
//! frontend against an eBPF machine, and the ones still to come.
//!
//! It lives here because the shape of a PolyASM program is part of the PolyASM
//! specification, and the specification is defined in this crate alone.
//!
//! # What each stage needs, and the method that serves it
//!
//! * A **plugin** walks records and steps and rewrites them, and allocates zero
//!   bytes. [`Program::at`] answers one step and [`Program::replace`] takes one
//!   back, so a rewrite is a read, an edit of a value on the stack, and a
//!   write. Every value travels by value, and zero values collect into a
//!   buffer.
//! * A **backend** walks the whole program to lower it. [`Program::records`],
//!   [`Program::record`] and [`Program::length`] are the walk, and
//!   [`Program::entry`] is where a run begins.
//! * A **machine** answers the assembly for one instruction. [`Program::at`]
//!   alone is enough: the [`OpCode`] it answers carries its own operands, so it
//!   is spelled as it stands.
//! * A **frontend** builds one cheaply from its own representation. Every
//!   method is an indexed accessor over whatever the implementor holds, and
//!   each leaves the layout, the ordering in memory and the owner to it.
//!
//! # Why a value over a `&mut OpCode`
//!
//! Handing out `&mut OpCode` would be the shorter spelling and it is the wrong
//! one. A reference to the specification's own struct is answered only by
//! an implementor that stores exactly that struct, which would make the trait a
//! claim about memory layout and would forbid the one thing it exists to allow,
//! a frontend keeping its own representation. Read-out and write-back over a
//! value costs the same (an [`OpCode`] is a handful of machine words, with zero
//! heap and zero drop) and serves an implementor that stores its instructions
//! packed, columnar, or still encoded.
//!
//! # Why [`Program::encoded`] exists
//!
//! The identity path is the measure of whether this trait carries the right
//! information: a PolyASM frontend reading `.poly` and a PolyASM machine
//! writing `.poly` sit at the two ends of one pipeline, and if the trait forced
//! that pair to destructure every instruction and rebuild it, the trait would
//! be losing something it is handed. [`Program::encoded`] answers the
//! canonical container bytes when the implementor still has them, so the
//! identity pairing is a copy, with zero decode-and-re-encode, and any
//! machine that consumes `.poly` directly takes that road. An implementor
//! that holds zero bytes (a frontend that built its IR from an AST, or any IR a
//! plugin has since rewritten) answers `None`, and the machine spells it step
//! by step. The method is the whole of the escape hatch, and it is an `Option`
//! because holding zero bytes is an ordinary state rather than a failure.

extern crate alloc;

use alloc::{boxed::Box, vec::Vec};
use crate::{
    error::{Error, ErrorKind},
    executable::AbiParam,
    operands::OpCode,
    result::Result,
};

::bitflags::bitflags! {
    /// What one record claims of itself, as a set of bits.
    ///
    /// One bit per `Always<T>` condition a frontend proved on the source it
    /// read, carried into the image so the condition survives
    /// compilation. A set rather than an enum: a record satisfies several
    /// conditions at once, and what a reader does with the answer is
    /// intersect it. The
    /// shifts, the mask of what this build admits, and every set operation
    /// come from `bitflags`, so overlap and omission are answered by a
    /// library that answers them for every set alike. A hand-written shift
    /// beside a hand-written mask is two statements of one layout.
    ///
    /// **Every bit here is untrusted.** The bits are written by whoever produced
    /// the image, and once the image is a file they are bytes anyone
    /// rewrites at will, so this value is an *offload request* and a claim
    /// alone. What
    /// decides whether a record really satisfies a condition is a walk over
    /// the record's own steps, and where the walk disagrees with the request
    /// the request loses. The empty set is what a frontend that settled
    /// zero claims answers, so "unsettled" and "unable" share one spelling here,
    /// and a reader that treats the empty set as "keep it where it is" is
    /// right in both cases.
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
    pub struct Attributes: u32 {
        /// The record is claimed to be worth moving off the general-purpose
        /// lane onto an attached accelerator.
        ///
        /// The bit the offload request is written in. A guest names one body
        /// and one target in its source, the target is a type the compiler
        /// checks rather than a number in the image, and what survives into
        /// the record is this: the body would rather run somewhere else. A
        /// policy reads it to decide which machines are worth weighing, and a
        /// machine accepts a record on its own walk alone, because a producer
        /// writes this bit and a holder of the file rewrites it at will.
        const ACCELERATOR = 1 << 0;

        /// Every loop in the record is claimed to have a bound a walk
        /// finds.
        ///
        /// The counterpart of a machine that takes only a body whose run it
        /// shows ends, kernel eBPF is that machine. It is a claim about the
        /// shape of the whole control flow, which is why every opcode leaves it open
        /// and why only something that has seen the whole record answers it.
        const BOUNDED_LOOPS = 1 << 1;

        /// The record is claimed to be spellable in the eBPF instruction set.
        const EBPF = 1 << 2;

        /// The record is claimed to be safe to run in Linux kernel space.
        const LINUX_SAFE = 1 << 3;

        /// The record's timing is claimed to be fixed at compile time.
        const STATIC_CLOCK = 1 << 4;

        /// The record is claimed to address only memory fixed before it runs.
        const STATIC_MEMORY = 1 << 5;

        /// The record is claimed to address only memory below a fixed bound.
        const STATIC_MEMORY_UPPER = 1 << 6;

        /// Every branch in the record is claimed to be taken alike by every
        /// lane.
        ///
        /// What a wide machine reads before it puts a body on lanes that step
        /// together, since a branch the lanes disagree on costs both sides.
        const UNIFORM_BRANCH = 1 << 7;
    }
}

impl Attributes {
    /// Every bit this build gives a meaning.
    ///
    /// What [`Attributes::from_bits`] admits. A bit outside it is a claim
    /// from a producer this build leaves unknown, and every reading of an
    /// unknown claim is unsafe to carry: kept and left unread it is a value
    /// every stage leaves idle, and kept and read it is authority granted to
    /// something every check skips. So the decoder stops on it. This is
    /// `Attributes::all` under the name that stop is documented by, and it
    /// grows with the flags above.
    pub const DECLARED: Self = Self::all();
    /// The record claims the empty set.
    ///
    /// What a frontend that proved zero properties answers, and what a reader
    /// gets where an image carries zero claims. Placing on it is placing on
    /// the empty claim set, so a machine that requires any condition declines.
    /// Named beside `Attributes::empty` because a reader asking "what does a
    /// record that proved zero properties answer" reads a name over a
    /// constructor.
    pub const NONE: Self = Self::empty();

    /// Resolves a compiler property diagnostic item to the claim byte its
    /// `polyasm::property::Property::REQUEST` implementation publishes.
    /// Properties holding zero portable claims still return `Some(NONE)`, since
    /// their target architecture remains part of an offload request.
    pub fn from_property_diagnostic_item(name: &str) -> Option<Self> {
        match name {
            "polyasm_property_accelerator"
            | "polyasm_property_approximate_dot" => Some(Self::ACCELERATOR),
            "polyasm_property_ebpf" => Some(Self::EBPF),
            "polyasm_property_linux_safe" => Some(Self::LINUX_SAFE),
            "polyasm_property_static_clock" => Some(Self::STATIC_CLOCK),
            "polyasm_property_static_memory" => Some(Self::STATIC_MEMORY),
            "polyasm_property_static_memory_upper" => {
                Some(Self::STATIC_MEMORY_UPPER)
            }
            "polyasm_property_cuda"
            | "polyasm_property_dpa"
            | "polyasm_property_llvm_bridge"
            | "polyasm_property_native"
            | "polyasm_property_p4"
            | "polyasm_property_ptx"
            | "polyasm_property_rust"
            | "polyasm_property_verilog"
            | "polyasm_property_wasm"
            | "polyasm_property_xdp" => Some(Self::NONE),
            _ => None,
        }
    }

    /// Reads one function record's requested byte back into a claim set.
    ///
    /// `None` for a byte carrying a bit outside this build's meanings, which is
    /// the stop [`Attributes::DECLARED`] documents.
    #[inline]
    pub const fn from_requested_byte(byte: u8) -> Option<Self> {
        Self::from_bits(u32::from_le_bytes([byte, 0, 0, 0]))
    }

    /// Answers this claim set as the single byte a function record spends on
    /// it.
    ///
    /// Total, because every declared claim fits inside one byte.
    #[inline]
    pub const fn to_requested_byte(self) -> u8 {
        let [byte, _, _, _] = self.bits().to_le_bytes();
        byte
    }

    /// The set holding what this one holds and `other` lacks.
    ///
    /// `bitflags` names this `difference`. The name here is the one the
    /// callers read, and it delegates so the two always agree.
    #[inline]
    pub const fn without(self, other: Self) -> Self {
        self.difference(other)
    }
}

crate::stable_enum! {
    /// The target one record's offload request names.
    ///
    /// The other half of [`Attributes`]. A guest writes
    /// `offload::<Accelerator, arch::Npu, _>(body)`, which states a property
    /// **and** a place to run it; the property is a set of claims about the
    /// body and this is the machine the guest would rather the body ran on.
    /// Carried as its own field rather than as more bits of the claim set,
    /// because the two answer different questions and are combined
    /// differently: claims intersect, and a union of two targets names zero
    /// targets.
    ///
    /// One row per architecture `polyasm::property::arch` declares, spelled
    /// in the same alphabetical order and followed by the registered FPGA
    /// boards in [`crate::board::FPGA_BOARDS`] order. The numbering starts at
    /// one: zero is [`crate::record::NO_ARCHITECTURE`], the byte a record
    /// that requests zero targets carries, and a numbering that began at zero
    /// would make "the host" and "the empty request" one value.
    ///
    /// **Every value here is untrusted.** A producer writes this row and whoever
    /// holds the file rewrites it at will, so a policy reads it to decide
    /// which machines are worth weighing, and a machine's acceptance of the
    /// record rests on its own walk.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Architecture: u8 {
        Aarch64 = 1,
        Cxl = 2,
        Dpu = 3,
        Ebpf = 4,
        Fpga = 5,
        Gpu = 6,
        Host = 7,
        Npu = 8,
        Polyasm = 9,
        Riscv64 = 10,
        Wasm32 = 11,
        X86_64 = 12,
        Xdp = 13,
        XilinxZynq7000At100Mhz = 14,
        XilinxAlveoU250At250Mhz = 15,
        IntelAgilexAt300Mhz = 16
    }
    from_requested_byte(u8), "Decodes one record's requested architecture \
        byte, and nothing for a row this build does not name.",
    to_requested_byte() -> u8, "Encodes one architecture as the byte a \
        function record spends on it."
}

impl Architecture {
    /// Every architecture a request names, in the order they encode.
    ///
    /// The list a reader walks to answer "which rows are there". It is
    /// written once here and read by every caller.
    pub const DECLARED: &'static [Self] = &[
        Self::Aarch64,
        Self::Cxl,
        Self::Dpu,
        Self::Ebpf,
        Self::Fpga,
        Self::Gpu,
        Self::Host,
        Self::Npu,
        Self::Polyasm,
        Self::Riscv64,
        Self::Wasm32,
        Self::X86_64,
        Self::Xdp,
        Self::XilinxZynq7000At100Mhz,
        Self::XilinxAlveoU250At250Mhz,
        Self::IntelAgilexAt300Mhz,
    ];

    /// Answers the rustc diagnostic item naming this architecture's guest
    /// type.
    ///
    /// The bridge between the compiler's vocabulary and the image's. A
    /// compiler proving `Always<P, Arch>` knows `Arch` by the diagnostic item
    /// its declaration carries, and a producer writing the record needs the
    /// byte; this is the one table that turns one into the other, so the name
    /// the compiler reports a guest by and the number the host reads are the
    /// same row.
    #[inline]
    pub const fn diagnostic_item(self) -> &'static str {
        match self {
            Self::Aarch64 => "polyasm_arch_aarch64",
            Self::Cxl => "polyasm_arch_cxl",
            Self::Dpu => "polyasm_arch_dpu",
            Self::Ebpf => "polyasm_arch_ebpf",
            Self::Fpga => "polyasm_arch_fpga",
            Self::Gpu => "polyasm_arch_gpu",
            Self::Host => "polyasm_arch_host",
            Self::Npu => "polyasm_arch_npu",
            Self::Polyasm => "polyasm_arch_polyasm",
            Self::Riscv64 => "polyasm_arch_riscv64",
            Self::Wasm32 => "polyasm_arch_wasm32",
            Self::X86_64 => "polyasm_arch_x86_64",
            Self::Xdp => "polyasm_arch_xdp",
            Self::XilinxZynq7000At100Mhz => {
                "polyasm_arch_xilinx_zynq_7000_100mhz"
            }
            Self::XilinxAlveoU250At250Mhz => {
                "polyasm_arch_xilinx_alveo_u250_250mhz"
            }
            Self::IntelAgilexAt300Mhz => "polyasm_arch_intel_agilex_300mhz",
        }
    }

    /// Resolves one rustc diagnostic item to the architecture it names.
    ///
    /// `None` for a name outside this build's rows, which is a target a
    /// producer knows and this reader leaves unknown: the stop is the same
    /// one [`Attributes::DECLARED`] documents, and for the same reason.
    #[inline]
    pub fn from_diagnostic_item(name: &str) -> Option<Self> {
        Self::DECLARED
            .iter()
            .copied()
            .find(|architecture| architecture.diagnostic_item() == name)
    }
}

/// One record's whole offload request: what was asked for, and where.
///
/// The value a guest's marker leaves in the image. `offload::<P, Arch, _>`
/// names both halves in one call, the compiler proves `Always<P, Arch>` while
/// the guest is built and lowers the call to zero steps, and this is what is
/// written onto the record in its place. Held as one type rather than as two
/// loose fields because the halves travel together: a reader that has a
/// request has both of them or the empty pair.
///
/// The two halves are independently absent. A record claims properties and
/// names zero targets, which is a producer stating what it proved and asking
/// for zero machines; or it names a target and claims the empty set, which is
/// a guest asking for a machine on the strength of a property this format
/// states zero bits for. [`Request::NONE`] is both absent at once, and it is
/// what every record carries until something asks.
///
/// **Every value here is untrusted**, on both halves. Whoever produced the
/// image wrote it and whoever holds the file rewrites it at will, so a stage
/// deciding where a record runs reads it to narrow which machines are worth
/// weighing, and reads the record's own walk to learn what the record
/// satisfies.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Request {
    architecture: Option<Architecture>,
    property: Attributes,
}

impl Request {
    /// The record asks for the empty request.
    ///
    /// What a producer told zero requests writes, and what a reader gets from
    /// every record of an image every guest left unmarked. Named beside
    /// `Request::default` because a reader asking "what does an unmarked
    /// record carry" reads a name over a constructor.
    pub const NONE: Self = Self {
        architecture: None,
        property: Attributes::NONE,
    };

    /// The request claiming `property` and naming zero targets.
    ///
    /// The shape a producer writes when it carries a claim forward before any
    /// guest asked for a machine, which is every claim written into an
    /// image before the marker existed.
    #[inline]
    pub const fn claiming(property: Attributes) -> Self {
        Self {
            architecture: None,
            property,
        }
    }

    /// The request claiming `property` and asking for `architecture`.
    ///
    /// Exactly what `offload::<P, Arch, _>` states, with `property` the one
    /// `P` spells as claims and `architecture` the one `Arch` is.
    #[inline]
    pub const fn onto(
        property: Attributes,
        architecture: Architecture,
    ) -> Self {
        Self {
            architecture: Some(architecture),
            property,
        }
    }

    /// Answers the target this request names, absent where it names zero
    /// targets.
    #[inline]
    pub const fn architecture(self) -> Option<Architecture> {
        self.architecture
    }

    /// Answers the claims this request carries.
    #[inline]
    pub const fn property(self) -> Attributes {
        self.property
    }

    /// Whether this request is the empty request.
    ///
    /// Both halves absent. A reader weighing machines skips such a record.
    #[inline]
    pub const fn is_none(self) -> bool {
        self.architecture.is_none() && self.property.is_empty()
    }

    /// Reads the two bytes a function record spends on a request.
    ///
    /// `[claims, architecture]`, in that order, which is the order they are
    /// written in. `None` where either byte carries something outside this
    /// build's meanings: an unknown claim or an unknown target kept is a
    /// value every stage leaves idle, and either one read is authority
    /// granted to something every check skips.
    #[inline]
    pub const fn from_requested_bytes(bytes: [u8; 2]) -> Option<Self> {
        let [property, architecture] = bytes;
        let Some(property) = Attributes::from_requested_byte(property) else {
            return None;
        };
        if architecture == crate::consts::NO_ARCHITECTURE {
            return Some(Self::claiming(property));
        }
        let Some(architecture) =
            Architecture::from_requested_byte(architecture)
        else {
            return None;
        };
        Some(Self::onto(property, architecture))
    }

    /// Answers this request as the two bytes a function record spends on it.
    ///
    /// Total, because every declared claim fits the first byte and every
    /// declared row fits the second.
    #[inline]
    pub const fn to_requested_bytes(self) -> [u8; 2] {
        [
            self.property.to_requested_byte(),
            match self.architecture {
                None => crate::consts::NO_ARCHITECTURE,
                Some(architecture) => architecture.to_requested_byte(),
            },
        ]
    }
}

impl From<Attributes> for Request {
    /// Reads a bare claim set as the request that claims it and asks for zero
    /// machines.
    ///
    /// Present so a producer that has only claims states them and invents
    /// zero targets. A target invented here would be a request every guest
    /// left unwritten, arriving at a host blind to the difference.
    #[inline]
    fn from(property: Attributes) -> Self {
        Self::claiming(property)
    }
}

/// One place in a program: which record, and which step of it.
///
/// **The two were adjacent `u32` parameters** on every method of
/// [`Program`] that names a step, so a call with them the wrong way round
/// compiled and asked about a step of some other body. Six of the eight
/// positional signatures this crate owned came out of that one trait.
///
/// A struct because the names are the only thing that tells two numbers
/// apart, and one type because the pair travels together: a caller that has
/// a site has both halves of it or the empty pair.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Site {
    /// The record, by ordinal.
    pub record: u32,

    /// The step within that record, by index.
    pub index: u32,
}

/// What one record is, apart from the steps in it.
///
/// Answered by value for the same reason an [`OpCode`] is: it says what a
/// record is and leaves how the implementor stores one to the implementor.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The record number the image gave this body.
    pub ordinal: u32,

    /// How many steps this record carries.
    pub steps: u32,

    /// The program counter the linked image gave this record's first step.
    pub pc: u32,

    /// How far one fetch of the whole record advances the program counter.
    ///
    /// A machine that lays records out itself needs this before it emits the
    /// first of them, which is why it is part of the record rather than
    /// something summed from the steps.
    pub code_size: u32,

    /// How many registers this record's answer occupies, absent where the
    /// program that answered it states zero counts.
    ///
    /// [`crate::answer::answered`] is what a producer reads it out of: the
    /// declared returns of the function the record came from, counted in
    /// registers. `Ret` names zero registers, so a machine
    /// reaching the end of a body had zero registers to read and kept every
    /// register it held; this is the number that was missing, carried on
    /// the record rather than on the step because it belongs to the whole
    /// body and every `Ret` in it answers the same.
    ///
    /// `Some(0)` is a record whose answer occupies zero registers, which is
    /// the case this is worth carrying for. `None` is a program silent on
    /// it — a stage that built its records with zero images behind them,
    /// or an image whose return declaration this format states zero counts
    /// for — and a machine reading `None` keeps every register.
    pub answers: Option<u32>,
}

/// The caller's retained declaration of one external symbol.
///
/// The loader owns the symbol's lifetime and meaning through the use of the
/// analyzed program. A source names a symbol; the caller supplies its meaning.
#[derive(Clone, Debug)]
pub enum External {
    /// A readable immutable object retained by the caller.
    ReadOnly { alignment: u32, bytes: Vec<u8> },
    /// A retained shared object with initialized, concurrently mutable bytes.
    Region {
        alignment: u32,
        length: u32,
        readable: bool,
        writable: bool,
    },
    /// A shared range whose retained extent lies between zero and the ceiling.
    Range {
        alignment: u32,
        maximum: u32,
        readable: bool,
        writable: bool,
    },
    /// An object whose fields retain distinct access widths and meanings.
    Fields {
        alignment: u32,
        length: u32,
        /// Accesses use the object base; the opcode supplies the displacement.
        base_only: bool,
        fields: Vec<ExternalField>,
    },
    /// An effect-free callable with the declared ABI and result expression.
    Pure {
        parameters: Vec<AbiParam>,
        returns: Vec<AbiParam>,
        answer: ExternalReturn,
    },
    /// A retained callable with synchronous borrowed-memory effects.
    Borrowed {
        parameters: Vec<AbiParam>,
        returns: Vec<AbiParam>,
        accesses: Vec<ExternalAccess>,
        answer: ExternalReturn,
    },
    /// A callable whose retained meaning follows an argument's object identity.
    ByObject {
        argument: u32,
        cases: Vec<(Vec<u8>, External)>,
    },
    /// A callable that receives defined scalar values in the named arguments.
    Scalars {
        arguments: Vec<u32>,
        callable: Box<External>,
    },
    /// A callable that borrows live invocation addresses in named arguments.
    Local {
        arguments: Vec<u32>,
        nullable: bool,
        callable: Box<External>,
    },
    /// A callable that receives a defined function with the retained call ABI.
    Function {
        argument: u32,
        parameters: Vec<AbiParam>,
        returns: Vec<AbiParam>,
        callable: Box<External>,
    },
    /// A callable that acquires or releases an exclusive retained object cell.
    Exclusive {
        argument: u32,
        locations: Vec<(Vec<u8>, u32)>,
        acquire: bool,
        callable: Box<External>,
    },
    /// A callable that consumes one owned instance of a declared object kind.
    Consume {
        argument: u32,
        objects: Vec<Vec<u8>>,
        callable: Box<External>,
    },
    /// A synchronous invocation of the function value supplied by an argument.
    Invoke {
        parameters: Vec<AbiParam>,
        returns: Vec<AbiParam>,
        function: u32,
        arguments: Vec<ExternalReturn>,
        /// The inclusive result range required by the retained caller.
        minimum: u64,
        maximum: u64,
    },
    /// The environment's effects remain open to analysis.
    Open,
}

/// A result expression for a retained external callable.
#[derive(Clone, Debug)]
pub enum ExternalReturn {
    /// A defined scalar whose bits the retained environment leaves unconstrained.
    Unconstrained,
    Constant(u64),
    Argument(u32),
    Address { symbol: Vec<u8>, offset: u32 },
    /// The exclusive bound of a retained range, used for address comparisons.
    End { symbol: Vec<u8> },
    /// A fresh abstract instance of a shared region, optionally absent as zero.
    Instance { symbol: Vec<u8>, nullable: bool },
    /// A fresh instance whose present branch requires exactly one consumption.
    Owned { symbol: Vec<u8>, nullable: bool },
}

/// A field of a retained object, at a byte offset from that object.
#[derive(Clone, Debug)]
pub struct ExternalField {
    pub offset: u32,
    pub length: u32,
    /// Bit N permits a naturally aligned read of 2^N bytes, for N in 0..4.
    pub read: u8,
    /// Bit N permits a naturally aligned write of 2^N bytes, for N in 0..4.
    pub write: u8,
    /// The value supplied by a read; an absent value leaves the meaning open.
    pub value: Option<ExternalReturn>,
}

/// A synchronous borrowed range; a write initializes every byte in the range.
#[derive(Clone, Debug)]
pub struct ExternalAccess {
    pub argument: u32,
    pub length: ExternalLength,
    pub write: bool,
}

/// The extent of a borrowed argument range.
#[derive(Clone, Debug)]
pub enum ExternalLength {
    Bytes(u32),
    Argument(u32),
    /// A size argument retained within an inclusive range of byte counts.
    BoundedArgument { argument: u32, minimum: u32, maximum: u32 },
}

/// One PolyASM program, in whatever shape the stage that made it holds it.
///
/// Dyn-compatible throughout: zero generic methods, zero associated types,
/// zero associated consts, zero `Self: Sized`. A stage holds one `&dyn Program`
/// for a whole program, so an implementation a frontend chose collapses to a
/// single object at every boundary below it.
pub trait Program {
    /// Answers the record a run of this program begins at, or `None` where
    /// this program names zero entries.
    ///
    /// An `Option` because a program with zero entries is an ordinary state (a
    /// library of records every run leaves idle, an image still being built),
    /// apart from every failure, and a caller handles it by matching.
    fn entry(&self) -> Option<u32>;

    /// Answers how many records this program carries.
    fn records(&self) -> u32;

    /// Answers what one record is, or `None` where the ordinal lies past the
    /// last record.
    fn record(&self, ordinal: u32) -> Option<Record>;

    /// Answers the name the image gave one record.
    ///
    /// Borrowed rather than owned, so naming a record costs zero copies. An
    /// implementor that kept zero names answers the empty string, which is a
    /// name every image leaves ungiven.
    fn record_name(&self, ordinal: u32) -> &str;

    /// Answers the callable's declared argument slots.
    ///
    /// `Some(&[])` declares zero arguments. `None` leaves the declaration
    /// open. These ABI values describe the source's call boundary; a Plugin
    /// derives the properties of each value from the body and its inputs.
    #[inline]
    fn parameters(&self, _record: u32) -> Option<&[AbiParam]> {
        None
    }

    /// Answers the callable's declared result slots.
    ///
    /// `Some(&[])` declares zero results. `None` leaves the declaration open.
    #[inline]
    fn returns(&self, _record: u32) -> Option<&[AbiParam]> {
        None
    }

    /// Answers the unresolved external name of a bodyless callable.
    /// Its argument and result declarations use `parameters` and `returns`.
    #[inline]
    fn external(&self, _record: u32) -> Option<&[u8]> {
        None
    }

    /// Answers the unresolved object name of a `DataAddress` step.
    /// The step's target offset remains the byte displacement in that object.
    /// A consumer resolves the name or stops at that step.
    #[inline]
    fn reference(&self, _site: Site) -> Option<&[u8]> {
        None
    }

    /// Answers what one record claims of itself.
    ///
    /// The claims the frontend that produced this program wrote down, and
    /// those alone. They are an offload *request*: whoever holds the image
    /// wrote them and whoever holds the file changes them at will, so a stage
    /// that decides where a record runs uses this to narrow which machines are
    /// worth considering, and reads the record's own walk to learn what the
    /// record satisfies.
    ///
    /// The default answers [`Attributes::NONE`], which is the whole reason a
    /// frontend that proves zero properties still works: unproved and unable
    /// are one answer, and the record stays where it is.
    #[inline]
    fn attributes(&self, _record: u32) -> Attributes {
        Attributes::NONE
    }

    /// Answers the whole offload request one record carries.
    ///
    /// Both halves of what a guest's marker asked for: the claims
    /// [`Program::attributes`] answers, and the target it names. A stage
    /// choosing **which** machines to ask reads this; a stage deciding
    /// whether a machine accepts the record reads its own walk, because the
    /// bits here are a producer's and whoever holds the file rewrites them at
    /// will.
    ///
    /// The default answers the claims this program already states and zero
    /// targets, so an implementor that carried claims and knows zero targets
    /// answers a request that is true about it rather than one that
    /// throws its claims away. An implementor that reads a container
    /// overrides it, because the target is a byte of the record and answering
    /// `None` for it would say every image asks for zero places, which is the
    /// one thing an image that carries a request stays clear of saying.
    #[inline]
    fn request(&self, record: u32) -> Request {
        Request::claiming(self.attributes(record))
    }

    /// Answers how many steps one record carries.
    ///
    /// The same figure as [`Record::steps`], asked apart from the rest of the
    /// record, because a walk asks it once per record and per step.
    fn length(&self, record: u32) -> u32;

    /// Answers one step by its index in one record.
    ///
    /// This is the whole of what a machine needs to spell one instruction,
    /// and half of what a plugin needs to rewrite one.
    fn at(&self, site: Site) -> Option<OpCode<'_>>;

    /// Answers the record one call step enters, by ordinal.
    ///
    /// A call is the one transfer whose destination lies outside the record
    /// that makes it, and a step's own target field falls short of it: a
    /// target is an
    /// index **within** the record, which is what lets [`Program::commit`]
    /// repair every target it holds when steps move. Narrowing a
    /// program-wide destination into that field would either name a step of
    /// some other body (which `commit` then repairs as though it names a
    /// step of this record), or be dropped. It is dropped, so the callee
    /// has to be asked for separately.
    ///
    /// The immediate falls short too. Several opcodes give that field
    /// different meanings, and a repair that rewrote one of them would
    /// silently corrupt a callee sharing the same storage. A separate
    /// accessor stays out of reach of all of that.
    ///
    /// `None` where the step is some other row. An implementor that carries
    /// calls answers every one of them, and answers the same ordinal the
    /// step's own callee field carries: the step field serves a machine
    /// handed one step, and this serves a consumer walking a program, and
    /// the two are one number read two ways.
    fn callee(&self, site: Site) -> Option<u32>;

    /// Answers the program counter the image gave one step.
    ///
    /// **The counter is a fact about the site instead of an operand of the
    /// row.** One row of the five hundred and fifty names `(pc)` in its own
    /// schema — a trap spells the place it is written — and the other five
    /// hundred and forty-nine name zero counters, so a consumer reads every
    /// step's counter here, and a form reopened through this trait carries
    /// the counters the guest wrote.
    ///
    /// This accessor is its one source here. [`Record::pc`] is
    /// where a body's first step sits and [`Record::code_size`] is how far
    /// the whole body advances the counter, and between them they stay silent
    /// about where the second step sits: how far one step advances is a field
    /// of the encoded frame rather than a property of the opcode, so a walk
    /// over the rows this trait answers leaves it unsummed.
    ///
    /// A separate accessor for the same reason [`Program::callee`] is one: it
    /// is a number the row holds zero fields for, and packing it into one the
    /// row does have would make a repair that rewrote that field corrupt it
    /// silently.
    ///
    /// `None` where the site lies past the record's steps, and also where the
    /// implementor gave its steps zero counters — a frontend that built its
    /// records from an AST has zero images behind them, and answering `None` is
    /// what that says. A reader handed `None` keeps its own reading; a
    /// reader handed a number holds it against the one the row states for
    /// the one row that states one.
    fn counter(&self, site: Site) -> Option<u32>;

    /// Answers a linked address separately from its symbolic record identity.
    ///
    /// Zero is a valid address. `None` means the program leaves this site
    /// unresolved; changing its target must invalidate the previous resolution.
    #[inline]
    fn linked_address(&self, _site: Site) -> Option<u32> {
        None
    }

    /// Writes one step back over the one at that index.
    ///
    /// The other half of a rewrite, and the only method that changes the
    /// program. It replaces rather than inserts or removes: a step count that
    /// changed under a walk would make every index a plugin holds
    /// (and every transfer target in the record) wrong at once. A plugin that
    /// means to delete a step writes [`crate::executable::Opcode::Nop`] over
    /// it, which is the
    /// spelling the registry keeps for a step that leaves every state as it
    /// stands.
    ///
    /// Answers an error where the index lies past the record's steps, or where
    /// the implementor lacks room for what it is handed.
    fn replace(&mut self, site: Site, opcode: &OpCode<'_>) -> Result<()>;

    /// Answers the linked read-only data this program addresses.
    ///
    /// Borrowed, because it is bytes the implementor holds and every
    /// stage below reads them as they stand.
    fn constants(&self) -> &[u8];

    /// Stages one step to be inserted before the step at `index`.
    ///
    /// A plugin that only replaces falls short of what accounting is for:
    /// charging a body costs instructions the body lacked. Insertion is
    /// staged, so that a walk in progress stays valid, every
    /// index the plugin holds, and every transfer target in the program, still
    /// names what it named when the walk began.
    ///
    /// Every step holds still until [`Program::commit`]. An implementor of
    /// fixed size (one backed by a fixed arena, with zero heap) answers an
    /// error here, at the site that asked, rather than failing later with
    /// half a rewrite applied.
    ///
    /// The caller allocates zero bytes: the step arrives by value.
    fn stage(&mut self, site: Site, opcode: &OpCode<'_>) -> Result<()>;

    /// Applies every staged insertion and repairs the program around them.
    ///
    /// Record lengths, step indices and every transfer target are the
    /// implementor's to fix, because only the implementor knows how it spells
    /// a target. This is why insertion is a method here rather than surgery a
    /// plugin performs: a plugin that rewrote targets itself would have to
    /// know an encoding the trait exists to hide.
    ///
    /// After this answers, every index a caller held is stale and
    /// [`Program::length`] must be asked again. Answering `Ok` with zero steps
    /// staged is the whole of what a program with zero insertions does, and
    /// costs zero work.
    fn commit(&mut self) -> Result<()>;

    /// Answers the canonical `.poly` container bytes, where they still exist.
    ///
    /// `Some` means this program is byte-for-byte what a `.poly` file holds
    /// and a stage that speaks `.poly` copies it through rather than walk
    /// it. `None` means it is built or rewritten and holds zero canonical forms
    /// until something encodes one. An implementor that answers `Some` is
    /// promising the bytes agree with every other method here; one that has
    /// rewritten a step and left the bytes as they were must answer `None`.
    #[inline]
    fn encoded(&self) -> Option<&[u8]> {
        None
    }
}

/// The program that carries zero records.
///
/// Every record count is zero and every lookup answers `None`, so a stage
/// under construction has something to stand a pipeline up against with zero
/// frontends behind it, and a caller names an empty program and builds zero
/// values.
///
/// The unit type is that program. Naming a separate `EmptyProgram` would
/// invent a name for something the language spells, and `()` carries
/// the same meaning everywhere else it appears in this pipeline: it is the
/// identity of plugin chaining, the placement that keeps every record in place,
/// and the machine an interpreter lacks.
impl Program for () {
    #[inline]
    fn entry(&self) -> Option<u32> {
        None
    }

    #[inline]
    fn records(&self) -> u32 {
        0
    }

    #[inline]
    fn record(&self, _ordinal: u32) -> Option<Record> {
        None
    }

    #[inline]
    fn record_name(&self, _ordinal: u32) -> &str {
        ""
    }

    #[inline]
    fn length(&self, _record: u32) -> u32 {
        0
    }

    #[inline]
    fn at(&self, _site: Site) -> Option<OpCode<'_>> {
        None
    }

    #[inline]
    fn callee(&self, _site: Site) -> Option<u32> {
        None
    }

    /// Answers an absent counter, because `()` holds zero steps to sit at one.
    #[inline]
    fn counter(&self, _site: Site) -> Option<u32> {
        None
    }

    #[inline]
    fn replace(&mut self, _site: Site, _opcode: &OpCode<'_>) -> Result<()> {
        Err(Error::module(ErrorKind::InvalidSection))
    }

    #[inline]
    fn stage(&mut self, _site: Site, _opcode: &OpCode<'_>) -> Result<()> {
        Err(Error::module(ErrorKind::InvalidSection))
    }

    #[inline]
    fn commit(&mut self) -> Result<()> {
        Ok(())
    }

    /// Answers an absent mask, because `()` holds zero steps to carry one.
    #[inline]
    fn constants(&self) -> &[u8] {
        &[]
    }
}
