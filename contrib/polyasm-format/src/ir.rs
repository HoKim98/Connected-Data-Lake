//! The one interface every stage after a frontend is written against.
//!
//! `.poly -> Frontend -> Plugins -> Backend -> Machine -> emit`. Only the first
//! arrow knows a concrete type. A frontend brings whatever representation suits
//! the language it reads (Rust, C, C++ or PolyASM), and the only thing asked of
//! that representation is that it implements [`Program`]. Everything downstream
//! reads this trait and never a struct, which is what makes every frontend and
//! machine pairing compile: a `.poly` frontend against a wasm machine, a Rust
//! frontend against an eBPF machine, and the ones not written yet.
//!
//! It lives here because the shape of a PolyASM program is part of the PolyASM
//! specification, and the specification is defined in this crate and nowhere
//! else.
//!
//! # What each stage needs, and the method that serves it
//!
//! * A **plugin** walks records and steps and rewrites them, and may not
//!   allocate. [`Program::at`] answers one step and [`Program::replace`] takes
//!   one back, so a rewrite is a read, an edit of a value on the stack, and a
//!   write. Nothing is handed out by reference and nothing is collected into a
//!   buffer.
//! * A **backend** walks the whole program to lower it. [`Program::records`],
//!   [`Program::record`] and [`Program::length`] are the walk, and
//!   [`Program::entry`] is where a run begins.
//! * A **machine** answers the assembly for one instruction. [`Program::at`]
//!   alone is enough: the [`OpCode`] it answers carries its own operands, so
//!   nothing has to be reconstructed around it to spell it.
//! * A **frontend** builds one cheaply from its own representation. Every
//!   method is an indexed accessor over whatever the implementor holds; none of
//!   them dictates a layout, an ordering in memory, or an owner.
//!
//! # Why a value and not a `&mut OpCode`
//!
//! Handing out `&mut OpCode` would be the shorter spelling and it is the wrong
//! one. A reference to the specification's own struct can only be answered by
//! an implementor that stores exactly that struct, which would make the trait a
//! claim about memory layout and would forbid the one thing it exists to allow,
//! a frontend keeping its own representation. Read-out and write-back over a
//! value costs the same (an [`OpCode`] is a handful of machine words, no
//! heap, no drop) and can be served by an implementor that stores its
//! instructions packed, columnar, or still encoded.
//!
//! # Why [`Program::encoded`] exists
//!
//! The identity path is the test of whether this trait carries the right
//! information: a PolyASM frontend reading `.poly` and a PolyASM machine
//! writing `.poly` sit at the two ends of one pipeline, and if the trait forced
//! that pair to destructure every instruction and rebuild it, the trait would
//! be losing something it is handed. [`Program::encoded`] answers the
//! canonical container bytes when the implementor still has them, so the
//! identity pairing is a copy, with no decode-and-re-encode, and any
//! machine that can consume `.poly` directly may take that road. An implementor
//! that has no bytes (a frontend that built its IR from an AST, or any IR a
//! plugin has since rewritten) answers `None`, and the machine spells it step
//! by step. The method is the whole of the escape hatch, and it is an `Option`
//! because having no bytes is an ordinary state and not
//! a failure.

use crate::{
    error::{Error, ErrorKind},
    operands::OpCode,
    result::Result,
};

::bitflags::bitflags! {
    /// What one record claims of itself, as a set of bits.
    ///
    /// One bit per `Always<T>` condition a frontend may have proved on the
    /// source it read, carried into the image so the condition survives
    /// compilation. A set and never an enum: a record satisfies several
    /// conditions at once, and what a reader does with the answer is
    /// intersect it. The
    /// shifts, the mask of what this build admits, and every set operation
    /// come from `bitflags`, so overlap and omission are answered by a
    /// library that answers them for every set alike. A hand-written shift
    /// beside a hand-written mask is two statements of one layout.
    ///
    /// **Nothing here is trusted.** The bits are written by whoever produced
    /// the image, and once the image is a file they are bytes anyone may
    /// forge, so this value is an *offload request* and never a proof. What
    /// decides whether a record really satisfies a condition is a walk over
    /// the record's own steps, and where the walk disagrees with the request
    /// the request loses. The empty set is what a frontend that proved
    /// nothing answers, which is why "not proved" and "cannot" have one
    /// spelling here: a reader that treats the empty set as a refusal is
    /// right in both cases.
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
    pub struct Attributes: u32 {
        /// The record is claimed to be worth moving off the general-purpose
        /// lane onto an attached accelerator.
        ///
        /// The bit the offload request is written in. A guest names one body
        /// and one target in its source, the target is a type the compiler
        /// checks and never a number in the image, and what survives into the
        /// record is this: the body would rather run somewhere else. A policy
        /// reads it to decide which machines are worth weighing, and a
        /// machine never accepts a record on it, because a producer writes it
        /// and a holder of the file may rewrite it.
        const ACCELERATOR = 1 << 0;

        /// Every loop in the record is claimed to have a bound a walk can
        /// find.
        ///
        /// The counterpart of a machine that will not take a body whose run
        /// it cannot show ends, kernel eBPF is that machine. It is a claim
        /// about the shape of the whole control flow, which is why no opcode
        /// implies it and why only something that has seen the whole record
        /// can answer it.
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

/// Every declared claim fits the one byte a function record carries it in.
///
/// The executable function record spends a single reserved byte on this set
/// (`crate::executable::encode_function` writes it and
/// `crate::executable::decode_function` reads it back), so a ninth claim has
/// nowhere to go. Written as an item the compiler has to accept, because the
/// alternative failure is silent: a ninth flag would encode as a truncated
/// byte and decode as a record that requested less than it asked for, and
/// every reader downstream would agree with the truncation.
const _: () = assert!(Attributes::DECLARED.bits() >> u8::BITS == 0);

impl Attributes {
    /// Every bit this build gives a meaning.
    ///
    /// What [`Attributes::from_bits`] admits. A bit outside it is a claim
    /// from a producer this build does not know, and there is no reading of
    /// an unknown claim that is safe to carry: kept and never read it is a
    /// value nothing can act on, and kept and read it is authority granted to
    /// something nothing checks. The format has no compatibility to keep, so
    /// the answer is a refusal. It is `Attributes::all` under the name the
    /// refusal is documented by, and it grows with the flags above rather
    /// than being listed a second time.
    pub const DECLARED: Self = Self::all();
    /// The record claims nothing.
    ///
    /// What a frontend that proved nothing answers, and what a reader gets
    /// where an image carries no claims at all. Placing on it is placing on
    /// no claim, so a machine that requires any condition declines. Named
    /// beside `Attributes::empty` because a reader asking "what does a record
    /// that proved nothing answer" reads a name and not a constructor.
    pub const NONE: Self = Self::empty();

    /// Resolves a compiler property diagnostic item to the claim byte its
    /// `polyasm::property::Property::REQUEST` implementation publishes.
    /// Properties without a portable claim still return `Some(NONE)`, since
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
    /// `None` for a byte carrying a bit this build gives no meaning, which is
    /// the refusal [`Attributes::DECLARED`] documents: an unknown claim kept
    /// is a value nothing can act on, and an unknown claim read is authority
    /// granted to something nothing checks.
    #[inline]
    pub const fn from_requested_byte(byte: u8) -> Option<Self> {
        Self::from_bits(u32::from_le_bytes([byte, 0, 0, 0]))
    }

    /// Answers this claim set as the single byte a function record spends on
    /// it.
    ///
    /// Total, and no refusal for a set too wide, because the const item below
    /// [`Attributes`] holds every declared claim inside one byte: a ninth
    /// claim stops the build rather than reaching a caller that would have to
    /// invent an answer for it.
    #[inline]
    pub const fn to_requested_byte(self) -> u8 {
        let [byte, _, _, _] = self.bits().to_le_bytes();
        byte
    }

    /// The set holding what this one holds and `other` does not.
    ///
    /// `bitflags` names this `difference`. The name here is the one the
    /// callers in this tree read, and it delegates so the two never differ.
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
    /// differently: claims intersect, and a union of two targets is not a
    /// target.
    ///
    /// One row per architecture `polyasm::property::arch` declares, spelled
    /// in the same alphabetical order and followed by the registered FPGA
    /// boards in [`crate::board::FPGA_BOARDS`] order. The numbering starts at
    /// one: zero is [`crate::record::NO_ARCHITECTURE`], the byte a record
    /// that requests nothing carries, and a numbering that began at zero
    /// would make "the host" and "no request" one value.
    ///
    /// **Nothing here is trusted.** A producer writes this row and whoever
    /// holds the file may rewrite it, so a policy reads it to decide which
    /// machines are worth weighing and never to decide that a machine accepts
    /// the record.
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

/// Every registered FPGA board has a row of its own above.
///
/// A board is an architecture a guest may name, so a board added to the
/// registry without a row here would encode as the generic `Fpga` row and
/// arrive at a host as a request for some other board. Written as an item the
/// compiler has to accept, because the alternative failure is silent.
const _: () = assert!(crate::board::FPGA_BOARDS.len() == 3);

impl Architecture {
    /// Every architecture a request may name, in the order they encode.
    ///
    /// The list a reader walks to answer "which rows are there", and the one
    /// the tests below count. It is written once here rather than restated at
    /// each caller, because a row added to the enum and missed in a list is a
    /// row nothing tests.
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
    /// the compiler refuses a guest by and the number the host reads are the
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
    /// `None` for a name this build gives no row, which is a target a
    /// producer knows and this reader does not: the refusal is the same one
    /// [`Attributes::DECLARED`] documents, and for the same reason.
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
/// the guest is built and lowers the call to nothing, and this is what is
/// written onto the record in its place. Held as one type rather than as two
/// loose fields because the halves travel together: a reader that has a
/// request has both of them or neither.
///
/// The two halves are independently absent. A record may claim properties and
/// name no target, which is a producer stating what it proved and asking for
/// nothing; and it may name a target and claim nothing, which is a guest
/// asking for a machine on the strength of a property this format states no
/// bit for. [`Request::NONE`] is both absent at once, and it is what every
/// record carries until something asks.
///
/// **Nothing here is trusted**, on either half. Whoever produced the image
/// wrote it and whoever holds the file may rewrite it, so a stage deciding
/// where a record runs may read it to narrow which machines are worth
/// weighing and may never read it as evidence that the record satisfies
/// anything.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Request {
    architecture: Option<Architecture>,
    property: Attributes,
}

impl Request {
    /// The record asks for nothing.
    ///
    /// What a producer that was told nothing writes, and what a reader gets
    /// from every record of an image no guest marked. Named beside
    /// `Request::default` because a reader asking "what does a record nobody
    /// marked carry" reads a name and not a constructor.
    pub const NONE: Self = Self {
        architecture: None,
        property: Attributes::NONE,
    };

    /// The request claiming `property` and naming no target.
    ///
    /// The shape a producer writes when it carries a claim forward without a
    /// guest having asked for a machine, which is every claim written into an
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

    /// Answers the target this request names, absent where it names none.
    #[inline]
    pub const fn architecture(self) -> Option<Architecture> {
        self.architecture
    }

    /// Answers the claims this request carries.
    #[inline]
    pub const fn property(self) -> Attributes {
        self.property
    }

    /// Whether this request asks for nothing at all.
    ///
    /// Both halves absent. A reader weighing machines skips such a record
    /// rather than reading the empty claim set as a refusal.
    #[inline]
    pub const fn is_none(self) -> bool {
        self.architecture.is_none() && self.property.is_empty()
    }

    /// Reads the two bytes a function record spends on a request.
    ///
    /// `[claims, architecture]`, in that order, which is the order they are
    /// written in. `None` where either byte carries something this build
    /// gives no meaning: an unknown claim or an unknown target kept is a
    /// value nothing can act on, and either one read is authority granted to
    /// something nothing checks.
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
    /// Total, and no refusal for a request too wide, because every declared
    /// claim fits the first byte and every declared row fits the second.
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
    /// Reads a bare claim set as the request that claims it and asks for no
    /// machine.
    ///
    /// Present so a producer that has only claims states them without
    /// inventing a target it was never given. A target invented here would be
    /// a request no guest wrote, arriving at a host that cannot tell the
    /// difference.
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
/// A struct because the names are the only thing that can tell two numbers
/// apart, and one type because the pair travels together: a caller that has
/// a site has both halves of it or neither.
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
/// record is without saying how the implementor stores one.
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
    /// program that answered it states no count.
    ///
    /// [`crate::answer::answered`] is what a producer reads it out of: the
    /// declared returns of the function the record came from, counted in
    /// registers. `Ret` names no register and never has, so a machine
    /// reaching the end of a body had nothing to read and kept every register
    /// it held; this is the number that was missing, carried on the record
    /// rather than on the step because it belongs to the whole body and every
    /// `Ret` in it answers the same.
    ///
    /// `Some(0)` is a record whose answer occupies no register, which is the
    /// case this is worth carrying for. `None` is a program that does not say
    /// — a stage that built its records without an image behind them, or an
    /// image whose return declaration this format states no count for — and a
    /// machine reading `None` learns nothing and keeps everything, which is
    /// what every machine did before this field existed.
    pub answers: Option<u32>,
}

/// One PolyASM program, in whatever shape the stage that made it holds it.
///
/// Dyn-compatible throughout: no generic method, no associated type, no
/// associated const, no `Self: Sized`. A stage holds one `&dyn Program` for
/// a whole program, so an implementation a frontend chose collapses to a
/// single object at every boundary below it.
pub trait Program {
    /// Answers the record a run of this program begins at, or `None` where
    /// this program names no entry.
    ///
    /// An `Option` because a program without an entry is an ordinary state (a
    /// library of records nothing runs, an image still being built), and not a
    /// failure. A reserved ordinal stood here once, which meant every caller
    /// that forgot the comparison would go on to look up record four
    /// thousand million.
    fn entry(&self) -> Option<u32>;

    /// Answers how many records this program carries.
    fn records(&self) -> u32;

    /// Answers what one record is, or `None` where the ordinal names none.
    fn record(&self, ordinal: u32) -> Option<Record>;

    /// Answers the name the image gave one record.
    ///
    /// Borrowed rather than owned, so naming a record costs nothing. An
    /// implementor that kept no names answers the empty string, which is a
    /// name no image gives.
    fn record_name(&self, ordinal: u32) -> &str;

    /// Answers what one record claims of itself.
    ///
    /// The claims the frontend that produced this program wrote down, and
    /// nothing more. They are an offload *request*: whoever holds the image
    /// wrote them and whoever holds the file can change them, so a stage that
    /// decides where a record runs may use this to narrow which machines are
    /// worth considering and may never use it as evidence that the record
    /// satisfies anything.
    ///
    /// The default answers [`Attributes::NONE`], which is the whole reason a
    /// frontend that proves nothing still works: not proved and cannot are one
    /// answer, and the record stays where it is.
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
    /// bits here are a producer's and whoever holds the file may rewrite
    /// them.
    ///
    /// The default answers the claims this program already states and no
    /// target, so an implementor that carried claims and never heard of a
    /// target answers a request that is true about it rather than one that
    /// throws its claims away. An implementor that reads a container
    /// overrides it, because the target is a byte of the record and answering
    /// `None` for it would say every image asks for nowhere, which is the one
    /// thing an image that carries a request cannot be made to say.
    #[inline]
    fn request(&self, record: u32) -> Request {
        Request::claiming(self.attributes(record))
    }

    /// Answers how many steps one record carries.
    ///
    /// The same figure as [`Record::steps`], asked without the rest of the
    /// record, because a walk asks it once per record and per step.
    fn length(&self, record: u32) -> u32;

    /// Answers one step by its index in one record.
    ///
    /// This is the whole of what a machine needs to spell one instruction,
    /// and half of what a plugin needs to rewrite one.
    fn at(&self, site: Site) -> Option<OpCode<'_>>;

    /// Answers the record one call step enters, by ordinal.
    ///
    /// A call is the one transfer whose destination is not in the record that
    /// makes it, and a step's own target field cannot carry it: a target is an
    /// index **within** the record, which is what lets [`Program::commit`]
    /// repair every target it holds when steps move. Narrowing a
    /// program-wide destination into that field would either name a step of
    /// some other body (which `commit` then repairs as though it names a
    /// step of this record), or be dropped. It is dropped, so the callee
    /// has to be asked for separately.
    ///
    /// Not the immediate either. Several opcodes give that field
    /// different meanings, and a repair that rewrote one of them would
    /// silently corrupt a callee sharing the same storage. A separate
    /// accessor cannot be reached by any of that.
    ///
    /// `None` where the step is not a call. An implementor that carries calls
    /// answers every one of them, and answers the same ordinal the step's own
    /// callee field carries: the step field serves a machine handed one
    /// step, and this serves a consumer walking a program, and the two are
    /// one number read two ways.
    fn callee(&self, site: Site) -> Option<u32>;

    /// Answers the program counter the image gave one step.
    ///
    /// **The counter is a fact about the site and not an operand of the
    /// row.** One row of the five hundred and fifty names `(pc)` in
    /// its own schema — a refusal spells the place it is written — and the
    /// other five hundred and forty-nine name nothing, so a consumer that
    /// reached a program only through [`Program::at`] was handed rows that
    /// had lost the counters the image gave them. A form reopened through
    /// this trait then carried counters the rows stated rather than the ones
    /// the guest wrote, and two readings of one image parted on every step of
    /// every body.
    ///
    /// It cannot be recovered from anything else here. [`Record::pc`] is
    /// where a body's first step sits and [`Record::code_size`] is how far
    /// the whole body advances the counter, and between them they say nothing
    /// about where the second step sits: how far one step advances is a field
    /// of the encoded frame and not a property of the opcode, so no walk over
    /// the rows this trait answers can sum it.
    ///
    /// A separate accessor for the same reason [`Program::callee`] is one: it
    /// is a number the row has no field for, and packing it into one the row
    /// does have would make a repair that rewrote that field corrupt it
    /// silently.
    ///
    /// `None` where the site names no step, and also where the implementor
    /// gave its steps no counters — a frontend that built its records from an
    /// AST has an image behind none of them, and answering `None` is what
    /// that says. A reader handed `None` learns nothing and is where it was
    /// before this method existed; a reader handed a number may hold it
    /// against the one the row states for the one row that states one.
    fn counter(&self, site: Site) -> Option<u32>;

    /// Answers a linked address separately from its symbolic record identity.
    ///
    /// Zero is a valid address. None means the program has not resolved this
    /// site; changing its target must invalidate the previous resolution.
    #[inline]
    fn linked_address(&self, _site: Site) -> Option<u32> {
        None
    }

    /// Writes one step back over the one at that index.
    ///
    /// The other half of a rewrite, and the only method that changes the
    /// program. It replaces rather than inserts or removes: a step count that
    /// could change under a walk would make every index a plugin holds
    /// (and every transfer target in the record) wrong at once. A plugin that
    /// means to delete a step writes [`crate::executable::Opcode::Nop`] over
    /// it, which is the
    /// spelling the registry keeps for a step that does nothing.
    ///
    /// Answers an error where the index names no step, or where the
    /// implementor cannot hold what it is handed.
    fn replace(&mut self, site: Site, opcode: &OpCode<'_>) -> Result<()>;

    /// Answers the linked read-only data this program addresses.
    ///
    /// Borrowed, because it is bytes the implementor holds and no
    /// stage below rewrites them.
    fn constants(&self) -> &[u8];

    /// Stages one step to be inserted before the step at `index`.
    ///
    /// A plugin that only replaces cannot express what accounting is for:
    /// charging a body costs instructions the body did not have. Insertion is
    /// staged, so that a walk in progress stays valid, every
    /// index the plugin holds, and every transfer target in the program, still
    /// names what it named when the walk began.
    ///
    /// Nothing moves until [`Program::commit`]. An implementor that cannot grow
    /// (one backed by a fixed arena, with no heap) answers an error here,
    /// at the site that asked, rather than failing later with half a rewrite
    /// applied.
    ///
    /// The caller allocates nothing: the step arrives by value.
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
    /// [`Program::length`] must be asked again. Answering `Ok` with nothing
    /// staged is the whole of what a program with no insertions does, and
    /// costs nothing.
    fn commit(&mut self) -> Result<()>;

    /// Answers the canonical `.poly` container bytes, where they still exist.
    ///
    /// `Some` means this program is byte-for-byte what a `.poly` file holds
    /// and a stage that speaks `.poly` may copy it through rather than walk
    /// it. `None` means it is built or rewritten and has no canonical form
    /// until something encodes one. An implementor that answers `Some` is
    /// promising the bytes agree with every other method here; one that has
    /// rewritten a step and not re-encoded must answer `None`.
    #[inline]
    fn encoded(&self) -> Option<&[u8]> {
        None
    }
}

/// The program that carries nothing.
///
/// Every record count is zero and every lookup answers `None`, so a stage
/// under construction has something to stand a pipeline up against without a
/// frontend behind it, and a test can name an empty program without building
/// one.
///
/// The unit type is that program. Naming a separate `EmptyProgram` would
/// invent a name for something the language spells, and `()` carries
/// the same meaning everywhere else it appears in this pipeline: it is the
/// identity of plugin chaining, the placement that moves nothing, and the
/// machine an interpreter does not have.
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

    /// Answers no counter, because `()` holds no step to sit at one.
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

    /// Answers no mask, because `()` holds no step to carry one.
    #[inline]
    fn constants(&self) -> &[u8] {
        &[]
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::{Architecture, Attributes, Request};
    use crate::board::FPGA_BOARDS;
    use crate::executable::Opcode;
    use crate::executable::OperandLayout;
    use crate::record::NO_ARCHITECTURE;

    /// Answers every opcode the registry holds, in wire order.
    fn registry() -> Vec<Opcode> {
        (u16::MIN..=u16::MAX).filter_map(Opcode::from_tag).collect()
    }

    /// The rows whose immediate outgrows what a step carries by value.
    ///
    /// [`Program::mask`] names them in prose and nothing counts them, so the
    /// prose stands at three while the registry holds five, and the row it
    /// leaves out is a shuffle. A stage reading that doc and reaching for
    /// three rows drops `VShuffle`'s mask and writes a permutation that sends
    /// every output lane to the first source lane, which is a mask and not an
    /// absence, so nothing below it refuses.
    ///
    /// Read off the two schemas that carry a hundred and twenty-eight bits,
    /// which is the registry's own declaration, so a row added in either of
    /// them joins this set without this file being touched, and fails here
    /// until the prose beside it says so too.
    #[test]
    fn the_rows_whose_field_outgrows_a_step_are_these_five() {
        let wide: Vec<Opcode> = registry()
            .into_iter()
            .filter(|opcode| {
                matches!(
                    opcode.operand_layout(),
                    OperandLayout::RegisterU128
                        | OperandLayout::ThreeRegistersU128
                )
            })
            .collect();
        assert_eq!(
            wide,
            Vec::from([
                Opcode::Vconst128,
                Opcode::VShuffle,
                Opcode::VectorShuffle8X128,
                Opcode::VectorShuffle8X256,
                Opcode::VectorShuffle8X512,
            ]),
            "the rows carrying a hundred-and-twenty-eight-bit immediate are \
             not the five [`Program::mask`] and [`Step::mask`] name",
        );
    }

    /// The registry is the size every count in this file is a share of.
    ///
    /// The rows above carry a hundred-and-twenty-eight-bit immediate and the
    /// rest do not, and what a value passing through this trait would cost is
    /// stated as a share of that split. Kept as its own claim so the two move
    /// together: a row added anywhere changes this, and a row added in one of
    /// the two wide schemas changes both.
    #[test]
    fn the_rest_of_the_registry_is_five_hundred_and_sixty_nine_rows() {
        let rows = registry().len();
        let wide = registry()
            .into_iter()
            .filter(|opcode| {
                matches!(
                    opcode.operand_layout(),
                    OperandLayout::RegisterU128
                        | OperandLayout::ThreeRegistersU128
                )
            })
            .count();
        assert_eq!(
            (rows, rows - wide),
            (607, 602),
            "the registry is not the size this file's prose counts from",
        );
    }

    /// Every architecture row has its own number, and zero names none.
    ///
    /// The numbering is what an image carries, so a row that shared a number
    /// with another would be two targets a host cannot tell apart, and a row
    /// numbered zero would be a request nobody made. Counted as well as
    /// compared, because a row added without a place in `DECLARED` is a row
    /// nothing else in this file tests.
    #[test]
    fn every_architecture_row_has_its_own_number_and_none_is_zero() {
        assert_eq!(
            Architecture::DECLARED.len(),
            16,
            "the request table is not the size this file's prose counts",
        );
        assert_eq!(
            Architecture::from_requested_byte(NO_ARCHITECTURE),
            None,
            "the byte a record with no request carries names a target",
        );
        for (index, architecture) in
            Architecture::DECLARED.iter().copied().enumerate()
        {
            let byte = architecture.to_requested_byte();

            assert_ne!(byte, NO_ARCHITECTURE, "{architecture:?} numbers zero");
            assert_eq!(
                Architecture::from_requested_byte(byte),
                Some(architecture),
                "{architecture:?} does not read back as itself",
            );
            assert!(
                Architecture::DECLARED[..index].iter().all(|other| {
                    other.to_requested_byte() != byte
                        && other.diagnostic_item()
                            != architecture.diagnostic_item()
                }),
                "{architecture:?} repeats an earlier row",
            );
            assert_eq!(
                Architecture::from_diagnostic_item(
                    architecture.diagnostic_item()
                ),
                Some(architecture),
                "{architecture:?} is not found under its own name",
            );
        }
    }

    /// Every registered FPGA board is a target a request can name.
    ///
    /// A board is an architecture a guest writes in its source, so a board
    /// the request table has no row for would encode as some other target.
    /// The board registry is the source of truth and this walks it rather
    /// than restating it.
    #[test]
    fn every_registered_board_is_a_row_of_the_request_table() {
        for board in FPGA_BOARDS {
            assert!(
                Architecture::from_diagnostic_item(board.diagnostic_item())
                    .is_some(),
                "the board {} has no row in the request table",
                board.target(),
            );
        }
        assert_eq!(
            Architecture::from_diagnostic_item("polyasm_arch_tpu"),
            None,
            "a name this build gives no row was resolved anyway",
        );
    }

    /// A request is the claims byte and then the architecture byte, in that
    /// order.
    ///
    /// The order is the whole of what a reader of a record has to know, and
    /// two bytes are indistinguishable by round trip when both halves are
    /// wrong the same way. So the bytes are written out: `0x01` is
    /// `ACCELERATOR`, the first claim, and `0x08` is `Npu`, the eighth row.
    #[test]
    fn a_request_spells_its_claims_before_its_target() {
        let requested =
            Request::onto(Attributes::ACCELERATOR, Architecture::Npu);

        assert_eq!(requested.to_requested_bytes(), [0x01, 0x08]);
        assert_eq!(
            Request::from_requested_bytes([0x01, 0x08]),
            Some(requested),
        );
        assert_eq!(requested.property(), Attributes::ACCELERATOR);
        assert_eq!(requested.architecture(), Some(Architecture::Npu));
        assert!(!requested.is_none());
    }

    /// The two halves are independently absent, and both absent is no
    /// request.
    ///
    /// A record may claim and ask for nowhere, and it may ask for a machine
    /// and claim nothing; the bytes say which, and `Request::NONE` is the one
    /// value that says neither.
    #[test]
    fn each_half_of_a_request_is_absent_on_its_own() {
        assert_eq!(Request::NONE.to_requested_bytes(), [0x00, 0x00]);
        assert!(Request::NONE.is_none());
        assert_eq!(
            Request::claiming(Attributes::STATIC_MEMORY).to_requested_bytes(),
            [0x20, 0x00],
        );
        assert_eq!(
            Request::onto(Attributes::NONE, Architecture::Npu)
                .to_requested_bytes(),
            [0x00, 0x08],
        );
        assert!(!Request::onto(Attributes::NONE, Architecture::Npu).is_none());
        assert_eq!(
            Request::from(Attributes::ACCELERATOR),
            Request::claiming(Attributes::ACCELERATOR),
            "a bare claim set invented a target",
        );
    }

    /// A target this build does not name stops at the decoder.
    ///
    /// An unknown target read is authority granted to something nothing
    /// checks, so it is refused rather than truncated, which is what would
    /// let a record be taken as requesting somewhere else than it says.
    ///
    /// The claims byte has no such refusal **today**, and the assertion below
    /// states why rather than leaving it unsaid: all eight claim bits are
    /// declared, so every one of the two hundred and fifty-six claims bytes
    /// names a set this build knows. The refusal
    /// [`Attributes::from_requested_byte`] documents is the one that begins
    /// to bite the moment a claim is removed, and the architecture table is
    /// already sparse, which is where the refusal is measured here.
    #[test]
    fn a_target_this_build_does_not_name_is_refused() {
        assert_eq!(
            Attributes::DECLARED.bits(),
            0xff,
            "a claims byte naming no set exists and nothing tests it",
        );
        assert_eq!(
            Request::from_requested_bytes([0x80, 0x00]),
            Some(Request::claiming(Attributes::UNIFORM_BRANCH)),
        );
        assert_eq!(Request::from_requested_bytes([0x00, 0x11]), None);
        assert_eq!(Request::from_requested_bytes([0x01, 0xff]), None);
        assert_eq!(
            Request::from_requested_bytes([0x01, 0x10]),
            Some(Request::onto(
                Attributes::ACCELERATOR,
                Architecture::IntelAgilexAt300Mhz,
            )),
            "the last declared row was refused",
        );
    }

    /// Every pair of bytes the two tables declare reads back as itself.
    ///
    /// The sweep behind the four spellings above: a codec that swapped the
    /// bytes, or that widened one of them over the other, is caught by the
    /// pair it gets wrong.
    #[test]
    fn every_declared_pair_of_request_bytes_round_trips() {
        let mut targets = Vec::from([None]);
        targets.extend(Architecture::DECLARED.iter().copied().map(Some));
        for bits in 0..=Attributes::DECLARED.bits() {
            let property = Attributes::from_bits_truncate(bits);
            for target in &targets {
                let requested = match *target {
                    None => Request::claiming(property),
                    Some(architecture) => Request::onto(property, architecture),
                };
                let bytes = requested.to_requested_bytes();

                assert_eq!(bytes[0], property.to_requested_byte());
                assert_eq!(
                    bytes[1],
                    target.map_or(NO_ARCHITECTURE, |architecture| {
                        architecture.to_requested_byte()
                    }),
                );
                assert_eq!(
                    Request::from_requested_bytes(bytes),
                    Some(requested),
                    "{requested:?} did not read back as itself",
                );
            }
        }
    }
}
