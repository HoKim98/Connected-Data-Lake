//! What one machine can do, asked once instead of guessed at every step.
//!
//! Every type here is `serde`-derivable behind the `serde` feature, spelled
//! in kebab case, so a machine's answers travel: a description written once
//! can be handed to a build, checked into a repository, or sent to a device
//! that will run the image. A capability that cannot be written down cannot
//! be agreed on.
//!
//! One field is the exception and says so where it stands:
//! [`Capabilities::requires`] names plugins through a `'static` slice, which
//! can be written and never read back. The sentence above was not true when
//! it was written: [`Context`] carried no derive at all, so the feature that
//! this paragraph describes had never once compiled. A claim nothing turns on
//! is a claim nothing holds to.
//!
//! A backend that must choose between two spellings (an atomic or a plain
//! store, a wide vector or a scalar run, an inline expansion or a call) needs
//! to know what it is emitting onto. Asking the machine each time makes that
//! decision a virtual call in a loop; asking once makes it a value the backend
//! can branch on, cache, and reason about.

use ::core::num::NonZeroU32;

use polyasm_format::{ir::Attributes, plugin::Role, syscall::PointerWidth};

use crate::Result;

/// How strictly a machine orders what it does.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(::serde::Serialize, ::serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub enum Ordering {
    /// Nothing runs beside anything, so no atomic is needed and none is
    /// spelled. A single-threaded bare-metal target is this.
    Single,
    /// One order is observed by everyone, so an atomic needs no fence.
    Sequential,
    /// Loads and stores can be seen out of order, so an atomic carries its
    /// own fence.
    Relaxed,
}

/// Where an atomic step of this machine gets its ordering from.
///
/// This stood as `needs_fences() -> bool`, which is a caller asking the
/// schema back: [`Ordering`] already names what a machine observes, and a
/// `bool` re-derives one of its consequences at every call site that wants
/// it. The `false` side of that question skips a fence rather than declining
/// a treatment, so an ordering added to the schema answered `false` and left
/// every atomic of the new machine unfenced. Named, an ordering added stops
/// the compilation at the one place the consequence is decided.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(::serde::Serialize, ::serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub enum Fencing {
    /// The step carries its own ordering, so nothing is spelled beside it.
    /// A machine nothing runs beside and a machine everyone observes one
    /// order on are both this, for different reasons that cost the same.
    Carried,
    /// The step orders nothing on its own, so what it needs is spelled as a
    /// fence beside it.
    Spelled,
}

/// Which byte a machine puts first.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(::serde::Serialize, ::serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub enum Endian {
    /// Least significant byte first.
    Little,
    /// Most significant byte first.
    Big,
}

/// What a machine stands on.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(::serde::Serialize, ::serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub enum Ground {
    /// No operating system beneath it, so nothing can be asked of one. A
    /// kernel, an embedded target, and a hardware design are all this, and it
    /// is what `target_os = "none"` names.
    Bare,
    /// An operating system beneath it, which can be asked for pages, files
    /// and time.
    Hosted,
    /// Another machine beneath it, so what it costs is that machine's cost
    /// and not this one's. WebAssembly and eBPF are both this.
    Virtual,
}

/// The instruction set a machine speaks, named as the toolchain names it.
///
/// This is `target_arch`. A machine answers the one it is, and a backend that
/// wants a property asks the property rather than the name.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(::serde::Serialize, ::serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub enum Arch {
    /// `target_arch = "x86_64"`.
    X86_64,
    /// `target_arch = "aarch64"`.
    Aarch64,
    /// `target_arch = "riscv64"`.
    Riscv64,
    /// `target_arch = "wasm32"`.
    Wasm32,
    /// `target_arch = "wasm64"`.
    Wasm64,
    /// `target_arch = "bpf"`.
    Bpf,
    /// `target_arch = "nvptx64"`, which the toolchain reaches as
    /// `nvptx64-nvidia-cuda`.
    Nvptx64,
    /// `target_arch = "amdgcn"`, reached as `amdgcn-amd-amdhsa`.
    Amdgcn,
    /// `target_arch = "spirv"`, the portable shader form.
    Spirv,
    /// A register-transfer design. The toolchain has no triple for one, so it
    /// is spelled the way PolyASM is.
    Verilog,
    /// PolyASM with a pointer size the image leaves to the machine, spelled
    /// `polyasm-unknown-unknown`. The image carries a 32-bit and a 64-bit
    /// port of every body, and the machine it lands on runs the port of its
    /// own width.
    Polyasm,
    /// PolyASM with a 32-bit pointer, spelled `polyasm32-unknown-unknown`.
    Polyasm32,
    /// PolyASM with a 64-bit pointer, spelled `polyasm64-unknown-unknown`.
    Polyasm64,
}

impl Arch {
    /// Names this architecture the way `target_arch` does.
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
            Self::Riscv64 => "riscv64",
            Self::Wasm32 => "wasm32",
            Self::Wasm64 => "wasm64",
            Self::Bpf => "bpf",
            Self::Nvptx64 => "nvptx64",
            Self::Amdgcn => "amdgcn",
            Self::Spirv => "spirv",
            Self::Verilog => "verilog",
            Self::Polyasm => "polyasm",
            Self::Polyasm32 => "polyasm32",
            Self::Polyasm64 => "polyasm64",
        }
    }

    /// How wide a pointer is here, in bits, where the architecture fixes it.
    ///
    /// This is `target_pointer_width`. [`Self::Polyasm`] answers `None`: it is
    /// the architecture that deliberately does not fix one, so a body built
    /// for it learns its address size from the machine it lands on. Read the
    /// answer from [`Capabilities::pointer_width`] instead, which every
    /// machine states.
    #[inline]
    pub const fn pointer_width(self) -> Option<PointerWidth> {
        match self {
            Self::Polyasm => None,
            Self::Wasm32
            | Self::Bpf
            | Self::Spirv
            | Self::Verilog
            | Self::Polyasm32 => Some(PointerWidth::Bits32),
            Self::X86_64
            | Self::Aarch64
            | Self::Riscv64
            | Self::Wasm64
            | Self::Nvptx64
            | Self::Amdgcn
            | Self::Polyasm64 => Some(PointerWidth::Bits64),
        }
    }

    /// Whether an image built for this architecture may ask for another page.
    ///
    /// PolyASM never does, in any of its three spellings: an image carries the
    /// heap the linker fixed, and there is no instruction that asks for a
    /// page. A machine on one of those must answer `page_bytes: None`.
    ///
    /// Every variant is named, the way [`Self::pointer_width`] beside it names
    /// every variant, and not three of them against a flag standing for the
    /// rest. A flag reading `matches!(self, Polyasm | Polyasm32 | Polyasm64)`
    /// answers `false` for a spelling added after it was written, and false is
    /// the answer that lets the machine page; named one by one, the spelling
    /// added without an answer stops the compilation here instead.
    #[inline]
    pub const fn pages(self) -> bool {
        match self {
            Self::Polyasm | Self::Polyasm32 | Self::Polyasm64 => false,
            Self::X86_64
            | Self::Aarch64
            | Self::Riscv64
            | Self::Wasm32
            | Self::Wasm64
            | Self::Bpf
            | Self::Nvptx64
            | Self::Amdgcn
            | Self::Spirv
            | Self::Verilog => true,
        }
    }
}

::bitflags::bitflags! {
    /// The instruction families one machine has.
    ///
    /// Named by what a lowering would use each for rather than by a vendor's
    /// name, so a backend asks a question it can answer rather than one it
    /// has to translate.
    ///
    /// A set and not nine `bool`s. Every one of them can stand beside every
    /// other, which is what makes this a set, and a struct of nine `bool`s
    /// answers overlap and omission with nine comparisons written out by hand
    /// at every reader. The shifts, the mask of what this build names and
    /// every set operation come from `bitflags`, which answers them once for
    /// every set alike.
    ///
    /// Two of these carry a warning that belongs to the flag and not to the
    /// set, and they are on [`Instructions::FOLD_IMMEDIATE`] and
    /// [`Instructions::VECTOR512`].
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
    #[cfg_attr(
        feature = "serde",
        derive(::serde::Serialize, ::serde::Deserialize)
    )]
    pub struct Instructions: u16 {
        /// A 128-bit vector step is spelled in one instruction.
        const VECTOR128 = 1 << 0;

        /// A 256-bit vector step is.
        ///
        /// Implies [`Instructions::VECTOR128`], which
        /// [`Capabilities::checked`] holds a machine to: a wider vector with
        /// no narrower one is a machine that does not exist.
        const VECTOR256 = 1 << 1;

        /// A 512-bit vector step is.
        ///
        /// Implies [`Instructions::VECTOR256`] for the same reason.
        const VECTOR512 = 1 << 2;

        /// A lane mask can be read out of a vector in one step, which is what
        /// a byte search needs to be worth vectorising at all.
        const VECTOR_BITMASK = 1 << 3;

        /// A compare and a branch fuse into one step.
        const FUSED_BRANCH = 1 << 4;

        /// An arithmetic step may carry its right operand as an immediate
        /// rather than in a register.
        ///
        /// A backend asks this before it walks, not per site: a machine that
        /// cannot fold one leaves the backend to materialise it, and the
        /// backend has to know that in advance for its extent to be exact.
        ///
        /// **A machine that leaves this out is close to unusable and that is
        /// deliberate.** PolyASM reserves no scratch register, so the only
        /// register a walk may write to hold a materialised constant is the
        /// one the step writes, which works only where it is not also the one
        /// the step reads. Every loop counter is exactly that shape, so a
        /// machine that folds nothing can direct almost no real body. Every
        /// preset here carries it; the flag exists so that the refusal is
        /// stated rather than discovered, and so a machine that genuinely
        /// cannot fold says so instead of emitting something wrong.
        const FOLD_IMMEDIATE = 1 << 5;

        /// An integer divide exists, as against being a library call.
        const INTEGER_DIVIDE = 1 << 6;

        /// A floating step exists at all.
        const FLOATING = 1 << 7;

        /// An indivisible read-modify-write of memory is one instruction.
        ///
        /// [`crate::placement::Needs::ATOMIC`] had nothing to be tested
        /// against. A record whose steps are indivisible said so, and
        /// [`crate::placement::Demands::met_by`] had no capability to compare
        /// that against, so the demand was raised nowhere and read nowhere and
        /// a record full of atomics was placed on a machine that refuses every
        /// one of them.
        ///
        /// It says nothing about how many of them a machine spells. Which
        /// operations and which widths is the machine's own answer at the
        /// method each atomic row of the registry carries on
        /// [`crate::machine::Emitter`], and a record naming one this machine
        /// has not got is refused there. This is the gate that
        /// stops a record from reaching a machine with none of them at all.
        const ATOMIC = 1 << 8;
    }
}

/// What a machine's cache costs, where it has one.
///
/// Every size here is absent where the machine names none, and the absence is
/// the type's. These fields spelled it as zero and said so in this paragraph,
/// which made the sentence "do not tune for it" a rule a reader had to
/// remember rather than one the compiler holds: zero is also a size, so a
/// backend dividing a body by the line it was handed divided by nothing at
/// all, and [`Capabilities::checked`] had to write `!= 0` beside its
/// power-of-two test to keep a machine with no line from being refused for
/// having an unaligned one. `None` is the one spelling of "this machine names
/// no cache", and it is a value no arithmetic reaches through.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(::serde::Serialize, ::serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub struct Cache {
    /// Bytes in one line, which is the unit a copy wants to be aligned to,
    /// and `None` where this machine names no line to align to.
    pub line_bytes: Option<NonZeroU32>,
    /// Bytes in the first level, which bounds what a loop may hold, and
    /// `None` where this machine names no such level.
    pub first_level_bytes: Option<NonZeroU32>,
    /// Bytes in the last level, which bounds what a body may stream, and
    /// `None` where this machine names no such level.
    pub last_level_bytes: Option<NonZeroU32>,
    /// Whether a store to one line is seen by every reader without a flush.
    pub coherent: bool,
}

/// What one step costs a machine, in cycles.
///
/// A machine that does not count cycles has no `Timing` at all
/// ([`Capabilities::timing`] is `None`), and no `Timing` full of zeroes
/// beside a flag saying to ignore it. A design that is compiled to hardware
/// answers every field, because the answer is what the design is built from.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(::serde::Serialize, ::serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub struct Timing {
    /// Cycles a register-to-register step takes.
    pub scalar: u32,
    /// Cycles a multiply takes.
    pub multiply: u32,
    /// Cycles a divide takes, which is where an unpipelined design hurts.
    pub divide: u32,
    /// Cycles a load takes once its port is free.
    pub load: u32,
    /// Cycles a store takes once its port is free.
    pub store: u32,
    /// Extra cycles a taken transfer costs over a fallthrough.
    pub taken_branch: u32,
    /// Cycles a call and its return cost together.
    pub call: u32,
    /// Cycles a vector step takes.
    pub vector: u32,
    /// Cycles an atomic step takes over its plain form.
    pub atomic: u32,
    /// Cycles a host handshake takes, where a host is reachable at all.
    pub host: u32,
}

impl Timing {
    /// Cycles one memory step takes, given how many ports are contended.
    #[inline]
    pub const fn memory(&self, stalls: u32) -> u32 {
        self.load + stalls
    }

    /// Whether a divide is worth turning into a multiply by a reciprocal.
    ///
    /// A design whose divide is unpipelined answers yes for almost any
    /// divisor; a host whose divide is a few cycles answers no.
    #[inline]
    pub const fn prefers_reciprocal(&self) -> bool {
        self.divide > self.multiply * 4
    }
}

/// What a design needs stated before it can be built.
///
/// Only a machine that is compiled to hardware answers these; every other
/// machine answers no design at all, which is why
/// [`Capabilities::design`] is an `Option`, and no value whose fields
/// all read zero. They are here rather than in the Verilog crate because a
/// backend deciding how wide to make a step needs them, and a backend may not
/// name a hardware crate.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(::serde::Serialize, ::serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub struct Design {
    /// Whether this machine is built rather than run.
    pub synthesised: bool,
    /// Bits in an address the design drives.
    pub address_bits: u32,
    /// Bits in a data word the design drives.
    pub data_bits: u32,
    /// How many memory ports the design has, which bounds how many loads or
    /// stores can be in flight in one cycle.
    pub memory_ports: u32,
    /// Cycles between driving an address and the data arriving.
    pub memory_latency: u32,
    /// Whether reset is asserted low.
    pub reset_low: bool,
    /// Whether the design is reset on the clock edge rather than
    /// asynchronously.
    pub reset_synchronous: bool,
    /// Picoseconds in one clock period, and `None` where no target is fixed.
    pub clock_period_ps: Option<u32>,
}

impl Design {
    /// Cycles the design takes to reach a datum, counting its own latency.
    #[inline]
    pub const fn reach(&self) -> u32 {
        self.memory_latency + 1
    }

    /// Whether two memory steps can be issued in the same cycle.
    #[inline]
    pub const fn dual_ported(&self) -> bool {
        self.memory_ports > 1
    }
}

/// Where a guest's memory is and how far it reaches.
///
/// A check decides whether an access needs a bound test, and to decide that
/// it needs the geometry. It reads it here and nowhere else: a
/// [`crate::plugin::Guard`] never reaches a
/// [`crate::machine::Machine`], so every target-dependent constant a check
/// needs is stated in [`Capabilities`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(::serde::Serialize, ::serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub struct Windows {
    /// Bytes in the linear window the guest addresses from zero.
    pub linear_bytes: u64,
    /// Lowest address the guest stack pointer may name.
    pub stack_base: u64,
    /// Bytes in the stack window above that base.
    pub stack_bytes: u64,
    /// Bytes at the bottom of the linear window that a store may not write.
    /// Zero where every cell is writable.
    pub read_only_bytes: u64,
    /// Widest access one instruction may make, in bytes.
    pub max_access_bytes: u32,
}

impl Windows {
    /// A machine that has stated no geometry, so every access is tested.
    pub const EMPTY: Self = Self {
        linear_bytes: 0,
        stack_base: 0,
        stack_bytes: 0,
        read_only_bytes: 0,
        max_access_bytes: 0,
    };

    /// Whether a store at `offset` would write a cell the image fixed.
    #[inline]
    pub fn read_only(&self, offset: i64) -> bool {
        u64::try_from(offset).is_ok_and(|offset| offset < self.read_only_bytes)
    }
}

/// Whether a target can be taken away from a body mid-flight.
///
/// A machine that answers this states what a scheduler above it may do, and
/// the three answers are ordered: each admits everything the one before it
/// admits. Stating it as one enum rather than two booleans keeps a machine
/// from claiming preemption while denying a context switch, which is a
/// machine that has never exists.
#[derive(
    Copy,
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    ::num_enum::IntoPrimitive,
    ::num_enum::TryFromPrimitive,
    ::num_enum::UnsafeFromPrimitive,
)]
#[cfg_attr(
    feature = "serde",
    derive(::serde::Serialize, ::serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
#[repr(u8)]
pub enum Context {
    /// A body runs to its own end and nothing takes the target from it.
    ///
    /// The default, because it is what every target admits: a machine that
    /// keeps no context to switch to has no way to answer anything wider, and
    /// a machine that could switch is still correct when nobody asks it to.
    /// A DPU's data-path accelerator answers here, and so does the lane every
    /// measurement in this tree runs on.
    #[default]
    None,

    /// A body hands the target over at points it names itself.
    ///
    /// The yield is the body's, so the state that has to survive is the state
    /// the body keeps at that point. `wasm-direct-core` drives
    /// its guests this way.
    Cooperative,

    /// A body can be taken away between any two of its steps.
    ///
    /// Every register and every hidden temporary has to be recoverable at
    /// every step boundary, which is a demand on the emission and not only on
    /// the runtime above it. A target answers this only where it can name
    /// where all of that lives.
    Preemptive,
}

/// How many registers each guest bank beside the integer file holds.
///
/// PolyASM declares three banks and a guest indexes each of them from its own
/// zero, so a machine that holds one bank and not another cannot say so with
/// [`Capabilities::held_registers`] alone: that number counts the integer file
/// and a step naming a floating or a packed register is asking about a file it
/// says nothing about. `None` is "this machine holds none of that bank", and
/// a step naming it is refused rather than written onto the file beside it.
///
/// [`Self::vector_over_floating`] is the field a part with one physical file
/// and two banks cannot do without, and its absence is what kept NEON out of
/// the data-path machine: `v0` through `v31` are the whole of that part's
/// file, the floating bank is the `s` and `d` views of those registers and
/// the packed bank is the whole-register view of the same ones, so a guest
/// holding a float in bank-local three and a vector in bank-local three names
/// one register twice unless the file is divided and the division is stated.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(::serde::Serialize, ::serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub struct Banks {
    /// How many registers the floating bank holds, and `None` where this
    /// machine holds none of it.
    pub floating: Option<u32>,

    /// How many registers the packed bank holds, and `None` where this
    /// machine holds none of it.
    pub vector: Option<u32>,

    /// The number the packed bank's first register takes inside the one
    /// physical file the floating bank is also a view of.
    ///
    /// `None` where the two banks are separate storage, so each begins at its
    /// own zero and a number in one says nothing about the other. The host
    /// machine answers `None` and it has one physical file too: it keeps both
    /// banks in *memory*, at two offsets its own file map fixes, so the
    /// registers it caches them in are spent one step at a time and never
    /// owned by a bank.
    ///
    /// `Some` says the machine adds this to every packed register it writes,
    /// so [`Self::floating`] registers stand below it and [`Self::vector`]
    /// registers above, and the two banks together must fit the file.
    pub vector_over_floating: Option<u32>,
}

/// Everything a backend may ask a machine before it emits.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(::serde::Serialize, ::serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub struct Capabilities {
    /// Whether a scheduler above this machine may take a body away.
    ///
    /// Stated by the machine and never inferred, because what survives a
    /// switch is decided by the emission: a body whose temporaries live in
    /// host registers the machine never names cannot be resumed, and nothing
    /// downstream can discover that by looking. A DPU's data-path accelerator
    /// answers [`Context::None`].
    ///
    /// Every measurement in this tree runs at [`Context::None`], on
    /// `wasm-direct-core`'s cooperative driving, so a machine that answers
    /// wider carries no benchmark weight for answering it.
    pub context: Context,

    /// The instruction set this machine speaks. This is `target_arch`.
    pub arch: Arch,
    /// What this machine stands on. `Bare` is `target_os = "none"`.
    pub ground: Ground,
    /// How wide a pointer is. This is `target_pointer_width`, and it need not
    /// be the word size: eBPF holds a 64-bit word behind a 32-bit pointer.
    ///
    /// The format's own name and not a `u32`, because the ISA admits two
    /// widths and a number admits four billion. As a number this field needed
    /// [`Capabilities::checked`] to refuse everything that was not thirty-two
    /// or sixty-four, and that refusal read a value some machine had already
    /// been built with; as the name, the value that would have been refused
    /// cannot be written down.
    #[cfg_attr(feature = "serde", serde(with = "pointer_width_bits"))]
    pub pointer_width: PointerWidth,
    /// Bytes in one page, which is the granularity a heap grows by, and
    /// `None` where memory is not paged at all.
    ///
    /// One field, and no flag beside a number. A `paged: bool` beside a
    /// `page_bytes: u32` can be written as `paged: false, page_bytes: 4096`,
    /// which is a machine that does not exist; every reader would have to
    /// check both, and a change that updated one and not the other would
    /// compile. `None` is "not paged" and `Some(n)` carries the granularity,
    /// so the pair cannot disagree.
    pub page_bytes: Option<u32>,
    /// Bytes in the widest word this machine holds in one register.
    pub word_bytes: u32,
    /// Which byte it puts first.
    pub endian: Endian,
    /// How strictly it orders what it does.
    pub ordering: Ordering,
    /// Which instruction families it has.
    pub instructions: Instructions,
    /// What its cache costs.
    pub cache: Cache,
    /// Most bytes a copy is worth expanding in place rather than calling for,
    /// and `None` where no copy is worth expanding here at all.
    ///
    /// The absence is the type's. As a `u32` this field spelled "expand
    /// nothing" as zero, and zero is also a length: [`Self::expands_copy`]
    /// read `bytes <= 0` and answered `true` for the empty copy on a machine
    /// that had just said it expands none, so the one value meant to refuse
    /// every expansion admitted one. `Some(n)` carries a limit a copy can be
    /// measured against and `None` carries no limit to measure against, which
    /// are the two different questions the number was answering at once.
    ///
    /// [`NonZeroU32`] and not a plain `u32` inside the `Some`, because
    /// "expands copies of up to zero bytes" is the same sentence as "expands
    /// none" written where a reader has already been told a limit exists.
    pub inline_copy_bytes: Option<NonZeroU32>,
    /// How many registers a body may hold at once before it spills, and
    /// `None` where this machine names no register file to hold them in.
    ///
    /// The absence is the type's, for the reason
    /// [`Self::inline_copy_bytes`] states: zero stood for "does not say" and
    /// is also a count, so every reader comparing a register number against
    /// it got the answer that refuses everything without being told that was
    /// a machine declining to answer rather than a file of no registers.
    /// Refusing every register is what both mean here, and `None` is the
    /// spelling that says so once.
    pub held_registers: Option<NonZeroU32>,
    /// How wide the two banks beside the integer file are, and how they
    /// divide the storage where they share it.
    pub banks: Banks,
    /// What each step costs in cycles, and `None` where this machine does not
    /// count them.
    ///
    /// The absence is the type's, and no `counted: bool` beside the
    /// counts, so a backend that reads a cycle number holds proof that the
    /// number means something.
    pub timing: Option<Timing>,
    /// What a design needs stated, where this machine is built rather than
    /// run, and `None` where it is run.
    pub design: Option<Design>,
    /// Where the guest's memory is, which is what a check reads to decide
    /// whether an access needs a test.
    pub windows: Windows,
    /// Whether a heap is reachable here at all. That is, whether `alloc` may
    /// be linked. A machine that answers `false` runs only what fits in
    /// what it is lent.
    pub heap: bool,
    /// What a record must have had *proven* about it before this machine will
    /// take it.
    ///
    /// The other direction of [`Self::instructions`]: that field says what
    /// this machine spells, and this one says what a body has to have been
    /// shown to be before the spelling is sound. A tensor queue whose every
    /// address is read out of the register file before the task is built
    /// takes no record whose addresses are formed while it runs, and no set
    /// of opcodes can say that, because the opcodes are the same either way.
    ///
    /// It is read against [`crate::placement::Demands::proven`] and never
    /// against [`crate::placement::Demands::requested`]. An image may claim
    /// anything; what is checked is what a walk over the record's own steps
    /// established. A machine that demands a condition no plugin in the chain
    /// proves declines every record, which is the correct answer: nothing
    /// established the condition, so nothing may be placed on it.
    ///
    /// [`Attributes::NONE`] is "this machine asks for no proof", which is
    /// what a machine sound for any body answers.
    ///
    /// It carries the bits this machine states itself. What a plugin named in
    /// [`Self::requires`] is the proof of is added by [`Self::demanded`], so
    /// the two are never written down twice.
    #[cfg_attr(feature = "serde", serde(with = "attribute_bits"))]
    pub demands: Attributes,
    /// The plugins this machine's emission depends on, by the name each
    /// answers to [`crate::plugin::Guard::name`].
    ///
    /// A machine states what it needs and carries none of it. Kernel eBPF
    /// takes a body only where every loop is shown to end, and the code that
    /// shows it belongs to the plugin whose whole subject that is; a copy of
    /// that reasoning inside the machine would be a second answer to one
    /// question, drifting from the first as either side changes. So the
    /// machine names `"loops"` here and reads the verdict.
    ///
    /// It is checked once, where the chain is assembled, and a name the chain
    /// lacks refuses the whole target rather than every record of it. Refusing
    /// once says which plugin is absent; refusing per record says only that
    /// nothing is proven, which is the same answer a body with a real
    /// unbounded loop gets.
    ///
    /// An empty slice says this machine's emission stands on the machine
    /// alone.
    ///
    /// It is the one field of this module that does not travel. A `'static`
    /// slice can be written down and can never be read back: nothing a
    /// deserializer builds outlives the call that built it, so `Deserialize`
    /// for this type does not exist and cannot. The names are a fact about
    /// the machine this binary was linked with rather than about the image,
    /// so a description read from elsewhere answers the empty slice and the
    /// chain is checked against the machine standing here.
    #[cfg_attr(feature = "serde", serde(skip))]
    pub requires: &'static [::polyasm_format::plugin::Role],
}

impl Capabilities {
    /// eBPF, which is where the constraints bite hardest.
    ///
    /// No pages, no floating step, no vector, a plugin-bounded run, and a
    /// 64-bit word behind a 32-bit pointer.
    ///
    /// It states neither verifier limit. Both machines that speak this
    /// instruction set build on this preset and the two differ in exactly
    /// those limits, so stating one here would give the pair a default that
    /// belongs to only one of them. A base that promises nothing is what lets
    /// each of them say what it is.
    pub const BPF: Self = Self {
        arch: Arch::Bpf,
        ground: Ground::Virtual,
        pointer_width: PointerWidth::Bits32,
        page_bytes: None,
        word_bytes: 8,
        endian: Endian::Little,
        ordering: Ordering::Sequential,
        instructions: Instructions::FUSED_BRANCH
            .union(Instructions::FOLD_IMMEDIATE)
            .union(Instructions::ATOMIC),
        cache: Cache {
            line_bytes: None,
            first_level_bytes: None,
            last_level_bytes: None,
            coherent: true,
        },
        inline_copy_bytes: None,
        held_registers: NonZeroU32::new(10),
        banks: Banks {
            floating: None,
            vector: None,
            vector_over_floating: None,
        },
        timing: None,
        design: None,
        windows: Windows::EMPTY,
        context: Context::None,
        demands: Attributes::NONE,
        requires: &[],
        heap: false,
    };
    /// A data processing unit, an on-NIC core, bare and coherent with the host
    /// it serves.
    pub const DPU: Self = Self {
        arch: Arch::Aarch64,
        ground: Ground::Bare,
        pointer_width: PointerWidth::Bits64,
        page_bytes: Some(4096),
        word_bytes: 8,
        endian: Endian::Little,
        ordering: Ordering::Relaxed,
        instructions: Instructions::VECTOR128
            .union(Instructions::VECTOR_BITMASK)
            .union(Instructions::FUSED_BRANCH)
            .union(Instructions::FOLD_IMMEDIATE)
            .union(Instructions::INTEGER_DIVIDE)
            .union(Instructions::FLOATING)
            .union(Instructions::ATOMIC),
        cache: Cache {
            line_bytes: NonZeroU32::new(64),
            first_level_bytes: NonZeroU32::new(64 << 10),
            last_level_bytes: NonZeroU32::new(16 << 20),
            coherent: true,
        },
        inline_copy_bytes: NonZeroU32::new(64),
        held_registers: NonZeroU32::new(29),
        banks: Banks {
            floating: Some(32),
            vector: None,
            vector_over_floating: None,
        },
        timing: None,
        design: None,
        windows: Windows::EMPTY,
        context: Context::None,
        demands: Attributes::NONE,
        requires: &[],
        heap: false,
    };
    /// A graphics processor reached as a compute device.
    ///
    /// Wide, unordered, and without a heap of its own: memory is what the
    /// host mapped for it, so nothing is paged here and every access is to a
    /// window someone else sized.
    pub const GPU: Self = Self {
        arch: Arch::Nvptx64,
        ground: Ground::Bare,
        pointer_width: PointerWidth::Bits64,
        page_bytes: None,
        word_bytes: 8,
        endian: Endian::Little,
        ordering: Ordering::Relaxed,
        instructions: Instructions::VECTOR128
            .union(Instructions::VECTOR_BITMASK)
            .union(Instructions::FOLD_IMMEDIATE)
            .union(Instructions::INTEGER_DIVIDE)
            .union(Instructions::FLOATING)
            .union(Instructions::ATOMIC),
        cache: Cache {
            line_bytes: NonZeroU32::new(128),
            first_level_bytes: NonZeroU32::new(64 << 10),
            last_level_bytes: NonZeroU32::new(6 << 20),
            coherent: false,
        },
        inline_copy_bytes: NonZeroU32::new(16),
        held_registers: NonZeroU32::new(32),
        banks: Banks {
            floating: Some(32),
            vector: None,
            vector_over_floating: None,
        },
        timing: None,
        design: None,
        windows: Windows::EMPTY,
        context: Context::None,
        demands: Attributes::NONE,
        requires: &[],
        heap: false,
    };
    /// A 64-bit host with the vector suite a search wants.
    ///
    /// No flag here names the rows that move, fill, or compare a run of
    /// memory. Each of those is one PolyASM instruction, carrying one method
    /// of [`crate::machine::Emitter`], and a machine answers it or refuses it
    /// by its own word there, which is a finer answer than a set bit: a target
    /// that spells three of the four says so by spelling three, where one flag
    /// would make it claim four or none.
    ///
    /// # Why the vector stops at sixteen bytes
    ///
    /// The silicon spells more and the machine that lands this image does
    /// not. `polytime-machine-host` refuses every one of the twenty-four
    /// `X256` and `X512` rows in one sentence — the wide prefix is not in its
    /// alphabet — so a claim of [`Instructions::VECTOR256`] here is a width a
    /// lowering may size a lane against and then hand over a row that comes
    /// straight back as a refusal. Those twenty-four are the refusals this
    /// tree still carries, and none of them is reached by a body that was
    /// never told the wide lane exists.
    ///
    /// Widening instead was measured and buys nothing to pay for the
    /// alphabet. In two shipped objects of the same guest, the guest records
    /// hold forty-eight vector instructions in twenty-three thousand six
    /// hundred and eighty-one and sixteen in fourteen thousand three hundred
    /// and one — two parts in a thousand and one — and not one of them is
    /// wider than sixteen bytes. A prefix written for that is rows without a
    /// slot, which is the thing this tree does not add.
    ///
    /// [`Self::POLYASM64`] keeps the whole suite, because the ISA names it
    /// and a lowering targets the ISA before a machine is chosen. This is the
    /// machine.
    pub const NATIVE: Self = Self {
        arch: Arch::X86_64,
        ground: Ground::Hosted,
        pointer_width: PointerWidth::Bits64,
        page_bytes: Some(4096),
        word_bytes: 8,
        endian: Endian::Little,
        ordering: Ordering::Sequential,
        instructions: Instructions::VECTOR128
            .union(Instructions::VECTOR_BITMASK)
            .union(Instructions::FUSED_BRANCH)
            .union(Instructions::FOLD_IMMEDIATE)
            .union(Instructions::INTEGER_DIVIDE)
            .union(Instructions::FLOATING)
            .union(Instructions::ATOMIC),
        cache: Cache {
            line_bytes: NonZeroU32::new(64),
            first_level_bytes: NonZeroU32::new(32 << 10),
            last_level_bytes: NonZeroU32::new(32 << 20),
            coherent: true,
        },
        inline_copy_bytes: NonZeroU32::new(64),
        held_registers: NonZeroU32::new(15),
        banks: Banks {
            floating: Some(16),
            vector: Some(16),
            vector_over_floating: None,
        },
        timing: Some(Timing {
            scalar: 1,
            multiply: 3,
            divide: 20,
            load: 4,
            store: 1,
            taken_branch: 1,
            call: 2,
            vector: 1,
            atomic: 20,
            host: 0,
        }),
        design: None,
        windows: Windows::EMPTY,
        context: Context::None,
        demands: Attributes::NONE,
        requires: &[],
        heap: true,
    };
    /// A 64-bit host with no operating system beneath it.
    ///
    /// The same silicon as [`Self::NATIVE`] and none of the services: what a
    /// kernel or an embedded image runs on. Nothing can be asked for pages,
    /// so a heap is whatever the linker fixed.
    pub const NATIVE_BARE: Self = Self {
        ground: Ground::Bare,
        page_bytes: None,
        ..Self::NATIVE
    };
    /// PolyASM with the pointer size left to the machine,
    /// `polyasm-unknown-unknown`.
    ///
    /// The image carries one port per pointer width
    /// (`polyasm_format::port`), and the machine it lands on takes the port of
    /// its own width. The width stated here is the width of that default
    /// machine, which takes the 64-bit port.
    pub const POLYASM: Self = Self {
        arch: Arch::Polyasm,
        ..Self::POLYASM64
    };
    /// PolyASM with a 32-bit pointer, `polyasm32-unknown-unknown`.
    pub const POLYASM32: Self = Self {
        arch: Arch::Polyasm32,
        pointer_width: PointerWidth::Bits32,
        ..Self::POLYASM64
    };
    /// PolyASM with a 64-bit pointer, `polyasm64-unknown-unknown`.
    ///
    /// A virtual machine that never pages (an image carries the heap the linker
    /// fixed and no instruction asks for another) with one order and the vector
    /// suite the ISA names. This is what a lowering targets before any real
    /// machine is chosen.
    pub const POLYASM64: Self = Self {
        arch: Arch::Polyasm64,
        ground: Ground::Virtual,
        pointer_width: PointerWidth::Bits64,
        page_bytes: None,
        word_bytes: 8,
        endian: Endian::Little,
        ordering: Ordering::Single,
        instructions: Instructions::VECTOR128
            .union(Instructions::VECTOR256)
            .union(Instructions::VECTOR512)
            .union(Instructions::VECTOR_BITMASK)
            .union(Instructions::FUSED_BRANCH)
            .union(Instructions::FOLD_IMMEDIATE)
            .union(Instructions::INTEGER_DIVIDE)
            .union(Instructions::FLOATING)
            .union(Instructions::ATOMIC),
        cache: Cache {
            line_bytes: None,
            first_level_bytes: None,
            last_level_bytes: None,
            coherent: true,
        },
        inline_copy_bytes: NonZeroU32::new(64),
        held_registers: NonZeroU32::new(32),
        banks: Banks {
            floating: Some(32),
            vector: Some(32),
            vector_over_floating: None,
        },
        timing: None,
        design: None,
        windows: Windows::EMPTY,
        context: Context::None,
        demands: Attributes::NONE,
        requires: &[],
        heap: true,
    };
    /// A register-transfer design.
    ///
    /// Everything is what the design says it is: no operating system, no
    /// pages, no cache, one order because one clock, and only the steps the
    /// emitter can spell in a cycle.
    pub const VERILOG: Self = Self {
        arch: Arch::Verilog,
        ground: Ground::Bare,
        pointer_width: PointerWidth::Bits32,
        page_bytes: None,
        word_bytes: 8,
        endian: Endian::Little,
        ordering: Ordering::Single,
        instructions: Instructions::FUSED_BRANCH
            .union(Instructions::FOLD_IMMEDIATE),
        cache: Cache {
            line_bytes: None,
            first_level_bytes: None,
            last_level_bytes: None,
            coherent: true,
        },
        inline_copy_bytes: None,
        held_registers: None,
        banks: Banks {
            floating: None,
            vector: None,
            vector_over_floating: None,
        },
        timing: Some(Timing {
            scalar: 1,
            multiply: 3,
            divide: 32,
            load: 2,
            store: 1,
            taken_branch: 1,
            call: 3,
            vector: 0,
            atomic: 0,
            host: 4,
        }),
        design: Some(Design {
            synthesised: true,
            address_bits: 32,
            data_bits: 64,
            memory_ports: 1,
            memory_latency: 1,
            reset_low: true,
            reset_synchronous: true,
            clock_period_ps: None,
        }),
        windows: Windows::EMPTY,
        context: Context::None,
        demands: Attributes::NONE,
        requires: &[],
        heap: false,
    };
    /// WebAssembly with a 32-bit address space.
    ///
    /// Paged by 64 KiB, which is the unit `memory.grow` works in, and vector
    /// only where `simd128` is enabled, so the default is without, and a
    /// caller that enabled it sets `instructions.vector128`.
    pub const WASM32: Self = Self {
        arch: Arch::Wasm32,
        ground: Ground::Virtual,
        pointer_width: PointerWidth::Bits32,
        page_bytes: Some(64 << 10),
        word_bytes: 8,
        endian: Endian::Little,
        ordering: Ordering::Sequential,
        instructions: Instructions::FOLD_IMMEDIATE
            .union(Instructions::INTEGER_DIVIDE)
            .union(Instructions::FLOATING),
        cache: Cache {
            line_bytes: None,
            first_level_bytes: None,
            last_level_bytes: None,
            coherent: true,
        },
        inline_copy_bytes: None,
        held_registers: None,
        banks: Banks {
            floating: None,
            vector: None,
            vector_over_floating: None,
        },
        timing: None,
        design: None,
        windows: Windows::EMPTY,
        context: Context::None,
        demands: Attributes::NONE,
        requires: &[],
        heap: true,
    };
    /// WebAssembly with a 64-bit address space.
    pub const WASM64: Self = Self {
        arch: Arch::Wasm64,
        pointer_width: PointerWidth::Bits64,
        ..Self::WASM32
    };

    /// Whether this machine can be asked for anything an operating system
    /// provides.
    #[inline]
    pub const fn hosted(&self) -> bool {
        match self.ground {
            Ground::Bare => false,
            Ground::Hosted => true,
            Ground::Virtual => false,
        }
    }

    /// Whether this machine has nothing underneath it to ask.
    #[inline]
    pub const fn bare(&self) -> bool {
        match self.ground {
            Ground::Bare => true,
            Ground::Hosted => false,
            Ground::Virtual => false,
        }
    }

    /// Whether an atomic step needs to be spelled at all.
    ///
    /// Nothing runs beside a single-threaded machine, so an atomic there is a
    /// plain step and a fence is a wasted one.
    #[inline]
    pub const fn needs_atomics(&self) -> bool {
        match self.ordering {
            Ordering::Single => false,
            Ordering::Sequential => true,
            Ordering::Relaxed => true,
        }
    }

    /// Where an atomic step of this machine gets its ordering from.
    ///
    /// Every ordering is named. A `matches!` stood here and read the schema
    /// silently in the direction that bites: an ordering added answered
    /// `false` and was left unfenced, because the false side of the question
    /// this used to ask skips a guard rather than declining a treatment.
    /// Named one by one, an ordering added stops the compilation here
    /// instead.
    #[inline]
    pub const fn fencing(&self) -> Fencing {
        match self.ordering {
            Ordering::Single => Fencing::Carried,
            Ordering::Sequential => Fencing::Carried,
            Ordering::Relaxed => Fencing::Spelled,
        }
    }

    /// The widest vector this machine spells in one step, in bytes, and
    /// `None` where it spells no vector at all.
    ///
    /// The absence is the type's, for the reason
    /// [`Self::inline_copy_bytes`] states. As a `u32` this answered zero for
    /// a machine with no vector family, and zero is also a width: every
    /// reader sizing a lane against it divided by what the machine had just
    /// said it does not have, and every reader comparing against it wrote the
    /// comparison twice — once for "narrower than the vector" and once,
    /// separately and from memory, for "has a vector at all". `Some(width)`
    /// carries a width to measure against and `None` carries nothing to
    /// measure against, which are the two different questions the number was
    /// answering at once.
    #[inline]
    pub const fn vector_bytes(&self) -> Option<NonZeroU32> {
        if self.instructions.contains(Instructions::VECTOR512) {
            NonZeroU32::new(64)
        } else if self.instructions.contains(Instructions::VECTOR256) {
            NonZeroU32::new(32)
        } else if self.instructions.contains(Instructions::VECTOR128) {
            NonZeroU32::new(16)
        } else {
            None
        }
    }

    /// Whether a copy of `bytes` is worth expanding in place here.
    ///
    /// A machine that names no limit expands no copy, and that includes the
    /// empty one: it is the answer the machine gave, and an emission that
    /// wants the empty copy to cost nothing has a shorter way to say so than
    /// asking a machine whether to expand it.
    #[inline]
    pub const fn expands_copy(&self, bytes: u64) -> bool {
        match self.inline_copy_bytes {
            None => false,
            Some(limit) => bytes <= u64::from(limit.get()),
        }
    }

    /// Whether a byte search is worth vectorising here.
    ///
    /// A wide load without a lane mask leaves the search reading the vector
    /// back a lane at a time, which costs more than the scalar run it
    /// replaced.
    #[inline]
    pub const fn vectorises_search(&self) -> bool {
        self.instructions.contains(Instructions::VECTOR_BITMASK)
            && self.vector_bytes().is_some()
    }

    /// Everything a record must have had proven before this machine takes it.
    ///
    /// [`Self::demands`] is what the machine states about itself, and a
    /// plugin it names in [`Self::requires`] adds whatever that plugin is the
    /// proof of: a machine that stands on the loops plugin takes no record
    /// whose loops were not shown to end, and a machine writing that down a
    /// second time in its own `demands` would be two answers to one question,
    /// drifting apart as either side changes.
    ///
    /// Every role is named rather than tested against the one that matters,
    /// so a role added to the schema stops the compilation here instead of
    /// quietly answering "demands nothing", which is the answer that lets a
    /// record through.
    ///
    /// This and not [`Self::demands`] is what
    /// [`crate::placement::Demands::met_by`] reads.
    #[inline]
    pub const fn demanded(&self) -> Attributes {
        let mut demanded = self.demands;
        let mut rest = self.requires;
        while let Some((role, tail)) = rest.split_first() {
            demanded = demanded.union(match role {
                Role::Bounds => Attributes::NONE,
                Role::Cost => Attributes::NONE,
                Role::Fuel => Attributes::NONE,
                Role::Loops => Attributes::BOUNDED_LOOPS,
                Role::Noop => Attributes::NONE,
            });
            rest = tail;
        }
        demanded
    }

    /// Whether a guest address has to be biased before it is a host address.
    ///
    /// It does not when two things hold together: the guest reaches no heap,
    /// so every cell it names is lent to it and none is allocated behind its
    /// back, and its pointer is as wide as this host's, so no address it
    /// forms can fail to be one here. Under both, a guest address *is* a host
    /// address and the add that every access carries is a wasted
    /// instruction.
    ///
    /// This is worth asking because the bias is not free: it is one truncate
    /// and one add on every load and every store, and a hot body is mostly
    /// loads and stores.
    #[inline]
    pub const fn rebases(&self, host_pointer_width: PointerWidth) -> bool {
        if self.heap {
            return true;
        }
        match (self.pointer_width, host_pointer_width) {
            (PointerWidth::Bits32, PointerWidth::Bits32)
            | (PointerWidth::Bits64, PointerWidth::Bits64) => false,
            (PointerWidth::Bits32, PointerWidth::Bits64)
            | (PointerWidth::Bits64, PointerWidth::Bits32) => true,
        }
    }

    /// Refuses a machine whose answers cannot all hold at once.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "check_capabilities",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    pub fn checked(self) -> Result<Self> {
        if self.word_bytes == 0 || !self.word_bytes.is_power_of_two() {
            refuse!(
                InvalidInput,
                "a machine holds a word of a power-of-two size"
            )
        }

        if let Some(fixed) = self.arch.pointer_width() {
            if fixed != self.pointer_width {
                refuse!(
                    InvalidInput,
                    "an architecture that fixes its pointer is held to it"
                )
            }
        }
        if !self.arch.pages() && self.page_bytes.is_some() {
            refuse!(InvalidInput, "PolyASM carries its heap and never pages")
        }
        if let Some(page_bytes) = self.page_bytes
            && (page_bytes == 0 || !page_bytes.is_power_of_two())
        {
            refuse!(InvalidInput, "a paged machine pages by a power of two")
        }
        if let Some(line_bytes) = self.cache.line_bytes
            && !line_bytes.get().is_power_of_two()
        {
            refuse!(InvalidInput, "a cached machine lines by a power of two")
        }
        if self.instructions.contains(Instructions::VECTOR512)
            && !self.instructions.contains(Instructions::VECTOR256)
            || self.instructions.contains(Instructions::VECTOR256)
                && !self.instructions.contains(Instructions::VECTOR128)
        {
            refuse!(InvalidInput, "a wider vector implies every narrower one")
        }
        Ok(self)
    }
}

impl Default for Capabilities {
    /// The machine that promises nothing.
    ///
    /// Every question answers the way that makes a backend emit the plainest
    /// thing it knows, so a machine that has not spoken is never assumed to
    /// be able to do something.
    ///
    /// The two verifier limits are the one place where "promises nothing"
    /// reads as permissive rather than restrictive, and deliberately: they are
    /// demands a machine makes of a body, so a machine that has not spoken
    /// demands nothing and keeps no body out.
    #[inline]
    fn default() -> Self {
        Self {
            arch: Arch::Polyasm64,
            ground: Ground::Bare,
            pointer_width: PointerWidth::Bits64,
            page_bytes: None,
            word_bytes: 8,
            endian: Endian::Little,
            ordering: Ordering::Single,
            instructions: Instructions::empty(),
            cache: Cache {
                line_bytes: None,
                first_level_bytes: None,
                last_level_bytes: None,
                coherent: false,
            },
            inline_copy_bytes: None,
            held_registers: None,
            banks: Banks {
                floating: None,
                vector: None,
                vector_over_floating: None,
            },
            timing: None,
            design: None,
            windows: Windows::EMPTY,
            context: Context::None,
            demands: Attributes::NONE,
            requires: &[],
            heap: false,
        }
    }
}

/// Carries [`Capabilities::pointer_width`] as the bit count it is numbered by.
///
/// [`PointerWidth`] belongs to `polyasm-format`, which carries no `serde`
/// gate, so the derive here cannot reach it. The variants are numbered 32 and
/// 64, which is the number this field held before it was named, so a written
/// description keeps reading and writing the same word it always did.
///
/// This module ends the moment `polyasm-format` derives `serde` on the name
/// itself; it is an adapter across a gate and not a second spelling of the
/// width.
#[cfg(feature = "serde")]
mod pointer_width_bits {
    use ::polyasm_format::syscall::PointerWidth;
    use ::serde::{Deserialize, Deserializer, Serialize, Serializer};

    /// Writes the width as the bit count its variant is numbered by.
    pub fn serialize<S>(
        width: &PointerWidth,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        u8::from(*width).serialize(serializer)
    }

    /// Reads a bit count back, refusing every count the ISA does not admit.
    pub fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<PointerWidth, D::Error>
    where
        D: Deserializer<'de>,
    {
        let bits = u8::deserialize(deserializer)?;
        PointerWidth::try_from(bits).map_err(::serde::de::Error::custom)
    }
}

/// Carries [`Capabilities::demands`] as the bit pattern the format numbers it
/// by.
///
/// [`Attributes`] belongs to `polyasm-format`, which carries no `serde` gate,
/// so the derive here cannot reach it, exactly as it cannot reach
/// [`PointerWidth`]. The bits are the format's own, and
/// [`Attributes::from_bits`] refuses a bit this build gives no meaning, so a
/// description carrying a claim from a producer this build does not know is
/// refused rather than carried unread.
///
/// This module ends the moment `polyasm-format` derives `serde` on the name
/// itself; it is an adapter across a gate and not a second spelling of the
/// set.
#[cfg(feature = "serde")]
mod attribute_bits {
    use ::polyasm_format::ir::Attributes;
    use ::serde::{Deserialize, Deserializer, Serialize, Serializer};

    /// Writes the set as the bit pattern its flags are numbered by.
    pub fn serialize<S>(
        attributes: &Attributes,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        attributes.bits().serialize(serializer)
    }

    /// Reads a bit pattern back, refusing every bit this build does not name.
    pub fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<Attributes, D::Error>
    where
        D: Deserializer<'de>,
    {
        let bits = u32::deserialize(deserializer)?;
        Attributes::from_bits(bits).ok_or_else(|| {
            ::serde::de::Error::custom(
                "a record condition this build gives no meaning",
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use ::core::num::NonZeroU32;

    use ::polyasm_format::{ir::Attributes, plugin::Role};

    use super::{Cache, Capabilities, Instructions};

    #[test]
    fn a_machine_with_no_vector_family_names_no_vector_width() {
        assert_eq!(Capabilities::VERILOG.vector_bytes(), None);
        assert_eq!(Capabilities::default().vector_bytes(), None);
    }

    /// The host names the widest lane its own machine writes, and the ISA
    /// names the widest lane the format carries.
    ///
    /// The two were the same number and the machine was not asked. A width
    /// claimed here is a width a lowering sizes a lane against, and the
    /// machine that lands the image spells no prefix above sixteen bytes, so
    /// the claim was a row selected and then refused. The virtual target
    /// keeps the whole suite because nothing lands it.
    #[test]
    fn the_host_names_the_lane_its_machine_writes_and_the_isa_names_its_own() {
        assert_eq!(Capabilities::NATIVE.vector_bytes(), NonZeroU32::new(16));
        assert_eq!(
            Capabilities::NATIVE_BARE.vector_bytes(),
            NonZeroU32::new(16),
            "the bare host and the hosted one run on one silicon"
        );
        assert_eq!(
            Capabilities::POLYASM64.vector_bytes(),
            NonZeroU32::new(64),
            "the ISA carries a row the format spells and no machine bounds"
        );
    }

    /// Narrowing the host's lane takes nothing else away with it.
    ///
    /// A search vectorises on a lane mask and a lane to mask, and the host
    /// keeps both; a set that named a wider family without the narrower one
    /// would be refused outright. Both are asked here so the narrowing is
    /// held to changing one answer and not three.
    #[test]
    fn the_host_still_masks_a_lane_and_still_holds_together() {
        assert!(Capabilities::NATIVE.vectorises_search());
        assert!(Capabilities::NATIVE.checked().is_ok());
        assert!(Capabilities::NATIVE_BARE.checked().is_ok());
    }

    #[test]
    fn each_vector_family_names_the_width_it_is_named_for() {
        let narrow = Capabilities {
            instructions: Instructions::VECTOR128,
            ..Capabilities::default()
        };
        let wide = Capabilities {
            instructions: Instructions::VECTOR128
                .union(Instructions::VECTOR256),
            ..Capabilities::default()
        };
        let widest = Capabilities {
            instructions: Instructions::VECTOR128
                .union(Instructions::VECTOR256)
                .union(Instructions::VECTOR512),
            ..Capabilities::default()
        };
        assert_eq!(narrow.vector_bytes(), NonZeroU32::new(16));
        assert_eq!(wide.vector_bytes(), NonZeroU32::new(32));
        assert_eq!(widest.vector_bytes(), NonZeroU32::new(64));
    }

    /// The absence and the narrowest width were one value before, and a
    /// reader that only asked "is it zero" could not tell a machine that
    /// declines to vectorise from one whose lane it had yet to divide by.
    #[test]
    fn the_absent_width_is_not_a_width_a_reader_can_divide_by() {
        let vectorless = Capabilities::VERILOG.vector_bytes();
        let narrowest = Capabilities {
            instructions: Instructions::VECTOR128,
            ..Capabilities::default()
        }
        .vector_bytes();
        assert!(vectorless.is_none());
        assert!(narrowest.is_some_and(|width| width.get() == 16));
    }

    /// A search vectorises on a lane mask *and* a lane to mask, and the
    /// second half was the zero comparison this type now carries.
    #[test]
    fn a_lane_mask_over_no_vector_vectorises_no_search() {
        let masked_without_lanes = Capabilities {
            instructions: Instructions::VECTOR_BITMASK,
            ..Capabilities::default()
        };
        let masked_with_lanes = Capabilities {
            instructions: Instructions::VECTOR_BITMASK
                .union(Instructions::VECTOR128),
            ..Capabilities::default()
        };
        assert!(!masked_without_lanes.vectorises_search());
        assert!(masked_with_lanes.vectorises_search());
    }

    /// The line test read `!= 0` beside itself because zero was standing in
    /// for a machine that names no line. With the absence in the type the
    /// guard is the absence itself, and the two answers are still apart.
    #[test]
    fn a_machine_naming_no_cache_line_is_not_a_machine_lining_unevenly() {
        let lineless = Capabilities {
            cache: Cache {
                line_bytes: None,
                ..Capabilities::default().cache
            },
            ..Capabilities::default()
        };
        let uneven = Capabilities {
            cache: Cache {
                line_bytes: NonZeroU32::new(48),
                ..Capabilities::default().cache
            },
            ..Capabilities::default()
        };
        let even = Capabilities {
            cache: Cache {
                line_bytes: NonZeroU32::new(64),
                ..Capabilities::default().cache
            },
            ..Capabilities::default()
        };
        assert!(lineless.checked().is_ok());
        assert!(uneven.checked().is_err());
        assert!(even.checked().is_ok());
    }

    /// A machine that has not spoken asks for no proof.
    ///
    /// The permissive direction, and deliberately: a demand is something a
    /// machine makes of a body, so a machine that has not spoken makes none
    /// and keeps no body out.
    #[test]
    fn the_machine_that_promises_nothing_demands_nothing_either() {
        assert_eq!(Capabilities::default().demands, Attributes::NONE);
        assert_eq!(Capabilities::default().demanded(), Attributes::NONE);
    }

    /// What a named plugin is the proof of is a demand, and is not written
    /// down twice.
    ///
    /// The machine states nothing of its own here; the whole of the answer
    /// comes from the role it stands on, which is what keeps a machine from
    /// having to repeat its chain's subject in its own words.
    #[test]
    fn a_machine_standing_on_the_loops_plugin_demands_the_loop_proof() {
        let bounded = Capabilities {
            requires: &[Role::Loops],
            ..Capabilities::default()
        };
        assert_eq!(bounded.demands, Attributes::NONE);
        assert_eq!(bounded.demanded(), Attributes::BOUNDED_LOOPS);
    }

    /// A machine's own demand and its chain's stand together.
    #[test]
    fn a_machine_demands_its_own_condition_beside_its_plugin_s() {
        let both = Capabilities {
            requires: &[Role::Bounds, Role::Loops, Role::Noop],
            demands: Attributes::STATIC_MEMORY,
            ..Capabilities::default()
        };
        assert_eq!(
            both.demanded(),
            Attributes::STATIC_MEMORY.union(Attributes::BOUNDED_LOOPS),
        );
    }

    /// A machine that has not spoken names no level of cache, and the sizes
    /// it does not name are absent rather than zero-sized.
    #[test]
    fn the_machine_that_promises_nothing_names_no_cache_at_all() {
        let cache = Capabilities::default().cache;
        assert_eq!(cache.line_bytes, None);
        assert_eq!(cache.first_level_bytes, None);
        assert_eq!(cache.last_level_bytes, None);
        assert_eq!(Cache::default(), cache);
    }
}
