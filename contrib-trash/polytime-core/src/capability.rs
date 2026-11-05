//! What one machine does, asked once and answered as values.
//!
//! Every type here derives `serde` behind the `serde` feature, spelled in
//! kebab case, so a machine's answers travel: a description written once goes
//! to a build, into a repository, or to the device that runs the image, and
//! every party reads the same answers.
//!
//! [`Capabilities::requires`] is the one field that stays with the binary: it
//! names plugins through a `'static` slice, and serde skips it in both
//! directions.
//!
//! A backend that chooses between two spellings (an atomic or a plain store,
//! a wide vector or a scalar run, an inline expansion or a call) needs to know
//! what it emits onto. Asking the machine each time makes that decision a
//! virtual call in a loop; asking once makes it a value the backend branches
//! on, caches, and reasons about.

use ::core::num::NonZeroU32;
use ::polyasm_format::ir::Attributes;
use ::polyasm_format::plugin::Role;
use ::polyasm_format::syscall::PointerWidth;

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
    /// Other observers see loads and stores out of order, so an atomic
    /// carries its own fence.
    Relaxed,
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
    /// No operating system beneath it, so every service comes from the
    /// machine itself. A kernel, an embedded target, and a hardware design are
    /// all this, and `target_os = "none"` names it.
    Bare,
    /// An operating system beneath it, which answers requests for pages,
    /// files and time.
    Hosted,
    /// Another machine beneath it, so what it costs is that machine's cost.
    /// WebAssembly and eBPF are both this.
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

::bitflags::bitflags! {
    /// The instruction families one machine has.
    ///
    /// Named by what a lowering uses each for rather than by a vendor's name,
    /// so a backend asks a question it answers directly rather than one it has
    /// to translate.
    ///
    /// A set rather than nine `bool`s. Every flag stands beside every other,
    /// which is what makes this a set, and `bitflags` answers overlap,
    /// omission, the shifts, the mask of what this build names and every set
    /// operation once for every set alike.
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
        /// Implies [`Instructions::VECTOR128`]: a machine with a wider vector
        /// has every narrower one.
        const VECTOR256 = 1 << 1;

        /// A 512-bit vector step is.
        ///
        /// Implies [`Instructions::VECTOR256`] for the same reason.
        const VECTOR512 = 1 << 2;

        /// One step reads a lane mask out of a vector, which is what makes a
        /// vectorised byte search pay.
        const VECTOR_BITMASK = 1 << 3;

        /// A compare and a branch fuse into one step.
        const FUSED_BRANCH = 1 << 4;

        /// An arithmetic step carries its right operand as an immediate rather
        /// than in a register.
        ///
        /// A backend asks this once before it walks, rather than per site: a
        /// machine without it leaves the backend to materialise every
        /// immediate, and the backend knows that in advance so its extent
        /// comes out exact.
        ///
        /// **A machine without this flag is close to unusable, by design.**
        /// PolyASM reserves no scratch register, so the only register a walk
        /// writes to hold a materialised constant is the one the step writes,
        /// which works only where the step reads a different one. Every loop
        /// counter reads and writes the same register, so a machine that folds
        /// nothing directs almost no real body. Every preset here carries the
        /// flag; the flag exists so the stop is stated up front, and a machine
        /// that genuinely folds nothing says so rather than emitting something
        /// wrong.
        const FOLD_IMMEDIATE = 1 << 5;

        /// An integer divide is one instruction rather than a library call.
        const INTEGER_DIVIDE = 1 << 6;

        /// A floating step exists at all.
        const FLOATING = 1 << 7;

        /// An indivisible read-modify-write of memory is one instruction.
        ///
        /// [`crate::placement::Needs::ATOMIC`] is held against this flag: a
        /// record whose steps are indivisible says so, and
        /// [`crate::placement::Demands::met_by`] places it only on a machine
        /// that carries this flag.
        ///
        /// The flag answers whether a machine spells atomics at all. Which
        /// operations and which widths it spells is the machine's own answer
        /// at the method each atomic row of the registry carries on
        /// [`crate::machine::Emitter`], and a record naming one this machine
        /// lacks stops there. This flag is the gate that keeps a record away
        /// from a machine with none of them.
        const ATOMIC = 1 << 8;
    }
}

/// What a machine's cache costs, where it has one.
///
/// Every size here is `None` where the machine names none, and the type
/// carries that absence: zero is also a size, so a backend dividing a body by
/// a zero line divides by nothing, while `None` is a value no arithmetic
/// reaches through. `None` is the one spelling of "this machine names no
/// cache".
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
    /// Bytes in the first level, which bounds what a loop holds, and
    /// `None` where this machine names no such level.
    pub first_level_bytes: Option<NonZeroU32>,
    /// Bytes in the last level, which bounds what a body streams, and
    /// `None` where this machine names no such level.
    pub last_level_bytes: Option<NonZeroU32>,
    /// Whether a store to one line is seen by every reader without a flush.
    pub coherent: bool,
}

impl Cache {
    /// A coherent machine that names no cache level.
    pub const EMPTY: Self = Self {
        line_bytes: None,
        first_level_bytes: None,
        last_level_bytes: None,
        coherent: true,
    };
}

/// What one step costs a machine, in cycles.
///
/// A machine that counts no cycles has no `Timing` at all
/// ([`Capabilities::timing`] is `None`), rather than a `Timing` full of zeroes
/// beside a flag saying to ignore it. A design compiled to hardware answers
/// every field, because the answer is what the design is built from.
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

/// What a design needs stated before it is built.
///
/// Only a machine compiled to hardware answers these; every other machine
/// answers `None` for [`Capabilities::design`], rather than a value whose
/// fields all read zero. They live here rather than in the Verilog crate
/// because a backend deciding how wide to make a step needs them, and a
/// backend names no hardware crate.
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
    /// stores are in flight in one cycle.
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

/// Where a guest's memory is and how far it reaches.
///
/// A check decides whether an access needs a bounds guard, and for that it
/// needs the geometry. It reads it here alone: a [`crate::plugin::Guard`]
/// reaches no [`crate::machine::Machine`], so every target-dependent constant
/// a check needs is stated in [`Capabilities`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(::serde::Serialize, ::serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub struct Windows {
    /// Bytes in the linear window the guest addresses from zero.
    pub linear_bytes: u64,
    /// Lowest address the guest stack pointer names.
    pub stack_base: u64,
    /// Bytes in the stack window above that base.
    pub stack_bytes: u64,
    /// Bytes at the bottom of the linear window that stay read-only to every
    /// store. Zero where every cell is writable.
    pub read_only_bytes: u64,
    /// Widest access one instruction makes, in bytes.
    pub max_access_bytes: u32,
}

impl Windows {
    /// A machine that states no geometry, so every access is bounds-checked.
    pub const EMPTY: Self = Self {
        linear_bytes: 0,
        stack_base: 0,
        stack_bytes: 0,
        read_only_bytes: 0,
        max_access_bytes: 0,
    };
}

/// How a running body gives up its target.
///
/// A machine that answers this states what a scheduler above it is free to
/// do, and the three answers are ordered: each admits everything the one
/// before it admits. One enum rather than two booleans keeps a machine from
/// claiming preemption while denying a context switch, a combination no
/// machine has.
#[derive(
    Copy,
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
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
    /// A body runs to its own end and keeps the target throughout.
    ///
    /// The default, because every target admits it: a machine that keeps no
    /// context to switch to answers nothing wider, and a machine able to
    /// switch stays correct when nobody asks it to. A DPU's data-path
    /// accelerator answers here, and so does the lane every measurement in
    /// this tree runs on.
    #[default]
    None,

    /// A body hands the target over at points it names itself.
    ///
    /// The yield is the body's, so the state that has to survive is the state
    /// the body keeps at that point. `wasm-direct-core` drives its guests this
    /// way.
    Cooperative,

    /// A scheduler takes a body away between any two of its steps.
    ///
    /// Every register and every hidden temporary is recoverable at every step
    /// boundary, which is a demand on the emission as well as on the runtime
    /// above it. A target answers this only where it names where all of that
    /// lives.
    Preemptive,
}

/// How many registers each guest bank beside the integer file holds.
///
/// PolyASM declares three banks and a guest indexes each of them from its own
/// zero, so [`Capabilities::held_registers`] alone leaves open which banks a
/// machine holds: that number counts the integer file, and a step naming a
/// floating or a packed register asks about a file it leaves unstated. `None`
/// is "this machine holds none of that bank", and a step naming it stops
/// rather than landing on the file beside it.
///
/// [`Self::vector_over_floating`] is the field a part with one physical file
/// and two banks depends on. On NEON, `v0` through `v31` are the whole of that
/// part's file, the floating bank is the `s` and `d` views of those registers
/// and the packed bank is the whole-register view of the same ones, so a guest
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
    /// registers it caches them in serve one step at a time and belong to no
    /// bank.
    ///
    /// `Some` says the machine adds this to every packed register it writes,
    /// so [`Self::floating`] registers stand below it and [`Self::vector`]
    /// registers above, and the two banks together fit the file.
    pub vector_over_floating: Option<u32>,
}

impl Banks {
    /// A machine that holds the integer file alone.
    pub const EMPTY: Self = Self {
        floating: None,
        vector: None,
        vector_over_floating: None,
    };
}

/// Everything a backend asks a machine before it emits.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(::serde::Serialize, ::serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub struct Capabilities {
    /// Whether a scheduler above this machine takes a body away.
    ///
    /// The machine states it rather than leaving it to inference, because the
    /// emission decides what survives a switch: a body whose temporaries live
    /// in host registers the machine leaves unnamed stays unresumable, and
    /// nothing downstream discovers that by looking. A DPU's data-path
    /// accelerator answers [`Context::None`].
    ///
    /// Every measurement in this tree runs at [`Context::None`], on
    /// `wasm-direct-core`'s cooperative driving, so a machine that answers
    /// wider carries no benchmark weight for answering it.
    pub context: Context,

    /// The instruction set this machine speaks. This is `target_arch`.
    pub arch: Arch,
    /// What this machine stands on. `Bare` is `target_os = "none"`.
    pub ground: Ground,
    /// How wide a pointer is. This is `target_pointer_width`, and it differs
    /// from the word size where the machine says so: eBPF holds a 64-bit word
    /// behind a 32-bit pointer.
    ///
    /// The format's own name rather than a `u32`, because the ISA admits two
    /// widths and a number admits four billion: as the name, the two widths
    /// the ISA admits are the only ones a machine writes down.
    #[cfg_attr(feature = "serde", serde(with = "pointer_width_bits"))]
    pub pointer_width: PointerWidth,
    /// Bytes in one page, which is the granularity a heap grows by, and
    /// `None` where memory is unpaged.
    ///
    /// One field rather than a flag beside a number. A `paged: bool` beside a
    /// `page_bytes: u32` admits `paged: false, page_bytes: 4096`, a machine
    /// that exists nowhere, and leaves every reader checking both. `None` is
    /// "unpaged" and `Some(n)` carries the granularity, so the pair always
    /// agrees.
    ///
    /// A PolyASM machine answers `None` in every one of its three spellings:
    /// an image carries the heap the linker fixed, and no instruction asks
    /// for a page.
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
    /// The type carries the absence. Zero is also a length, and a limit of
    /// zero admits the empty copy on a machine that expands none. `Some(n)`
    /// carries a limit a copy is measured against and `None` carries no limit
    /// at all, which are two different answers.
    ///
    /// [`NonZeroU32`] rather than a plain `u32` inside the `Some`, because
    /// "expands copies of up to zero bytes" is the same sentence as "expands
    /// none" written where a reader has already been told a limit exists.
    pub inline_copy_bytes: Option<NonZeroU32>,
    /// How many registers a body holds at once before it spills, and `None`
    /// where this machine names no register file to hold them in.
    ///
    /// The type carries the absence, for the reason
    /// [`Self::inline_copy_bytes`] states: zero is also a count. A machine
    /// that names no file stops every register, and `None` says so once,
    /// apart from any count a reader compares against.
    pub held_registers: Option<NonZeroU32>,
    /// How wide the two banks beside the integer file are, and how they
    /// divide the storage where they share it.
    pub banks: Banks,
    /// What each step costs in cycles, and `None` where this machine counts
    /// none.
    ///
    /// The type carries the absence, with no `counted: bool` beside the
    /// counts, so every cycle number a backend reads is a real count.
    pub timing: Option<Timing>,
    /// What a design needs stated, where this machine is built rather than
    /// run, and `None` where it is run.
    pub design: Option<Design>,
    /// Where the guest's memory is, which is what a check reads to decide
    /// whether an access needs a bounds guard.
    pub windows: Windows,
    /// Whether a heap is reachable here, that is, whether `alloc` links. A
    /// machine that answers `false` runs only what fits in what it is lent.
    pub heap: bool,
    /// What a walk over a record *establishes* before this machine takes it.
    ///
    /// The other direction of [`Self::instructions`]: that field says what
    /// this machine spells, and this one says what a body is shown to be
    /// before the spelling is sound. A tensor queue whose every address is
    /// read out of the register file before the task is built takes only
    /// records whose addresses are all formed before they run, and a set of
    /// opcodes stays silent on that, because the opcodes are the same either
    /// way.
    ///
    /// It is read against [`crate::placement::Demands::proven`], and
    /// [`crate::placement::Demands::requested`] stays out of it. An image
    /// claims whatever it likes; what counts is what a walk over the record's
    /// own steps established. A machine that demands a condition no plugin in
    /// the chain establishes declines every record, which is the correct
    /// answer: nothing established the condition, so nothing is placed on it.
    ///
    /// [`Attributes::NONE`] is "this machine demands nothing", which is what a
    /// machine sound for any body answers.
    ///
    /// It carries the bits this machine states itself. What a plugin named in
    /// [`Self::requires`] establishes is added by [`Self::demanded`], so each
    /// condition is written down once.
    #[cfg_attr(feature = "serde", serde(with = "attribute_bits"))]
    pub demands: Attributes,
    /// The plugins this machine's emission depends on, by the role each
    /// answers to [`crate::plugin::Guard::name`].
    ///
    /// A machine states what it needs and carries none of it. Kernel eBPF
    /// takes a body only where every loop is shown to end, and the code that
    /// shows it belongs to the plugin whose whole subject that is; a copy of
    /// that reasoning inside the machine would be a second answer to one
    /// question, drifting from the first as either side changes. So the
    /// machine names [`Role::Loops`] here and reads the verdict.
    ///
    /// It is checked once, where the chain is assembled, and a name the chain
    /// lacks stops the whole target rather than every record of it. Stopping
    /// once says which plugin is absent; stopping per record says only that
    /// nothing is established, which is the same answer a body with a real
    /// unbounded loop gets.
    ///
    /// An empty slice says this machine's emission stands on the machine
    /// alone.
    ///
    /// It is the one field of this module that stays with the binary. A
    /// deserializer builds nothing that outlives the call that built it, so a
    /// `'static` slice has nowhere to read back into, and serde skips the
    /// field in both directions. The roles are a fact about the machine this
    /// binary links rather than about the image, so a description read from
    /// elsewhere answers the empty slice and the chain is checked against the
    /// machine standing here.
    #[cfg_attr(feature = "serde", serde(skip))]
    pub requires: &'static [Role],
}

impl Capabilities {
    /// eBPF, which is where the constraints bite hardest.
    ///
    /// No pages, no floating step, no vector, a plugin-bounded run, and a
    /// 64-bit word behind a 32-bit pointer.
    ///
    /// It leaves each machine's own limits (its stack window and the plugins
    /// it requires) to that machine. Both machines that speak this
    /// instruction set build on this preset and differ in exactly those
    /// limits, so stating one here would give the pair a default that belongs
    /// to one of them alone. A base that promises nothing is what lets each of
    /// them say what it is.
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
        cache: Cache::EMPTY,
        inline_copy_bytes: None,
        held_registers: NonZeroU32::new(10),
        banks: Banks::EMPTY,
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
    /// of [`crate::machine::Emitter`], and a machine answers it or stops it
    /// by its own word there, which is a finer answer than a set bit: a target
    /// that spells three of the four says so by spelling three, where one flag
    /// would make it claim four or none.
    ///
    /// # Why the vector stops at sixteen bytes
    ///
    /// The silicon spells wider vectors, and `polytime-machine-host`, which
    /// lands this image, spells sixteen bytes: it stops every one of the
    /// twenty-four `X256` and `X512` rows in one place, since the wide prefix
    /// lies outside its alphabet. A claim of [`Instructions::VECTOR256`] here
    /// would let a lowering size a lane against that width and then hand over
    /// a row that comes straight back as a stop. A body told only of the
    /// sixteen-byte lane reaches none of those twenty-four stops.
    ///
    /// Widening the alphabet buys nothing: in two shipped objects of the same
    /// guest, the guest records hold forty-eight vector instructions in
    /// twenty-three thousand six hundred and eighty-one and sixteen in
    /// fourteen thousand three hundred and one (two parts in a thousand and
    /// one), and every one of them is sixteen bytes wide or narrower.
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
    /// PolyASM with a 64-bit pointer, `polyasm64-unknown-unknown`.
    ///
    /// A virtual machine with a fixed heap (an image carries the heap the
    /// linker fixed and no instruction asks for another page), one order
    /// and the vector suite the ISA names. This is what a lowering targets
    /// before any real machine is chosen.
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
        cache: Cache::EMPTY,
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
    /// emitter spells in a cycle.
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
        cache: Cache::EMPTY,
        inline_copy_bytes: None,
        held_registers: None,
        banks: Banks::EMPTY,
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
    /// caller that enables it adds [`Instructions::VECTOR128`].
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
        cache: Cache::EMPTY,
        inline_copy_bytes: None,
        held_registers: None,
        banks: Banks::EMPTY,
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

    /// Whether this machine has nothing underneath it to ask.
    #[inline]
    pub const fn bare(&self) -> bool {
        match self.ground {
            Ground::Bare => true,
            Ground::Hosted => false,
            Ground::Virtual => false,
        }
    }

    /// The widest vector this machine spells in one step, in bytes, and
    /// `None` where it spells no vector at all.
    ///
    /// The type carries the absence, for the reason
    /// [`Self::inline_copy_bytes`] states: zero is also a width, and a reader
    /// sizing a lane against it divides by a width the machine lacks.
    /// `Some(width)` carries a width to measure against and `None` carries
    /// none, so one comparison answers both "narrower than the vector" and
    /// "has a vector at all".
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

    /// Everything a walk over a record establishes before this machine takes
    /// it.
    ///
    /// [`Self::demands`] is what the machine states about itself, and a
    /// plugin it names in [`Self::requires`] adds whatever that plugin
    /// establishes: a machine that stands on the loops plugin takes only
    /// records whose loops are shown to end, and a machine writing that down a
    /// second time in its own `demands` would hold two answers to one
    /// question, drifting apart as either side changes.
    ///
    /// Every role is named rather than matched against the one that matters,
    /// so a role added to the schema stops the compilation here instead of
    /// quietly answering "demands nothing", which is the answer that lets a
    /// record through.
    ///
    /// [`crate::placement::Demands::met_by`] reads this rather than
    /// [`Self::demands`].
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
                Role::Signal => Attributes::NONE,
            });
            rest = tail;
        }
        demanded
    }
}

impl Default for Capabilities {
    /// The machine that promises nothing.
    ///
    /// Every question answers the way that makes a backend emit the plainest
    /// thing it knows, so a silent machine is assumed to do nothing beyond
    /// that.
    ///
    /// [`Self::demands`] and [`Self::requires`] are the one place where
    /// "promises nothing" reads as permissive rather than restrictive, by
    /// design: they are demands a machine makes of a body, so a silent machine
    /// demands nothing and keeps every body in.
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
                coherent: false,
                ..Cache::EMPTY
            },
            inline_copy_bytes: None,
            held_registers: None,
            banks: Banks::EMPTY,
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
/// gate, so the derive here stops short of it and this module adapts across
/// that gate. The variants are numbered 32 and 64, so a written description
/// reads and writes the bit count.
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

    /// Reads a bit count back, stopping every count outside the two the ISA
    /// admits.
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
/// so the derive here stops short of it, exactly as for [`PointerWidth`], and
/// this module adapts across that gate. The bits are the format's own, and
/// [`Attributes::from_bits`] stops a bit this build gives no meaning, so a
/// description carrying a claim from a producer unknown to this build stops
/// rather than travelling unread.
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

    /// Reads a bit pattern back, stopping every bit outside the ones this
    /// build names.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Attributes, D::Error>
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
