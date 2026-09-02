//! What one machine can do, asked once instead of guessed at every step.
//!
//! Every type here is `serde`-derivable behind the `serde` feature, spelled
//! in kebab case, so a machine's answers travel: a description written once
//! can be handed to a build, checked into a repository, or sent to a device
//! that will run the image. A capability that cannot be written down cannot
//! be agreed on.
//!
//! A backend that must choose between two spellings -- an atomic or a plain
//! store, a wide vector or a scalar run, an inline expansion or a call --
//! needs to know what it is emitting onto. Asking the machine each time makes
//! that decision a virtual call in a loop; asking once makes it a value the
//! backend can branch on, cache, and reason about.

use ::wasm_direct_core::error::bail;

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
    /// Loads and stores may be seen out of order, so an atomic carries its
    /// own fence.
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
    /// No operating system beneath it, so nothing may be asked of one. A
    /// kernel, an embedded target, and a hardware design are all this, and it
    /// is what `target_os = "none"` names.
    Bare,
    /// An operating system beneath it, which may be asked for pages, files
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
    /// PolyASM with a pointer size the image did not fix, spelled
    /// `polyasm-unknown-unknown`. What a body compiled for it may assume
    /// about an address is only what the machine it lands on says.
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
    pub const fn pointer_width(self) -> Option<u32> {
        match self {
            Self::Polyasm => None,
            Self::Wasm32
            | Self::Bpf
            | Self::Spirv
            | Self::Verilog
            | Self::Polyasm32 => Some(32),
            Self::X86_64
            | Self::Aarch64
            | Self::Riscv64
            | Self::Wasm64
            | Self::Nvptx64
            | Self::Amdgcn
            | Self::Polyasm64 => Some(64),
        }
    }

    /// Whether this is PolyASM in any of its three spellings.
    ///
    /// PolyASM never pages: an image carries the heap the linker fixed, and
    /// there is no instruction that asks for another page. A machine that
    /// answers this must answer `page_bytes: None`.
    #[inline]
    pub const fn is_poly(self) -> bool {
        matches!(self, Self::Polyasm | Self::Polyasm32 | Self::Polyasm64)
    }
}

/// One instruction family a machine may or may not have.
///
/// Named by what a lowering would use it for rather than by a vendor's name,
/// so a backend asks a question it can answer rather than one it has to
/// translate.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(::serde::Serialize, ::serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub struct Instructions {
    /// Whether a 128-bit vector step is spelled in one instruction.
    pub vector128: bool,
    /// Whether a 256-bit vector step is.
    pub vector256: bool,
    /// Whether a 512-bit vector step is.
    pub vector512: bool,
    /// Whether a lane mask can be read out of a vector in one step, which is
    /// what a byte search needs to be worth vectorising at all.
    pub vector_bitmask: bool,
    /// Whether a bulk copy is one instruction rather than a loop.
    pub bulk_memory: bool,
    /// Whether a compare and a branch fuse into one step.
    pub fused_branch: bool,
    /// Whether an arithmetic step may carry its right operand as an
    /// immediate rather than in a register.
    ///
    /// A backend asks this before it walks, not per site: a machine that
    /// cannot fold one leaves the backend to materialise it, and the backend
    /// has to know that in advance for its extent to be exact.
    ///
    /// **Answering `false` is close to unusable and that is deliberate.**
    /// PolyASM reserves no scratch register, so the only register a walk may
    /// write to hold a materialised constant is the one the step writes --
    /// which works only where it is not also the one the step reads. Every
    /// loop counter is exactly that shape, so a machine that folds nothing
    /// can direct almost no real body. Every preset here answers `true`; the
    /// field exists so that the refusal is stated rather than discovered, and
    /// so a machine that genuinely cannot fold says so instead of emitting
    /// something wrong.
    pub fold_immediate: bool,
    /// Whether an integer divide exists, as against being a library call.
    pub integer_divide: bool,
    /// Whether a floating step exists at all.
    pub floating: bool,
}

/// What a machine's cache costs, where it has one.
///
/// Zero means unknown or absent, which a backend reads as "do not tune for
/// it" rather than as a claim.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(::serde::Serialize, ::serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub struct Cache {
    /// Bytes in one line, which is the unit a copy wants to be aligned to.
    pub line_bytes: u32,
    /// Bytes in the first level, which bounds what a loop may hold.
    pub first_level_bytes: u32,
    /// Bytes in the last level, which bounds what a body may stream.
    pub last_level_bytes: u32,
    /// Whether a store to one line is seen by every reader without a flush.
    pub coherent: bool,
}

/// What one step costs a machine, in cycles.
///
/// A machine that does not count cycles has no `Timing` at all --
/// [`Capabilities::timing`] is `None` -- rather than a `Timing` full of
/// zeroes beside a flag saying to ignore it. A design that is compiled to
/// hardware answers every field, because the answer is what the design is
/// built from.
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
/// Only a machine that is compiled to hardware answers these; everything else
/// leaves them zero. They are here rather than in the Verilog crate because a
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
    /// stores may be in flight in one cycle.
    pub memory_ports: u32,
    /// Cycles between driving an address and the data arriving.
    pub memory_latency: u32,
    /// Whether reset is asserted low.
    pub reset_low: bool,
    /// Whether the design is reset on the clock edge rather than
    /// asynchronously.
    pub reset_synchronous: bool,
    /// Picoseconds in one clock period, or zero where no target is fixed.
    pub clock_period_ps: u32,
    /// How many entries the design's own state table may hold before it must
    /// be split, or zero for no bound.
    pub state_ceiling: u32,
}

impl Design {
    /// A machine that is run rather than built.
    pub const NONE: Self = Self {
        synthesised: false,
        address_bits: 0,
        data_bits: 0,
        memory_ports: 0,
        memory_latency: 0,
        reset_low: false,
        reset_synchronous: false,
        clock_period_ps: 0,
        state_ceiling: 0,
    };

    /// Cycles the design takes to reach a datum, counting its own latency.
    #[inline]
    pub const fn reach(&self) -> u32 {
        self.memory_latency + 1
    }

    /// Whether two memory steps may be issued in the same cycle.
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
    /// How deep a call may go before it is refused. Zero for no bound.
    pub call_depth_limit: u32,
}

impl Windows {
    /// A machine that has stated no geometry, so every access is tested.
    pub const EMPTY: Self = Self {
        linear_bytes: 0,
        stack_base: 0,
        stack_bytes: 0,
        read_only_bytes: 0,
        max_access_bytes: 0,
        call_depth_limit: 0,
    };

    /// Whether an access of `width` at `offset` lands wholly in the linear
    /// window.
    #[inline]
    pub const fn in_linear(&self, offset: i64, width: u32) -> bool {
        offset >= 0
            && (offset as u64).saturating_add(width as u64) <= self.linear_bytes
    }

    /// Whether an access of `width` at `offset` lands wholly in the stack
    /// window.
    #[inline]
    pub const fn in_stack(&self, offset: i64, width: u32) -> bool {
        offset >= 0
            && (offset as u64) >= self.stack_base
            && (offset as u64).saturating_add(width as u64)
                <= self.stack_base.saturating_add(self.stack_bytes)
    }

    /// Whether an access needs no bound test because it lands in a window.
    #[inline]
    pub const fn windowed(&self, offset: i64, width: u32) -> bool {
        self.in_linear(offset, width) || self.in_stack(offset, width)
    }

    /// Whether a store at `offset` would write a cell the image fixed.
    #[inline]
    pub const fn read_only(&self, offset: i64) -> bool {
        offset >= 0 && (offset as u64) < self.read_only_bytes
    }
}

/// Everything a backend may ask a machine before it emits.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(::serde::Serialize, ::serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub struct Capabilities {
    /// The instruction set this machine speaks. This is `target_arch`.
    pub arch: Arch,
    /// What this machine stands on. `Bare` is `target_os = "none"`.
    pub ground: Ground,
    /// How wide a pointer is, in bits. This is `target_pointer_width`, and it
    /// need not be the word size: eBPF holds a 64-bit word behind a 32-bit
    /// pointer.
    pub pointer_width: u32,
    /// Bytes in one page, which is the granularity a heap grows by, and
    /// `None` where memory is not paged at all.
    ///
    /// One field rather than a flag and a number. A `paged: bool` beside a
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
    /// Most bytes a copy is worth expanding in place rather than calling for.
    /// Zero refuses every expansion.
    pub inline_copy_bytes: u32,
    /// How many registers a body may hold at once before it spills. Zero
    /// where the machine does not say.
    pub held_registers: u32,
    /// What each step costs in cycles, and `None` where this machine does not
    /// count them.
    ///
    /// The absence is the type's rather than a `counted: bool` beside the
    /// counts, so a backend that reads a cycle number has already been handed
    /// proof that the number means something.
    pub timing: Option<Timing>,
    /// What a design needs stated, where this machine is built rather than
    /// run.
    pub design: Design,
    /// Where the guest's memory is, which is what a check reads to decide
    /// whether an access needs a test.
    pub windows: Windows,
    /// How many instructions one body may hold here, or `None` where this
    /// machine states no ceiling.
    ///
    /// A verifier is the reason this field exists. Kernel eBPF walks every
    /// reachable path and gives up at a budget, so a body past that budget is
    /// one the loader refuses -- and a placement that could not read the
    /// budget would put the body there anyway and find out one directive
    /// later. `None` is not "unlimited hardware"; it is a machine declining to
    /// state a ceiling, which a placement reads as "this does not keep the
    /// body out".
    pub instruction_limit: Option<u32>,
    /// Whether every loop in a body must be shown to end before this machine
    /// will take it.
    ///
    /// The other half of the same verifier. It is a demand and not a promise:
    /// `true` says a body whose loops nothing has bounded is refused here,
    /// which is why the answer it is checked against is a *proof* --
    /// [`crate::plugin::Guard::proven`] -- and never the claim the image
    /// carried. Kernel eBPF answers `true` and userspace BPF answers `false`,
    /// and with this field and [`Self::instruction_limit`] stated, those two
    /// machines differ in nothing but what they declare here.
    pub bounded_loops: bool,
    /// Whether a heap is reachable here at all -- that is, whether `alloc`
    /// may be linked. A machine that answers `false` runs only what fits in
    /// what it was lent.
    pub heap: bool,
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
        pointer_width: 32,
        page_bytes: None,
        word_bytes: 8,
        endian: Endian::Little,
        ordering: Ordering::Sequential,
        instructions: Instructions {
            vector128: false,
            vector256: false,
            vector512: false,
            vector_bitmask: false,
            bulk_memory: false,
            fused_branch: true,
            fold_immediate: true,
            integer_divide: false,
            floating: false,
        },
        cache: Cache {
            line_bytes: 0,
            first_level_bytes: 0,
            last_level_bytes: 0,
            coherent: true,
        },
        inline_copy_bytes: 0,
        held_registers: 10,
        timing: None,
        design: Design::NONE,
        windows: Windows::EMPTY,
        instruction_limit: None,
        bounded_loops: false,
        heap: false,
    };
    /// A data processing unit -- an on-NIC core, bare and coherent with the
    /// host it serves.
    pub const DPU: Self = Self {
        arch: Arch::Aarch64,
        ground: Ground::Bare,
        pointer_width: 64,
        page_bytes: Some(4096),
        word_bytes: 8,
        endian: Endian::Little,
        ordering: Ordering::Relaxed,
        instructions: Instructions {
            vector128: true,
            vector256: false,
            vector512: false,
            vector_bitmask: true,
            bulk_memory: false,
            fused_branch: true,
            fold_immediate: true,
            integer_divide: true,
            floating: true,
        },
        cache: Cache {
            line_bytes: 64,
            first_level_bytes: 64 << 10,
            last_level_bytes: 16 << 20,
            coherent: true,
        },
        inline_copy_bytes: 64,
        held_registers: 29,
        timing: None,
        design: Design::NONE,
        windows: Windows::EMPTY,
        instruction_limit: None,
        bounded_loops: false,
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
        pointer_width: 64,
        page_bytes: None,
        word_bytes: 8,
        endian: Endian::Little,
        ordering: Ordering::Relaxed,
        instructions: Instructions {
            vector128: true,
            vector256: false,
            vector512: false,
            vector_bitmask: true,
            bulk_memory: false,
            fused_branch: false,
            fold_immediate: true,
            integer_divide: true,
            floating: true,
        },
        cache: Cache {
            line_bytes: 128,
            first_level_bytes: 64 << 10,
            last_level_bytes: 6 << 20,
            coherent: false,
        },
        inline_copy_bytes: 16,
        held_registers: 32,
        timing: None,
        design: Design::NONE,
        windows: Windows::EMPTY,
        instruction_limit: None,
        bounded_loops: false,
        heap: false,
    };
    /// A 64-bit host with the vector suite a search wants.
    pub const NATIVE: Self = Self {
        arch: Arch::X86_64,
        ground: Ground::Hosted,
        pointer_width: 64,
        page_bytes: Some(4096),
        word_bytes: 8,
        endian: Endian::Little,
        ordering: Ordering::Sequential,
        instructions: Instructions {
            vector128: true,
            vector256: true,
            vector512: false,
            vector_bitmask: true,
            bulk_memory: false,
            fused_branch: true,
            fold_immediate: true,
            integer_divide: true,
            floating: true,
        },
        cache: Cache {
            line_bytes: 64,
            first_level_bytes: 32 << 10,
            last_level_bytes: 32 << 20,
            coherent: true,
        },
        inline_copy_bytes: 64,
        held_registers: 15,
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
        design: Design::NONE,
        windows: Windows::EMPTY,
        instruction_limit: None,
        bounded_loops: false,
        heap: true,
    };
    /// A 64-bit host with no operating system beneath it.
    ///
    /// The same silicon as [`Self::NATIVE`] and none of the services: what a
    /// kernel or an embedded image runs on. Nothing may be asked for pages,
    /// so a heap is whatever the linker fixed.
    pub const NATIVE_BARE: Self = Self {
        ground: Ground::Bare,
        page_bytes: None,
        ..Self::NATIVE
    };
    /// PolyASM with the pointer size left to the machine,
    /// `polyasm-unknown-unknown`.
    ///
    /// The width stated here is what a machine landing this image must
    /// confirm, not what the image assumed.
    pub const POLYASM: Self = Self {
        arch: Arch::Polyasm,
        ..Self::POLYASM64
    };
    /// PolyASM with a 32-bit pointer, `polyasm32-unknown-unknown`.
    pub const POLYASM32: Self = Self {
        arch: Arch::Polyasm32,
        pointer_width: 32,
        ..Self::POLYASM64
    };
    /// PolyASM with a 64-bit pointer, `polyasm64-unknown-unknown`.
    ///
    /// A virtual machine that never pages -- an image carries the heap the
    /// linker fixed and no instruction asks for another -- with one order and
    /// the vector suite the ISA names. This is what a lowering targets before
    /// any real machine is chosen.
    pub const POLYASM64: Self = Self {
        arch: Arch::Polyasm64,
        ground: Ground::Virtual,
        pointer_width: 64,
        page_bytes: None,
        word_bytes: 8,
        endian: Endian::Little,
        ordering: Ordering::Single,
        instructions: Instructions {
            vector128: true,
            vector256: true,
            vector512: true,
            vector_bitmask: true,
            bulk_memory: true,
            fused_branch: true,
            fold_immediate: true,
            integer_divide: true,
            floating: true,
        },
        cache: Cache {
            line_bytes: 0,
            first_level_bytes: 0,
            last_level_bytes: 0,
            coherent: true,
        },
        inline_copy_bytes: 64,
        held_registers: 32,
        timing: None,
        design: Design::NONE,
        windows: Windows::EMPTY,
        instruction_limit: None,
        bounded_loops: false,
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
        pointer_width: 32,
        page_bytes: None,
        word_bytes: 8,
        endian: Endian::Little,
        ordering: Ordering::Single,
        instructions: Instructions {
            vector128: false,
            vector256: false,
            vector512: false,
            vector_bitmask: false,
            bulk_memory: false,
            fused_branch: true,
            fold_immediate: true,
            integer_divide: false,
            floating: false,
        },
        cache: Cache {
            line_bytes: 0,
            first_level_bytes: 0,
            last_level_bytes: 0,
            coherent: true,
        },
        inline_copy_bytes: 0,
        held_registers: 0,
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
        design: Design {
            synthesised: true,
            address_bits: 32,
            data_bits: 64,
            memory_ports: 1,
            memory_latency: 1,
            reset_low: true,
            reset_synchronous: true,
            clock_period_ps: 0,
            state_ceiling: 0,
        },
        windows: Windows::EMPTY,
        instruction_limit: None,
        bounded_loops: false,
        heap: false,
    };
    /// WebAssembly with a 32-bit address space.
    ///
    /// Paged by 64 KiB, which is the unit `memory.grow` works in, and vector
    /// only where `simd128` was enabled -- so the default is without, and a
    /// caller that enabled it sets `instructions.vector128`.
    pub const WASM32: Self = Self {
        arch: Arch::Wasm32,
        ground: Ground::Virtual,
        pointer_width: 32,
        page_bytes: Some(64 << 10),
        word_bytes: 8,
        endian: Endian::Little,
        ordering: Ordering::Sequential,
        instructions: Instructions {
            vector128: false,
            vector256: false,
            vector512: false,
            vector_bitmask: false,
            bulk_memory: true,
            fused_branch: false,
            fold_immediate: true,
            integer_divide: true,
            floating: true,
        },
        cache: Cache {
            line_bytes: 0,
            first_level_bytes: 0,
            last_level_bytes: 0,
            coherent: true,
        },
        inline_copy_bytes: 0,
        held_registers: 0,
        timing: None,
        design: Design::NONE,
        windows: Windows::EMPTY,
        instruction_limit: None,
        bounded_loops: false,
        heap: true,
    };
    /// WebAssembly with a 64-bit address space.
    pub const WASM64: Self = Self {
        arch: Arch::Wasm64,
        pointer_width: 64,
        ..Self::WASM32
    };

    /// Whether this machine may be asked for anything an operating system
    /// provides.
    #[inline]
    pub const fn hosted(&self) -> bool {
        matches!(self.ground, Ground::Hosted)
    }

    /// Whether an atomic step needs to be spelled at all.
    ///
    /// Nothing runs beside a single-threaded machine, so an atomic there is a
    /// plain step and a fence is a wasted one.
    #[inline]
    pub const fn needs_atomics(&self) -> bool {
        !matches!(self.ordering, Ordering::Single)
    }

    /// Whether an atomic step needs its own fence.
    #[inline]
    pub const fn needs_fences(&self) -> bool {
        matches!(self.ordering, Ordering::Relaxed)
    }

    /// The widest vector this machine spells in one step, in bytes, or zero.
    #[inline]
    pub const fn vector_bytes(&self) -> u32 {
        if self.instructions.vector512 {
            64
        } else if self.instructions.vector256 {
            32
        } else if self.instructions.vector128 {
            16
        } else {
            0
        }
    }

    /// Whether a copy of `bytes` is worth expanding in place here.
    #[inline]
    pub const fn expands_copy(&self, bytes: u64) -> bool {
        bytes <= self.inline_copy_bytes as u64
    }

    /// Whether a byte search is worth vectorising here.
    ///
    /// A wide load without a lane mask leaves the search reading the vector
    /// back a lane at a time, which costs more than the scalar run it
    /// replaced.
    #[inline]
    pub const fn vectorises_search(&self) -> bool {
        self.instructions.vector_bitmask && self.vector_bytes() != 0
    }

    /// Whether a guest address has to be biased before it is a host address.
    ///
    /// It does not when two things hold together: the guest reaches no heap,
    /// so every cell it names was lent to it and none is allocated behind its
    /// back, and its pointer is as wide as this host's, so no address it
    /// forms can fail to be one here. Under both, a guest address *is* a host
    /// address and the add that every access carries today is a wasted
    /// instruction.
    ///
    /// This is worth asking because the bias is not free: it is one truncate
    /// and one add on every load and every store, and a hot body is mostly
    /// loads and stores.
    #[inline]
    pub const fn rebases(&self, host_pointer_width: u32) -> bool {
        self.heap || self.pointer_width != host_pointer_width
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
            bail!(
                InvalidInput,
                "a machine holds a word of a power-of-two size"
            )
        }

        if self.pointer_width != 32 && self.pointer_width != 64 {
            bail!(InvalidInput, "a pointer is thirty-two or sixty-four bits")
        }
        if let Some(fixed) = self.arch.pointer_width() {
            if fixed != self.pointer_width {
                bail!(
                    InvalidInput,
                    "an architecture that fixes its pointer is held to it"
                )
            }
        }
        if self.arch.is_poly() && self.page_bytes.is_some() {
            bail!(InvalidInput, "PolyASM carries its heap and never pages")
        }
        if let Some(page_bytes) = self.page_bytes
            && (page_bytes == 0 || !page_bytes.is_power_of_two())
        {
            bail!(InvalidInput, "a paged machine pages by a power of two")
        }
        if self.cache.line_bytes != 0
            && !self.cache.line_bytes.is_power_of_two()
        {
            bail!(InvalidInput, "a cached machine lines by a power of two")
        }
        if self.instructions.vector512 && !self.instructions.vector256
            || self.instructions.vector256 && !self.instructions.vector128
        {
            bail!(InvalidInput, "a wider vector implies every narrower one")
        }
        if matches!(self.instruction_limit, Some(0)) {
            bail!(
                InvalidInput,
                "a machine that holds no instruction is not a machine, so a \
                 stated ceiling of zero is an unstated one written wrongly"
            )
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
            pointer_width: 64,
            page_bytes: None,
            word_bytes: 8,
            endian: Endian::Little,
            ordering: Ordering::Single,
            instructions: Instructions {
                vector128: false,
                vector256: false,
                vector512: false,
                vector_bitmask: false,
                bulk_memory: false,
                fused_branch: false,
                fold_immediate: false,
                integer_divide: false,
                floating: false,
            },
            cache: Cache {
                line_bytes: 0,
                first_level_bytes: 0,
                last_level_bytes: 0,
                coherent: false,
            },
            inline_copy_bytes: 0,
            held_registers: 0,
            timing: None,
            design: Design::NONE,
            windows: Windows::EMPTY,
            instruction_limit: None,
            bounded_loops: false,
            heap: false,
        }
    }
}
