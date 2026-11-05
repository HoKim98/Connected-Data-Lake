//! Built-in PolyASM markers for concrete function items and closures.
//!
//! Lang items alone identify the marker traits. Diagnostic items from the
//! same target crate identify the property and architecture arguments; crate
//! names, path strings and source-level marker names carry zero authority
//! here.

use crate::prelude::*;
mod aggregate;
mod bounds;
mod exhaustive;
mod initialization;
mod instructions;
mod kernel;
mod locals;
mod packet;
mod regions;
mod register;
mod slices;

pub use instructions::interpreted as interpreted_ebpf_call;

use std::collections::VecDeque;

use aggregate::{PointerLayout, TypeInspection};
use locals::{Locals, Open};
use polyasm_format::board::{
    FPGA_BOARDS, FpgaBoard, INSTRUCTION_CLASS_COUNT, InstructionClass as TimingClass,
};
use rustc_ast::ast;
use rustc_attr_ir::lang_items::LangItem;
use rustc_attr_ir::{InlineAttr, find_attr};
use rustc_data_structures::fx::{FxHashMap, FxHashSet, FxIndexMap};
use rustc_hir as hir;
use rustc_hir::def::DefKind;
use rustc_hir::def_id::DefId;
use rustc_hir::intravisit::{self, Visitor};
use rustc_middle::hir::place::ProjectionKind as HirProjectionKind;
use rustc_middle::mir::interpret::{AllocId, GlobalAlloc, Scalar};
use rustc_middle::mir::visit::{PlaceContext, Visitor as MirVisitor};
use rustc_middle::mir::{
    AggregateKind, AssertKind, BasicBlock, BinOp, Body, BorrowKind, CastKind, ConstValue, Local,
    Location, NonDivergingIntrinsic, Operand, Place, PlaceTy, ProjectionElem, RETURN_PLACE,
    RawPtrKind, RuntimeChecks, Rvalue, START_BLOCK, Statement, StatementKind, Terminator,
    TerminatorKind, UnOp,
};
use crate::mono::{polyasm_witness_callables, resolve_polyasm_callable};
use rustc_middle::ty::adjustment::PointerCoercion;
use rustc_middle::ty::fast_reject::{TreatParams, simplify_type};
use rustc_middle::ty::{self, EarlyBinder, Instance, Ty, TyCtxt, TypeFoldable, TypeVisitableExt};
use rustc_span::{DUMMY_SP, Span, Symbol};
use crate::sym;

const WASM: u32 = 1 << 0;
const RUST: u32 = 1 << 1;
const EBPF: u32 = 1 << 2;
const XDP: u32 = 1 << 3;
const VERILOG: u32 = 1 << 4;
const STATIC_MEMORY: u32 = 1 << 5;
const STATIC_MEMORY_UPPER: u32 = 1 << 6;
const LINUX_SAFE: u32 = 1 << 7;
const STATIC_CLOCK: u32 = 1 << 8;
const ACCELERATOR: u32 = 1 << 9;
const NATIVE: u32 = 1 << 10;
const CUDA: u32 = 1 << 11;
const DPA: u32 = 1 << 12;
const PTX: u32 = 1 << 13;
const P4: u32 = 1 << 14;
const LLVM_BRIDGE: u32 = 1 << 15;
const ALL: u32 = (1 << 16) - 1;
const CAPABILITY_COUNT: usize = 16;
const POINTER_ACCELERATORS: u32 = ACCELERATOR | CUDA | DPA | PTX | P4;
/// uBPF loads fewer instructions than this (`UBPF_MAX_INSTS`).
const UBPF_MAX_INSTRUCTIONS: u64 = 65536;
/// The frames of one uBPF call chain (`UBPF_MAX_CALL_DEPTH`).
const UBPF_MAX_FRAMES: u32 = 8;
/// The bytes of the uBPF main frame.
const UBPF_MAIN_FRAME_BYTES: u64 = 512;
/// The bytes of a uBPF local function frame
/// (`UBPF_EBPF_LOCAL_FUNCTION_STACK_SIZE`).
const UBPF_LOCAL_FRAME_BYTES: u64 = 256;
/// The frames of one Linux call chain (`MAX_CALL_FRAMES`).
const LINUX_MAX_FRAMES: u32 = 16;
/// The alignment of the start of a map value: an array map rounds each
/// element up to 8 bytes (`round_up(value_size, 8)`), and the kernel
/// allocates every other value on 8 bytes too.
const MAP_VALUE_ALIGNMENT: u64 = 8;
/// The bytes of a `struct bpf_timer` field of a map value, which the
/// `bpf_timer_*` helpers reach (`ARG_PTR_TO_TIMER`).
const TIMER_BYTES: u64 = 16;
/// The bytes of the frames of one Linux call chain (`MAX_BPF_STACK`).
const LINUX_MAX_STACK_BYTES: u64 = 512;
/// The bytes of the frames above a local function that holds a tail call
/// stay below this (`check_max_stack_depth_subprog`).
const LINUX_TAIL_CALL_STACK_BYTES: u64 = 256;
/// The instructions the Linux verifier walks at most
/// (`BPF_COMPLEXITY_LIMIT_INSNS`).
const LINUX_MAX_PROCESSED: u64 = 1_000_000;
/// The variable offset the Linux verifier tracks on a pointer
/// (`BPF_MAX_VAR_OFF`).
const LINUX_MAX_VARIABLE_OFFSET: u64 = 1 << 29;
/// The size of the memory a helper argument names stays below this
/// (`BPF_MAX_VAR_SIZ`).
const LINUX_MAX_VARIABLE_SIZE: u64 = 1 << 29;
/// The argument registers R1 to R5 of both eBPF checkers.
const BPF_MAX_ARGUMENTS: usize = 5;
/// The instruction slots the BPF backend expands a count of the set, leading
/// or trailing bits or a reversal of the bits of a 64-bit register into at
/// most: the shifts, masks, additions and the multiplication of the generic
/// expansion (`TargetLowering::expandCTPOP`, `expandCTLZ`, `expandCTTZ`,
/// `expandBITREVERSE`), each 64-bit mask a `ld_imm64` of 2 slots.
const BPF_BIT_COUNT_SLOTS: u64 = 64;
/// The instruction slots the BPF backend expands a rotation into at most: the
/// two shifts, the negation of the amount, the mask and the `or` of
/// `TargetLowering::expandROT`.
const BPF_ROTATION_SLOTS: u64 = 8;
/// The arguments a local call of the Linux verifier passes: R1 to R5 and the
/// 7 outgoing slots `r11 - 8` to `r11 - 56` (`MAX_BPF_FUNC_ARGS`).
const LINUX_MAX_ARGUMENTS: usize = 12;
/// The records the return stack of the Verilog design holds for one call
/// chain (`CALL_DEPTH`).
const VERILOG_MAX_FRAMES: u32 = 64;
/// The bits of the word the Verilog design multiplies in.
const VERILOG_PRODUCT_BITS: u64 = 64;
/// The widest value Yosys elaborates (`Expression width exceeds
/// implementation limit of 16777216`).
const YOSYS_MAX_EXPRESSION_BITS: u64 = 1 << 24;
/// The first identity of the null an argument holds: argument `index` takes
/// this identity plus `index`, apart from the identity each call site of the
/// body gives its answer, the index of its block.
const ARGUMENT_NULL: u32 = 1 << 31;

#[derive(Copy, Clone)]
pub(crate) enum WitnessDecision {
    OtherTrait,
    Ambiguous,
    Proven,
    Rejected,
}

#[derive(Copy, Clone)]
enum Property {
    Capability(u32),
    StaticClock,
}

#[derive(Copy, Clone)]
enum Architecture {
    Aarch64,
    Cxl,
    Dpu,
    Ebpf,
    Fpga,
    Gpu,
    Host,
    Npu,
    Polyasm,
    Riscv64,
    Wasm32,
    X86_64,
    Xdp,
    FpgaBoard(&'static FpgaBoard),
}

#[derive(Copy, Clone)]
struct TimingCounts([u64; INSTRUCTION_CLASS_COUNT]);

#[derive(Copy, Clone)]
struct Report {
    capabilities: u32,
    disproven: u32,
    cycles: Option<u64>,
    timing: TimingCounts,
    failures: [Option<Failure>; CAPABILITY_COUNT],
    /// The bytes of the body's own frame.
    frame: u64,
    /// The frames of the deepest call chain the body opens.
    frames: u32,
    /// The frames of the deepest chain of call instructions the body holds,
    /// the calls on a path the walk reads as dead among them.
    call_frames: u32,
    /// The bytes of the frames of the deepest call chain the body opens.
    stack: u64,
    /// The instructions of the body and of every body it calls.
    instructions: u64,
    /// The instructions a walk of every path visits, each iteration of a
    /// bounded loop once more.
    processed: u64,
    /// The capabilities the unprivileged loader of the program takes back
    /// (`kernel::CAP_BPF` and the rest), where the program opens with the
    /// mark of that loader.
    loader: Option<u8>,
    /// The first instruction of the program that asks each capability of its
    /// loader, in the bit order of `kernel::CAP_BPF`, `kernel::CAP_PERFMON`
    /// and `kernel::CAP_NET_ADMIN`.
    privileged: [Option<Failure>; kernel::CAPABILITIES],
    /// The kernel helpers the program calls that the `get_func_proto` of some
    /// program types alone answers, one bit per entry of `kernel::HELPERS`,
    /// and the first call of one of them.
    helpers: [u64; kernel::HELPER_WORDS],
    helper: Option<Failure>,
    /// The mark of the sleepable loader the program opens with
    /// (`BPF_F_SLEEPABLE`), where it opens with one.
    sleepable: Option<Failure>,
    /// The map types the program names through a `ld_imm64` of a map, one bit
    /// per entry of `enum bpf_map_type`, on every path of its source.
    maps: u64,
    /// The first arena map the program names (`prog->aux->arena`), and
    /// whether it names a second one (`Only one arena per program`).
    arena: Option<DefId>,
    arenas: bool,
    /// Whether the program calls `bpf_tail_call` in some function
    /// (`has_tail_call`), which the root reads against the frames above it.
    tail_call: bool,
    /// Whether the body answers an address it holds as an integer
    /// (`bounds::Value::Pointer`), the pointer register its caller reads.
    exposed: bool,
}

#[derive(Copy, Clone)]
struct Failure {
    reason: &'static str,
    span: Span,
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum Warrant {
    Deferred,
    Disproven,
    Proven,
}

#[derive(Copy, Clone, Eq, Hash, PartialEq)]
struct MemoryLayout {
    align: u64,
    bytes: u64,
}

/// How a region of memory admits loads and stores, the way the Linux
/// verifier reads the type of the pointer that names it.
#[derive(Copy, Clone, Eq, Hash, PartialEq)]
enum Region {
    /// Memory whose places the kernel admits one by one, the program context
    /// and the kernel objects among them (`check_ctx_access`): an access reads
    /// the type of its place alone.
    Fields,
    /// A map value or the global data the loader keeps in one
    /// (`PTR_TO_MAP_VALUE`): a load or a store of any width at any offset
    /// inside the value (`check_map_access`).
    Value,
    /// A frame slot (`PTR_TO_STACK`): a load or a store of any width inside
    /// the slot, aligned to its width, since `check_ptr_alignment` holds the
    /// stack strict.
    Stack,
    /// The program context (`PTR_TO_CTX`): a load or a store the program
    /// type admits at its offset and width (`check_ctx_access`), through the
    /// context pointer as the loader hands it over (`check_ptr_off_reg`).
    Context(kernel::Context),
    /// A socket the kernel types apart (`PTR_TO_SOCKET`,
    /// `PTR_TO_SOCK_COMMON`): a load of a field of `struct bpf_sock` at the
    /// offset and the width the kernel admits (`check_sock_access`), through
    /// the socket as the load of its field answered it.
    Socket(kernel::Sock),
}

#[derive(Copy, Clone, Eq, Hash, PartialEq)]
struct MemoryAccess {
    address_only: bool,
    erased: Option<ErasedPointer>,
    allocation: MemoryLayout,
    offset: u64,
    pointee: MemoryLayout,
    region: Region,
    writable: bool,
    /// The bytes pointer arithmetic moves the address by, from `low` to
    /// `high`, each a multiple of `stride`.
    low: i64,
    high: i64,
    stride: u64,
    /// The constant bytes the last step of that arithmetic adds, where the
    /// body takes that step itself: the offset a load or a store instruction
    /// carries beside its base register (`insn->off`).
    instruction: Option<i64>,
    /// The null the pointer may hold (`PTR_MAYBE_NULL`), or `None` for a
    /// pointer the kernel holds non-null.
    null: Option<Null>,
}

/// The typed view erased by a pointer cast at one fixed allocation offset.
/// Lifetimes erase for code generation; type and const parameters stay open.
#[derive(Copy, Clone, Eq, Hash, PartialEq)]
struct ErasedPointer {
    definition: DefId,
    layout: MemoryLayout,
    offset: i128,
}

fn erased_struct(ty: Ty<'_>) -> Option<DefId> {
    let ty::Adt(definition, args) = ty.kind() else { return None; };
    (definition.is_struct() && args.types().next().is_none()
        && args.consts().next().is_none()).then_some(definition.did())
}

/// The null a pointer a helper answers may hold (`PTR_MAYBE_NULL`): the
/// identity the kernel gives the answer (`reg->id`), which a null check of any
/// copy of the answer settles for every copy (`mark_ptr_or_null_regs`), and
/// whether the privileged loader holds the answer non-null
/// (`can_elide_value_nullness`).
#[derive(Copy, Clone, Eq, Hash, PartialEq)]
struct Null {
    id: u32,
    elided: bool,
}

impl MemoryAccess {
    fn permits(self, pointee: MemoryLayout) -> bool {
        !self.address_only
            && self.null.is_none_or(|null| null.elided)
            && self.pointee == pointee
            && self.offset as i128 + self.low as i128 >= 0
            && self.offset as i128 + self.high as i128 + pointee.bytes as i128
                <= self.allocation.bytes as i128
            && effective_alignment(self) >= self.alignment(pointee)
    }

    /// The alignment an access of `pointee` asks for: the alignment of its
    /// type, and on the stack the width of the load or store as well.
    fn alignment(self, pointee: MemoryLayout) -> u64 {
        match self.region {
            Region::Stack if pointee.bytes.is_power_of_two() && pointee.bytes <= 8 => {
                pointee.align.max(pointee.bytes)
            }
            Region::Fields
            | Region::Value
            | Region::Stack
            | Region::Context(_)
            | Region::Socket(_) => pointee.align,
        }
    }

    /// The access after pointer arithmetic moves the address by `low..=high`
    /// bytes, each a multiple of `stride`.
    fn shift(self, low: i128, high: i128, stride: u64) -> Option<Self> {
        Some(Self {
            low: i64::try_from(self.low as i128 + low).ok()?,
            high: i64::try_from(self.high as i128 + high).ok()?,
            stride: self.stride.min(stride.max(1)),
            instruction: if low == high { i64::try_from(low).ok() } else { None },
            ..self
        })
    }

    /// The least and greatest byte offset of the address from the start of
    /// its allocation.
    fn extent(self) -> (i128, i128) {
        (self.offset as i128 + self.low as i128, self.offset as i128 + self.high as i128)
    }

    fn retarget(self, pointee: MemoryLayout) -> Self {
        if self.pointee == pointee { self } else { Self { address_only: true, erased: None, pointee, ..self } }
    }

    fn permits_write(self, pointee: MemoryLayout) -> bool {
        self.writable && self.permits(pointee)
    }

    /// The access to the part at `offset` of the pointee; an address alone
    /// moves to the part with zero dereference authority.
    fn project(self, offset: u64, pointee: MemoryLayout) -> Option<Self> {
        let projected = Self { offset: self.offset.checked_add(offset)?, pointee, erased: None, ..self };
        // The part keeps the null of its pointer, which its access reads.
        (projected.address_only || Self { null: None, ..projected }.permits(pointee))
            .then_some(projected)
    }

    fn restrict_write(self, writable: bool) -> Self {
        Self { writable: self.writable && writable, ..self }
    }

    fn without_dereference_authority(self) -> Self {
        Self { address_only: true, erased: None, ..self }
    }

    /// Whether the Linux verifier admits an atomic on the region
    /// (`atomic_ptr_type_ok`): a frame slot or a map value.
    fn admits_atomic(self) -> bool {
        matches!(self.region, Region::Stack | Region::Value)
    }
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum HirMemoryProvenance {
    FixedStatic(MemoryAccess),
    InBounds(MemoryAccess),
    Unknown,
}

impl HirMemoryProvenance {
    fn access(self) -> Option<MemoryAccess> {
        match self {
            Self::FixedStatic(access) | Self::InBounds(access) => Some(access),
            Self::Unknown => None,
        }
    }

    fn is_fixed_static(self) -> bool {
        matches!(self, Self::FixedStatic(_))
    }

    fn project(self, offset: u64, pointee: MemoryLayout) -> Self {
        match self {
            Self::FixedStatic(access) => {
                access.project(offset, pointee).map_or(Self::Unknown, Self::FixedStatic)
            }
            Self::InBounds(access) => {
                access.project(offset, pointee).map_or(Self::Unknown, Self::InBounds)
            }
            Self::Unknown => Self::Unknown,
        }
    }

    fn retarget(self, pointee: MemoryLayout) -> Self {
        match self {
            Self::FixedStatic(access) => Self::FixedStatic(access.retarget(pointee)),
            Self::InBounds(access) => Self::InBounds(access.retarget(pointee)),
            Self::Unknown => Self::Unknown,
        }
    }

    fn restrict_write(self, writable: bool) -> Self {
        match self {
            Self::FixedStatic(access) => Self::FixedStatic(access.restrict_write(writable)),
            Self::InBounds(access) => Self::InBounds(access.restrict_write(writable)),
            Self::Unknown => Self::Unknown,
        }
    }

    fn without_dereference_authority(self) -> Self {
        match self {
            Self::FixedStatic(access) => Self::FixedStatic(access.without_dereference_authority()),
            Self::InBounds(access) => Self::InBounds(access.without_dereference_authority()),
            Self::Unknown => Self::Unknown,
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, Hash, PartialEq)]
enum MemoryOrigin {
    Argument(Local),
    BranchMerged,
    /// A frame slot of a caller, which outlives every statement of the
    /// callee.
    CallerStack,
    /// One identified allocation of the caller, numbered by the first
    /// argument that names it. Distinct numbers preserve distinct local
    /// allocations across each call; an open capture keeps `CallerStack`.
    CallerAllocation(Local),
    ClosureEnvironment(DefId),
    FixedStatic(DefId),
    /// A constant allocation the compiler emits once for the program (a
    /// string or byte literal, a promoted constant), immutable global data
    /// the loader keeps in the read-only map of `.rodata`.
    Constant(AllocId),
    /// A kernel object a kernel helper answers, which the kernel lends the
    /// program.
    Kernel,
    /// The kernel object of the struct of [`kernel`] this `DefId` names that
    /// a kernel helper answers (`PTR_TO_BTF_ID`), whose members a load at a
    /// constant offset reads (`btf_struct_access`).
    KernelStruct(DefId),
    /// The value a lookup of the map `DefId` answers (`PTR_TO_MAP_VALUE`),
    /// which carries the map its value belongs to the way the kernel keeps a
    /// `reg->map_ptr` beside a map value, so a helper that reads the map off
    /// the value (`set_timer_callback_state`) recovers it.
    MapValue(DefId),
    Local(Local),
}

#[derive(Copy, Clone, Eq, Hash, PartialEq)]
enum MemoryProvenance {
    Proven { access: MemoryAccess, origin: MemoryOrigin },
    Null,
    Unknown,
}

impl Open for MemoryProvenance {
    fn open() -> Self {
        Self::Unknown
    }
}

impl MemoryProvenance {
    fn access(self) -> Option<MemoryAccess> {
        match self {
            Self::Proven { access, .. } => Some(access),
            Self::Null | Self::Unknown => None,
        }
    }

    fn is_fixed_static(self) -> bool {
        matches!(self, Self::Proven { origin: MemoryOrigin::FixedStatic(_), .. })
    }

    fn has_nonzero_address(self) -> bool {
        matches!(self, Self::Proven { .. })
    }

    fn retarget(self, pointee: MemoryLayout) -> Self {
        match self {
            Self::Proven { access, origin } => {
                Self::Proven { access: access.retarget(pointee), origin }
            }
            Self::Null | Self::Unknown => self,
        }
    }

    fn restrict_write(self, writable: bool) -> Self {
        match self {
            Self::Proven { access, origin } => {
                Self::Proven { access: access.restrict_write(writable), origin }
            }
            Self::Null | Self::Unknown => self,
        }
    }

    fn without_dereference_authority(self) -> Self {
        match self {
            Self::Proven { access, origin } => {
                Self::Proven { access: access.without_dereference_authority(), origin }
            }
            Self::Null | Self::Unknown => self,
        }
    }
}

pub(crate) struct WitnessFailure {
    pub(crate) message: String,
    pub(crate) span: Span,
}

/// A source-located reason an architecture-relative static choice stayed open
/// through monomorphization.
#[derive(Clone)]
pub struct PolyasmStaticCallableSelectionError {
    message: String,
    span: Span,
}

impl PolyasmStaticCallableSelectionError {
    /// Returns the fail-closed selection diagnostic.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the callable or marker span responsible for the decision.
    pub fn span(&self) -> Span {
        self.span
    }
}

/// Exact normalized-MIR dependency slice for one source-statement marker.
///
/// The marker's MIR [`Location`] is its identity. Membership decisions leave
/// source spans out on purpose: macro expansions and optimized MIR assign one
/// coarse source span to several unrelated expressions at times.
#[derive(Clone)]
pub struct PolyasmStatementSelection {
    argument_span: Span,
    locations: FxHashSet<Location>,
    marker: Location,
}

/// One compiler-checked choice between two exact static-clock callables.
#[derive(Copy, Clone)]
pub struct PolyasmStaticCallableSelection<'tcx> {
    lhs: Instance<'tcx>,
    lhs_ty: Ty<'tcx>,
    rhs: Instance<'tcx>,
    rhs_ty: Ty<'tcx>,
    selected_left: bool,
}

impl<'tcx> PolyasmStaticCallableSelection<'tcx> {
    /// Returns the normalized left callable instance.
    pub fn lhs(&self) -> Instance<'tcx> {
        self.lhs
    }

    /// Returns the normalized right callable instance.
    pub fn rhs(&self) -> Instance<'tcx> {
        self.rhs
    }

    /// Returns the only callable selected for executable lowering.
    pub fn selected(&self) -> Instance<'tcx> {
        if self.selected_left { self.lhs } else { self.rhs }
    }

    /// Returns the selected callable's concrete source type.
    pub fn selected_ty(&self) -> Ty<'tcx> {
        if self.selected_left { self.lhs_ty } else { self.rhs_ty }
    }

    /// Returns whether equal-or-faster elapsed time selected the left side.
    pub fn selected_left(&self) -> bool {
        self.selected_left
    }
}

impl PolyasmStatementSelection {
    /// Returns the marker argument span for source diagnostics only.
    pub fn argument_span(&self) -> Span {
        self.argument_span
    }

    /// Returns whether this exact MIR operation contributes to the argument.
    pub fn contains(&self, location: Location) -> bool {
        self.locations.contains(&location)
    }

    /// Returns whether the marker operand lacks a preceding MIR definition.
    ///
    /// Constants and direct function arguments are evaluated at the marker
    /// location itself by the semantic emitter.
    pub fn is_direct(&self) -> bool {
        self.locations.len() == 1
    }

    /// Returns the unique MIR location of the compiler statement marker.
    pub fn marker(&self) -> Location {
        self.marker
    }
}

pub(crate) fn decide<'tcx>(tcx: TyCtxt<'tcx>, trait_ref: ty::TraitRef<'tcx>) -> WitnessDecision {
    if !tcx.sess.is_polyasm_target() {
        return WitnessDecision::OtherTrait;
    }
    let Some(item) = crate::markers::marker(tcx, trait_ref.def_id) else {
        return WitnessDecision::OtherTrait;
    };
    let (negative, static_schedule) = match item {
        crate::markers::Marker::PolyasmAlways => (false, false),
        crate::markers::Marker::PolyasmCompilerCertificate => (false, false),
        crate::markers::Marker::PolyasmCompilerCounterexample => (true, false),
        crate::markers::Marker::PolyasmCompilerStaticClockCertificate => (false, true),
        _ => return WitnessDecision::OtherTrait,
    };
    // The new solver canonicalizes generic parameters into placeholders, so a
    // placeholder stands for a generic parameter here.
    if trait_ref.args.has_infer()
        || trait_ref.args.has_non_region_param()
        || trait_ref.args.has_non_region_placeholders()
    {
        return WitnessDecision::Ambiguous;
    }
    let self_ty = trait_ref.args.type_at(0);
    if item == crate::markers::Marker::PolyasmCompilerCertificate
        && !matches!(self_ty.kind(), ty::FnDef(..) | ty::Closure(..))
    {
        // The witness trait also carries the sealed checker tokens of its
        // defining crate. Coherence confines their unsafe impls to the
        // trait's defining crate, and they continue through ordinary impl
        // selection. Compiler derivation covers concrete callable bodies alone.
        return WitnessDecision::OtherTrait;
    }
    if !static_schedule && matches!(self_ty.kind(), ty::FnDef(..) | ty::Closure(..)) {
        if let ty::FnDef(_, args) = self_ty.kind()
            && args.no_bound_vars().is_none()
        {
            return WitnessDecision::Ambiguous;
        }
        // The owner-HIR reading takes each expression of the body apart from
        // the paths that reach it, while both eBPF checkers, Yosys and the
        // Verilog machine read the paths a program takes. Constant evaluation
        // and monomorphization read the normalized MIR of every concrete
        // marker path by path, and that reading settles both senses, so trait
        // selection settles the architecture row alone.
        let (Some(property), Some(architecture)) = (
            property(tcx, trait_ref.args.type_at(1)),
            architecture(tcx, trait_ref.args.type_at(2)),
        ) else {
            return WitnessDecision::Rejected;
        };
        let capability = match property {
            Property::Capability(capability) => capability,
            Property::StaticClock => STATIC_CLOCK,
        };
        return if negative || accepts(architecture, capability) {
            WitnessDecision::Proven
        } else {
            WitnessDecision::Rejected
        };
    }
    let report = match *self_ty.kind() {
        ty::FnDef(def_id, args) => {
            let Some(args) = args.no_bound_vars() else {
                return WitnessDecision::Ambiguous;
            };
            analyze_fn_hir(tcx, def_id, args, &mut FxHashSet::default())
        }
        ty::Closure(def_id, args) => {
            analyze_closure_hir(tcx, def_id, args, &mut FxHashSet::default())
        }
        _ if self_ty.has_non_region_param() || self_ty.has_non_region_placeholders() => {
            return WitnessDecision::Ambiguous;
        }
        _ => return WitnessDecision::Rejected,
    };
    let Some(report) = report else {
        return WitnessDecision::Ambiguous;
    };

    decide_report(tcx, trait_ref, negative, static_schedule, report)
}

/// Rechecks a property marker against fully normalized, monomorphized MIR.
///
/// Closure obligations use a conservative HIR reading while their enclosing
/// body is under type checking, which avoids a query cycle. Code generation
/// calls this function before erasing the compiler marker from executable MIR.
/// `Some(false)` stands for an invariant counterexample alone; `None` means
/// the analysis is unavailable or the requested capability remains deferred.
pub fn normalized_polyasm_property_holds<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    property_ty: Ty<'tcx>,
    architecture_ty: Ty<'tcx>,
) -> Option<bool> {
    if !tcx.sess.is_polyasm_target() {
        return None;
    }
    let property = property(tcx, property_ty)?;
    let architecture = architecture(tcx, architecture_ty)?;
    let capability = match property {
        Property::Capability(capability) => capability,
        Property::StaticClock => STATIC_CLOCK,
    };
    if !accepts(architecture, capability) {
        return Some(false);
    }
    match capability_report(tcx, instance, capability)?.warrant(capability) {
        Warrant::Proven => Some(true),
        Warrant::Disproven => Some(false),
        Warrant::Deferred => None,
    }
}

pub fn normalized_polyasm_signal_error<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
) -> Option<(Span, &'static str)> {
    let span = tcx.def_span(instance.def_id());
    for capability in [EBPF, VERILOG] {
        let Some(report) = capability_report(tcx, instance, capability) else {
            return Some((span, "GIST requires a complete normalized body calculation"));
        };
        if report.warrant(capability) != Warrant::Proven {
            return Some(report.failure(capability).map_or(
                (span, "GIST requires both eBPF and circuit execution properties"),
                |failure| (failure.span, failure.reason),
            ));
        }
    }
    None
}

/// Returns the exact normalized-MIR reason for a declined callable property.
///
/// This is diagnostic-only. [`normalized_polyasm_property_holds`] remains the
/// admission authority and both functions independently recompute the report
/// from the same concrete instance.
pub fn explain_normalized_polyasm_rejection<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    property_ty: Ty<'tcx>,
    architecture_ty: Ty<'tcx>,
) -> Option<(Span, &'static str)> {
    if !tcx.sess.is_polyasm_target() {
        return None;
    }
    let property = property(tcx, property_ty)?;
    let architecture = architecture(tcx, architecture_ty)?;
    let capability = match property {
        Property::Capability(capability) => capability,
        Property::StaticClock => STATIC_CLOCK,
    };
    if !accepts(architecture, capability) {
        return Some((
            tcx.def_span(instance.def_id()),
            "the requested property is not supported by this architecture",
        ));
    }
    let failure = capability_report(tcx, instance, capability)?.failure(capability)?;
    Some((failure.span, failure.reason))
}

/// Resolves one compiler-owned statement marker to its exact normalized-MIR
/// dependency slice.
///
/// The backward walk stops at the nearest reaching definition of each local
/// and follows exactly the values and control edges the marker argument
/// requires. Another expression with the same value type or source span
/// therefore stays outside this marker's slice.
pub fn polyasm_statement_selection<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    marker: Location,
) -> Option<PolyasmStatementSelection> {
    if !tcx.sess.is_polyasm_target() {
        return None;
    }
    let body = tcx.instance_mir(instance.def);
    let data = body.basic_blocks.get(marker.block)?;
    if marker.statement_index != data.statements.len() {
        return None;
    }
    let terminator = data.terminator();
    let TerminatorKind::Call { func, args, .. } = &terminator.kind else {
        return None;
    };
    let (def_id, _) = func.const_fn_def()?;
    if !tcx.is_diagnostic_item(sym::polyasm_require_statement, def_id) {
        return None;
    }
    let [argument] = &args[..] else { return None };
    if matches!(argument.node, Operand::RuntimeChecks(_)) || argument.span.is_dummy() {
        return None;
    }

    let mut locations = FxHashSet::default();
    locations.insert(marker);
    let mut pending = VecDeque::new();
    let mut seeds = LocalUses::default();
    seeds.visit_operand(&argument.node, marker);
    for local in sorted_locals(&seeds.locals) {
        pending.push_back(DependencyPoint {
            before: marker.statement_index,
            block: marker.block,
            local,
        });
    }
    let mut visited = FxHashSet::default();
    while let Some(point) = pending.pop_front() {
        if !visited.insert(point) {
            continue;
        }
        let data = &body.basic_blocks[point.block];
        let mut found = false;
        for statement_index in (0..point.before.min(data.statements.len())).rev() {
            let statement = &data.statements[statement_index];
            let location = Location { block: point.block, statement_index };
            if !defines_local(statement, location, point.local) {
                continue;
            }
            locations.insert(location);
            enqueue_statement_dependencies(statement, location, &mut pending);
            if statement_partially_defines(statement, point.local) {
                pending.push_back(DependencyPoint {
                    before: statement_index,
                    block: point.block,
                    local: point.local,
                });
            }
            found = true;
            break;
        }
        if found {
            continue;
        }

        for &predecessor in &body.basic_blocks.predecessors()[point.block] {
            let predecessor_data = &body.basic_blocks[predecessor];
            let predecessor_location =
                Location { block: predecessor, statement_index: predecessor_data.statements.len() };
            let predecessor_terminator = predecessor_data.terminator();
            if terminator_defines_local(predecessor_terminator, predecessor_location, point.local) {
                locations.insert(predecessor_location);
                enqueue_terminator_dependencies(
                    predecessor_terminator,
                    predecessor_location,
                    &mut pending,
                );
                continue;
            }
            if matches!(
                predecessor_terminator.kind,
                TerminatorKind::SwitchInt { .. } | TerminatorKind::Assert { .. }
            ) {
                locations.insert(predecessor_location);
                enqueue_terminator_dependencies(
                    predecessor_terminator,
                    predecessor_location,
                    &mut pending,
                );
            }
            pending.push_back(DependencyPoint {
                before: predecessor_data.statements.len(),
                block: predecessor,
                local: point.local,
            });
        }
    }

    Some(PolyasmStatementSelection { argument_span: argument.span, locations, marker })
}

/// Rechecks one exact source expression carried by the compiler-owned
/// statement marker against fully monomorphized MIR.
pub fn normalized_polyasm_statement_property_holds<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    selection: &PolyasmStatementSelection,
    property_ty: Ty<'tcx>,
    architecture_ty: Ty<'tcx>,
) -> Option<bool> {
    if !tcx.sess.is_polyasm_target() {
        return None;
    }
    let property = property(tcx, property_ty)?;
    let architecture = architecture(tcx, architecture_ty)?;
    let capability = match property {
        Property::Capability(capability) => capability,
        Property::StaticClock => STATIC_CLOCK,
    };
    if !accepts(architecture, capability) {
        return Some(false);
    }
    let mut visiting = if capability == EBPF { Visiting::runtime_alu() } else { Visiting::default() };
    match analyze_statement(tcx, instance, selection, &mut visiting)?.warrant(capability)
    {
        Warrant::Proven => Some(true),
        Warrant::Disproven => Some(false),
        Warrant::Deferred => None,
    }
}

/// Returns the precise MIR decision associated with a failed statement
/// marker. The marker call remains the primary diagnostic span; this location
/// labels the operation that ended the requested property.
pub fn explain_normalized_polyasm_statement_rejection<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    selection: &PolyasmStatementSelection,
    property_ty: Ty<'tcx>,
    architecture_ty: Ty<'tcx>,
) -> Option<(Span, &'static str)> {
    let property = property(tcx, property_ty)?;
    let architecture = architecture(tcx, architecture_ty)?;
    let capability = match property {
        Property::Capability(capability) => capability,
        Property::StaticClock => STATIC_CLOCK,
    };
    if !accepts(architecture, capability) {
        return Some((
            selection.argument_span(),
            "the requested property is not supported by this architecture",
        ));
    }
    let mut visiting = if capability == EBPF { Visiting::runtime_alu() } else { Visiting::default() };
    let report = analyze_statement(tcx, instance, selection, &mut visiting)?;
    report.failure(capability).map(|failure| (failure.span, failure.reason))
}

/// Times the complete normalized graph with the exact board profile.
///
/// Owner-HIR inspection is provisional because trait selection stays outside
/// its own normalized MIR. This function is the authoritative static schedule
/// used after monomorphization and by code generation. `None` means the graph
/// is dynamic or unsupported, or the architecture lies outside the concrete
/// registered boards; every answer is a static schedule, distinct from a
/// runtime estimate.
pub fn normalized_polyasm_static_schedule<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    architecture_ty: Ty<'tcx>,
) -> Option<u64> {
    if !tcx.sess.is_polyasm_target() {
        return None;
    }
    let architecture = architecture(tcx, architecture_ty)?;
    let board = static_clock_board(architecture)?;
    let normalized = analyze_root(tcx, instance)?;
    if normalized.warrant(STATIC_CLOCK) != Warrant::Proven {
        return None;
    }
    normalized.timing.schedule(board)
}

/// Returns the immutable clock registered for one exact PolyASM board type.
pub fn polyasm_static_clock_hz(tcx: TyCtxt<'_>, architecture_ty: Ty<'_>) -> Option<u64> {
    static_clock_board(architecture(tcx, architecture_ty)?).map(FpgaBoard::clock_hz)
}

/// Selects one fully monomorphized callable after rechecking both exact
/// schedules against normalized MIR.
pub fn polyasm_static_callable_selection<'tcx>(
    tcx: TyCtxt<'tcx>,
    args: ty::GenericArgsRef<'tcx>,
    span: Span,
) -> Option<PolyasmStaticCallableSelection<'tcx>> {
    polyasm_static_callable_selection_with_visiting(tcx, args, span, &mut Visiting::default())
}

/// Selects one callable for a single architecture from measured timing data,
/// leaving virtual targets to their own owners.
pub fn polyasm_static_callable_selection_on<'tcx>(
    tcx: TyCtxt<'tcx>,
    args: ty::GenericArgsRef<'tcx>,
    span: Span,
) -> Result<PolyasmStaticCallableSelection<'tcx>, PolyasmStaticCallableSelectionError> {
    polyasm_static_callable_selection_on_with_visiting(tcx, args, span, &mut Visiting::default())
}

/// Returns the callables one PolyASM marker hands to code generation.
///
/// [`polyasm_witness_callables`] names every subject a marker establishes,
/// which is what the analyzer reads. Establishing a property and running a
/// body are separate: a static-clock comparison runs exactly one side, and a
/// clock binding only measures the body it describes. The callables returned
/// here alone become monomorphization and offload roots, so the declined side
/// of a comparison is established, reported, and then left unlowered (LANG
/// rule 17).
pub fn polyasm_offload_roots<'tcx>(
    tcx: TyCtxt<'tcx>,
    def_id: DefId,
    args: ty::GenericArgsRef<'tcx>,
    span: Span,
) -> [Option<Ty<'tcx>>; 2] {
    let subjects = polyasm_witness_callables(tcx, def_id, args);
    if subjects.iter().all(Option::is_none) {
        return subjects;
    }
    // A clock binding measures the body it describes and leaves it unrun.
    if tcx.is_diagnostic_item(sym::polyasm_bind_static_clock, def_id) {
        return [None, None];
    }
    if !is_polyasm_static_invoke_marker(tcx, def_id) {
        return subjects;
    }
    let selection = if tcx.is_diagnostic_item(sym::polyasm_invoke_static_faster_on, def_id) {
        polyasm_static_callable_selection_on(tcx, args, span).ok()
    } else {
        polyasm_static_callable_selection(tcx, args, span)
    };
    // A comparison the compiler leaves undecided stops where it is
    // lowered. Both subjects stay roots until that diagnostic is emitted, so
    // every callable identity stays in an artifact that is still being
    // reported on.
    match selection {
        Some(selection) => [Some(selection.selected_ty()), None],
        None => subjects,
    }
}

fn polyasm_static_callable_selection_on_with_visiting<'tcx>(
    tcx: TyCtxt<'tcx>,
    args: ty::GenericArgsRef<'tcx>,
    span: Span,
    visiting: &mut Visiting<'tcx>,
) -> Result<PolyasmStaticCallableSelection<'tcx>, PolyasmStaticCallableSelectionError> {
    if !tcx.sess.is_polyasm_target() {
        return Err(static_selection_error(
            span,
            "invoke_static_faster_on requires the polyasm-unknown-unknown compiler target",
        ));
    }
    if args.has_infer() || args.has_non_region_param() {
        return Err(static_selection_error(
            span,
            "invoke_static_faster_on lost its fully monomorphized callable or architecture type",
        ));
    }
    let Some(lhs_ty) = args.first().and_then(|argument| argument.as_type()) else {
        return Err(static_selection_error(
            span,
            "invoke_static_faster_on has no concrete left callable type",
        ));
    };
    let Some(rhs_ty) = args.get(1).and_then(|argument| argument.as_type()) else {
        return Err(static_selection_error(
            span,
            "invoke_static_faster_on has no concrete right callable type",
        ));
    };
    let Some(architecture_ty) = args.get(2).and_then(|argument| argument.as_type()) else {
        return Err(static_selection_error(
            span,
            "invoke_static_faster_on has no concrete architecture type",
        ));
    };
    let Some(architecture) = architecture(tcx, architecture_ty) else {
        return Err(static_selection_error(
            span,
            "invoke_static_faster_on requires a compiler-known architecture with an immutable timing model",
        ));
    };
    let lhs = closed_static_selection_callable(tcx, lhs_ty, "left", span)?;
    let rhs = closed_static_selection_callable(tcx, rhs_ty, "right", span)?;
    let lhs_report = static_selection_report(tcx, lhs, "left", span, visiting)?;
    let rhs_report = static_selection_report(tcx, rhs, "right", span, visiting)?;
    let selected_left = if let Some(board) = static_clock_board(architecture) {
        let Some(lhs_cycles) = lhs_report.timing.schedule(board) else {
            return Err(static_selection_error(
                tcx.def_span(lhs.def_id()),
                "the left callable's registered-board cycle total exceeds u64",
            ));
        };
        let Some(rhs_cycles) = rhs_report.timing.schedule(board) else {
            return Err(static_selection_error(
                tcx.def_span(rhs.def_id()),
                "the right callable's registered-board cycle total exceeds u64",
            ));
        };
        lhs_cycles <= rhs_cycles
    } else if lhs_report.timing.dominates(rhs_report.timing) {
        true
    } else if rhs_report.timing.dominates(lhs_report.timing) {
        false
    } else {
        return Err(static_selection_error(
            span,
            "neither timing profile dominates on arch::Current; ordering is device-dependent—select a registered architecture or use invoke_runtime_faster",
        ));
    };
    Ok(PolyasmStaticCallableSelection { lhs, lhs_ty, rhs, rhs_ty, selected_left })
}

fn closed_static_selection_callable<'tcx>(
    tcx: TyCtxt<'tcx>,
    callable_ty: Ty<'tcx>,
    side: &'static str,
    span: Span,
) -> Result<Instance<'tcx>, PolyasmStaticCallableSelectionError> {
    let definition_span = match *callable_ty.kind() {
        ty::FnDef(def_id, _) => tcx.def_span(def_id),
        ty::Closure(def_id, args) if args.as_closure().tupled_upvars_ty().is_unit() => {
            tcx.def_span(def_id)
        }
        ty::Closure(def_id, _) => {
            return Err(static_selection_error(
                tcx.def_span(def_id),
                format!(
                    "the {side} callable captures runtime state; invoke_static_faster_on accepts only function items or unit-environment closures"
                ),
            ));
        }
        ty::FnPtr(..) => {
            return Err(static_selection_error(
                span,
                format!(
                    "the {side} callable is a function pointer with no body identity; pass the concrete function item directly"
                ),
            ));
        }
        _ => {
            return Err(static_selection_error(
                span,
                format!("the {side} operand is not a concrete function item or closure"),
            ));
        }
    };
    resolve_polyasm_callable(tcx, callable_ty, span).ok_or_else(|| {
        static_selection_error(
            definition_span,
            format!("the {side} callable identity could not be resolved after monomorphization"),
        )
    })
}

fn static_selection_report<'tcx>(
    tcx: TyCtxt<'tcx>,
    callable: Instance<'tcx>,
    side: &'static str,
    span: Span,
    visiting: &mut Visiting<'tcx>,
) -> Result<Report, PolyasmStaticCallableSelectionError> {
    let Some(report) = analyze(tcx, callable, visiting) else {
        return Err(static_selection_error(
            tcx.def_span(callable.def_id()),
            format!("the {side} callable has no complete normalized StaticClock schedule"),
        ));
    };
    if report.warrant(STATIC_CLOCK) == Warrant::Proven {
        return Ok(report);
    }
    let (reason, failure_span) = report
        .failure(STATIC_CLOCK)
        .map_or(("its normalized timing graph is incomplete", span), |failure| {
            (failure.reason, failure.span)
        });
    Err(static_selection_error(
        failure_span,
        format!("the {side} callable has no complete normalized StaticClock schedule: {reason}"),
    ))
}

fn static_selection_error(
    span: Span,
    message: impl Into<String>,
) -> PolyasmStaticCallableSelectionError {
    PolyasmStaticCallableSelectionError { message: message.into(), span }
}

fn polyasm_static_callable_selection_with_visiting<'tcx>(
    tcx: TyCtxt<'tcx>,
    args: ty::GenericArgsRef<'tcx>,
    span: Span,
    visiting: &mut Visiting<'tcx>,
) -> Option<PolyasmStaticCallableSelection<'tcx>> {
    if !tcx.sess.is_polyasm_target() || args.has_infer() || args.has_non_region_param() {
        return None;
    }
    let lhs_ty = args.first()?.as_type()?;
    let rhs_ty = args.get(1)?.as_type()?;
    let lhs_architecture = args.get(2)?.as_type()?;
    let rhs_architecture = args.get(3)?.as_type()?;
    let lhs_cycles = polyasm_u64_const(tcx, args.get(5)?.as_const()?)?;
    let rhs_cycles = polyasm_u64_const(tcx, args.get(6)?.as_const()?)?;
    if !is_closed_static_callable(lhs_ty) || !is_closed_static_callable(rhs_ty) {
        return None;
    }
    let lhs = resolve_polyasm_callable(tcx, lhs_ty, span)?;
    let rhs = resolve_polyasm_callable(tcx, rhs_ty, span)?;
    let lhs_board = static_clock_board(architecture(tcx, lhs_architecture)?)?;
    let rhs_board = static_clock_board(architecture(tcx, rhs_architecture)?)?;
    if lhs_board.clock_hz() == 0 || rhs_board.clock_hz() == 0 {
        return None;
    }
    let lhs_report = analyze(tcx, lhs, visiting)?;
    if lhs_report.warrant(STATIC_CLOCK) != Warrant::Proven
        || lhs_report.timing.schedule(lhs_board) != Some(lhs_cycles)
    {
        return None;
    }
    let rhs_report = analyze(tcx, rhs, visiting)?;
    if rhs_report.warrant(STATIC_CLOCK) != Warrant::Proven
        || rhs_report.timing.schedule(rhs_board) != Some(rhs_cycles)
    {
        return None;
    }
    let lhs_elapsed = u128::from(lhs_cycles) * u128::from(rhs_board.clock_hz());
    let rhs_elapsed = u128::from(rhs_cycles) * u128::from(lhs_board.clock_hz());
    Some(PolyasmStaticCallableSelection {
        lhs,
        lhs_ty,
        rhs,
        rhs_ty,
        selected_left: lhs_elapsed <= rhs_elapsed,
    })
}

fn is_closed_static_callable(callable: Ty<'_>) -> bool {
    match *callable.kind() {
        ty::FnDef(..) => true,
        ty::Closure(_, args) => args.as_closure().tupled_upvars_ty().is_unit(),
        _ => false,
    }
}

fn decide_report<'tcx>(
    tcx: TyCtxt<'tcx>,
    trait_ref: ty::TraitRef<'tcx>,
    negative: bool,
    static_schedule: bool,
    report: Report,
) -> WitnessDecision {
    if static_schedule {
        let Some(architecture) = architecture(tcx, trait_ref.args.type_at(1)) else {
            return WitnessDecision::Rejected;
        };
        let Some(requested_cycles) = polyasm_u64_const(tcx, trait_ref.args.const_at(2)) else {
            return WitnessDecision::Ambiguous;
        };
        if static_clock_board(architecture).is_none() {
            return WitnessDecision::Rejected;
        }
        return if report.warrant(STATIC_CLOCK) == Warrant::Deferred {
            // Unresolved generic schedules returned above. A concrete
            // callable that lacks an exact owner-HIR schedule receives the
            // static-clock trait's dedicated fail-closed diagnostic.
            WitnessDecision::Rejected
        } else if report.warrant(STATIC_CLOCK) == Warrant::Proven {
            // This owner-HIR reading is provisional. Querying normalized MIR
            // here would recursively request the owner's typeck result.
            // Monomorphization and code generation both compare
            // `requested_cycles` with the board-timed normalized graph.
            let _ = requested_cycles;
            WitnessDecision::Proven
        } else {
            WitnessDecision::Rejected
        };
    }

    let Some(property) = property(tcx, trait_ref.args.type_at(1)) else {
        return WitnessDecision::Rejected;
    };
    let Some(architecture) = architecture(tcx, trait_ref.args.type_at(2)) else {
        return WitnessDecision::Rejected;
    };
    let capability = match property {
        Property::Capability(capability) => capability,
        Property::StaticClock => STATIC_CLOCK,
    };
    let warrant = if accepts(architecture, capability) {
        report.warrant(capability)
    } else {
        Warrant::Disproven
    };
    match (negative, warrant) {
        // The compiler reads a body after each argument of the body takes a
        // concrete form. Method resolution and iterator desugaring are
        // unavailable while this owner's typeck query is running, so their
        // HIR report is provisional in either sense.
        // `rustc_monomorphize::mono_checks::polyasm` rechecks every concrete
        // marker obligation against normalized MIR, including obligations in
        // wrappers whose marker call is optimized away, and constant
        // evaluation rechecks every callable it calls the same way. There an
        // open outcome ends the build, and a negative marker still requires a
        // concrete counterexample.
        (_, Warrant::Deferred) => WitnessDecision::Proven,
        (false, Warrant::Proven) | (true, Warrant::Disproven) => WitnessDecision::Proven,
        (false, Warrant::Disproven) | (true, Warrant::Proven) => WitnessDecision::Rejected,
    }
}

/// Returns the MIR source location and concrete reason behind a declined
/// compiler marker. This serves diagnostics alone: [`decide`] remains the sole
/// trait-solver authority.
pub(crate) fn explain_rejection<'tcx>(
    tcx: TyCtxt<'tcx>,
    trait_ref: ty::TraitRef<'tcx>,
    obligation_span: Span,
) -> Option<WitnessFailure> {
    if !tcx.sess.is_polyasm_target() {
        return None;
    }
    let item = crate::markers::marker(tcx, trait_ref.def_id)?;
    let (negative, static_schedule) = match item {
        crate::markers::Marker::PolyasmAlways => (false, false),
        crate::markers::Marker::PolyasmCompilerCertificate => (false, false),
        crate::markers::Marker::PolyasmCompilerCounterexample => (true, false),
        crate::markers::Marker::PolyasmCompilerStaticClockCertificate => (false, true),
        _ => return None,
    };
    if trait_ref.args.has_infer() || trait_ref.args.has_non_region_param() {
        return None;
    }
    let self_ty = trait_ref.args.type_at(0);
    if item == crate::markers::Marker::PolyasmCompilerCertificate
        && !matches!(self_ty.kind(), ty::FnDef(..) | ty::Closure(..))
    {
        return None;
    }
    if !matches!(self_ty.kind(), ty::FnDef(..) | ty::Closure(..)) {
        return explain_non_callable(tcx, self_ty, obligation_span);
    }
    let report = match *self_ty.kind() {
        ty::FnDef(def_id, args) => {
            analyze_fn_hir(tcx, def_id, args.no_bound_vars()?, &mut FxHashSet::default())?
        }
        ty::Closure(def_id, args) => {
            let report = analyze_closure_hir(tcx, def_id, args, &mut FxHashSet::default())?;
            return explain_report_rejection(
                tcx,
                trait_ref,
                negative,
                static_schedule,
                report,
                tcx.def_span(def_id),
            );
        }
        _ => unreachable!(),
    };
    let ty::FnDef(def_id, _) = *self_ty.kind() else { unreachable!() };
    let definition_span = tcx.def_span(def_id);

    explain_report_rejection(tcx, trait_ref, negative, static_schedule, report, definition_span)
}

fn explain_non_callable(
    tcx: TyCtxt<'_>,
    ty: Ty<'_>,
    obligation_span: Span,
) -> Option<WitnessFailure> {
    Some(match ty.kind() {
        ty::FnPtr(..) => WitnessFailure {
            message: "a function pointer has no body identity; pass the concrete function item or closure directly".to_owned(),
            span: obligation_span,
        },
        ty::Adt(definition, _) => WitnessFailure {
            message: "this type is not a callable function item or closure".to_owned(),
            span: tcx.def_span(definition.did()),
        },
        _ => WitnessFailure {
            message: "this value is not a concrete function item or closure".to_owned(),
            span: obligation_span,
        },
    })
}

fn explain_report_rejection<'tcx>(
    tcx: TyCtxt<'tcx>,
    trait_ref: ty::TraitRef<'tcx>,
    negative: bool,
    static_schedule: bool,
    report: Report,
    definition_span: Span,
) -> Option<WitnessFailure> {
    if static_schedule {
        let architecture = architecture(tcx, trait_ref.args.type_at(1))?;
        let requested_cycles = polyasm_u64_const(tcx, trait_ref.args.const_at(2))?;
        let Some(board) = static_clock_board(architecture) else {
            return Some(WitnessFailure {
                message: "exact static-clock witness requires a concrete registered FPGA board architecture; generic `Fpga` has no timing table".to_owned(),
                span: definition_span,
            });
        };
        if let Some(failure) = report.failure(STATIC_CLOCK) {
            return Some(WitnessFailure { message: failure.reason.to_owned(), span: failure.span });
        }
        return Some(WitnessFailure {
            message: format!(
                "the requested {requested_cycles}-cycle schedule is provisionally valid at {} Hz; its exact board-timed normalized MIR is checked during monomorphization",
                board.clock_hz()
            ),
            span: definition_span,
        });
    }

    let property = property(tcx, trait_ref.args.type_at(1))?;
    let architecture = architecture(tcx, trait_ref.args.type_at(2))?;
    let capability = match property {
        Property::Capability(capability) => capability,
        Property::StaticClock => STATIC_CLOCK,
    };
    let warrant = if accepts(architecture, capability) {
        report.warrant(capability)
    } else {
        Warrant::Disproven
    };
    if negative && warrant == Warrant::Proven {
        return Some(WitnessFailure {
            message: "the normalized callable body satisfies the requested property, so negative witness would be unsound".to_owned(),
            span: definition_span,
        });
    }
    if !accepts(architecture, capability) {
        return Some(WitnessFailure {
            message: "the requested property is not supported by this architecture".to_owned(),
            span: definition_span,
        });
    }
    report
        .failure(capability)
        .map(|failure| WitnessFailure { message: failure.reason.to_owned(), span: failure.span })
}

/// Trait selection runs while the callable's owner is under type checking.
/// Querying `optimized_mir` or resolving an `Instance` here would recursively
/// request that same typeck result. Function items and closures therefore use
/// this conservative HIR pre-check. Code generation resolves the exact
/// callable instance and rechecks its normalized MIR before erasing a
/// marker.
fn analyze_fn_hir<'tcx>(
    tcx: TyCtxt<'tcx>,
    def_id: DefId,
    args: ty::GenericArgsRef<'tcx>,
    visiting: &mut FxHashSet<DefId>,
) -> Option<Report> {
    if tcx.is_intrinsic(def_id, sym::bswap) {
        return Some(bswap_report(tcx, def_id, args));
    }
    if tcx.is_intrinsic(def_id, sym::cold_path) {
        return Some(Report::new(0));
    }
    if tcx.intrinsic(def_id).is_some() {
        return Some(bodyless_callee_report(
            tcx.def_span(def_id),
            "this compiler intrinsic has no closed PolyASM lowering",
        ));
    }
    if tcx.is_foreign_item(def_id) {
        return Some(bodyless_callee_report(
            tcx.def_span(def_id),
            "this foreign function has no closed PolyASM lowering",
        ));
    }
    let local_def_id = def_id.as_local()?;
    if !visiting.insert(def_id) {
        return None;
    }
    let mut report = Report::new(1);
    defer_machine_limits(&mut report, tcx.def_span(def_id));
    let signature = tcx.fn_sig(def_id).instantiate(tcx, args).skip_norm_wip();
    let inputs_and_output = signature.inputs_and_output().skip_binder();
    for ty in inputs_and_output.iter() {
        reject_float_type(tcx, &mut report, tcx.def_span(def_id), ty);
        reject_pointer_accelerators_type(tcx, &mut report, tcx.def_span(def_id), ty);
        if !ty.has_non_region_param() && !(TypeInspection { tcx, ty }).is_drop_free() {
            defer_unknown_effects(
                &mut report,
                tcx.def_span(def_id),
                "a concrete parameter or return type may require unmodelled drop glue",
            );
        }
    }
    let body = tcx.hir_body_owned_by(local_def_id);
    let mut types = FxHashMap::default();
    for (parameter, ty) in body.params.iter().zip(signature.inputs().skip_binder()) {
        if !record_hir_pattern_type(parameter.pat, *ty, &mut types) && ty.has_non_region_param() {
            defer_unknown_effects(
                &mut report,
                parameter.span,
                "a destructured parametric argument has no owner-local binding type warrant",
            );
        }
    }
    HirAnalyzer { tcx, visiting, report: &mut report, provenance: FxHashMap::default(), types }
        .visit_expr(body.value);
    visiting.remove(&def_id);
    Some(report)
}

fn analyze_closure_hir<'tcx>(
    tcx: TyCtxt<'tcx>,
    def_id: DefId,
    args: ty::GenericArgsRef<'tcx>,
    visiting: &mut FxHashSet<DefId>,
) -> Option<Report> {
    let local_def_id = def_id.as_local()?;
    if !visiting.insert(def_id) {
        return None;
    }
    // Normalized closure MIR always has a terminal control transfer in
    // addition to the operations represented by its HIR expression.
    let mut report = Report::new(1);
    defer_machine_limits(&mut report, tcx.def_span(def_id));
    let mut types = FxHashMap::default();
    if let Some((binding, ty)) = proven_local_closure_capture(tcx, def_id, args) {
        types.insert(binding, ty);
        disprove(
            &mut report,
            EBPF | XDP | LINUX_SAFE | STATIC_CLOCK | POINTER_ACCELERATORS,
            tcx.def_span(def_id),
            "the current closed device executor has no binder for a runtime closure environment",
        );
    } else if !args.as_closure().tupled_upvars_ty().is_unit() {
        defer_unknown_effects(
            &mut report,
            tcx.def_span(def_id),
            "a capturing closure contains an unresolved, borrowed, or non-primitive environment",
        );
    }
    for ty in args.as_closure().sig().inputs_and_output().skip_binder().iter() {
        reject_float_type(tcx, &mut report, tcx.def_span(def_id), ty);
        reject_pointer_accelerators_type(tcx, &mut report, tcx.def_span(def_id), ty);
        if !ty.has_non_region_param() && !(TypeInspection { tcx, ty }).is_drop_free() {
            defer_unknown_effects(
                &mut report,
                tcx.def_span(def_id),
                "a concrete closure input or return type may require unmodelled drop glue",
            );
        }
    }
    HirAnalyzer { tcx, visiting, report: &mut report, provenance: FxHashMap::default(), types }
        .visit_expr(tcx.hir_body_owned_by(local_def_id).value);
    visiting.remove(&def_id);
    Some(report)
}

fn proven_local_closure_capture<'tcx>(
    tcx: TyCtxt<'tcx>,
    def_id: DefId,
    args: ty::GenericArgsRef<'tcx>,
) -> Option<(hir::HirId, Ty<'tcx>)> {
    let tupled_upvars = args.as_closure().tupled_upvars_ty();
    let ty::Tuple(captures) = tupled_upvars.kind() else {
        return None;
    };
    if captures.len() != 1 {
        return None;
    }
    let ty = captures[0];
    if !known_primitive_value(ty) || !(TypeInspection { tcx, ty }).is_drop_free() {
        return None;
    }
    let mentioned = tcx.upvars_mentioned(def_id)?;
    if mentioned.len() != 1 {
        return None;
    }
    mentioned.keys().next().copied().map(|binding| (binding, ty))
}

struct HirAnalyzer<'a, 'tcx> {
    tcx: TyCtxt<'tcx>,
    visiting: &'a mut FxHashSet<DefId>,
    report: &'a mut Report,
    provenance: FxHashMap<hir::HirId, HirMemoryProvenance>,
    types: FxHashMap<hir::HirId, Ty<'tcx>>,
}

impl<'tcx> HirAnalyzer<'_, 'tcx> {
    fn expression_provenance(&self, expression: &hir::Expr<'_>) -> HirMemoryProvenance {
        match expression.kind {
            hir::ExprKind::AddrOf(_, mutability, place) => {
                self.place_provenance(place, mutability == hir::Mutability::Mut)
            }
            hir::ExprKind::Cast(inner, target) => {
                let source = self.expression_provenance(inner);
                let Some(target_pointee) = hir_pointer_pointee_type(self.tcx, target) else {
                    return HirMemoryProvenance::Unknown;
                };
                let Some(target_layout) = memory_layout(self.tcx, target_pointee) else {
                    return HirMemoryProvenance::Unknown;
                };
                let source_pointee = self
                    .expression_type(inner)
                    .and_then(|ty| ty.builtin_deref(true))
                    .or_else(|| self.addressed_type(inner));
                let retargeted = source.retarget(target_layout);
                if source_pointee == Some(target_pointee) {
                    retargeted
                } else {
                    retargeted.without_dereference_authority()
                }
            }
            hir::ExprKind::Type(inner, _) | hir::ExprKind::Use(inner, _) => {
                self.expression_provenance(inner)
            }
            hir::ExprKind::Block(block, _) if block.stmts.is_empty() => block
                .expr
                .map_or(HirMemoryProvenance::Unknown, |tail| self.expression_provenance(tail)),
            hir::ExprKind::If(_, then, Some(otherwise)) => {
                let then = self.expression_provenance(then);
                if then == self.expression_provenance(otherwise) {
                    then
                } else {
                    HirMemoryProvenance::Unknown
                }
            }
            hir::ExprKind::Path(hir::QPath::Resolved(_, path)) => match path.res {
                hir::def::Res::Local(binding) => {
                    self.provenance.get(&binding).copied().unwrap_or(HirMemoryProvenance::Unknown)
                }
                _ => HirMemoryProvenance::Unknown,
            },
            _ => HirMemoryProvenance::Unknown,
        }
    }

    fn place_provenance(&self, place: &hir::Expr<'_>, writable: bool) -> HirMemoryProvenance {
        match place.kind {
            hir::ExprKind::Path(hir::QPath::Resolved(_, path)) => match path.res {
                hir::def::Res::Local(_) => self
                    .expression_type(place)
                    .and_then(|ty| memory_layout(self.tcx, ty))
                    .map(|layout| {
                        HirMemoryProvenance::InBounds(MemoryAccess {
                            address_only: false,
                            erased: None,
                            allocation: layout,
                            offset: 0,
                            pointee: layout,
                            region: Region::Fields,
                            writable,
                            low: 0,
                            high: 0,
                            stride: 1 << 63,
                            instruction: None,
                            null: None,
                        })
                    })
                    .unwrap_or(HirMemoryProvenance::Unknown),
                hir::def::Res::Def(DefKind::Static { .. }, def_id)
                    if !self.tcx.is_thread_local_static(def_id)
                        && !self.tcx.is_foreign_item(def_id) =>
                {
                    self.expression_type(place)
                        .and_then(|ty| memory_layout(self.tcx, ty))
                        .map(|layout| {
                            HirMemoryProvenance::FixedStatic(MemoryAccess {
                                address_only: false,
                                erased: None,
                                allocation: layout,
                                offset: 0,
                                pointee: layout,
                                region: Region::Fields,
                                writable,
                                low: 0,
                                high: 0,
                                stride: 1 << 63,
                                instruction: None,
                                null: None,
                            })
                        })
                        .unwrap_or(HirMemoryProvenance::Unknown)
                }
                _ => HirMemoryProvenance::Unknown,
            },
            hir::ExprKind::Unary(hir::UnOp::Deref, pointer) => self
                .expression_type(place)
                .and_then(|ty| memory_layout(self.tcx, ty))
                .map(|pointee| {
                    self.expression_provenance(pointer).restrict_write(writable).retarget(pointee)
                })
                .unwrap_or(HirMemoryProvenance::Unknown),
            hir::ExprKind::Field(base, field) => self
                .expression_type(base)
                .and_then(|ty| field_projection(self.tcx, ty, field.name))
                .map(|(offset, _, pointee)| {
                    self.place_provenance(base, writable).project(offset, pointee)
                })
                .unwrap_or(HirMemoryProvenance::Unknown),
            _ => HirMemoryProvenance::Unknown,
        }
    }

    fn addressed_type(&self, expression: &hir::Expr<'_>) -> Option<Ty<'tcx>> {
        match expression.kind {
            hir::ExprKind::AddrOf(_, _, place) => self.expression_type(place),
            hir::ExprKind::Cast(inner, _)
            | hir::ExprKind::Type(inner, _)
            | hir::ExprKind::Use(inner, _) => self.addressed_type(inner),
            _ => None,
        }
    }

    fn is_explicit_endian_method(
        &self,
        segment: &hir::PathSegment<'_>,
        receiver: &hir::Expr<'_>,
    ) -> bool {
        if !self.tcx.is_polyasm_explicit_endian_name(segment.ident.name) {
            return false;
        }
        if let hir::def::Res::Def(DefKind::AssocFn, def_id) = segment.res
            && self.tcx.is_polyasm_explicit_endian_helper(def_id)
        {
            return true;
        }
        self.expression_type(receiver).is_some_and(|ty| {
            is_trusted_explicit_endian_primitive(self.tcx, ty, segment.ident.name)
        })
    }

    fn expression_type(&self, expression: &hir::Expr<'_>) -> Option<Ty<'tcx>> {
        match expression.kind {
            hir::ExprKind::Lit(literal) => match literal.node {
                ast::LitKind::Int(_, ast::LitIntType::Signed(integer)) => {
                    Some(Ty::new_int(self.tcx, integer))
                }
                ast::LitKind::Int(_, ast::LitIntType::Unsigned(integer)) => {
                    Some(Ty::new_uint(self.tcx, integer))
                }
                ast::LitKind::Int(_, ast::LitIntType::Unsuffixed) => Some(self.tcx.types.i32),
                ast::LitKind::Float(_, ast::LitFloatType::Suffixed(float)) => {
                    Some(Ty::new_float(self.tcx, float))
                }
                ast::LitKind::Float(_, ast::LitFloatType::Unsuffixed) => Some(self.tcx.types.f64),
                ast::LitKind::Bool(_) => Some(self.tcx.types.bool),
                ast::LitKind::Char(_) => Some(self.tcx.types.char),
                ast::LitKind::Byte(_) => Some(self.tcx.types.u8),
                _ => None,
            },
            hir::ExprKind::Path(hir::QPath::Resolved(_, path)) => match path.res {
                hir::def::Res::Local(binding) => self.types.get(&binding).copied(),
                hir::def::Res::Def(
                    DefKind::Const | DefKind::AssocConst | DefKind::Static { .. },
                    def_id,
                ) => Some(self.tcx.type_of(def_id).instantiate_identity().skip_norm_wip()),
                _ => None,
            },
            hir::ExprKind::Call(callee, arguments) => {
                let hir::ExprKind::Path(hir::QPath::Resolved(_, path)) = callee.kind else {
                    return None;
                };
                let hir::def::Res::Def(DefKind::Fn | DefKind::AssocFn, def_id) = path.res else {
                    return None;
                };
                if self.tcx.is_diagnostic_item(sym::polyasm_require_statement, def_id) {
                    let [argument] = arguments else { return None };
                    return self.expression_type(argument);
                }
                Some(
                    self.tcx
                        .fn_sig(def_id)
                        .instantiate_identity()
                        .skip_norm_wip()
                        .output()
                        .skip_binder(),
                )
            }
            hir::ExprKind::Binary(_, lhs, rhs) => {
                let lhs = self.expression_type(lhs)?;
                let rhs = self.expression_type(rhs)?;
                (known_primitive_value(lhs) && known_primitive_value(rhs)).then_some(lhs)
            }
            hir::ExprKind::Tup(fields) => {
                let fields = fields
                    .iter()
                    .map(|field| self.expression_type(field))
                    .collect::<Option<Vec<_>>>()?;
                Some(Ty::new_tup(self.tcx, &fields))
            }
            hir::ExprKind::Field(base, field) => self
                .expression_type(base)
                .and_then(|ty| field_projection(self.tcx, ty, field.name))
                .map(|(_, ty, _)| ty),
            hir::ExprKind::Struct(path, ..) => hir_struct_type(self.tcx, path),
            hir::ExprKind::AddrOf(_, mutability, place) => {
                Some(Ty::new_ptr(self.tcx, self.expression_type(place)?, mutability))
            }
            hir::ExprKind::Block(block, _) => {
                block.expr.and_then(|tail| self.expression_type(tail))
            }
            hir::ExprKind::If(_, then, Some(otherwise)) => {
                let then = self.expression_type(then)?;
                (self.expression_type(otherwise) == Some(then)).then_some(then)
            }
            hir::ExprKind::Unary(hir::UnOp::Deref, inner) => {
                self.expression_type(inner).and_then(|ty| ty.builtin_deref(true))
            }
            hir::ExprKind::Unary(_, inner) | hir::ExprKind::Use(inner, _) => {
                self.expression_type(inner)
            }
            hir::ExprKind::Cast(_, target) | hir::ExprKind::Type(_, target) => {
                hir_known_type(self.tcx, target)
            }
            _ => None,
        }
    }

    fn has_float_value(&self, expression: &hir::Expr<'_>) -> bool {
        if self.expression_type(expression).is_some_and(|ty| contains_float(self.tcx, ty)) {
            return true;
        }
        match expression.kind {
            hir::ExprKind::Lit(literal) => matches!(literal.node, ast::LitKind::Float(..)),
            hir::ExprKind::Binary(_, lhs, rhs) | hir::ExprKind::AssignOp(_, lhs, rhs) => {
                self.has_float_value(lhs) || self.has_float_value(rhs)
            }
            hir::ExprKind::Unary(_, inner)
            | hir::ExprKind::Cast(inner, _)
            | hir::ExprKind::Type(inner, _)
            | hir::ExprKind::Use(inner, _) => self.has_float_value(inner),
            _ => false,
        }
    }

    fn has_parametric_value(&self, expression: &hir::Expr<'_>) -> bool {
        if self.expression_type(expression).is_some_and(|ty| ty.has_non_region_param()) {
            return true;
        }
        match expression.kind {
            hir::ExprKind::Binary(_, lhs, rhs) => {
                self.has_parametric_value(lhs) || self.has_parametric_value(rhs)
            }
            hir::ExprKind::Unary(_, inner)
            | hir::ExprKind::Cast(inner, _)
            | hir::ExprKind::Type(inner, _)
            | hir::ExprKind::Use(inner, _) => self.has_parametric_value(inner),
            _ => false,
        }
    }

    fn write_place_is_proven(&self, place: &hir::Expr<'_>) -> bool {
        if !hir_place_has_deref(place) {
            return true;
        }
        let Some(pointee) = self.expression_type(place).and_then(|ty| memory_layout(self.tcx, ty))
        else {
            return false;
        };
        self.place_provenance(place, true)
            .access()
            .is_some_and(|access| access.permits_write(pointee))
    }

    fn analyze_direct_call(
        &mut self,
        callee: &hir::Expr<'_>,
        arguments: &[hir::Expr<'_>],
        span: Span,
    ) -> bool {
        if is_explicit_endian_primitive_path(self.tcx, callee) {
            disprove_schedule(
                self.report,
                span,
                "a sysroot byte-order conversion has no HIR-level exact clock model",
            );
            return false;
        }
        let hir::ExprKind::Path(hir::QPath::Resolved(_, path)) = callee.kind else {
            defer_unknown_effects(
                self.report,
                span,
                "an indirect call has no statically identifiable callee body",
            );
            return false;
        };
        let hir::def::Res::Def(kind, def_id) = path.res else {
            defer_unknown_effects(
                self.report,
                span,
                "an associated, constructed, or otherwise unresolved call has no owner-local warrant",
            );
            return false;
        };
        if is_polyasm_static_invoke_marker(self.tcx, def_id) {
            // Static selection is a provisional HIR identity. Its exact
            // callables, schedules, and selected effects are rechecked from
            // monomorphized MIR before code generation. Visiting both source
            // operands here would merge the deliberately unreachable slow
            // callable into the enclosing reading.
            return true;
        }
        if is_polyasm_compiler_marker(self.tcx, def_id) {
            // Compiler markers are semantic identities. Their arguments are
            // still visited, while the marker body stays outside the user's
            // function or statement reading.
            return false;
        }
        if self.tcx.is_diagnostic_item(sym::ptr_read_volatile, def_id)
            || self.tcx.is_intrinsic(def_id, sym::volatile_load)
        {
            let fixed_static_address =
                arguments.len() == 1 && self.expression_provenance(&arguments[0]).is_fixed_static();
            let supported_scalar = arguments.len() == 1
                && self.addressed_type(&arguments[0]).is_some_and(volatile_ebpf_type);
            if fixed_static_address && supported_scalar {
                disprove(
                    self.report,
                    XDP | LINUX_SAFE | POINTER_ACCELERATORS,
                    span,
                    "a fixed guest-memory volatile read is supported only by user-space eBPF",
                );
                return true;
            }
            if fixed_static_address {
                disprove(
                    self.report,
                    EBPF | XDP | LINUX_SAFE | POINTER_ACCELERATORS,
                    span,
                    "a volatile read requires a native-width 32-bit or 64-bit integer scalar",
                );
                return false;
            }
            defer_unknown_effects(
                self.report,
                span,
                "a volatile read requires one compiler-proven fixed static address",
            );
            return false;
        }
        if kind == DefKind::AssocFn && self.tcx.is_polyasm_explicit_endian_helper(def_id) {
            disprove_schedule(
                self.report,
                span,
                "a sysroot byte-order conversion has no HIR-level exact clock model",
            );
            return false;
        }
        if kind != DefKind::Fn {
            defer_unknown_effects(
                self.report,
                span,
                "an associated or constructed call has no owner-local warrant",
            );
            return false;
        }
        if def_id.as_local().is_none() {
            defer_unknown_effects(
                self.report,
                span,
                "only an owner-local free function can be resolved before owner type checking",
            );
            return false;
        }
        // A generic helper is inspected parametrically here. Any type-driven
        // operation remains fail-closed in HIR, while the concrete outer
        // callable signature is checked with its instantiated arguments and
        // normalized MIR is rechecked before code generation.
        let Some(callee_report) = analyze_fn_hir(
            self.tcx,
            def_id,
            ty::GenericArgs::identity_for_item(self.tcx, def_id),
            self.visiting,
        ) else {
            defer_unknown_effects(
                self.report,
                span,
                "a recursive or bodyless local call has no finite owner-local warrant",
            );
            return false;
        };
        merge_callee_report(self.report, callee_report, span);
        false
    }
}

impl<'v> Visitor<'v> for HirAnalyzer<'_, '_> {
    fn visit_stmt(&mut self, statement: &'v hir::Stmt<'v>) {
        match statement.kind {
            hir::StmtKind::Let(local) => {
                if local.ty.is_some_and(hir_type_contains_pointer) {
                    disprove(
                        self.report,
                        POINTER_ACCELERATORS,
                        local.span,
                        "pointer values are not admitted by pointer-accelerator lowering",
                    );
                }
                if let Some(initializer) = local.init {
                    self.visit_expr(initializer);
                    if let hir::PatKind::Binding(_, binding, _, None) = local.pat.kind {
                        let mut provenance = self.expression_provenance(initializer);
                        if local.ty.is_some_and(|ty| {
                            matches!(ty.kind, hir::TyKind::Ref(_, _, hir::Mutability::Not))
                        }) {
                            provenance = provenance.restrict_write(false);
                        }
                        self.provenance.insert(binding, provenance);
                        if let Some(ty) = self.expression_type(initializer) {
                            self.types.insert(binding, ty);
                        }
                    } else if self.has_parametric_value(initializer) {
                        defer_unknown_effects(
                            self.report,
                            local.pat.span,
                            "a destructured parametric local has no owner-local binding type warrant",
                        );
                    }
                }
                if let Some(else_block) = local.els {
                    self.visit_block(else_block);
                }
            }
            hir::StmtKind::Item(_) => {}
            hir::StmtKind::Expr(expression) | hir::StmtKind::Semi(expression) => {
                self.visit_expr(expression);
            }
        }
    }

    fn visit_expr(&mut self, expression: &'v hir::Expr<'v>) {
        if !matches!(expression.kind, hir::ExprKind::Block(..)) {
            add_cycles(self.report, 1);
        }
        if let hir::ExprKind::Assign(place, ..) | hir::ExprKind::AssignOp(_, place, _) =
            expression.kind
            && !self.write_place_is_proven(place)
        {
            disprove_invalid_pointer_write(self.report, expression.span);
        }
        if let hir::ExprKind::Assign(place, ..) = expression.kind
            && hir_place_has_deref(place)
            && self.expression_type(place).is_some_and(|ty| {
                TypeInspection { tcx: self.tcx, ty }.pointer_layout() != PointerLayout::Addressless
            })
        {
            // An indirect assignment overwrites a local pointer value through
            // an alias at times. HIR lacks an allocation identity to update
            // just that binding, so this drops the provisional facts. The
            // normalized-MIR pass below performs the corresponding precise
            // local-value clearing.
            self.provenance.clear();
        }
        let children_previsited = match expression.kind {
            hir::ExprKind::Binary(_, lhs, rhs) | hir::ExprKind::AssignOp(_, lhs, rhs) => {
                self.visit_expr(lhs);
                self.visit_expr(rhs);
                true
            }
            _ => false,
        };
        match expression.kind {
            hir::ExprKind::Call(callee, arguments) => {
                let skip_arguments = self.analyze_direct_call(callee, arguments, expression.span);
                self.visit_expr(callee);
                if !skip_arguments {
                    for argument in arguments {
                        self.visit_expr(argument);
                    }
                }
                return;
            }
            hir::ExprKind::MethodCall(segment, receiver, ..)
                if self.is_explicit_endian_method(segment, receiver) =>
            {
                disprove_schedule(
                    self.report,
                    expression.span,
                    "a primitive byte-order conversion has no HIR-level exact clock model",
                );
            }
            hir::ExprKind::Lit(literal) if matches!(literal.node, ast::LitKind::Float(..)) => {
                disprove(
                    self.report,
                    EBPF | XDP | VERILOG | LINUX_SAFE | P4,
                    expression.span,
                    "floating-point arithmetic is outside the eBPF/XDP/P4 integer subset",
                );
            }
            hir::ExprKind::AddrOf(..) => disprove(
                self.report,
                POINTER_ACCELERATORS,
                expression.span,
                "pointer values are not admitted by pointer-accelerator lowering",
            ),
            hir::ExprKind::Cast(source, target) => {
                if hir_type_contains_float(target) || self.has_float_value(source) {
                    disprove(
                        self.report,
                        EBPF | XDP | VERILOG | LINUX_SAFE | P4,
                        expression.span,
                        "a floating-point cast is outside the eBPF/XDP/P4 integer subset",
                    );
                } else if matches!(target.kind, hir::TyKind::Ptr(..)) {
                    disprove(
                        self.report,
                        POINTER_ACCELERATORS,
                        expression.span,
                        "pointer values are not admitted by pointer-accelerator lowering",
                    );
                    if self.expression_provenance(source) == HirMemoryProvenance::Unknown {
                        defer_unknown_effects(
                            self.report,
                            expression.span,
                            "this pointer cast has no compiler-proven local provenance",
                        );
                    }
                } else if !hir_type_is_integer(target) {
                    defer_unknown_effects(
                        self.report,
                        expression.span,
                        "this cast target has no primitive integer warrant before owner type checking",
                    );
                } else if self.has_parametric_value(source) {
                    defer_unknown_effects(
                        self.report,
                        expression.span,
                        "a cast from a parametric value has no owner-local concrete type warrant",
                    );
                }
            }
            hir::ExprKind::Binary(_, lhs, rhs)
                if self.has_float_value(lhs) || self.has_float_value(rhs) =>
            {
                disprove(
                    self.report,
                    EBPF | XDP | VERILOG | LINUX_SAFE | P4,
                    expression.span,
                    "floating-point arithmetic is outside the eBPF/XDP/P4 integer subset",
                );
            }
            hir::ExprKind::Binary(_, lhs, rhs)
                if self.has_parametric_value(lhs) || self.has_parametric_value(rhs) =>
            {
                defer_unknown_effects(
                    self.report,
                    expression.span,
                    "arithmetic on a parametric value has no owner-local concrete type warrant",
                );
            }
            hir::ExprKind::Binary(_, lhs, rhs)
                if !self.expression_type(lhs).is_some_and(known_primitive_value)
                    || !self.expression_type(rhs).is_some_and(known_primitive_value) =>
            {
                defer_unknown_effects(
                    self.report,
                    expression.span,
                    "an overloaded or unresolved binary operation has no primitive owner-local type warrant",
                );
            }
            hir::ExprKind::Binary(operation, ..)
                if matches!(operation.node, hir::BinOpKind::Div | hir::BinOpKind::Rem) =>
            {
                // The eBPF checkers admit unsigned division, and the divisor
                // check of the source settles on normalized MIR.
                defer(
                    self.report,
                    STATIC_MEMORY | STATIC_MEMORY_UPPER | EBPF | XDP | LINUX_SAFE,
                    expression.span,
                    "division or remainder may enter an unmodelled panic path before MIR normalization",
                );
                disprove(
                    self.report,
                    P4,
                    expression.span,
                    "division and remainder are not admitted by the P4 warrant",
                );
            }
            hir::ExprKind::Unary(_, operand) if self.has_float_value(operand) => {
                disprove(
                    self.report,
                    EBPF | XDP | VERILOG | LINUX_SAFE | P4,
                    expression.span,
                    "floating-point arithmetic is outside the eBPF/XDP/P4 integer subset",
                );
            }
            hir::ExprKind::Unary(hir::UnOp::Deref, pointer) => {
                disprove(
                    self.report,
                    POINTER_ACCELERATORS,
                    expression.span,
                    "pointer values are not admitted by pointer-accelerator lowering",
                );
                let provenance = self.expression_provenance(pointer);
                let pointee = self
                    .expression_type(pointer)
                    .and_then(|ty| ty.builtin_deref(true))
                    .and_then(|ty| memory_layout(self.tcx, ty));
                if provenance == HirMemoryProvenance::Unknown || pointee.is_none() {
                    defer_unknown_effects(
                        self.report,
                        expression.span,
                        "this dereference has no compiler-proven local provenance",
                    );
                } else if !provenance
                    .access()
                    .zip(pointee)
                    .is_some_and(|(access, pointee)| access.permits(pointee))
                {
                    disprove_invalid_pointer_layout(self.report, expression.span);
                }
            }
            hir::ExprKind::Unary(_, operand) if self.has_parametric_value(operand) => {
                defer_unknown_effects(
                    self.report,
                    expression.span,
                    "a unary operation on a parametric value has no owner-local concrete type warrant",
                );
            }
            hir::ExprKind::Unary(_, operand)
                if !self.expression_type(operand).is_some_and(known_primitive_value) =>
            {
                defer_unknown_effects(
                    self.report,
                    expression.span,
                    "an overloaded or unresolved unary operation has no primitive owner-local type warrant",
                );
            }
            hir::ExprKind::AssignOp(_, lhs, rhs)
                if self.has_float_value(lhs) || self.has_float_value(rhs) =>
            {
                disprove(
                    self.report,
                    EBPF | XDP | VERILOG | LINUX_SAFE | P4,
                    expression.span,
                    "floating-point arithmetic is outside the eBPF/XDP/P4 integer subset",
                );
            }
            hir::ExprKind::AssignOp(_, lhs, rhs)
                if self.has_parametric_value(lhs) || self.has_parametric_value(rhs) =>
            {
                defer_unknown_effects(
                    self.report,
                    expression.span,
                    "compound assignment on a parametric value has no owner-local concrete type warrant",
                );
            }
            hir::ExprKind::Assign(lhs, _, _)
                if let hir::ExprKind::Path(hir::QPath::Resolved(_, path)) = lhs.kind
                    && let hir::def::Res::Local(binding) = path.res =>
            {
                self.provenance.insert(binding, HirMemoryProvenance::Unknown);
            }
            hir::ExprKind::Loop(..) | hir::ExprKind::Continue(..) => {
                // The iteration bound of a loop settles on normalized MIR.
                defer(
                    self.report,
                    EBPF | XDP | LINUX_SAFE,
                    expression.span,
                    "a source loop has no compiler-checked finite iteration bound for eBPF/XDP",
                );
                disprove_schedule(
                    self.report,
                    expression.span,
                    "a source loop prevents one exact static schedule without a compiler-checked iteration bound",
                );
            }
            hir::ExprKind::If(..) | hir::ExprKind::Match(..) | hir::ExprKind::Break(..) => {
                defer_schedule(
                    self.report,
                    expression.span,
                    "runtime control flow prevents one exact static schedule",
                )
            }
            hir::ExprKind::MethodCall(..)
            | hir::ExprKind::Become(..)
            | hir::ExprKind::InlineAsm(..)
            | hir::ExprKind::Yield(..)
            | hir::ExprKind::Err(..)
            | hir::ExprKind::DropTemps(..) => defer_unknown_effects(
                self.report,
                expression.span,
                "this expression has effects that cannot be proven before MIR normalization",
            ),
            hir::ExprKind::Index(..) => defer_unknown_effects(
                self.report,
                expression.span,
                "indexed memory has no pre-typeck in-bounds warrant",
            ),
            hir::ExprKind::Path(hir::QPath::Resolved(_, path))
                if let hir::def::Res::Def(DefKind::Static { .. }, def_id) = path.res =>
            {
                if self.tcx.is_thread_local_static(def_id) || self.tcx.is_foreign_item(def_id) {
                    defer_unknown_effects(
                        self.report,
                        expression.span,
                        "thread-local or foreign static memory has no closed device provenance",
                    );
                } else {
                    disprove(
                        self.report,
                        XDP | LINUX_SAFE,
                        expression.span,
                        "fixed guest memory is outside the Linux checker-owned eBPF stack",
                    );
                }
            }
            hir::ExprKind::Closure(..) => defer_unknown_effects(
                self.report,
                expression.span,
                "a nested closure has no independent pre-typeck hardware warrant",
            ),
            hir::ExprKind::Struct(..) => {
                if let Some(ty) = self.expression_type(expression) {
                    reject_float_type(self.tcx, self.report, expression.span, ty);
                    reject_pointer_accelerators_type(self.tcx, self.report, expression.span, ty);
                    if !(TypeInspection { tcx: self.tcx, ty }).is_drop_free() {
                        defer_unknown_effects(
                            self.report,
                            expression.span,
                            "a struct literal has unresolved fields, union storage, or unmodelled drop glue",
                        );
                    }
                } else {
                    defer_unknown_effects(
                        self.report,
                        expression.span,
                        "a struct literal has no concrete field layout before type checking",
                    );
                }
            }
            _ => {}
        }
        if !children_previsited {
            intravisit::walk_expr(self, expression);
        }
    }
}

fn record_hir_pattern_type<'tcx>(
    pattern: &hir::Pat<'_>,
    ty: Ty<'tcx>,
    types: &mut FxHashMap<hir::HirId, Ty<'tcx>>,
) -> bool {
    if let hir::PatKind::Binding(_, binding, _, None) = pattern.kind {
        types.insert(binding, ty);
        true
    } else {
        false
    }
}

fn is_explicit_endian_primitive_path(tcx: TyCtxt<'_>, expression: &hir::Expr<'_>) -> bool {
    let hir::ExprKind::Path(hir::QPath::TypeRelative(ty, segment)) = expression.kind else {
        return false;
    };
    let Some(ty) = hir_primitive_type(tcx, ty) else {
        return false;
    };
    is_trusted_explicit_endian_primitive(tcx, ty, segment.ident.name)
}

fn is_trusted_explicit_endian_primitive<'tcx>(
    tcx: TyCtxt<'tcx>,
    ty: Ty<'tcx>,
    name: Symbol,
) -> bool {
    if !is_endian_scalar(ty) || !tcx.is_polyasm_explicit_endian_name(name) {
        return false;
    }
    let Some(core) = tcx.lang_items().sized_trait().map(|item| item.krate) else {
        return false;
    };
    if !tcx.is_polyasm_sysroot_crate(core) {
        return false;
    }
    let Some(simplified) = simplify_type(tcx, ty, TreatParams::AsRigid) else {
        return false;
    };
    tcx.incoherent_impls(simplified).iter().any(|impl_def_id| {
        impl_def_id.krate == core
            && tcx
                .associated_items(*impl_def_id)
                .in_definition_order()
                .any(|item| matches!(item.kind, ty::AssocKind::Fn { .. }) && item.name() == name)
    })
}

fn is_endian_scalar(ty: Ty<'_>) -> bool {
    matches!(ty.kind(), ty::Int(_) | ty::Uint(_) | ty::Float(_))
}

fn hir_type_contains_float(ty: &hir::Ty<'_>) -> bool {
    match ty.kind {
        hir::TyKind::Path(hir::QPath::Resolved(_, path)) => {
            matches!(path.res, hir::def::Res::PrimTy(hir::PrimTy::Float(_)))
        }
        hir::TyKind::Slice(element)
        | hir::TyKind::Array(element, _)
        | hir::TyKind::Ptr(element, _)
        | hir::TyKind::Ref(_, element, _)
        | hir::TyKind::Pat(element, _)
        | hir::TyKind::FieldOf(element, _) => hir_type_contains_float(element),
        hir::TyKind::Tup(fields) => fields.iter().any(hir_type_contains_float),
        _ => false,
    }
}

fn hir_type_contains_pointer(ty: &hir::Ty<'_>) -> bool {
    match ty.kind {
        hir::TyKind::Ptr(..) | hir::TyKind::Ref(..) => true,
        hir::TyKind::Slice(element)
        | hir::TyKind::Array(element, _)
        | hir::TyKind::Pat(element, _)
        | hir::TyKind::FieldOf(element, _) => hir_type_contains_pointer(element),
        hir::TyKind::Tup(fields) => fields.iter().any(hir_type_contains_pointer),
        _ => false,
    }
}

fn hir_place_has_deref(place: &hir::Expr<'_>) -> bool {
    match place.kind {
        hir::ExprKind::Unary(hir::UnOp::Deref, _) => true,
        hir::ExprKind::Field(base, _)
        | hir::ExprKind::Index(base, _, _)
        | hir::ExprKind::Type(base, _)
        | hir::ExprKind::Use(base, _) => hir_place_has_deref(base),
        _ => false,
    }
}

fn hir_type_is_integer(ty: &hir::Ty<'_>) -> bool {
    let hir::TyKind::Path(hir::QPath::Resolved(_, path)) = ty.kind else {
        return false;
    };
    matches!(path.res, hir::def::Res::PrimTy(hir::PrimTy::Int(_) | hir::PrimTy::Uint(_)))
}

fn hir_primitive_type<'tcx>(tcx: TyCtxt<'tcx>, ty: &hir::Ty<'_>) -> Option<Ty<'tcx>> {
    let hir::TyKind::Path(hir::QPath::Resolved(_, path)) = ty.kind else {
        return None;
    };
    match path.res {
        hir::def::Res::PrimTy(hir::PrimTy::Bool) => Some(tcx.types.bool),
        hir::def::Res::PrimTy(hir::PrimTy::Char) => Some(tcx.types.char),
        hir::def::Res::PrimTy(hir::PrimTy::Int(integer)) => Some(Ty::new_int(tcx, integer)),
        hir::def::Res::PrimTy(hir::PrimTy::Uint(integer)) => Some(Ty::new_uint(tcx, integer)),
        hir::def::Res::PrimTy(hir::PrimTy::Float(float)) => Some(Ty::new_float(tcx, float)),
        _ => None,
    }
}

fn hir_known_type<'tcx>(tcx: TyCtxt<'tcx>, ty: &hir::Ty<'_>) -> Option<Ty<'tcx>> {
    match ty.kind {
        hir::TyKind::Ptr(pointee, mutbl) => {
            Some(Ty::new_ptr(tcx, hir_known_type(tcx, pointee)?, mutbl))
        }
        _ => hir_primitive_type(tcx, ty),
    }
}

fn hir_pointer_pointee_type<'tcx>(tcx: TyCtxt<'tcx>, ty: &hir::Ty<'_>) -> Option<Ty<'tcx>> {
    match ty.kind {
        hir::TyKind::Ptr(pointee, _) | hir::TyKind::Ref(_, pointee, _) => {
            hir_known_type(tcx, pointee)
        }
        _ => None,
    }
}

fn memory_layout<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> Option<MemoryLayout> {
    let layout = tcx.layout_of(ty::TypingEnv::fully_monomorphized().as_query_input(ty)).ok()?;
    Some(MemoryLayout { align: layout.align.abi.bytes(), bytes: layout.size.bytes() })
}

fn field_projection<'tcx>(
    tcx: TyCtxt<'tcx>,
    ty: Ty<'tcx>,
    field: Symbol,
) -> Option<(u64, Ty<'tcx>, MemoryLayout)> {
    let field = match ty.kind() {
        ty::Tuple(_) => field.as_str().parse::<usize>().ok()?,
        ty::Adt(definition, _) if definition.is_struct() => definition
            .non_enum_variant()
            .fields
            .iter()
            .position(|definition| definition.name == field)?,
        _ => return None,
    };
    field_projection_index(tcx, ty, field)
}

fn field_projection_index<'tcx>(
    tcx: TyCtxt<'tcx>,
    ty: Ty<'tcx>,
    field: usize,
) -> Option<(u64, Ty<'tcx>, MemoryLayout)> {
    let field_ty = match ty.kind() {
        ty::Tuple(fields) => *fields.get(field)?,
        ty::Adt(definition, args) if definition.is_struct() => {
            definition.non_enum_variant().fields.iter().nth(field)?.ty(tcx, args).skip_norm_wip()
        }
        ty::Closure(_, args) => *args.as_closure().upvar_tys().get(field)?,
        _ => return None,
    };
    let layout = tcx.layout_of(ty::TypingEnv::fully_monomorphized().as_query_input(ty)).ok()?;
    Some((layout.fields.offset(field).bytes(), field_ty, memory_layout(tcx, field_ty)?))
}

fn hir_struct_type<'tcx>(tcx: TyCtxt<'tcx>, path: &hir::QPath<'_>) -> Option<Ty<'tcx>> {
    let hir::QPath::Resolved(_, path) = path else {
        return None;
    };
    let hir::def::Res::Def(DefKind::Struct, def_id) = path.res else {
        return None;
    };
    let ty = tcx.type_of(def_id).instantiate_identity().skip_norm_wip();
    (!ty.has_non_region_param()).then_some(ty)
}

/// The allocation of a frame slot of `layout`. The kernel addresses the frame
/// from the 8-byte aligned frame pointer, and a slot of `N` bytes that ends on
/// the frame pointer, or starts on a whole 8-byte slot, starts at the largest
/// power of two dividing `N`, up to 8, or at a greater one.
fn frame_slot(layout: MemoryLayout) -> MemoryLayout {
    let slot = if layout.bytes == 0 { 1 } else { (1_u64 << layout.bytes.trailing_zeros()).min(8) };
    MemoryLayout { align: layout.align.max(slot), ..layout }
}

fn effective_alignment(access: MemoryAccess) -> u64 {
    let fixed = if access.offset == 0 {
        access.allocation.align
    } else {
        access.allocation.align.min(1_u64 << access.offset.trailing_zeros())
    };
    if access.low == 0 && access.high == 0 {
        return fixed;
    }
    let low = if access.low == 0 { 1 << 63 } else { 1_u64 << access.low.trailing_zeros() };
    let variable = if access.low == access.high { low } else { low.min(access.stride) };
    fixed.min(variable)
}

fn disprove_invalid_pointer_layout(report: &mut Report, span: Span) {
    disprove(
        report,
        EBPF | XDP
            | VERILOG
            | LINUX_SAFE
            | STATIC_MEMORY
            | STATIC_MEMORY_UPPER
            | STATIC_CLOCK
            | ACCELERATOR
            | CUDA
            | DPA
            | PTX
            | P4,
        span,
        "this dereference exceeds its allocation extent or violates its pointee alignment",
    );
    report.cycles = None;
}

fn disprove_invalid_pointer_write(report: &mut Report, span: Span) {
    disprove(
        report,
        EBPF | XDP
            | VERILOG
            | LINUX_SAFE
            | STATIC_MEMORY
            | STATIC_MEMORY_UPPER
            | STATIC_CLOCK
            | ACCELERATOR
            | CUDA
            | DPA
            | PTX
            | P4,
        span,
        "this write does not originate from compiler-proven mutable memory",
    );
    report.cycles = None;
}

fn known_primitive_value(ty: Ty<'_>) -> bool {
    matches!(ty.kind(), ty::Bool | ty::Char | ty::Int(_) | ty::Uint(_))
}

fn reject_float_type<'tcx>(tcx: TyCtxt<'tcx>, report: &mut Report, span: Span, ty: Ty<'tcx>) {
    if contains_float(tcx, ty) {
        disprove(
            report,
            EBPF | XDP | VERILOG | LINUX_SAFE | P4,
            span,
            "floating-point values are not admitted by the eBPF/XDP/P4 integer subset",
        );
    }
}

fn reject_pointer_accelerators_type<'tcx>(
    tcx: TyCtxt<'tcx>,
    report: &mut Report,
    span: Span,
    ty: Ty<'tcx>,
) {
    match (TypeInspection { tcx, ty }).pointer_layout() {
        PointerLayout::Addressless => {}
        PointerLayout::ContainsPointer => disprove(
            report,
            POINTER_ACCELERATORS,
            span,
            "pointer values are not admitted by pointer-accelerator lowering",
        ),
        PointerLayout::Unresolved => defer(
            report,
            POINTER_ACCELERATORS,
            span,
            "this value has no concrete field-by-field accelerator layout",
        ),
    }
}

/// The report of a callable a property marker names. Every property and
/// every architecture of the markers naming one callable read this one report,
/// which the global caches keep.
fn analyze_root<'tcx>(tcx: TyCtxt<'tcx>, instance: Instance<'tcx>) -> Option<Report> {
    if let Some(reports) = tcx.caches.extension_instances.lock().get(&(std::any::TypeId::of::<RootReports>(), instance)) {
        return reports.downcast_ref::<RootReports>().and_then(|reports| reports.root);
    }
    if std::env::var_os("POLYASM_TRACE_ANALYSIS").is_some() {
        eprintln!("PolyASM analysis: {}", tcx.def_path_str(instance.def_id()));
    }
    let mut visiting = Visiting::default();
    let report = analyze(tcx, instance, &mut visiting).map(|mut report| {
        // `insn_processed`: the walk of the program and the one walk of each
        // global function it calls count together.
        let processed = visiting
            .processed
            .values()
            .fold(report.processed, |total, processed| total.saturating_add(*processed));
        if processed > LINUX_MAX_PROCESSED {
            defer(
                &mut report,
                XDP | LINUX_SAFE,
                tcx.def_span(instance.def_id()),
                "this instruction-visit upper bound exceeds 1000000 while the kernel's actual exploration remains open",
            );
        }
        if std::env::var_os("POLYASM_TRACE_ANALYSIS").is_some() {
            eprintln!("PolyASM program rules: {}", tcx.def_path_str(instance.def_id()));
        }
        check_program_type(tcx, instance, &mut report, false);
        if std::env::var_os("POLYASM_TRACE_ANALYSIS").is_some() {
            eprintln!("PolyASM completed: {}", tcx.def_path_str(instance.def_id()));
        }
        report
    });
    tcx.caches.extension_instances.lock().insert(
        (std::any::TypeId::of::<RootReports>(), instance),
        rustc_data_structures::sync::IntoDynSyncSend(Box::new(RootReports {
            root: report,
            exhaustive: None,
            runtime_rules: visiting.runtime_rules,
            runtime_alu: None,
        })),
    );
    report
}

/// The reports of one callable the global caches keep: the report of its
/// paths, and the report of the paths some input takes where a reading over
/// every input settles them.
#[derive(Copy, Clone)]
struct RootReports {
    root: Option<Report>,
    exhaustive: Option<Option<Report>>,
    runtime_rules: bool,
    runtime_alu: Option<Option<Report>>,
}

/// The report that settles `capability` for the callable `instance`. Yosys
/// proves each assertion of a design over every input (`sat -prove`,
/// `equiv_simple`, `equiv_status -assert`), so the Verilog lane reads the
/// paths some input takes: where the report of the paths of the body leaves
/// the lane short and a reading over every input settles the body, the lane
/// reads the report of the blocks some input reaches and of the assertions
/// every input holds.
fn capability_report<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    capability: u32,
) -> Option<Report> {
    let report = analyze_root(tcx, instance)?;
    if capability == EBPF {
        let cached = tcx.caches.extension_instances.lock()
            .get(&(std::any::TypeId::of::<RootReports>(), instance))
            .and_then(|reports| reports.downcast_ref::<RootReports>())
            .copied();
        if let Some(cached) = cached && cached.runtime_rules {
            if let Some(runtime) = cached.runtime_alu { return runtime; }
            // The execution lane reads masked shifts and actual callback runs.
            // Linux properties retain their independent transfer and caller bypass.
            let mut visiting = Visiting::runtime_alu();
            let runtime = analyze(tcx, instance, &mut visiting).map(|mut report| {
                check_program_type(tcx, instance, &mut report, true);
                report
            });
            if let Some(reports) = tcx.caches.extension_instances.lock()
                .get_mut(&(std::any::TypeId::of::<RootReports>(), instance))
                .and_then(|reports| reports.downcast_mut::<RootReports>())
            { reports.runtime_alu = Some(runtime); }
            return runtime;
        }
    }
    if capability != VERILOG || report.warrant(VERILOG) == Warrant::Proven {
        return Some(report);
    }
    Some(exhaustive_report(tcx, instance).unwrap_or(report))
}

/// The report of the paths some input of `instance` takes, which the global
/// caches keep beside the report of its paths.
fn exhaustive_report<'tcx>(tcx: TyCtxt<'tcx>, instance: Instance<'tcx>) -> Option<Report> {
    if let Some(exhaustive) = tcx
        .caches
        .extension_instances
        .lock()
        .get(&(std::any::TypeId::of::<RootReports>(), instance))
        .and_then(|reports| reports.downcast_ref::<RootReports>())
        .and_then(|reports| reports.exhaustive)
    {
        return exhaustive;
    }
    let report = exhaustive::evaluate(tcx, instance).and_then(|reached| {
        let mut visiting =
            Visiting { exhaustive: Some(std::rc::Rc::new(reached)), ..Visiting::default() };
        analyze(tcx, instance, &mut visiting)
    });
    if let Some(reports) = tcx
        .caches
        .extension_instances
        .lock()
        .get_mut(&(std::any::TypeId::of::<RootReports>(), instance))
        .and_then(|reports| reports.downcast_mut::<RootReports>())
    {
        reports.exhaustive = Some(report);
    }
    report
}

/// `get_func_proto` of the program type: the loader reads each helper the
/// program calls off the program type and the expected attach type of the
/// context the program takes, and a program that takes no context reads as a
/// program type its loader loads that answers each of them, where one does.
/// `check_attach_btf_id` reads the program type of a program that loads with
/// `BPF_F_SLEEPABLE` the same way, and `check_map_prog_compatibility` reads
/// each map the program names.
fn check_program_type<'tcx>(tcx: TyCtxt<'tcx>, instance: Instance<'tcx>, report: &mut Report, runtime_alu: bool) {
    if let Some(issue) = initialization::check(tcx, instance, runtime_alu) {
        let reject = if issue.certain { disprove } else { defer };
        reject(
            report,
            issue.capabilities,
            issue.span,
            "this read requires initialized bytes on every reachable path",
        );
    }
    // `check_map_prog_compatibility` of each map the program names.
    if let Some(reason) = kernel::map_compatibility(report.maps, report.sleepable.is_some()) {
        disprove(report, XDP | LINUX_SAFE, tcx.def_span(instance.def_id()), reason);
    }
    if report.arenas {
        disprove(
            report,
            XDP | LINUX_SAFE,
            tcx.def_span(instance.def_id()),
            "Only one arena per program",
        );
    }
    // `check_max_stack_depth_subprog`: a local function that holds a tail
    // call stands below frames of fewer than 256 bytes, so the 33 jumps of a
    // chain stay inside 8 KiB of stack.
    if report.tail_call
        && tail_call_frames(tcx, instance, &mut FxHashMap::default())
            .above
            .is_some_and(|above| above >= LINUX_TAIL_CALL_STACK_BYTES)
    {
        disprove(
            report,
            XDP | LINUX_SAFE,
            tcx.def_span(instance.def_id()),
            "tail_calls are not allowed when call stack of previous frames is too large",
        );
    }
    // `check_resource_leak` of the regions the program opens through kfuncs.
    if let Some(ended) = regions::check(tcx, instance, report.sleepable.is_some()) {
        disprove(report, XDP | LINUX_SAFE, ended.span, ended.reason);
    }
    if report.helper.is_none() && report.sleepable.is_none() {
        return;
    }
    let body = tcx.instance_mir(instance.def);
    let context = body.args_iter().find_map(|argument| {
        match *monomorphize(tcx, instance, body.local_decls[argument].ty).kind() {
            ty::Ref(_, pointee, _) => memory_layout(tcx, pointee)
                .and_then(|layout| kernel::context(tcx, pointee, layout.bytes)),
            _ => None,
        }
    });
    if let Some(failure) = report.helper
        && !kernel::offers(&report.helpers, context, report.loader, report.sleepable.is_some())
    {
        disprove(report, XDP | LINUX_SAFE, failure.span, failure.reason);
    }
    // `check_attach_btf_id`: the program type and the expected attach type of
    // a program that loads with `BPF_F_SLEEPABLE` take it.
    if let Some(failure) = report.sleepable
        && !kernel::offers(&report.helpers, context, report.loader, true)
    {
        disprove(report, XDP | LINUX_SAFE, failure.span, failure.reason);
    }
}

/// Records the maps the source of a body names through a `ld_imm64` of a map
/// (`BPF_PSEUDO_MAP_FD`, `BPF_PSEUDO_MAP_VALUE`): every constant of the body
/// that points into a static of a map, on every path, one bit per entry of
/// `enum bpf_map_type`, and each arena among them (`prog->aux->arena`). A
/// body that names an arena asks `CAP_BPF` and `CAP_PERFMON` of its loader
/// (`check_map_prog_compatibility`).
fn named_maps<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    report: &mut Report,
) {
    struct Maps<'a, 'tcx> {
        tcx: TyCtxt<'tcx>,
        instance: Instance<'tcx>,
        report: &'a mut Report,
    }

    impl<'tcx> MirVisitor<'tcx> for Maps<'_, 'tcx> {
        fn visit_const_operand(
            &mut self,
            constant: &rustc_middle::mir::ConstOperand<'tcx>,
            _: Location,
        ) {
            let span = constant.span;
            let constant = monomorphize(self.tcx, self.instance, constant.const_);
            if let Some(Scalar::Ptr(pointer, _)) =
                constant.try_eval_scalar(self.tcx, ty::TypingEnv::fully_monomorphized())
                && let Some(GlobalAlloc::Static(def_id)) =
                    self.tcx.try_get_global_alloc(pointer.prov_and_relative_offset().0.alloc_id())
                && let Some(map) = kernel::map(self.tcx, def_id)
            {
                self.report.maps |= map.type_bit();
                if map.is_arena() {
                    self.report.name_arena(def_id);
                    require(
                        self.report,
                        kernel::CAP_BPF | kernel::CAP_PERFMON,
                        span,
                        "CAP_BPF and CAP_PERFMON are required to use arena",
                    );
                }
            }
        }
    }

    Maps { tcx, instance, report }.visit_body(body);
}

/// MIR uses and address-taken storage determine which locals cross an edge.
/// The result depends on the body, and all scalar and memory walks share it.
struct LiveLocals(std::sync::Arc<[rustc_index::bit_set::DenseBitSet<Local>]>);

fn live_locals<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
) -> std::sync::Arc<[rustc_index::bit_set::DenseBitSet<Local>]> {
    use rustc_mir_dataflow::Analysis;
    let key = (std::any::TypeId::of::<LiveLocals>(), instance);
    if let Some(stored) = tcx.caches.extension_instances.lock().get(&key)
        .and_then(|stored| stored.downcast_ref::<LiveLocals>()) {
        return stored.0.clone();
    }
    let borrowed = borrowed_locals(body);
    let mut cursor = rustc_mir_dataflow::impls::MaybeLiveLocals
        .iterate_to_fixpoint(tcx, body, None).into_results_cursor(body);
    let live: std::sync::Arc<[_]> = body.basic_blocks.indices().map(|block| {
        cursor.seek_to_block_start(block);
        let mut live = cursor.get().clone();
        for local in body.args_iter().chain(borrowed.iter().copied()) { live.insert(local); }
        live
    }).collect();
    tcx.caches.extension_instances.lock().insert(key,
        rustc_data_structures::sync::IntoDynSyncSend(Box::new(LiveLocals(live.clone()))));
    live
}

/// The bodies the call chain of one reading holds open, and the report of
/// each callee the reading reads under each set of argument facts.
#[derive(Default)]
struct Visiting<'tcx> {
    runtime_rules: bool,
    open: FxHashSet<DefId>,
    /// All callee reads of this root share scalar summaries and work accounting.
    bounds: std::rc::Rc<bounds::Context<'tcx>>,
    /// The reads a body the call chain holds open cut short. A callee report
    /// whose reading took none of them holds under every call chain.
    cut: u64,
    callees: FxHashMap<(Instance<'tcx>, Facts<'tcx>), Report>,
    /// The report of each global function the reading reads, which the
    /// kernel checks once against its prototype alone.
    globals: FxHashMap<Instance<'tcx>, Report>,
    /// The instructions the walk of each global function the reading reads
    /// visits, its own walk alone: `do_check_subprogs` walks each global
    /// function of the program once, and `insn_processed` adds every walk of
    /// the program up against `BPF_COMPLEXITY_LIMIT_INSNS`.
    processed: FxIndexMap<Instance<'tcx>, u64>,
    /// The timer callbacks the call chain walks, each with the registers it
    /// takes ([`check_callback`]).
    armed: Vec<(Instance<'tcx>, Vec<MemoryProvenance>)>,
    /// The blocks and assertions a reading over every input of the root
    /// settles, which the Verilog lane reads (`sat -prove`).
    exhaustive: Option<std::rc::Rc<exhaustive::Reached<'tcx>>>,
}

impl<'tcx> Visiting<'tcx> {
    fn runtime_alu() -> Self {
        Self { bounds: std::rc::Rc::new(bounds::Context::runtime_alu()), ..Self::default() }
    }
}

/// The facts a caller passes to a callee: the discriminant, the memory
/// provenance and the scalar value of each argument, and the packet and
/// byte-slice facts of the call.
#[derive(Clone, Eq, Hash, PartialEq)]
struct Facts<'tcx> {
    functions: Vec<Option<Vec<Instance<'tcx>>>>,
    discriminants: Vec<Option<u128>>,
    /// The immediate each argument holds where the caller passes a constant
    /// integer, or an immediate it takes itself, in argument order.
    immediates: Vec<Option<u128>>,
    provenance: Vec<MemoryProvenance>,
    packet: Option<packet::Arguments>,
    slices: Option<slices::Arguments>,
    values: Option<bounds::Arguments>,
}

#[derive(Clone, Copy)]
struct CallInput {
    argument: usize,
    field: Option<usize>,
}

/// RustCall passes the closure environment followed by one tuple. The
/// closure body takes that environment followed by each outer tuple field.
fn call_inputs<'tcx>(
    tcx: TyCtxt<'tcx>,
    callee: Instance<'tcx>,
    called: DefId,
    count: usize,
) -> Option<Vec<CallInput>> {
    if matches!(callee.def, ty::InstanceKind::Item(_))
        && tcx.def_kind(callee.def_id()) == DefKind::Closure
        && called != callee.def_id()
        && tcx.fn_sig(called).skip_binder().abi() == rustc_abi::ExternAbi::RustCall
    {
        let fields = callee.args.as_closure().sig().skip_binder().inputs()[0]
            .tuple_fields()
            .len();
        if count != 2 || tcx.instance_mir(callee.def).arg_count != fields + 1 {
            return None;
        }
        Some(
            std::iter::once(CallInput { argument: 0, field: None })
                .chain((0..fields).map(|field| CallInput {
                    argument: 1,
                    field: Some(field),
                }))
                .collect(),
        )
    } else {
        Some((0..count).map(|argument| CallInput { argument, field: None }).collect())
    }
}

fn call_operands<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    arguments: &[rustc_span::Spanned<Operand<'tcx>>],
    inputs: &[CallInput],
) -> Option<Vec<rustc_span::Spanned<Operand<'tcx>>>> {
    inputs
        .iter()
        .map(|input| {
            let argument = arguments.get(input.argument)?;
            let Some(field) = input.field else { return Some(argument.clone()); };
            let ty = monomorphize(tcx, instance, argument.node.ty(&body.local_decls, tcx));
            let ty::Tuple(fields) = ty.kind() else { return None; };
            let field_ty = *fields.get(field)?;
            let projection = [ProjectionElem::Field(rustc_abi::FieldIdx::from_usize(field), field_ty)];
            let node = match &argument.node {
                Operand::Copy(place) => Operand::Copy(place.project_deeper(&projection, tcx)),
                Operand::Move(place) => Operand::Move(place.project_deeper(&projection, tcx)),
                _ => return None,
            };
            Some(rustc_span::Spanned { node, span: argument.span })
        })
        .collect()
}

impl<'tcx> Facts<'tcx> {
    fn for_call(self, inputs: &[CallInput]) -> Self {
        Self {
            functions: inputs.iter().map(|input| {
                input.field.is_none()
                    .then(|| self.functions.get(input.argument).cloned().flatten())
                    .flatten()
            }).collect(),
            discriminants: inputs
                .iter()
                .map(|input| input.field.is_none()
                    .then(|| self.discriminants.get(input.argument).copied().flatten())
                    .flatten())
                .collect(),
            immediates: inputs
                .iter()
                .map(|input| input.field.is_none()
                    .then(|| self.immediates.get(input.argument).copied().flatten())
                    .flatten())
                .collect(),
            provenance: inputs
                .iter()
                .map(|input| {
                    if input.field.is_none() {
                        self.provenance.get(input.argument).copied().unwrap_or(MemoryProvenance::Unknown)
                    } else {
                        MemoryProvenance::Unknown
                    }
                })
                .collect(),
            packet: self.packet.map(|arguments| arguments.remap(inputs)),
            slices: self.slices.map(|arguments| arguments.remap(inputs)),
            values: self.values.map(|arguments| arguments.remap(inputs)),
        }
    }
}

/// The report of a callee under the facts its caller passes. A callee the
/// reading already read under the same facts answers the same report.
fn analyze_callee<'tcx>(
    tcx: TyCtxt<'tcx>,
    callee: Instance<'tcx>,
    mut facts: Facts<'tcx>,
    visiting: &mut Visiting<'tcx>,
) -> Option<Report> {
    if matches!(callee.def, ty::InstanceKind::Item(_))
        && !tcx.is_foreign_item(callee.def_id())
        && tcx.intrinsic(callee.def_id()).is_none()
    {
        let used = used_arguments(tcx.instance_mir(callee.def));
        for (index, used) in used.iter().enumerate() {
            if !used {
                if let Some(value) = facts.functions.get_mut(index) { *value = None; }
                if let Some(value) = facts.discriminants.get_mut(index) { *value = None; }
                if let Some(value) = facts.immediates.get_mut(index) { *value = None; }
                if let Some(value) = facts.provenance.get_mut(index) { *value = MemoryProvenance::Unknown; }
            }
        }
        if let Some(arguments) = &mut facts.packet { arguments.retain_used(&used); }
        if let Some(arguments) = &mut facts.slices { arguments.retain_used(&used); }
        if let Some(arguments) = &mut facts.values { arguments.retain_used(&used); }
    }
    let key = (callee, facts);
    if let Some(report) = visiting.callees.get(&key) {
        return Some(*report);
    }
    let cut = visiting.cut;
    let (_, facts) = &key;
    let report = analyze_mir(MirAnalysis {
        argument_functions: Some(&facts.functions),
        argument_discriminants: Some(&facts.discriminants),
        argument_immediates: Some(&facts.immediates),
        argument_provenance: Some(&facts.provenance),
        instance: callee,
        packet_arguments: facts.packet.as_ref(),
        selection: None,
        slice_arguments: facts.slices.as_ref(),
        tcx,
        values: facts.values.as_ref(),
        visiting,
    })?;
    if visiting.cut == cut {
        visiting.callees.insert(key, report);
    }
    Some(report)
}

/// The report of a global function, read the way the kernel reads it once
/// for every argument its prototype admits (`do_check_common` of the
/// subprogram): each argument takes the facts a program takes from its
/// loader.
fn analyze_global<'tcx>(
    tcx: TyCtxt<'tcx>,
    callee: Instance<'tcx>,
    visiting: &mut Visiting<'tcx>,
) -> Option<Report> {
    if let Some(report) = visiting.globals.get(&callee) {
        return Some(*report);
    }
    let cut = visiting.cut;
    let mut report = analyze(tcx, callee, visiting)?;
    visiting.processed.insert(callee, report.processed);
    // The kernel checks a global function on its own, from zero regions, in
    // the program it belongs to, which may load with `BPF_F_SLEEPABLE`.
    if let Some(ended) = regions::check(tcx, callee, true) {
        disprove(&mut report, XDP | LINUX_SAFE, ended.span, ended.reason);
    }
    if visiting.cut == cut {
        visiting.globals.insert(callee, report);
    }
    Some(report)
}

/// Checks the arguments of a call of a global function against the prototype
/// alone (`btf_check_func_arg_match`): a scalar for a scalar, the unmoved
/// context for a reference or a pointer to the context, and for every other
/// pointer memory of the size of its pointee that the function may read and
/// write (`check_mem_reg`), a frame slot or a writable map value, and for a
/// raw pointer null as well (`register_is_null`). The function answers a
/// scalar or nothing.
fn check_global_call<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    location: Location,
    callee: Instance<'tcx>,
    args: &[rustc_span::Spanned<Operand<'tcx>>],
    provenance: &Locals<MemoryProvenance>,
    report: &mut Report,
    span: Span,
) {
    let callee_body = tcx.instance_mir(callee.def);
    let scalar = |ty: Ty<'tcx>| matches!(ty.kind(), ty::Int(_) | ty::Uint(_) | ty::Bool | ty::Char);
    let answer = monomorphize(tcx, callee, callee_body.local_decls[RETURN_PLACE].ty);
    if !scalar(answer) && !answer.is_unit() {
        disprove(
            report,
            XDP | LINUX_SAFE,
            span,
            "a global function answers a scalar or nothing alone",
        );
    }
    if args.len() != callee_body.arg_count {
        disprove(
            report,
            XDP | LINUX_SAFE,
            span,
            "this call passes an argument count other than the prototype of the global function",
        );
        return;
    }
    for (argument, parameter) in args.iter().zip(callee_body.args_iter()) {
        let ty = monomorphize(tcx, callee, callee_body.local_decls[parameter].ty);
        let passed = monomorphize(tcx, instance, argument.node.ty(&body.local_decls, tcx));
        let access = operand_memory_provenance(tcx, instance, &argument.node, provenance).access();
        let admitted = match *ty.kind() {
            _ if scalar(ty) => scalar(passed),
            ty::Ref(_, pointee, _) if kernel::is_context(tcx, pointee) => {
                access.is_some_and(|access| {
                    matches!(access.region, Region::Context(_))
                        && access.offset == 0
                        && access.low == 0
                        && access.high == 0
                })
            }
            // A pointer of the context type of the program reads `PTR_TO_CTX`
            // (`btf_is_prog_ctx_type`) and takes the unmoved context of that
            // type.
            ty::RawPtr(pointee, _) if kernel::is_context(tcx, pointee) => {
                let context = memory_layout(tcx, pointee)
                    .and_then(|layout| kernel::context(tcx, pointee, layout.bytes));
                access.is_some_and(|access| {
                    context.is_some_and(|context| access.region == Region::Context(context))
                        && access.offset == 0
                        && access.low == 0
                        && access.high == 0
                })
            }
            // A reference takes a pointer the kernel holds non-null
            // (`__arg_nonnull`), and a raw pointer admits null as well.
            ty::Ref(..)
                if access.is_some_and(|access| access.null.is_some_and(|null| !null.elided)) =>
            {
                false
            }
            // `check_mem_reg`: a raw pointer to a type of known size takes the
            // memory of its pointee or null (`ARG_PTR_TO_MEM | PTR_MAYBE_NULL`
            // of `btf_prepare_func_args`), and the kernel admits a register it
            // holds at zero before it reads the memory (`register_is_null`).
            // A byte pointer spells an untyped pointer and a kernel struct a
            // BTF object, whose arguments the prototype types apart.
            ty::RawPtr(pointee, _)
                if !kernel::is_kernel_object(tcx, pointee)
                    && !matches!(pointee.kind(), ty::Uint(ty::UintTy::U8))
                    && (null_operand(tcx, instance, body, location, &argument.node)
                        || operand_memory_provenance(tcx, instance, &argument.node, provenance)
                            == MemoryProvenance::Null) =>
            {
                true
            }
            ty::Ref(_, pointee, _) | ty::RawPtr(pointee, _) => memory_layout(tcx, pointee)
                .is_some_and(|layout| {
                    layout.bytes > 0
                        && access.is_some_and(|access| {
                            let (low, high) = access.extent();
                            !access.address_only
                                && low >= 0
                                && high + i128::from(layout.bytes)
                                    <= i128::from(access.allocation.bytes)
                                && match access.region {
                                    Region::Stack => true,
                                    Region::Value => access.writable,
                                    Region::Fields | Region::Context(_) | Region::Socket(_) => {
                                        false
                                    }
                                }
                        })
                }),
            _ => false,
        };
        if !admitted {
            disprove(
                report,
                XDP | LINUX_SAFE,
                argument.span,
                "this argument falls outside the prototype of the global function, which the Linux verifier ends",
            );
        }
    }
}

fn analyze<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    visiting: &mut Visiting<'tcx>,
) -> Option<Report> {
    analyze_mir(MirAnalysis {
        argument_functions: None,
        argument_discriminants: None,
        argument_immediates: None,
        argument_provenance: None,
        instance,
        packet_arguments: None,
        selection: None,
        slice_arguments: None,
        tcx,
        values: None,
        visiting,
    })
}

/// Reachability after substituting this instance's concrete type arguments.
/// Generic sysroot MIR still contains branches such as `T::IS_ZST`, the
/// session-dependent runtime checks and the undefined-behavior checks, which
/// answer false (`runtime_checks`). Their unreachable arms stay outside the
/// generated callable. Facts deliberately remain block-local: a value from
/// one predecessor stays silent about a condition reached through another
/// predecessor.
fn instantiated_reachable_blocks<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    discriminants: &[Option<u128>],
) -> FxHashSet<BasicBlock> {
    let mut reachable = FxHashSet::default();
    let mut pending = vec![rustc_middle::mir::START_BLOCK];
    while let Some(block) = pending.pop() {
        if !reachable.insert(block) {
            continue;
        }
        let data = &body.basic_blocks[block];
        let mut known_boolean = Locals::new(body.local_decls.len());
        let mut known_nonzero = Locals::new(body.local_decls.len());
        let mut known_discriminant = Locals::new(body.local_decls.len());
        let unknown_provenance = Locals::new(body.local_decls.len());
        for statement in &data.statements {
            match &statement.kind {
                StatementKind::Assign(assignment) => {
                    let (destination, value) = &**assignment;
                    if rvalue_moves_value(value) || !destination.projection.is_empty() {
                        known_boolean.open_all();
                        known_nonzero.open_all();
                        known_discriminant.open_all();
                    } else {
                        // An argument the body never writes keeps the
                        // discriminant its caller passed.
                        known_discriminant.set(
                            destination.local.as_usize(),
                            match value {
                                Rvalue::Discriminant(place) if place.projection.is_empty() => {
                                    discriminants[place.local.as_usize()]
                                }
                                _ => None,
                            },
                        );
                        let boolean = known_boolean_rvalue(
                            tcx,
                            instance,
                            value,
                            &unknown_provenance,
                            &known_boolean,
                            &known_nonzero,
                        );
                        known_boolean.set(destination.local.as_usize(), boolean);
                        let nonzero = known_nonzero_rvalue(tcx, instance, value, &known_nonzero);
                        known_nonzero.set(destination.local.as_usize(), nonzero);
                    }
                }
                StatementKind::StorageLive(local) | StatementKind::StorageDead(local) => {
                    known_boolean.set(local.as_usize(), None);
                    known_nonzero.set(local.as_usize(), None);
                    known_discriminant.set(local.as_usize(), None);
                }
                _ => {}
            }
        }
        if let TerminatorKind::SwitchInt { discr, targets } = &data.terminator().kind {
            let value = known_bool_operand(tcx, instance, discr, &known_boolean, &Locals::new(0))
                .map(u128::from)
                .or_else(|| constant_integer(tcx, instance, discr).map(|(value, _, _)| value))
                .or_else(|| match discr {
                    Operand::Copy(place) | Operand::Move(place) if place.projection.is_empty() => {
                        known_discriminant[place.local.as_usize()]
                    }
                    _ => None,
                });
            if let Some(value) = value {
                pending.push(targets.target_for_value(value));
                continue;
            }
        }
        pending.extend(data.terminator().successors());
    }
    reachable
}

/// The discriminant each argument local holds through the whole body: the one
/// its caller passed, kept where the body never writes or borrows that local.
fn fixed_argument_discriminants(
    body: &Body<'_>,
    argument_discriminants: Option<&[Option<u128>]>,
) -> Vec<Option<u128>> {
    let mut discriminants = vec![None; body.local_decls.len()];
    let Some(argument_discriminants) = argument_discriminants else {
        return discriminants;
    };
    let mut written = ArgumentWrites::default();
    written.visit_body(body);
    for (index, local) in body.args_iter().enumerate() {
        if !written.locals.contains(&local) {
            discriminants[local.as_usize()] = argument_discriminants.get(index).copied().flatten();
        }
    }
    discriminants
}

/// The immediate an argument holds: the integer literal the source spells at
/// the argument (`spelled`), or the immediate of the unwritten argument it
/// reads. An argument that names a variable reads a register, whatever
/// constant the optimizer folds into it.
fn immediate(
    operand: &Operand<'_>,
    spelled: Option<u128>,
    immediates: &[Option<u128>],
) -> Option<u128> {
    match operand {
        Operand::Copy(place) | Operand::Move(place) if place.projection.is_empty() => {
            immediates.get(place.local.as_usize()).copied().flatten().or(spelled)
        }
        Operand::Copy(_) | Operand::Move(_) | Operand::Constant(_) | Operand::RuntimeChecks(_) => {
            spelled
        }
    }
}

/// The integer literal each call of a body spells at each argument, keyed by
/// the span of the call (`fn_span`), the receiver of a method call first:
/// the immediates of the source, which the optimized body keeps apart from a
/// folded variable nowhere else.
fn literal_arguments(tcx: TyCtxt<'_>, def_id: DefId) -> FxHashMap<Span, Vec<Option<u128>>> {
    struct Literals(FxHashMap<Span, Vec<Option<u128>>>);

    impl<'v> Visitor<'v> for Literals {
        fn visit_expr(&mut self, expression: &'v hir::Expr<'v>) {
            let literal = |argument: &hir::Expr<'_>| match argument.kind {
                hir::ExprKind::Lit(literal) => match literal.node {
                    ast::LitKind::Int(value, _) => Some(value.get()),
                    _ => None,
                },
                _ => None,
            };
            match expression.kind {
                hir::ExprKind::Call(_, arguments) => {
                    self.0.insert(expression.span, arguments.iter().map(literal).collect());
                }
                hir::ExprKind::MethodCall(_, receiver, arguments, span) => {
                    self.0.insert(
                        span,
                        std::iter::once(literal(receiver))
                            .chain(arguments.iter().map(literal))
                            .collect(),
                    );
                }
                _ => {}
            }
            intravisit::walk_expr(self, expression);
        }
    }

    let mut literals = Literals(FxHashMap::default());
    if let Some(local) = def_id.as_local()
        && let Some(body) = tcx.hir_maybe_body_owned_by(local)
    {
        literals.visit_body(body);
    }
    literals.0
}

/// Whether `def_id` is an integer division or remainder of core, whose
/// second argument holds the divisor.
fn is_integer_division(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    tcx.crate_name(def_id.krate) == sym::core
        && tcx.trait_of_assoc(def_id).is_none()
        && matches!(
            tcx.item_name(def_id).as_str(),
            "checked_div"
                | "checked_rem"
                | "wrapping_div"
                | "wrapping_rem"
                | "overflowing_div"
                | "overflowing_rem"
                | "saturating_div"
                | "strict_div"
                | "strict_rem"
                | "div_euclid"
                | "rem_euclid"
                | "checked_div_euclid"
                | "checked_rem_euclid"
                | "wrapping_div_euclid"
                | "wrapping_rem_euclid"
                | "div_ceil"
                | "div_floor"
        )
}

#[derive(Default)]
struct ArgumentWrites {
    locals: FxHashSet<Local>,
}

impl<'tcx> MirVisitor<'tcx> for ArgumentWrites {
    fn visit_local(&mut self, local: Local, context: PlaceContext, _: Location) {
        if context.is_mutating_use() || context.is_borrow() || context.is_address_of() {
            self.locals.insert(local);
        }
    }
}

/// The discriminant of one payload-free enum constant, read through its
/// direct tag.
fn constant_discriminant<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    operand: &Operand<'tcx>,
) -> Option<u128> {
    let Operand::Constant(constant) = operand else {
        return None;
    };
    let constant = monomorphize(tcx, instance, constant.const_);
    let ty = constant.ty();
    let ty::Adt(definition, _) = ty.kind() else {
        return None;
    };
    if !definition.is_enum() || !definition.is_payloadfree() {
        return None;
    }
    let environment = ty::TypingEnv::fully_monomorphized();
    let layout = tcx.layout_of(environment.as_query_input(ty)).ok()?;
    match &layout.variants {
        rustc_abi::Variants::Single { index } => {
            Some(definition.discriminant_for_variant(tcx, *index).val)
        }
        rustc_abi::Variants::Multiple {
            tag, tag_encoding: rustc_abi::TagEncoding::Direct, ..
        } => {
            let bits = constant.try_eval_bits(tcx, environment)?;
            let size = tag.size(&tcx);
            definition
                .discriminants(tcx)
                .find(|(_, discriminant)| size.truncate(discriminant.val) == bits)
                .map(|(_, discriminant)| discriminant.val)
        }
        _ => None,
    }
}

#[derive(Copy, Clone, Eq, Hash, PartialEq)]
struct DependencyPoint {
    before: usize,
    block: BasicBlock,
    local: Local,
}

#[derive(Default)]
struct LocalDefinitions {
    locals: FxHashSet<Local>,
}

impl<'tcx> MirVisitor<'tcx> for LocalDefinitions {
    fn visit_local(&mut self, local: Local, context: PlaceContext, _: Location) {
        if context.is_place_assignment() {
            self.locals.insert(local);
        }
    }
}

#[derive(Default)]
struct LocalUses {
    locals: FxHashSet<Local>,
}

fn used_arguments(body: &Body<'_>) -> Vec<bool> {
    struct Uses(Vec<bool>);
    impl<'tcx> MirVisitor<'tcx> for Uses {
        fn visit_local(&mut self, local: Local, context: PlaceContext, _: Location) {
            if context.is_use()
                && let Some(index) = local.as_usize().checked_sub(1)
                && let Some(used) = self.0.get_mut(index)
            {
                *used = true;
            }
        }
    }
    let mut uses = Uses(vec![false; body.arg_count]);
    uses.visit_body(body);
    uses.0
}

impl<'tcx> MirVisitor<'tcx> for LocalUses {
    fn visit_local(&mut self, local: Local, context: PlaceContext, _: Location) {
        if context.is_use() && !context.is_place_assignment() {
            self.locals.insert(local);
        }
    }
}

fn defines_local(statement: &Statement<'_>, location: Location, local: Local) -> bool {
    let mut definitions = LocalDefinitions::default();
    definitions.visit_statement(statement, location);
    definitions.locals.contains(&local)
}

fn terminator_defines_local(terminator: &Terminator<'_>, location: Location, local: Local) -> bool {
    let mut definitions = LocalDefinitions::default();
    definitions.visit_terminator(terminator, location);
    definitions.locals.contains(&local)
}

fn statement_partially_defines(statement: &Statement<'_>, local: Local) -> bool {
    match &statement.kind {
        StatementKind::Assign(assignment) => {
            assignment.0.local == local && !assignment.0.projection.is_empty()
        }
        StatementKind::SetDiscriminant { place, .. } => place.local == local,
        _ => false,
    }
}

fn enqueue_statement_dependencies(
    statement: &Statement<'_>,
    location: Location,
    pending: &mut VecDeque<DependencyPoint>,
) {
    let mut uses = LocalUses::default();
    uses.visit_statement(statement, location);
    enqueue_dependencies(uses, location, pending);
}

fn enqueue_terminator_dependencies(
    terminator: &Terminator<'_>,
    location: Location,
    pending: &mut VecDeque<DependencyPoint>,
) {
    let mut uses = LocalUses::default();
    uses.visit_terminator(terminator, location);
    enqueue_dependencies(uses, location, pending);
}

fn enqueue_dependencies(
    uses: LocalUses,
    location: Location,
    pending: &mut VecDeque<DependencyPoint>,
) {
    for local in sorted_locals(&uses.locals) {
        pending.push_back(DependencyPoint {
            before: location.statement_index,
            block: location.block,
            local,
        });
    }
}

#[allow(rustc::potential_query_instability)]
fn sorted_locals(locals: &FxHashSet<Local>) -> Vec<Local> {
    // Iteration order of the unordered set leaves the query result unchanged,
    // because every element is sorted by its stable MIR local index before the
    // worklist observes it.
    let mut locals = locals.iter().copied().collect::<Vec<_>>();
    locals.sort_unstable_by_key(|local| local.as_usize());
    locals
}

fn analyze_statement<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    selection: &PolyasmStatementSelection,
    visiting: &mut Visiting<'tcx>,
) -> Option<Report> {
    analyze_mir(MirAnalysis {
        argument_functions: None,
        argument_discriminants: None,
        argument_immediates: None,
        argument_provenance: None,
        instance,
        packet_arguments: None,
        selection: Some(selection),
        slice_arguments: None,
        tcx,
        values: None,
        visiting,
    })
}

fn memory_provenance_entries<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    argument_provenance: Option<&[MemoryProvenance]>,
    ranges: &bounds::Ranges<'_, 'tcx>,
    borrowed: &[Local],
) -> Vec<Option<Locals<MemoryProvenance>>> {
    let mut entries = vec![None; body.basic_blocks.len()];
    let mut initial = Locals::new(body.local_decls.len());
    // A guest function takes each pointer as a register its caller hands
    // over, and the core functions that load and store through a pointer
    // spell the one instruction that reads its offset.
    let core = tcx.crate_name(instance.def_id().krate) == sym::core;
    let global = argument_provenance.is_none() && kernel::is_global(tcx, instance.def_id());
    for (index, argument) in body.args_iter().enumerate() {
        let caller_allocation = |origin| {
            let first = argument_provenance.and_then(|inputs| {
                inputs.iter().position(|input| matches!(input,
                    MemoryProvenance::Proven { origin: other, .. } if *other == origin))
            }).unwrap_or(index);
            MemoryOrigin::CallerAllocation(Local::from_usize(first + 1))
        };
        let pointer = monomorphize(tcx, instance, body.local_decls[argument].ty);
        // The null a raw pointer a global function takes may hold.
        let mut null = None;
        // An `Option` of a reference holds null or the reference, the
        // nullable pointer a `Some` check settles.
        let reference = match *pointer.kind() {
            ty::Ref(_, pointee, mutability) => Some((pointee, mutability)),
            // A raw pointer to the program context that a body takes from its
            // loader, a global function among them, holds the context the
            // way a reference holds it: the kernel types a parameter of the
            // context type of the program `PTR_TO_CTX` (`btf_prepare_func_args`)
            // and checks the caller passes the context there.
            ty::RawPtr(pointee, mutability)
                if argument_provenance.is_none() && kernel::is_context(tcx, pointee) =>
            {
                Some((pointee, mutability))
            }
            // `btf_prepare_func_args`: a global function takes every other
            // pointer to a type of known size as null or the memory of that
            // size its caller lends (`ARG_PTR_TO_MEM | PTR_MAYBE_NULL`,
            // `mem_size`), each argument under a null identity of its own.
            // A byte pointer spells an untyped pointer of the source (`void
            // *`, `struct bpf_dynptr *`) and a kernel struct a BTF object,
            // whose kernel types the Rust type leaves open.
            ty::RawPtr(pointee, mutability)
                if global
                    && !kernel::is_kernel_object(tcx, pointee)
                    && !matches!(pointee.kind(), ty::Uint(ty::UintTy::U8))
                    && memory_layout(tcx, pointee).is_some_and(|layout| layout.bytes > 0) =>
            {
                null = Some(Null { id: ARGUMENT_NULL + index as u32, elided: false });
                Some((pointee, mutability))
            }
            _ => nullable_reference(tcx, pointer),
        };
        let Some((pointee, mutability)) = reference else {
            // A raw pointer argument holds the provenance its caller proved
            // for the passed operand. Fixed guest memory stays fixed, a frame
            // slot of a caller stays a frame slot, and every other allocation
            // reads as this argument's. The null the pointer may hold takes
            // the identity of the argument.
            let passed =
                match argument_provenance.and_then(|provenance| provenance.get(index).copied()) {
                    Some(MemoryProvenance::Proven { access, origin }) => MemoryProvenance::Proven {
                        access: MemoryAccess {
                            instruction: if core { access.instruction } else { None },
                            null: access
                                .null
                                .map(|null| Null { id: ARGUMENT_NULL + index as u32, ..null }),
                            ..access
                        },
                        // A map value keeps the map it belongs to
                        // (`reg->map_ptr`), which the callee reads off it.
                        origin: match origin {
                            MemoryOrigin::FixedStatic(_)
                            | MemoryOrigin::Constant(_)
                            | MemoryOrigin::MapValue(_)
                            | MemoryOrigin::KernelStruct(_) => origin,
                            MemoryOrigin::Local(_) | MemoryOrigin::CallerAllocation(_) => caller_allocation(origin),
                            MemoryOrigin::CallerStack => MemoryOrigin::CallerStack,
                            MemoryOrigin::Argument(_)
                            | MemoryOrigin::BranchMerged
                            | MemoryOrigin::ClosureEnvironment(_)
                            | MemoryOrigin::Kernel => MemoryOrigin::Argument(argument),
                        },
                    },
                    Some(MemoryProvenance::Null) => MemoryProvenance::Null,
                    Some(MemoryProvenance::Unknown) | None => MemoryProvenance::Unknown,
                };
            initial.set(argument.as_usize(), passed);
            continue;
        };
        // A reference to a frame slot of a caller stays a frame slot, and a
        // reference to the start of a static stays the static, a map among
        // them.
        let origin = match argument_provenance.and_then(|provenance| provenance.get(index)) {
            Some(MemoryProvenance::Proven {
                origin: origin @ (MemoryOrigin::Local(_) | MemoryOrigin::CallerAllocation(_)),
                ..
            }) => caller_allocation(*origin),
            Some(MemoryProvenance::Proven { origin: MemoryOrigin::CallerStack, .. }) => MemoryOrigin::CallerStack,
            Some(MemoryProvenance::Proven {
                origin: MemoryOrigin::FixedStatic(def_id),
                access,
            }) if access.extent() == (0, 0) => MemoryOrigin::FixedStatic(*def_id),
            Some(MemoryProvenance::Proven { origin: MemoryOrigin::Constant(alloc_id), .. }) => {
                MemoryOrigin::Constant(*alloc_id)
            }
            _ => MemoryOrigin::Argument(argument),
        };
        // A slice or a string reference, and a reference to a struct whose
        // tail is one, names the allocation its caller proved, from the place
        // the caller passed: its elements lie inside that allocation, the
        // length travels apart (`bounds`), and the kernel bounds each access
        // by the region the pointer names (`check_map_access`,
        // `check_stack_range_initialized`).
        if let ty::Slice(_) | ty::Str =
            tcx.struct_tail_for_codegen(pointee, ty::TypingEnv::fully_monomorphized()).kind()
        {
            if let Some(MemoryProvenance::Proven { access, .. }) =
                argument_provenance.and_then(|provenance| provenance.get(index)).copied()
                && let Some(layout) = memory_layout(tcx, pointee)
            {
                initial.set(
                    argument.as_usize(),
                    MemoryProvenance::Proven {
                        access: MemoryAccess {
                            address_only: false,
                            erased: None,
                            pointee: layout,
                            writable: mutability == hir::Mutability::Mut,
                            instruction: None,
                            null: None,
                            ..access
                        },
                        origin,
                    },
                );
                continue;
            }
        }
        let Some(layout) = memory_layout(tcx, pointee) else {
            continue;
        };
        // A Rust reference admits exactly one live, aligned pointee. Raw
        // pointers and dynamically sized references stay open-ended
        // here. Shared atomics permit writes to their UnsafeCell;
        // ordinary shared references remain read-only.
        let atomic = matches!(pointee.kind(), ty::Adt(definition, _)
            if tcx.is_diagnostic_item(sym::Atomic, definition.did()));
        // The reference names the region of the place its caller passed. A
        // body that takes it from its loader reads the program context
        // through its identity, a kernel struct through its identity as the
        // object whose fields the kernel admits one by one (`PTR_TO_BTF_ID`),
        // a nullable reference as the map value a lookup answers
        // (`PTR_TO_MAP_VALUE_OR_NULL`), and every other reference as the global
        // data the loader keeps in a map value (`BPF_PSEUDO_MAP_VALUE`) or the
        // memory of the size of its pointee a global function takes
        // (`PTR_TO_MEM`), each of which admits a load or a store of any width
        // inside it and starts on 8 bytes. A reference a caller passes keeps
        // the alignment the caller proved for the place.
        let passed = argument_provenance
            .and_then(|provenance| provenance.get(index))
            .and_then(|provenance| provenance.access());
        let region = match passed {
            Some(access) => access.region,
            None if kernel::is_kernel_object(tcx, pointee) => Region::Fields,
            None if !pointer.is_ref() && !pointer.is_raw_ptr() => Region::Value,
            None => {
                kernel::context(tcx, pointee, layout.bytes).map_or(Region::Value, Region::Context)
            }
        };
        let allocation = match passed {
            Some(access) => {
                MemoryLayout { align: layout.align.max(effective_alignment(access)), ..layout }
            }
            None if region == Region::Value && null.is_none() => {
                MemoryLayout { align: layout.align.max(MAP_VALUE_ALIGNMENT), ..layout }
            }
            None => layout,
        };
        initial.set(
            argument.as_usize(),
            MemoryProvenance::Proven {
                access: MemoryAccess {
                    address_only: false,
                    erased: None,
                    allocation,
                    offset: 0,
                    pointee: layout,
                    region,
                    writable: mutability == hir::Mutability::Mut || atomic,
                    low: 0,
                    high: 0,
                    stride: 1 << 63,
                    instruction: None,
                    null,
                },
                origin,
            },
        );
    }
    if argument_provenance.is_none()
        && let Some(environment) = proven_closure_environment(tcx, instance, body)
    {
        let pointer = monomorphize(tcx, instance, body.local_decls[environment].ty);
        if let Some(pointee) = pointer.builtin_deref(true).and_then(|ty| memory_layout(tcx, ty)) {
            initial.set(
                environment.as_usize(),
                MemoryProvenance::Proven {
                    access: MemoryAccess {
                        address_only: false,
                        erased: None,
                        allocation: pointee,
                        offset: 0,
                        pointee,
                        region: Region::Fields,
                        writable: pointer.is_mutable_ptr(),
                        low: 0,
                        high: 0,
                        stride: 1 << 63,
                        instruction: None,
                        null: None,
                    },
                    origin: MemoryOrigin::ClosureEnvironment(instance.def_id()),
                },
            );
        }
    }
    entries[START_BLOCK.as_usize()] = Some(initial);
    // The null check each call of `is_null` spells, keyed by the block the
    // call returns to: the local the call answers in and the null of the
    // pointer it tests.
    let mut tests: FxHashMap<BasicBlock, (Local, Null)> = FxHashMap::default();
    let mut edges: FxHashMap<BasicBlock, Vec<BasicBlock>> = FxHashMap::default();
    let mut pending = VecDeque::from([START_BLOCK]);
    while let Some(block) = pending.pop_front() {
        let Some(mut state) = entries[block.as_usize()].clone() else {
            continue;
        };
        let data = &body.basic_blocks[block];
        let mut comparisons: FxHashMap<Local, (Null, bool)> = FxHashMap::default();
        for (statement_index, statement) in data.statements.iter().enumerate() {
            let location = Location { block, statement_index };
            let compared = if let StatementKind::Assign(assignment) = &statement.kind {
                let held = |operand: &Operand<'tcx>| operand.place()
                    .and_then(|place| place.as_local())
                    .and_then(|local| comparisons.get(&local).copied());
                match &assignment.1 {
                    Rvalue::Use(operand, _) => held(operand),
                    Rvalue::UnaryOp(UnOp::Not, operand) => held(operand)
                        .map(|(null, inverted)| (null, !inverted)),
                    Rvalue::BinaryOp(operation @ (BinOp::Eq | BinOp::Ne), operands) => {
                        let zero = |operand: &Operand<'tcx>| constant_integer(tcx, instance, operand)
                            .is_some_and(|(value, _, _)| value == 0);
                        let pointer = if zero(&operands.1) { Some(&operands.0) }
                            else if zero(&operands.0) { Some(&operands.1) } else { None };
                        pointer.and_then(|pointer| operand_memory_provenance(tcx, instance, pointer, &state)
                            .access().and_then(|access| access.null))
                            .map(|null| (null, *operation == BinOp::Ne))
                    }
                    _ => None,
                }
            } else { None };
            transfer_memory_statement(
                tcx, instance, body, borrowed, ranges, location, statement, &mut state,
            );
            if let StatementKind::Assign(assignment) = &statement.kind {
                comparisons.remove(&assignment.0.local);
                if assignment.0.projection.is_empty() && let Some(compared) = compared {
                    comparisons.insert(assignment.0.local, compared);
                }
            }
        }
        if let TerminatorKind::Call { func, args, destination, target: Some(target), .. } =
            &data.terminator().kind
            && let Some((def_id, _)) = func.const_fn_def()
            && (tcx.is_diagnostic_item(sym::ptr_const_is_null, def_id)
                || tcx.is_diagnostic_item(sym::ptr_is_null, def_id))
            && let [pointer] = &**args
        {
            match operand_memory_provenance(tcx, instance, &pointer.node, &state)
                .access()
                .and_then(|access| access.null)
            {
                Some(null) if destination.projection.is_empty() => {
                    tests.insert(*target, (destination.local, null));
                }
                Some(_) | None => {
                    tests.remove(target);
                }
            }
        }
        let location = Location { block, statement_index: data.statements.len() };
        transfer_memory_terminator(
            tcx,
            instance,
            body,
            borrowed,
            ranges,
            location,
            &data.terminator().kind,
            &mut state,
        );
        let check = tests.get(&block).and_then(|test| null_check(body, block, *test))
            .or_else(|| {
                let TerminatorKind::SwitchInt { discr, targets } = &data.terminator().kind else { return None };
                let (null, inverted) = *comparisons.get(&discr.place()?.as_local()?)?;
                Some((null, null_sides(targets, inverted)?))
            });
        let successors = edges.entry(block).or_insert_with(|| {
            // Only a completed numeric walk excludes a branch edge. An open
            // input keeps both sides, and an incomplete walk keeps the CFG.
            if ranges.complete()
                && matches!(data.terminator().kind,
                    TerminatorKind::SwitchInt { .. } | TerminatorKind::Assert { .. })
                && let Some(paths) = ranges.path_successors(block)
            {
                paths.into_iter().map(|(target, _)| target).collect()
            } else {
                data.terminator().successors().collect()
            }
        });
        for &successor in successors.iter() {
            // `mark_ptr_or_null_regs`: the side of a null check where the
            // pointer holds null holds every copy of it as the scalar zero,
            // and the other side holds every copy non-null.
            let narrowed = check.as_ref().and_then(|(null, sides)| {
                let null_side = sides.iter().find(|(target, _)| *target == successor)?.1;
                if sides.iter().any(|(target, side)| *target == successor && *side != null_side) {
                    return None;
                }
                let mut narrowed = state.clone();
                narrowed.rewrite(|fact| match *fact {
                    MemoryProvenance::Proven { access, origin }
                        if access.null.is_some_and(|held| held.id == null.id) =>
                    {
                        Some(if null_side {
                            MemoryProvenance::Null
                        } else {
                            MemoryProvenance::Proven {
                                access: MemoryAccess { null: None, ..access },
                                origin,
                            }
                        })
                    }
                    _ => None,
                });
                Some(narrowed)
            });
            let outgoing = narrowed.as_ref().unwrap_or(&state);
            let entry = &mut entries[successor.as_usize()];
            let changed = if let Some(entry) = entry {
                meet_memory_provenance(tcx, successor, body.local_decls.len(), entry, outgoing)
            } else {
                *entry = Some(outgoing.clone());
                true
            };
            if changed {
                pending.push_back(successor);
            }
        }
    }
    entries
}

/// The null check the terminator of `block` spells on the answer of a call of
/// `is_null` (`if r0 == 0`), the block the call returns to: `tested` the local
/// the call answers in, `null` the null of the pointer it tests. Answers that
/// null and each successor with whether the pointer holds null on the edge to
/// it, where the block switches on the answer or on its negation.
fn null_check(
    body: &Body<'_>,
    block: BasicBlock,
    (tested, null): (Local, Null),
) -> Option<(Null, Vec<(BasicBlock, bool)>)> {
    if body.basic_blocks.predecessors()[block].len() != 1 {
        return None;
    }
    let data = &body.basic_blocks[block];
    let TerminatorKind::SwitchInt { discr, targets } = &data.terminator().kind else {
        return None;
    };
    let switched = discr.place()?.as_local()?;
    let mut inverted = (switched == tested).then_some(false);
    for statement in &data.statements {
        let StatementKind::Assign(assignment) = &statement.kind else {
            continue;
        };
        let (place, value) = &**assignment;
        if place.local == tested {
            return None;
        }
        if place.local == switched {
            inverted = match value {
                Rvalue::UnaryOp(UnOp::Not, operand)
                    if operand.place().and_then(|place| place.as_local()) == Some(tested) =>
                {
                    Some(true)
                }
                _ => None,
            };
        }
    }
    Some((null, null_sides(targets, inverted?)?))
}

fn null_sides(targets: &rustc_middle::mir::SwitchTargets, inverted: bool) -> Option<Vec<(BasicBlock, bool)>> {
    let mut sides = Vec::new();
    let mut listed = Vec::new();
    for (value, target) in targets.iter() {
        let value = match value {
            0 => false,
            1 => true,
            _ => return None,
        };
        listed.push(value);
        sides.push((target, value != inverted));
    }
    let otherwise = match listed.as_slice() {
        [false] => true,
        [true] => false,
        _ => return None,
    };
    sides.push((targets.otherwise(), otherwise != inverted));
    Some(sides)
}

/// The report of `is_null` on a register whose provenance stays open, read by
/// the kernel lanes as the one instruction it spells, `if r == 0` (`BPF_JEQ`
/// against the immediate zero): the Linux verifier compares the register
/// whatever it holds, and the unprivileged loader admits the comparison on a
/// register that may hold null alone (`R1 pointer comparison prohibited`).
fn open_null_comparison(report: &mut Report, span: Span) {
    let lanes = XDP | LINUX_SAFE;
    report.capabilities |= lanes;
    report.disproven &= !lanes;
    for (shift, failure) in report.failures.iter_mut().enumerate() {
        if lanes & (1 << shift) != 0 {
            *failure = None;
        }
    }
    require(report, kernel::CAP_PERFMON, span, "R1 pointer comparison prohibited");
}

fn proven_closure_environment<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
) -> Option<Local> {
    if tcx.def_kind(instance.def_id()) != DefKind::Closure {
        return None;
    }
    let tupled_upvars = instance.args.as_closure().tupled_upvars_ty();
    let ty::Tuple(captures) = tupled_upvars.kind() else {
        return None;
    };
    if captures.len() != 1
        || !known_primitive_value(captures[0])
        || !(TypeInspection { tcx, ty: captures[0] }).is_drop_free()
    {
        return None;
    }
    body.args_iter().next()
}

fn transfer_memory_statement<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    borrowed: &[Local],
    ranges: &bounds::Ranges<'_, 'tcx>,
    location: Location,
    statement: &Statement<'tcx>,
    provenance: &mut Locals<MemoryProvenance>,
) {
    match &statement.kind {
        StatementKind::Assign(assignment) => {
            clear_indirect_local_value(assignment.0, provenance);
            if !assignment.0.projection.is_empty() {
                return;
            }
            let next = assigned_memory_provenance(
                tcx,
                instance,
                body,
                assignment.0,
                &assignment.1,
                provenance,
                &|index| {
                    ranges
                        .operand(location, &Operand::Copy(Place::from(index)))
                        .and_then(|value| value.scalar())
                },
                &|place| ranges.index_bound(location, place),
                &|place| {
                    ranges.operand(
                        Location {
                            block: location.block,
                            statement_index: location.statement_index + 1,
                        },
                        &Operand::Copy(place),
                    )
                },
            );
            release_moved_operands(
                tcx,
                instance,
                body,
                borrowed,
                rvalue_operands(&assignment.1),
                provenance,
            );
            provenance.set(assignment.0.local.as_usize(), next);
        }
        StatementKind::StorageLive(local) | StatementKind::StorageDead(local) => {
            clear_local_allocation(*local, provenance);
        }
        StatementKind::Intrinsic(intrinsic)
            if let NonDivergingIntrinsic::CopyNonOverlapping(copy) = &**intrinsic =>
        {
            let target = operand_memory_provenance(tcx, instance, &copy.dst, provenance);
            forget_copied_value(target, borrowed, provenance);
        }
        _ => {}
    }
}

fn forget_copied_value(
    target: MemoryProvenance,
    borrowed: &[Local],
    provenance: &mut Locals<MemoryProvenance>,
) {
    if let MemoryProvenance::Proven { origin: MemoryOrigin::Local(local), .. } = target {
        provenance.set(local.as_usize(), MemoryProvenance::Unknown);
    } else {
        for local in borrowed {
            provenance.set(local.as_usize(), MemoryProvenance::Unknown);
        }
    }
}

fn separate_storage(a: MemoryOrigin, b: MemoryOrigin) -> bool {
    match (a, b) {
        (MemoryOrigin::Local(a), MemoryOrigin::Local(b)) => a != b,
        (MemoryOrigin::CallerAllocation(a), MemoryOrigin::CallerAllocation(b)) => a != b,
        (MemoryOrigin::Local(_), MemoryOrigin::Argument(_) | MemoryOrigin::CallerStack | MemoryOrigin::CallerAllocation(_)
            | MemoryOrigin::FixedStatic(_) | MemoryOrigin::Constant(_))
        | (MemoryOrigin::Argument(_) | MemoryOrigin::CallerStack | MemoryOrigin::CallerAllocation(_)
            | MemoryOrigin::FixedStatic(_) | MemoryOrigin::Constant(_), MemoryOrigin::Local(_)) => true,
        (MemoryOrigin::FixedStatic(a), MemoryOrigin::FixedStatic(b)) => a != b,
        (MemoryOrigin::Constant(a), MemoryOrigin::Constant(b)) => a != b,
        _ => false,
    }
}

fn same_storage(a: MemoryOrigin, b: MemoryOrigin) -> bool {
    a == b && matches!(a, MemoryOrigin::Local(_) | MemoryOrigin::Argument(_)
        | MemoryOrigin::CallerAllocation(_) | MemoryOrigin::FixedStatic(_) | MemoryOrigin::Constant(_))
}

fn current_call_nulls<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    block: BasicBlock,
    ranges: &bounds::Ranges<'_, 'tcx>,
    provenance: &mut Locals<MemoryProvenance>,
) {
    let TerminatorKind::Call { args, .. } = &body.basic_blocks[block].terminator().kind
        else { return };
    let Some(current) = ranges.memory().arguments(block) else { return };
    for (index, argument) in args.iter().enumerate() {
        if !current.nonnull_pointer(index) { continue; }
        let Some(local) = argument.node.place().and_then(|place| place.as_local())
            else { continue };
        let ty = monomorphize(tcx, instance, body.local_decls[local].ty);
        if !ty.is_raw_ptr() && !ty.is_ref() { continue; }
        if let MemoryProvenance::Proven { access, origin } = provenance[local.as_usize()]
            && access.null.is_some()
        {
            // The completed current operand selects its nonnull value. Only
            // that local's null alternative changes; allocation, byte range,
            // permissions and other stored or copied values keep their state.
            provenance.set(local.as_usize(), MemoryProvenance::Proven {
                access: MemoryAccess { null: None, ..access }, origin,
            });
        }
    }
}

fn transfer_memory_terminator<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    borrowed: &[Local],
    ranges: &bounds::Ranges<'_, 'tcx>,
    location: Location,
    terminator: &TerminatorKind<'tcx>,
    provenance: &mut Locals<MemoryProvenance>,
) {
    current_call_nulls(tcx, instance, body, location.block, ranges, provenance);
    match terminator {
        TerminatorKind::Call { func, args, destination, target, .. } => {
            let moved = pointer_step(tcx, instance, body, ranges, location, func, args)
                .map(|step| {
                    match (
                        operand_memory_provenance(tcx, instance, &args[0].node, provenance),
                        step,
                    ) {
                        (
                            MemoryProvenance::Proven { access, origin },
                            Some((low, high, stride)),
                        ) => {
                            access
                                .shift(low, high, stride)
                                .map_or(MemoryProvenance::Unknown, |access| {
                                    MemoryProvenance::Proven { access, origin }
                                })
                        }
                        _ => MemoryProvenance::Unknown,
                    }
                })
                .or_else(|| {
                    pointer_identity(tcx, instance, body, func, args, *destination, provenance)
                })
                .or_else(|| kernel_object(tcx, instance, body, func, *destination))
                .or_else(|| kernel_memory(tcx, instance, body, func, *destination))
                .or_else(|| {
                    percpu_answer(
                        tcx,
                        instance,
                        body,
                        location,
                        func,
                        args,
                        *destination,
                        provenance,
                    )
                })
                .or_else(|| {
                    map_lookup(tcx, instance, body, location, func, args, *destination, provenance)
                })
                .or_else(|| {
                    socket_register(tcx, instance, body, ranges, location, *target, *destination)
                });
            // A new answer of a call site takes the identity of the answers it
            // gave before, so the copies of those answers leave the null
            // checks of the new one apart; a call that answers the pointer it
            // takes (a cast) answers that register, whose copies keep its
            // identity.
            if let Some(MemoryProvenance::Proven {
                access: MemoryAccess { null: Some(null), .. },
                ..
            }) = moved
                && null.id == location.block.as_u32()
            {
                provenance.rewrite(|fact| {
                    matches!(
                        *fact,
                        MemoryProvenance::Proven { access: MemoryAccess { null: Some(held), .. }, .. }
                            if held.id == null.id
                    )
                    .then_some(MemoryProvenance::Unknown)
                });
            }
            release_moved_operands(
                tcx,
                instance,
                body,
                borrowed,
                args.iter().map(|argument| &argument.node),
                provenance,
            );
            clear_indirect_local_value(*destination, provenance);
            if destination.projection.is_empty() {
                provenance
                    .set(destination.local.as_usize(), moved.unwrap_or(MemoryProvenance::Unknown));
            }
        }
        TerminatorKind::Drop { place, .. }
            if monomorphize(tcx, instance, place.ty(&body.local_decls, tcx).ty)
                .needs_drop(tcx, ty::TypingEnv::fully_monomorphized()) =>
        {
            clear_local_allocation(place.local, provenance);
        }
        TerminatorKind::InlineAsm { .. } => provenance.open_all(),
        _ => {}
    }
}

/// The socket a call answers where the walk of the body reads the answer as
/// the socket register a context load or a socket helper answered
/// (`bounds::Value::Pointer` of a socket, through every move and cast of
/// it): the fields of `struct bpf_sock` or `struct bpf_tcp_sock` from the
/// start of the socket, read-only, `PTR_MAYBE_NULL` under the identity of the
/// call where the load or the helper may answer null. An answer the program
/// reads as a pointer to a kernel struct holds the kernel object of its BTF
/// register ([`btf_register`]).
fn socket_register<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    ranges: &bounds::Ranges<'_, 'tcx>,
    location: Location,
    target: Option<BasicBlock>,
    destination: Place<'tcx>,
) -> Option<MemoryProvenance> {
    if !destination.projection.is_empty() {
        return None;
    }
    let returned = Location { block: target?, statement_index: 0 };
    let value = ranges.operand(returned, &Operand::Copy(destination))?;
    let bounds::Value::Pointer(true, Some(kernel::RegisterType::Socket(sock))) = value else {
        return btf_register(
            tcx,
            instance,
            body,
            destination,
            &|_| Some(value.clone()),
            Some(Null { id: location.block.as_u32(), elided: false }),
        );
    };
    let pointee = monomorphize(tcx, instance, destination.ty(&body.local_decls, tcx).ty)
        .builtin_deref(true)
        .and_then(|pointee| memory_layout(tcx, pointee))?;
    Some(MemoryProvenance::Proven {
        access: MemoryAccess {
            address_only: false,
            erased: None,
            allocation: MemoryLayout { align: MAP_VALUE_ALIGNMENT, bytes: sock.bytes() },
            offset: 0,
            pointee,
            region: Region::Socket(sock),
            writable: false,
            low: 0,
            high: 0,
            stride: 1 << 63,
            instruction: None,
            null: sock.nullable.then_some(Null { id: location.block.as_u32(), elided: false }),
        },
        origin: MemoryOrigin::Kernel,
    })
}

/// The kernel struct a pointer or a reference `destination` names, where
/// its pointee is one (`kernel::is_kernel_object`).
fn kernel_object_pointee<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    destination: Place<'tcx>,
) -> Option<Ty<'tcx>> {
    if !destination.projection.is_empty() {
        return None;
    }
    monomorphize(tcx, instance, destination.ty(&body.local_decls, tcx).ty)
        .builtin_deref(true)
        .filter(|pointee| kernel::is_kernel_object(tcx, *pointee))
}

/// The kernel object a BTF register names (`PTR_TO_BTF_ID`), where the walk
/// of the body reads `destination` as that register
/// (`bounds::Value::Pointer` of `kernel::RegisterType::BtfId`) and the
/// program reads it as a pointer to a kernel struct: the fields of that
/// struct from its start, which the program loads one by one and the kernel
/// keeps read-only (`btf_struct_access`, `only read is supported`).
/// `register` answers the value the walk reads in a place past the step
/// that writes `destination`, and `null` the identity a register the kernel
/// may type `PTR_MAYBE_NULL` takes, the call that answers it.
fn btf_register<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    destination: Place<'tcx>,
    register: &dyn Fn(Place<'tcx>) -> Option<bounds::Value>,
    null: Option<Null>,
) -> Option<MemoryProvenance> {
    if !destination.projection.is_empty() {
        return None;
    }
    let pointee = monomorphize(tcx, instance, destination.ty(&body.local_decls, tcx).ty)
        .builtin_deref(true)?;
    let value = register(destination)?;
    let raw = monomorphize(tcx, instance, destination.ty(&body.local_decls, tcx).ty).is_raw_ptr();
    if let Some(buffer) = iterator_buffer(tcx, pointee, raw, &value) {
        return Some(buffer);
    }
    let pointee = kernel_object_pointee(tcx, instance, body, destination)?;
    btf_object(tcx, pointee, &value, null)
}

/// The buffer of an iterator argument the BTF register `value` holds where
/// the walk holds it non-null (`PTR_TO_BUF`, [`kernel::RDONLY_BUFFER`] and
/// [`kernel::RDWR_BUFFER`]), from its start, which the program loads and,
/// outside `MEM_RDONLY`, stores at any offset inside it
/// (`check_buffer_access`): the bytes of `pointee` a reference names, the
/// size the kernel holds the accesses against at attach
/// (`max_rdonly_access`, `max_rdwr_access`), and for a raw pointer every
/// offset from zero the load admits (`__check_buffer_access` bounds a
/// buffer below alone).
fn iterator_buffer<'tcx>(
    tcx: TyCtxt<'tcx>,
    pointee: Ty<'tcx>,
    raw: bool,
    value: &bounds::Value,
) -> Option<MemoryProvenance> {
    let bounds::Value::Pointer(
        true,
        Some(kernel::RegisterType::BtfId {
            nullable: false,
            object: Some(object),
            moved: false,
            ..
        }),
    ) = value
    else {
        return None;
    };
    let writable = match object.as_str() {
        kernel::RDONLY_BUFFER => false,
        kernel::RDWR_BUFFER => true,
        _ => return None,
    };
    if !plain_bytes(tcx, pointee) {
        return None;
    }
    let layout = memory_layout(tcx, pointee)?;
    Some(MemoryProvenance::Proven {
        access: MemoryAccess {
            address_only: false,
            erased: None,
            allocation: if raw {
                MemoryLayout { align: MAP_VALUE_ALIGNMENT, bytes: LINUX_MAX_VARIABLE_OFFSET }
            } else {
                layout
            },
            offset: 0,
            pointee: layout,
            region: Region::Value,
            writable,
            low: 0,
            high: 0,
            stride: 1 << 63,
            instruction: None,
            null: None,
        },
        origin: MemoryOrigin::Kernel,
    })
}

/// The kernel object of the struct `pointee` that the BTF register `value`
/// names (`bounds::Value::Pointer` of `kernel::RegisterType::BtfId`), read
/// the way [`btf_register`] reads it: a register the kernel may type
/// `PTR_MAYBE_NULL` holds null under the identity `null`, and a step that
/// names no such identity leaves it open.
fn btf_object<'tcx>(
    tcx: TyCtxt<'tcx>,
    pointee: Ty<'tcx>,
    value: &bounds::Value,
    null: Option<Null>,
) -> Option<MemoryProvenance> {
    let bounds::Value::Pointer(
        true,
        Some(kernel::RegisterType::BtfId { nullable, moved: false, .. }),
    ) = value
    else {
        return None;
    };
    let null = if *nullable { Some(null?) } else { None };
    let layout = memory_layout(tcx, pointee)?;
    Some(MemoryProvenance::Proven {
        access: MemoryAccess {
            address_only: false,
            erased: None,
            allocation: layout,
            offset: 0,
            pointee: layout,
            region: Region::Fields,
            writable: false,
            low: 0,
            high: 0,
            stride: 1 << 63,
            instruction: None,
            null,
        },
        origin: MemoryOrigin::Kernel,
    })
}

/// The kernel object a kernel helper answers: a helper whose declaration
/// answers a reference answers the trusted object of its pointee
/// (`RET_PTR_TO_BTF_ID_TRUSTED`), whose fields the program reads one by one.
fn kernel_object<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    func: &Operand<'tcx>,
    destination: Place<'tcx>,
) -> Option<MemoryProvenance> {
    let (def_id, _) = func.const_fn_def()?;
    let kernel::Helper::Kernel(..) = kernel::helper(tcx, def_id)? else {
        return None;
    };
    let ty = monomorphize(tcx, instance, destination.ty(&body.local_decls, tcx).ty);
    let ty::Ref(_, pointee, mutability) = *ty.kind() else {
        return None;
    };
    let layout = memory_layout(tcx, pointee)?;
    Some(MemoryProvenance::Proven {
        access: MemoryAccess {
            address_only: false,
            erased: None,
            allocation: layout,
            offset: 0,
            pointee: layout,
            region: Region::Fields,
            writable: mutability == hir::Mutability::Mut,
            low: 0,
            high: 0,
            stride: 1 << 63,
            instruction: None,
            null: None,
        },
        origin: MemoryOrigin::Kernel,
    })
}

/// The memory a kfunc answers through a pointer to a scalar (`PTR_TO_MEM`):
/// the bytes of its prototype, non-null, from an 8-byte boundary, written
/// where the prototype leaves `MEM_RDONLY` off, each load and store of any
/// width inside them (`check_mem_region_access`).
fn kernel_memory<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    func: &Operand<'tcx>,
    destination: Place<'tcx>,
) -> Option<MemoryProvenance> {
    let (def_id, _) = func.const_fn_def()?;
    let kernel::Helper::Kernel(_, _, prototype) = kernel::helper(tcx, def_id)? else {
        return None;
    };
    let kernel::Answer::Memory { bytes, writable } = prototype.answer else {
        return None;
    };
    let pointee = monomorphize(tcx, instance, destination.ty(&body.local_decls, tcx).ty)
        .builtin_deref(true)
        .and_then(|pointee| memory_layout(tcx, pointee))?;
    Some(MemoryProvenance::Proven {
        access: MemoryAccess {
            address_only: false,
            erased: None,
            allocation: MemoryLayout { align: MAP_VALUE_ALIGNMENT, bytes },
            offset: 0,
            pointee,
            region: Region::Value,
            writable,
            low: 0,
            high: 0,
            stride: 1 << 63,
            instruction: None,
            null: None,
        },
        origin: MemoryOrigin::Kernel,
    })
}

/// The pointer a map lookup answers (`RET_PTR_TO_MAP_VALUE_OR_NULL`): null, or
/// past its null check the value of the map the call names, `value_size`
/// bytes from an 8-byte boundary (`PTR_TO_MAP_VALUE`), or the inner map of a
/// map of maps (`CONST_PTR_TO_MAP`). The answer takes the index of the block
/// of the call as its identity (`reg->id`), and the privileged loader holds
/// it non-null for a constant key below `max_entries` of an array
/// (`can_elide_value_nullness`). The storage of a cgroup
/// (`RET_PTR_TO_MAP_VALUE`) answers the value non-null.
fn map_lookup<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    location: Location,
    func: &Operand<'tcx>,
    args: &[rustc_span::Spanned<Operand<'tcx>>],
    destination: Place<'tcx>,
    provenance: &Locals<MemoryProvenance>,
) -> Option<MemoryProvenance> {
    let (def_id, _) = func.const_fn_def()?;
    let kernel::Helper::Kernel(_, _, prototype) = kernel::helper(tcx, def_id)? else {
        return None;
    };
    if matches!(
        prototype.answer,
        kernel::Answer::Scalar
            | kernel::Answer::Sized
            | kernel::Answer::Memory { .. }
            | kernel::Answer::Exit
            | kernel::Answer::Socket(_)
            | kernel::Answer::Btf(_)
            | kernel::Answer::BtfObject(_)
            | kernel::Answer::Cast
            | kernel::Answer::PerCpu { .. }
    ) {
        return None;
    }
    let answered = || -> Option<MemoryProvenance> {
        let map = operand_map(tcx, instance, &args.first()?.node, provenance)?;
        let elided = map.elides_nullness()
            && args
                .get(1)
                .and_then(|key| {
                    constant_key(tcx, instance, body, &key.node, provenance, map.key_size)
                })
                .is_some_and(|key| key < u128::from(map.max_entries));
        // `RET_PTR_TO_MAP_VALUE` answers a value the kernel holds non-null.
        let null = (prototype.answer == kernel::Answer::MapValue)
            .then_some(Null { id: location.block.as_u32(), elided });
        let pointee = monomorphize(tcx, instance, destination.ty(&body.local_decls, tcx).ty)
            .builtin_deref(true)
            .and_then(|pointee| memory_layout(tcx, pointee))?;
        let (address_only, allocation, writable, origin) = match map.lookup()? {
            kernel::Lookup::Value { bytes, writable } => (
                false,
                MemoryLayout { align: MAP_VALUE_ALIGNMENT, bytes },
                writable,
                // The value carries the map it belongs to, so a helper that
                // reads the map off the value recovers it.
                operand_map_def(tcx, instance, &args.first()?.node, provenance)
                    .map_or(MemoryOrigin::Kernel, MemoryOrigin::MapValue),
            ),
            kernel::Lookup::Map(inner) => (
                true,
                memory_layout(tcx, tcx.type_of(inner).instantiate_identity().skip_norm_wip())?,
                false,
                MemoryOrigin::FixedStatic(inner),
            ),
        };
        Some(MemoryProvenance::Proven {
            access: MemoryAccess {
                address_only,
                erased: None,
                allocation,
                offset: 0,
                pointee,
                region: Region::Value,
                writable,
                low: 0,
                high: 0,
                stride: 1 << 63,
                instruction: None,
                null,
            },
            origin,
        })
    };
    Some(answered().unwrap_or(MemoryProvenance::Unknown))
}

/// The type `T` of the per-CPU kernel variable whose address `operand` holds
/// (`PTR_TO_BTF_ID | MEM_PERCPU` of `__check_pseudo_btf_id`): a pointer,
/// non-null, to the start of a `static` of [`kernel::percpu_variable`].
fn percpu_operand<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    operand: &Operand<'tcx>,
    provenance: &Locals<MemoryProvenance>,
) -> Option<Ty<'tcx>> {
    let MemoryProvenance::Proven { access, origin: MemoryOrigin::FixedStatic(def_id) } =
        operand_memory_provenance(tcx, instance, operand, provenance)
    else {
        return None;
    };
    if access.null.is_some() || access.extent() != (0, 0) || access.low != access.high {
        return None;
    }
    kernel::percpu_variable(tcx, tcx.type_of(def_id).instantiate_identity().skip_norm_wip())
}

/// The copy of one CPU a per-CPU helper answers (`RET_PTR_TO_MEM_OR_BTF_ID`
/// of `check_helper_call`): of a kernel struct, the BTF object of the struct
/// from its start, whose fields the program loads one by one and the kernel
/// keeps read-only (`PTR_TO_BTF_ID`); of every other type, the read-only
/// memory of its size (`PTR_TO_MEM | MEM_RDONLY`, `mem_size` of
/// `btf_resolve_size`). The answer of `bpf_per_cpu_ptr` takes the index of
/// the block of the call as the identity of the null it may hold
/// (`PTR_MAYBE_NULL`).
fn percpu_answer<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    location: Location,
    func: &Operand<'tcx>,
    args: &[rustc_span::Spanned<Operand<'tcx>>],
    destination: Place<'tcx>,
    provenance: &Locals<MemoryProvenance>,
) -> Option<MemoryProvenance> {
    let (def_id, _) = func.const_fn_def()?;
    let kernel::Helper::Kernel(_, _, prototype) = kernel::helper(tcx, def_id)? else {
        return None;
    };
    let kernel::Answer::PerCpu { nullable } = prototype.answer else {
        return None;
    };
    let answered = || -> Option<MemoryProvenance> {
        let variable = percpu_operand(tcx, instance, &args.first()?.node, provenance)?;
        let allocation = memory_layout(tcx, variable)?;
        let pointee = monomorphize(tcx, instance, destination.ty(&body.local_decls, tcx).ty)
            .builtin_deref(true)
            .and_then(|pointee| memory_layout(tcx, pointee))?;
        Some(MemoryProvenance::Proven {
            access: MemoryAccess {
                address_only: false,
                erased: None,
                allocation,
                offset: 0,
                pointee,
                region: if kernel::is_kernel_object(tcx, variable) {
                    Region::Fields
                } else {
                    Region::Value
                },
                writable: false,
                low: 0,
                high: 0,
                stride: 1 << 63,
                instruction: None,
                null: nullable.then_some(Null { id: location.block.as_u32(), elided: false }),
            },
            origin: match *variable.kind() {
                ty::Adt(definition, _) if kernel::is_kernel_object(tcx, variable) => {
                    MemoryOrigin::KernelStruct(definition.did())
                }
                _ => MemoryOrigin::Kernel,
            },
        })
    };
    Some(answered().unwrap_or(MemoryProvenance::Unknown))
}

/// The map `operand` names (`CONST_PTR_TO_MAP`): a pointer, non-null, to the
/// start of a static that holds a map.
fn operand_map<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    operand: &Operand<'tcx>,
    provenance: &Locals<MemoryProvenance>,
) -> Option<kernel::BpfMap> {
    let MemoryProvenance::Proven { access, origin: MemoryOrigin::FixedStatic(def_id) } =
        operand_memory_provenance(tcx, instance, operand, provenance)
    else {
        return None;
    };
    (access.null.is_none() && access.extent() == (0, 0) && access.low == access.high)
        .then(|| kernel::map(tcx, def_id))
        .flatten()
}

/// The static the map `operand` names holds, read the way [`operand_map`]
/// reads the map itself, so a map value carries the map it belongs to.
fn operand_map_def<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    operand: &Operand<'tcx>,
    provenance: &Locals<MemoryProvenance>,
) -> Option<DefId> {
    let MemoryProvenance::Proven { access, origin: MemoryOrigin::FixedStatic(def_id) } =
        operand_memory_provenance(tcx, instance, operand, provenance)
    else {
        return None;
    };
    (access.null.is_none()
        && access.extent() == (0, 0)
        && access.low == access.high
        && kernel::map(tcx, def_id).is_some())
    .then_some(def_id)
}

/// Whether `provenance` names a map (`CONST_PTR_TO_MAP`): a pointer into a
/// static that holds a map.
fn map_pointer(tcx: TyCtxt<'_>, provenance: MemoryProvenance) -> bool {
    matches!(provenance, MemoryProvenance::Proven { origin: MemoryOrigin::FixedStatic(def_id), .. }
        if kernel::map(tcx, def_id).is_some())
}

/// The value the key of a lookup holds where the key is a whole frame local
/// of `key_size` bytes bound once to a constant: the spill of a known scalar
/// of the size of the key that `get_constant_map_key` reads.
fn constant_key<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    key: &Operand<'tcx>,
    provenance: &Locals<MemoryProvenance>,
    key_size: u32,
) -> Option<u128> {
    let MemoryProvenance::Proven { access, origin: MemoryOrigin::Local(local) } =
        operand_memory_provenance(tcx, instance, key, provenance)
    else {
        return None;
    };
    let declaration = &body.local_decls[local];
    if access.region != Region::Stack
        || access.extent() != (0, 0)
        || access.low != access.high
        || declaration.mutability != hir::Mutability::Not
        || memory_layout(tcx, monomorphize(tcx, instance, declaration.ty))?.bytes
            != u64::from(key_size)
    {
        return None;
    }
    let mut assignments = body.basic_blocks.iter().flat_map(|data| {
        data.statements
            .iter()
            .filter_map(|statement| match &statement.kind {
                StatementKind::Assign(assignment) if assignment.0.local == local => {
                    Some(Some(&**assignment))
                }
                _ => None,
            })
            .chain(match &data.terminator().kind {
                TerminatorKind::Call { destination, .. } if destination.local == local => {
                    Some(None)
                }
                _ => None,
            })
    });
    let Some((place, Rvalue::Use(operand, _))) = assignments.next()? else {
        return None;
    };
    if !place.projection.is_empty() || assignments.next().is_some() {
        return None;
    }
    constant_integer(tcx, instance, operand).map(|(value, _, _)| value)
}

/// The bytes a core raw-pointer method moves its pointer by, read from the
/// scalar bounds of its count: `None` for a call of another function, and
/// `Some(None)` for a count with zero bounds.
fn pointer_step<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    ranges: &bounds::Ranges<'_, 'tcx>,
    location: Location,
    func: &Operand<'tcx>,
    args: &[rustc_span::Spanned<Operand<'tcx>>],
) -> Option<Option<(i128, i128, u64)>> {
    let (def_id, _) = func.const_fn_def()?;
    if tcx.crate_name(def_id.krate) != sym::core || tcx.trait_of_assoc(def_id).is_some() {
        return None;
    }
    let [pointer, count] = args else {
        return None;
    };
    let pointer_ty = monomorphize(tcx, instance, pointer.node.ty(&body.local_decls, tcx));
    let ty::RawPtr(pointee, _) = pointer_ty.kind() else {
        return None;
    };
    let (element, down) = match tcx.item_name(def_id).as_str() {
        "arith_offset" if tcx.is_intrinsic(def_id, sym::arith_offset) => (None, false),
        "add" | "wrapping_add" | "offset" | "wrapping_offset" => (None, false),
        "sub" | "wrapping_sub" => (None, true),
        "byte_add" | "wrapping_byte_add" | "byte_offset" | "wrapping_byte_offset" => {
            (Some(1), false)
        }
        "byte_sub" | "wrapping_byte_sub" => (Some(1), true),
        _ => return None,
    };
    let Some(element) = element.or_else(|| memory_layout(tcx, *pointee).map(|layout| layout.bytes))
    else {
        return Some(None);
    };
    let Some(count) = ranges.operand(location, &count.node).and_then(|value| value.scalar()) else {
        return Some(None);
    };
    let signed = matches!(
        monomorphize(tcx, instance, args[1].node.ty(&body.local_decls, tcx)).kind(),
        ty::Int(_)
    );
    let (smin, smax) = if signed {
        (count.smin() as i128, count.smax() as i128)
    } else {
        (count.umin() as i128, count.umax() as i128)
    };
    let element = element as i128;
    let (low, high) =
        if down { (-smax * element, -smin * element) } else { (smin * element, smax * element) };
    Some(Some((low, high, count.alignment().saturating_mul(element as u64))))
}

/// Whether `func` is a core raw-pointer method that subtracts its count from
/// the pointer (`BPF_SUB` on the pointer register).
fn is_pointer_subtraction(tcx: TyCtxt<'_>, func: &Operand<'_>) -> bool {
    func.const_fn_def().is_some_and(|(def_id, _)| {
        tcx.crate_name(def_id.krate) == sym::core
            && tcx.trait_of_assoc(def_id).is_none()
            && matches!(
                tcx.item_name(def_id).as_str(),
                "sub" | "wrapping_sub" | "byte_sub" | "wrapping_byte_sub"
            )
    })
}

/// The provenance of a pointer to `source` read as a pointer to `target`.
///
/// A pointer to a struct and a pointer to its zero-offset first field have
/// the same allocation and address, and so do a pointer to an array and a
/// pointer to its first element. In particular this preserves the provenance
/// of Atomic<T>'s UnsafeCell and aligned scalar storage. Every other target
/// keeps the address alone.
fn retarget_pointer<'tcx>(
    tcx: TyCtxt<'tcx>,
    source: Option<Ty<'tcx>>,
    target: Ty<'tcx>,
    provenance: MemoryProvenance,
) -> MemoryProvenance {
    if provenance == MemoryProvenance::Null { return provenance; }
    if let MemoryProvenance::Proven { access, origin } = provenance
        && let Some(erased) = access.erased
        && erased_struct(target) == Some(erased.definition)
        && memory_layout(tcx, target) == Some(erased.layout)
        && access.extent() == (erased.offset, erased.offset)
    {
        return MemoryProvenance::Proven {
            access: MemoryAccess { address_only: false, erased: None,
                pointee: erased.layout, ..access },
            origin,
        };
    }
    // A pointer read as a pointer to its own pointee keeps its access as it
    // stands, a moved address among them.
    if source == Some(target)
        && let MemoryProvenance::Proven { access, origin } = provenance
        && memory_layout(tcx, target) == Some(access.pointee)
    {
        return MemoryProvenance::Proven { access, origin };
    }
    let mut pointee = source;
    while let Some(current) = pointee {
        if current == target {
            return match (provenance, memory_layout(tcx, target)) {
                // A part past the extent the access names, the elements of a
                // slice whose length the walk tracks apart, keeps the
                // address alone.
                (MemoryProvenance::Proven { access, origin }, Some(layout)) => {
                    MemoryProvenance::Proven {
                        access: access.project(0, layout).unwrap_or_else(|| {
                            MemoryAccess { pointee: layout, ..access }
                                .without_dereference_authority()
                        }),
                        origin,
                    }
                }
                (MemoryProvenance::Proven { .. } | MemoryProvenance::Null | MemoryProvenance::Unknown, _) => {
                    MemoryProvenance::Unknown
                }
            };
        }
        pointee = match current.kind() {
            ty::Array(element, _) => Some(*element),
            // A union holds each field at its own address. Its full-width
            // field supplies the allocation layout; the initialization walk
            // separately checks the bytes consumed by each load.
            ty::Adt(definition, args)
                if definition.is_union()
                    && provenance.access().is_some_and(|access| {
                        matches!(access.region, Region::Stack | Region::Value)
                    }) =>
            {
                let bytes = memory_layout(tcx, current).map(|layout| layout.bytes);
                definition
                    .non_enum_variant()
                    .fields
                    .iter()
                    .map(|field| field.ty(tcx, *args).skip_norm_wip())
                    .find(|field| memory_layout(tcx, *field).map(|layout| layout.bytes) == bytes)
            }
            _ => field_projection_index(tcx, current, 0)
                .filter(|(offset, _, _)| *offset == 0)
                .map(|(_, field, _)| field),
        };
    }
    // `btf_struct_access`: a pointer to plain bytes of a kernel object read
    // as a pointer to an integer at a constant offset keeps the authority of
    // its access where a member of the struct holds the bytes of the load.
    if let MemoryProvenance::Proven { access, origin: MemoryOrigin::KernelStruct(def_id) } =
        provenance
        && access.region == Region::Fields
        && access.low == access.high
        && source.is_some_and(|source| plain_bytes(tcx, source))
        && integer_bytes(tcx, target)
        && let Some(layout) = memory_layout(tcx, target)
        && let Ok(at) = u64::try_from(i128::from(access.offset) + i128::from(access.low))
        && kernel::holds_member(
            tcx,
            tcx.type_of(def_id).instantiate_identity().skip_norm_wip(),
            at,
            layout.bytes,
            false,
        )
    {
        return MemoryProvenance::Proven {
            access: MemoryAccess { pointee: layout, ..access },
            origin: MemoryOrigin::KernelStruct(def_id),
        };
    }
    // A map value, global data and a frame slot hold bytes the kernel loads
    // and stores at any width inside the region, so a pointer to plain bytes
    // (integers, booleans, characters, strings) read as a pointer to integers
    // keeps the authority of its access there, and the access holds the
    // extent and the alignment of the new width. A place the kernel admits
    // field by field keeps the address alone.
    if let MemoryProvenance::Proven { access, origin } = provenance
        && access.region != Region::Fields
        && source.is_some_and(|source| plain_bytes(tcx, source))
        && integer_bytes(tcx, target)
        && let Some(layout) = memory_layout(tcx, target)
    {
        return MemoryProvenance::Proven {
            access: MemoryAccess { pointee: layout, ..access },
            origin,
        };
    }
    if let MemoryProvenance::Proven { access, origin } = provenance
        && matches!(access.region, Region::Stack | Region::Value)
        && let Some(layout) = memory_layout(tcx, target)
    {
        let erased = access.erased.or_else(|| {
            let source = source?;
            let definition = erased_struct(source)?;
            let original = memory_layout(tcx, source)?;
            let (low, high) = access.extent();
            (low == high && access.permits(original)).then_some(ErasedPointer {
                definition, layout: original, offset: low,
            })
        });
        if erased.is_some() {
            return MemoryProvenance::Proven {
                access: MemoryAccess { address_only: true, erased, pointee: layout, ..access },
                origin,
            };
        }
    }
    provenance.without_dereference_authority()
}

/// Whether a value of `ty` is integers alone: an integer, or an array or a
/// struct of them, every bit pattern of which a load of its bytes reads.
fn integer_bytes<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> bool {
    match ty.kind() {
        ty::Int(_) | ty::Uint(_) => true,
        ty::Array(element, _) => integer_bytes(tcx, *element),
        ty::Adt(definition, args) if definition.is_struct() => {
            definition.all_fields().all(|field| {
                tcx.try_normalize_erasing_regions(
                    ty::TypingEnv::fully_monomorphized(),
                    field.ty(tcx, args),
                )
                .is_ok_and(|field| integer_bytes(tcx, field))
            })
        }
        _ => false,
    }
}

/// Storage composed of scalar bytes, with zero pointers in any field. This
/// describes representation casts; the initialization walk checks every byte
/// a load consumes, including padding and the selected union contents.
fn plain_bytes<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> bool {
    match ty.kind() {
        ty::Int(_) | ty::Uint(_) | ty::Bool | ty::Char | ty::Str => true,
        ty::Array(element, _) | ty::Slice(element) => plain_bytes(tcx, *element),
        ty::Tuple(fields) => fields.iter().all(|field| plain_bytes(tcx, field)),
        ty::Adt(definition, args) if definition.is_struct() || definition.is_union() => {
            definition.all_fields().all(|field| {
                tcx.try_normalize_erasing_regions(
                    ty::TypingEnv::fully_monomorphized(),
                    field.ty(tcx, args),
                )
                .is_ok_and(|field| plain_bytes(tcx, field))
            })
        }
        _ => false,
    }
}

/// The provenance a core function that answers its own pointer argument
/// gives its destination: `as_ptr` and `as_mut_ptr` of a slice, `from_ref`,
/// `from_mut`, `cast`, `cast_mut`, `cast_const`, and `from_ptr`, which reads
/// a pointer as a reference to an atomic.
fn pointer_identity<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    func: &Operand<'tcx>,
    args: &[rustc_span::Spanned<Operand<'tcx>>],
    destination: Place<'tcx>,
    provenance: &Locals<MemoryProvenance>,
) -> Option<MemoryProvenance> {
    let (def_id, _) = func.const_fn_def()?;
    if tcx.crate_name(def_id.krate) != sym::core || tcx.trait_of_assoc(def_id).is_some() {
        return None;
    }
    if !matches!(
        tcx.item_name(def_id).as_str(),
        "as_ptr"
            | "as_mut_ptr"
            | "from_ref"
            | "from_mut"
            | "cast"
            | "cast_mut"
            | "cast_const"
            | "from_ptr"
    ) {
        return None;
    }
    let [argument] = args else {
        return None;
    };
    let source = monomorphize(tcx, instance, argument.node.ty(&body.local_decls, tcx));
    let target = monomorphize(tcx, instance, destination.ty(&body.local_decls, tcx).ty);
    let (Some(source_pointee), Some(target_pointee)) =
        (source.builtin_deref(true), target.builtin_deref(true))
    else {
        return None;
    };
    let current = operand_memory_provenance(tcx, instance, &argument.node, provenance);
    // A slice pointer already names its first element.
    let source_pointee = match source_pointee.kind() {
        ty::Slice(element) => *element,
        _ => source_pointee,
    };
    Some(retarget_pointer(tcx, Some(source_pointee), target_pointee, current))
}

fn rvalue_moves_value(value: &Rvalue<'_>) -> bool {
    match value {
        Rvalue::Use(operand, _)
        | Rvalue::Cast(_, operand, _)
        | Rvalue::WrapUnsafeBinder(operand, _)
        | Rvalue::UnaryOp(_, operand)
        | Rvalue::Repeat(operand, _) => operand_moves_value(operand),
        Rvalue::BinaryOp(_, operands) => {
            operand_moves_value(&operands.0) || operand_moves_value(&operands.1)
        }
        Rvalue::Aggregate(_, operands) => operands.iter().any(operand_moves_value),
        Rvalue::Ref(..)
        | Rvalue::RawPtr(..)
        | Rvalue::ThreadLocalRef(..)
        | Rvalue::Reborrow(..)
        | Rvalue::CopyForDeref(..)
        | Rvalue::Discriminant(..) => false,
    }
}

fn operand_moves_value(operand: &Operand<'_>) -> bool {
    matches!(operand, Operand::Move(_))
}

/// The operands `value` reads.
fn rvalue_operands<'a, 'tcx>(value: &'a Rvalue<'tcx>) -> impl Iterator<Item = &'a Operand<'tcx>> {
    let operands: Vec<&'a Operand<'tcx>> = match value {
        Rvalue::Use(operand, _)
        | Rvalue::Cast(_, operand, _)
        | Rvalue::WrapUnsafeBinder(operand, _)
        | Rvalue::UnaryOp(_, operand)
        | Rvalue::Repeat(operand, _) => vec![operand],
        Rvalue::BinaryOp(_, operands) => vec![&operands.0, &operands.1],
        Rvalue::Aggregate(_, operands) => operands.iter().collect(),
        Rvalue::Ref(..)
        | Rvalue::RawPtr(..)
        | Rvalue::ThreadLocalRef(..)
        | Rvalue::Reborrow(..)
        | Rvalue::CopyForDeref(..)
        | Rvalue::Discriminant(..) => Vec::new(),
    };
    operands.into_iter()
}

/// The facts a move of `operands` leaves. Each moved value leaves the storage
/// it moves out of, and the facts that point into that storage end. A moved
/// value that hands write access (a mutable reference, a raw pointer or a
/// shared reference to interior mutability) reaches the storage of every local
/// whose address the body takes, the one storage of the frame a write through
/// a pointer reaches, so the facts those locals hold end too.
fn release_moved_operands<'a, 'tcx: 'a>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    borrowed: &[Local],
    operands: impl Iterator<Item = &'a Operand<'tcx>>,
    provenance: &mut Locals<MemoryProvenance>,
) {
    let moved: Vec<Place<'tcx>> = operands
        .filter_map(|operand| match operand {
            Operand::Move(place) => Some(*place),
            _ => None,
        })
        .collect();
    if moved.iter().any(|place| {
        hands_write_access(tcx, monomorphize(tcx, instance, place.ty(&body.local_decls, tcx).ty))
    }) {
        for local in borrowed {
            provenance.set(local.as_usize(), MemoryProvenance::Unknown);
        }
    }
    for place in moved {
        clear_local_allocation(place.local, provenance);
    }
}

fn meet_memory_provenance(
    tcx: TyCtxt<'_>,
    block: BasicBlock,
    local_count: usize,
    current: &mut Locals<MemoryProvenance>,
    incoming: &Locals<MemoryProvenance>,
) -> bool {
    let mut changed = current.join_indexed(incoming, |local, current, incoming| {
        if *current == *incoming || *current == MemoryProvenance::Unknown {
            return *current;
        }
        match (*current, *incoming) {
            // A phi of one actual null and one allocation keeps the latter's
            // access on its non-null branch. Its identity belongs to this
            // block and local, apart from the input and call-site identities.
            (MemoryProvenance::Null, MemoryProvenance::Proven { access, origin })
            | (MemoryProvenance::Proven { access, origin }, MemoryProvenance::Null) => {
                let id = block.as_usize().checked_mul(local_count)
                    .and_then(|offset| offset.checked_add(local))
                    .and_then(|id| u32::try_from(id).ok())
                    .filter(|id| *id < ARGUMENT_NULL / 2);
                id.map_or(MemoryProvenance::Unknown, |id| MemoryProvenance::Proven {
                    access: MemoryAccess { null: Some(Null {
                        id: ARGUMENT_NULL / 2 + id, elided: false,
                    }), ..access }, origin,
                })
            }
            // The kernel walks each path apart, so a register that holds one
            // map on one path and another on the next meets each check on
            // each path with the map of that path; two maps the loader
            // creates from equal definitions meet every check alike, so the
            // register reads as either of them.
            (
                MemoryProvenance::Proven { access, origin: MemoryOrigin::FixedStatic(map) },
                MemoryProvenance::Proven {
                    access: incoming_access,
                    origin: MemoryOrigin::FixedStatic(other),
                },
            ) if access == incoming_access && kernel::same_map(tcx, map, other) => *current,
            // A pointer that holds one object on both paths, checked non-null
            // on one of them alone, may hold null past the join: the check
            // narrows the path it stands on (`mark_ptr_or_null_regs`) and
            // leaves the other as it stands.
            (
                MemoryProvenance::Proven { access, origin },
                MemoryProvenance::Proven { access: incoming_access, origin: incoming_origin },
            ) if origin == incoming_origin
                && MemoryAccess { null: None, ..access }
                    == MemoryAccess { null: None, ..incoming_access }
                && (access.null.is_none() || incoming_access.null.is_none()) =>
            {
                MemoryProvenance::Proven {
                    access: MemoryAccess { null: access.null.or(incoming_access.null), ..access },
                    origin,
                }
            }
            // A map value of one map on one path and of another on the next
            // keeps the value it reads as such, so the kernel's per-path
            // checks of a map value hold alike; the map the value carries
            // drops where the two paths name maps apart, which the helpers
            // that read the map off the value read as an open map.
            (
                MemoryProvenance::Proven { access, origin },
                MemoryProvenance::Proven { access: incoming_access, origin: incoming_origin },
            ) if matches!(origin, MemoryOrigin::MapValue(_) | MemoryOrigin::Kernel)
                && matches!(incoming_origin, MemoryOrigin::MapValue(_) | MemoryOrigin::Kernel)
                && MemoryAccess { null: None, ..access }
                    == MemoryAccess { null: None, ..incoming_access }
                && (access.null.is_none() || incoming_access.null.is_none()) =>
            {
                MemoryProvenance::Proven {
                    access: MemoryAccess { null: access.null.or(incoming_access.null), ..access },
                    origin: MemoryOrigin::Kernel,
                }
            }
            (
                MemoryProvenance::Proven { access, origin },
                MemoryProvenance::Proven { access: incoming_access, origin: incoming_origin },
            ) if access == incoming_access
                && matches!(origin, MemoryOrigin::Local(_) | MemoryOrigin::BranchMerged)
                && matches!(
                    incoming_origin,
                    MemoryOrigin::Local(_) | MemoryOrigin::BranchMerged
                ) =>
            {
                MemoryProvenance::Proven { access, origin: MemoryOrigin::BranchMerged }
            }
            _ => MemoryProvenance::Unknown,
        }
    });
    // Re-entering a phi creates its current value. Copies carried around a
    // backedge can name an earlier value of that phi, so their null identity
    // stays open instead of narrowing with the new iteration's pointer.
    if let Some(first) = block.as_usize().checked_mul(local_count)
        .filter(|first| *first < (ARGUMENT_NULL / 2) as usize)
    {
        let first = first + (ARGUMENT_NULL / 2) as usize;
        let stale: Vec<_> = current.stated().filter_map(|(local, fact)| {
            let id = fact.access()?.null?.id as usize;
            (id >= first && id - first < local_count && id - first != local).then_some(local)
        }).collect();
        for local in stale { current.set(local, MemoryProvenance::Unknown); changed = true; }
    }
    changed
}

fn clear_local_allocation(local: Local, provenance: &mut Locals<MemoryProvenance>) {
    provenance.rewrite(|fact| {
        (matches!(
            *fact,
            MemoryProvenance::Proven { origin: MemoryOrigin::Local(origin), .. } if origin == local
        ) || matches!(*fact, MemoryProvenance::Proven { origin: MemoryOrigin::BranchMerged, .. }))
        .then_some(MemoryProvenance::Unknown)
    });
    provenance.set(local.as_usize(), MemoryProvenance::Unknown);
}

fn clear_indirect_local_value(place: Place<'_>, provenance: &mut Locals<MemoryProvenance>) {
    let mut projections = place.projection.iter();
    if !projections.next().is_some_and(|projection| matches!(projection, ProjectionElem::Deref))
        || !projections.all(|projection| {
            matches!(
                projection,
                ProjectionElem::OpaqueCast(_) | ProjectionElem::UnwrapUnsafeBinder(_)
            )
        })
    {
        return;
    }
    match local_memory_provenance(place, provenance) {
        MemoryProvenance::Proven { origin: MemoryOrigin::Local(local), .. } => {
            provenance.set(local.as_usize(), MemoryProvenance::Unknown);
        }
        MemoryProvenance::Proven { origin: MemoryOrigin::BranchMerged, .. } => {
            provenance.open_all();
        }
        MemoryProvenance::Proven { .. } | MemoryProvenance::Null | MemoryProvenance::Unknown => {}
    }
}

fn rvalue_memory_provenance<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    value: &Rvalue<'tcx>,
    provenance: &Locals<MemoryProvenance>,
    index: &dyn Fn(Local) -> Option<bounds::Scalar>,
    indexes: &dyn Fn(Place<'tcx>) -> Option<u64>,
) -> MemoryProvenance {
    match value {
        Rvalue::Ref(_, kind, place) => place_address_provenance(
            tcx,
            instance,
            body,
            *place,
            provenance,
            index,
            indexes,
            matches!(kind, BorrowKind::Mut { .. }),
        ),
        Rvalue::RawPtr(kind, place) => place_address_provenance(
            tcx,
            instance,
            body,
            *place,
            provenance,
            index,
            indexes,
            *kind == RawPtrKind::Mut,
        ),
        Rvalue::Reborrow(_, mutability, place) => place_address_provenance(
            tcx,
            instance,
            body,
            *place,
            provenance,
            index,
            indexes,
            *mutability == hir::Mutability::Mut,
        ),
        Rvalue::Use(operand, _) => operand_memory_provenance(tcx, instance, operand, provenance),
        // A copy made for a dereference holds the pointer of its place.
        Rvalue::CopyForDeref(place) => {
            operand_memory_provenance(tcx, instance, &Operand::Copy(*place), provenance)
        }
        Rvalue::Cast(kind, operand, target) => {
            let source_provenance = operand_memory_provenance(tcx, instance, operand, provenance);
            let source_ty = monomorphize(tcx, instance, operand.ty(&body.local_decls, tcx));
            let target = monomorphize(tcx, instance, *target);
            let retarget_source = |target_pointee: Ty<'tcx>| {
                retarget_pointer(
                    tcx,
                    source_ty.builtin_deref(true),
                    target_pointee,
                    source_provenance,
                )
            };
            let preserves_nonzero_address = || {
                memory_layout(tcx, source_ty)
                    .zip(memory_layout(tcx, target))
                    .is_some_and(|(source, target)| source.bytes <= target.bytes)
            };
            match kind {
                // A pointer to a slice read as a pointer to a slice of the same
                // elements keeps its address and its length, the access it
                // names.
                CastKind::PtrToPtr | CastKind::PointerCoercion(..) | CastKind::Subtype
                    if let (Some(ty::Slice(from)), Some(ty::Slice(to))) = (
                        source_ty.builtin_deref(true).map(|pointee| *pointee.kind()),
                        target.builtin_deref(true).map(|pointee| *pointee.kind()),
                    ) && from == to =>
                {
                    source_provenance
                }
                // A slice pointer reaches its elements from the first one.
                CastKind::PtrToPtr | CastKind::PointerCoercion(..) | CastKind::Subtype
                    if let Some(ty::Slice(element)) =
                        target.builtin_deref(true).map(|pointee| *pointee.kind()) =>
                {
                    retarget_source(element)
                }
                // `unsized_info` of the lockstep tails: a pointer to a struct
                // whose tail field is `[T; N]` unsizes to the struct of the
                // slice tail at the same address, the access it names.
                CastKind::PointerCoercion(PointerCoercion::Unsize, _)
                    if let (Some(from), Some(to)) =
                        (source_ty.builtin_deref(true), target.builtin_deref(true))
                        && let (&ty::Array(..), true) = {
                            let (from, to) = tcx.struct_lockstep_tails_for_codegen(
                                from,
                                to,
                                ty::TypingEnv::fully_monomorphized(),
                            );
                            (from.kind(), to.is_slice())
                        }
                        && let MemoryProvenance::Proven { access, origin } = source_provenance
                        && Some(access.pointee) == memory_layout(tcx, from)
                        && let Some(layout) = memory_layout(tcx, to) =>
                {
                    MemoryProvenance::Proven {
                        access: MemoryAccess { pointee: layout, ..access },
                        origin,
                    }
                }
                CastKind::PtrToPtr | CastKind::PointerCoercion(..) | CastKind::Subtype => target
                    .builtin_deref(true)
                    .and_then(|ty| memory_layout(tcx, ty).map(|layout| (ty, layout)))
                    .map_or(MemoryProvenance::Unknown, |(pointee, layout)| {
                        retarget_source(pointee).retarget(layout)
                    }),
                CastKind::Transmute | CastKind::BoxDerefTransmute
                    if target.builtin_deref(true).is_some() =>
                {
                    target
                        .builtin_deref(true)
                        .and_then(|ty| memory_layout(tcx, ty).map(|layout| (ty, layout)))
                        .map_or(MemoryProvenance::Unknown, |(pointee, layout)| {
                            retarget_source(pointee).retarget(layout)
                        })
                }
                CastKind::PointerExposeProvenance
                | CastKind::Transmute
                | CastKind::BoxDerefTransmute => {
                    if preserves_nonzero_address() {
                        source_provenance.without_dereference_authority()
                    } else {
                        MemoryProvenance::Unknown
                    }
                }
                CastKind::IntToInt if preserves_nonzero_address() => source_provenance,
                CastKind::IntToInt => MemoryProvenance::Unknown,
                CastKind::PointerWithExposedProvenance
                | CastKind::FloatToInt
                | CastKind::FloatToFloat
                | CastKind::IntToFloat
                | CastKind::FnPtrToPtr => MemoryProvenance::Unknown,
            }
        }
        // `Some` of a reference holds the provenance of the reference.
        Rvalue::Aggregate(kind, operands)
            if let AggregateKind::Adt(def_id, variant, ..) = **kind
                && tcx.is_lang_item(def_id, LangItem::Option)
                && variant.as_u32() == 1
                && let Some(payload) = operands.iter().next()
                && monomorphize(tcx, instance, payload.ty(&body.local_decls, tcx)).is_ref() =>
        {
            operand_memory_provenance(tcx, instance, payload, provenance)
        }
        Rvalue::WrapUnsafeBinder(..)
        | Rvalue::Repeat(..)
        | Rvalue::ThreadLocalRef(..)
        | Rvalue::BinaryOp(..)
        | Rvalue::UnaryOp(..)
        | Rvalue::Aggregate(..)
        | Rvalue::Discriminant(..) => MemoryProvenance::Unknown,
    }
}

fn assigned_memory_provenance<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    destination: Place<'tcx>,
    value: &Rvalue<'tcx>,
    provenance: &Locals<MemoryProvenance>,
    index: &dyn Fn(Local) -> Option<bounds::Scalar>,
    indexes: &dyn Fn(Place<'tcx>) -> Option<u64>,
    register: &dyn Fn(Place<'tcx>) -> Option<bounds::Value>,
) -> MemoryProvenance {
    // A pointer the walk of the body reads as a BTF register holds the
    // kernel object it names, where the rvalue itself leaves it open.
    let next =
        match rvalue_memory_provenance(tcx, instance, body, value, provenance, index, indexes) {
            MemoryProvenance::Unknown => {
                btf_register(tcx, instance, body, destination, register, None)
                    .unwrap_or(MemoryProvenance::Unknown)
            }
            next => next,
        };
    let destination_ty = monomorphize(tcx, instance, destination.ty(&body.local_decls, tcx).ty);
    if destination_ty.ref_mutability() == Some(hir::Mutability::Not) {
        next.restrict_write(false)
    } else {
        next
    }
}

struct MirAnalysis<'a, 'tcx> {
    argument_functions: Option<&'a [Option<Vec<Instance<'tcx>>>]>,
    /// The discriminant each argument holds where the caller passes a
    /// payload-free enum constant, in argument order.
    argument_discriminants: Option<&'a [Option<u128>]>,
    /// The immediate each argument holds where the caller passes a constant
    /// integer, in argument order.
    argument_immediates: Option<&'a [Option<u128>]>,
    /// The memory provenance of each argument the caller passes, in argument
    /// order.
    argument_provenance: Option<&'a [MemoryProvenance]>,
    instance: Instance<'tcx>,
    packet_arguments: Option<&'a packet::Arguments>,
    selection: Option<&'a PolyasmStatementSelection>,
    slice_arguments: Option<&'a slices::Arguments>,
    /// The scalar values and orders of the arguments the caller passes.
    values: Option<&'a bounds::Arguments>,
    tcx: TyCtxt<'tcx>,
    visiting: &'a mut Visiting<'tcx>,
}

fn analyze_mir(analysis: MirAnalysis<'_, '_>) -> Option<Report> {
    let MirAnalysis {
        argument_functions,
        argument_discriminants,
        argument_immediates,
        argument_provenance,
        instance,
        packet_arguments,
        selection,
        slice_arguments,
        tcx,
        values,
        visiting,
    } = analysis;
    if matches!(instance.def, ty::InstanceKind::Virtual(..)) {
        return Some(bodyless_callee_report(
            tcx.def_span(instance.def_id()),
            "a virtual call has no statically identified implementation body",
        ));
    }
    if tcx.is_intrinsic(instance.def_id(), sym::is_val_statically_known) {
        // This optimizer query yields a boolean and stays clear of memory and
        // of user code. Its result is deliberately unspecified, so a
        // reading checks both successors of every branch that consumes it.
        // Both answers preserve memory and scalar execution. A precise
        // target-independent clock remains open.
        let mut report = Report::new(1);
        defer(
            &mut report,
            STATIC_CLOCK | POINTER_ACCELERATORS,
            tcx.def_span(instance.def_id()),
            "an optimizer-dependent query has no target-independent hardware schedule",
        );
        report.cycles = None;
        return Some(report);
    }
    if tcx.is_intrinsic(instance.def_id(), sym::saturating_add)
        || tcx.is_intrinsic(instance.def_id(), sym::saturating_sub)
    {
        let ty = instance.args.type_at(0);
        if !matches!(ty.kind(), ty::Int(_) | ty::Uint(_))
            || memory_layout(tcx, ty).is_none_or(|layout| layout.bytes == 0 || layout.bytes > 16)
        {
            return Some(bodyless_callee_report(tcx.def_span(instance.def_id()),
                "saturating arithmetic requires a concrete integer layout"));
        }
        // Addition/subtraction, overflow detection and a selection of the
        // signed or unsigned limit form a finite integer gate network.
        let mut report = Report::new(0);
        defer(&mut report, ALL & !(VERILOG | WASM | RUST | NATIVE | LLVM_BRIDGE
            | STATIC_MEMORY | STATIC_MEMORY_UPPER), tcx.def_span(instance.def_id()),
            "saturating arithmetic retains an open machine schedule outside integer gate and software lowering");
        report.cycles = None;
        return Some(report);
    }
    if tcx.is_intrinsic(instance.def_id(), sym::raw_eq) {
        let mut report = Report::new(0);
        if let Some(bytes) = slice_arguments.and_then(|arguments|
            arguments.raw_equality(tcx, instance.args.type_at(0)))
        {
            // Every byte of both fixed regions participates in the equality
            // network; padding, open initialization and open extents retain
            // an unresolved memory requirement.
            report.instructions = bytes.saturating_mul(2).saturating_add(1);
            report.processed = report.instructions;
            defer(&mut report, ALL & !(VERILOG | WASM | RUST | NATIVE | LLVM_BRIDGE
                | STATIC_MEMORY | STATIC_MEMORY_UPPER), tcx.def_span(instance.def_id()),
                "raw byte equality retains an open schedule outside fixed memory and integer gate lowering");
        } else {
            defer_unknown_effects(&mut report, tcx.def_span(instance.def_id()),
                "raw byte equality requires two fully initialized fixed byte ranges");
        }
        report.cycles = None;
        return Some(report);
    }
    if tcx.is_intrinsic(instance.def_id(), sym::ptr_offset_from)
        || tcx.is_intrinsic(instance.def_id(), sym::ptr_offset_from_unsigned)
    {
        // These are integer address subtraction followed by division by one
        // concrete, nonzero element size. They stay clear of memory and of
        // foreign implementations. Wasm retains checks on subsequent
        // accesses independently of this pointer arithmetic, and the native,
        // Rust and compiler-bridge lanes carry the distance as an integer.
        let layout = memory_layout(tcx, instance.args.type_at(0))?;
        if layout.bytes == 0 {
            return Some(bodyless_callee_report(
                tcx.def_span(instance.def_id()),
                "pointer distance requires a nonzero-sized element type",
            ));
        }
        let mut report = Report::new(2);
        if slice_arguments.and_then(|arguments| {
            arguments.pointer_distance(
                layout.bytes,
                tcx.data_layout.pointer_size().bits(),
                tcx.is_intrinsic(instance.def_id(), sym::ptr_offset_from_unsigned),
            )
        }).is_some() {
            return Some(report);
        }
        disprove(
            &mut report,
            ALL & !(WASM | RUST | NATIVE | LLVM_BRIDGE),
            tcx.def_span(instance.def_id()),
            "dynamic pointer distance has no fixed memory provenance for hardware warrant",
        );
        return Some(report);
    }
    if tcx.is_intrinsic(instance.def_id(), sym::abort)
        || tcx.is_intrinsic(instance.def_id(), sym::abort_immediate)
    {
        // Wasm traps, and the native, Rust and compiler-bridge lanes end the
        // run through the trap of their own lowering.
        let mut report = Report::new(1);
        disprove(
            &mut report,
            ALL & !(WASM | RUST | NATIVE | LLVM_BRIDGE),
            tcx.def_span(instance.def_id()),
            "this abort requires the trap ABI of a software lane",
        );
        return Some(report);
    }
    if tcx.is_intrinsic(instance.def_id(), sym::caller_location) {
        // rustc materializes this location in immutable module data. Wasm
        // addresses that data through its ordinary linear-memory ABI, with
        // zero external calls and zero runtime allocation, and the native,
        // Rust and compiler-bridge lanes read it from their own module data.
        let mut report = Report::new(1);
        disprove(
            &mut report,
            ALL & !(WASM | RUST | NATIVE | LLVM_BRIDGE),
            tcx.def_span(instance.def_id()),
            "caller location requires the module-data ABI of a software lane",
        );
        return Some(report);
    }
    if tcx.is_intrinsic(instance.def_id(), sym::bswap) {
        return Some(bswap_report(tcx, instance.def_id(), instance.args));
    }
    if [sym::bitreverse, sym::ctlz, sym::ctpop, sym::cttz, sym::rotate_left, sym::rotate_right]
        .into_iter()
        .any(|name| tcx.is_intrinsic(instance.def_id(), name))
    {
        return Some(bit_report(tcx, instance.def_id(), instance.args));
    }
    if tcx.is_intrinsic(instance.def_id(), sym::cold_path) {
        // A branch weight for the optimizer, with zero instructions.
        return Some(Report::new(0));
    }
    if tcx.is_intrinsic(instance.def_id(), sym::assert_inhabited)
        && tcx
            .layout_of(
                ty::TypingEnv::fully_monomorphized().as_query_input(instance.args.type_at(0)),
            )
            .is_ok_and(|layout| !layout.is_uninhabited())
    {
        // The compiler answers the check of an inhabited type itself, with
        // zero instructions; the check of an uninhabited type, a panic, reads
        // through the intrinsic rule below.
        return Some(Report::new(0));
    }
    if tcx.is_intrinsic(instance.def_id(), sym::size_of_val)
        || tcx.is_intrinsic(instance.def_id(), sym::align_of_val)
    {
        let ty = instance.args.type_at(0);
        if ty.is_sized(tcx, ty::TypingEnv::fully_monomorphized()) {
            // The layout of a sized type answers both, a constant the
            // compiler folds into the program, with zero instructions and
            // zero reads of the pointer.
            return Some(Report::new(0));
        }
        if matches!(ty.kind(), ty::Slice(_) | ty::Str) {
            // A slice answers the alignment of its element, a constant, and
            // its size from the length its pointer carries beside the
            // address: one multiplication by the size of the element, with
            // zero reads of memory.
            return Some(Report::new(1));
        }
    }
    // An intrinsic whose fallback body states its semantics reads as that
    // body.
    let instance = match tcx.intrinsic(instance.def_id()) {
        Some(intrinsic)
            if !intrinsic.must_be_overridden && tcx.is_mir_available(instance.def_id()) =>
        {
            Instance::new_raw(instance.def_id(), instance.args)
        }
        Some(_) => {
            return Some(bodyless_callee_report(
                tcx.def_span(instance.def_id()),
                "this compiler intrinsic has no closed PolyASM lowering",
            ));
        }
        None => instance,
    };
    if tcx.is_foreign_item(instance.def_id()) {
        if find_attr!(tcx, instance.def_id(), Lang(item) => *item) == Some(LangItem::PanicImpl)
            && let Some(handler) = tcx.lang_items().panic_impl()
            && !tcx.is_foreign_item(handler)
        {
            // The compiler resolves core's weak panic declaration to the
            // actual Rust panic handler. This checks that same concrete body;
            // its apparent extern declaration stays an internal call.
            return analyze(tcx, Instance::mono(tcx, handler), visiting);
        }
        return Some(bodyless_callee_report(
            tcx.def_span(instance.def_id()),
            "this foreign function has no closed PolyASM lowering",
        ));
    }
    if !visiting.open.insert(instance.def_id()) {
        visiting.cut += 1;
        return None;
    }
    let body = tcx.instance_mir(instance.def);
    if let Some(dumper) = rustc_middle::mir::pretty::MirDumper::new(tcx, "polyasm-warrant", body) {
        dumper.dump_mir(body);
    }
    let mut report = Report::new(0);
    named_maps(tcx, instance, body, &mut report);
    let mut matched = selection.is_none();
    let discriminants = fixed_argument_discriminants(body, argument_discriminants);
    let immediates = fixed_argument_discriminants(body, argument_immediates);
    let literals = literal_arguments(tcx, instance.def_id());
    let instantiated = instantiated_reachable_blocks(tcx, instance, body, &discriminants);
    let context = std::rc::Rc::clone(&visiting.bounds);
    let ranges = bounds::Ranges::analyze(tcx, instance, body, values, slice_arguments, &context, 0);
    visiting.runtime_rules |= ranges.memory().runtime_rules();
    if ranges.memory().open_address_storage() {
        defer(&mut report, XDP | LINUX_SAFE, body.span,
            "address-dependent stored bytes require a closed memory and call summary");
    }
    // The steps that meet a rule of the kernel with an address the body holds
    // as an integer, the register the kernel keeps typed as a pointer.
    let mut held: FxHashMap<Location, Vec<bounds::Held>> = FxHashMap::default();
    for (location, step) in ranges.held() {
        held.entry(location).or_default().push(step);
    }
    // A reading over every input keeps the blocks some input reaches.
    let exhaustive = visiting.exhaustive.clone();
    let reachable: FxHashSet<BasicBlock> = body
        .basic_blocks
        .indices()
        .filter(|block| {
            instantiated.contains(block)
                && ranges.reachable(*block)
                && exhaustive.as_ref().is_none_or(|reached| reached.reaches(instance, *block))
        })
        .collect();
    // The calls of the program after which its path runs to `exit` with zero
    // calls, each the last call of a run of instructions that ends in `exit`.
    // Two paths that end in the same such run reach one run of instructions,
    // the reading of a jump onto instructions that end in `exit`, so the
    // kernel reads each instruction of the run on both paths.
    let exit_calls: FxHashSet<BasicBlock> = if argument_provenance.is_none() && selection.is_none()
    {
        body.basic_blocks
            .indices()
            .filter(|block| reachable.contains(block))
            .filter(|block| match body.basic_blocks[*block].terminator().kind {
                TerminatorKind::Call { target: Some(target), .. } => runs_to_exit(body, target),
                _ => false,
            })
            .collect()
    } else {
        FxHashSet::default()
    };
    // The regions the pointer arguments of each such last call name, keyed by
    // the function the call names and the constants it passes.
    let mut exit_runs: FxIndexMap<_, Vec<(Span, Vec<Option<Region>>)>> = FxIndexMap::default();
    let components =
        rustc_data_structures::graph::scc::Sccs::<BasicBlock, BasicBlock>::new(&ReachableBlocks {
            body,
            reachable: &reachable,
        });
    let bounded = bounded_loops(tcx, instance, body, &components, &reachable, &ranges);
    let runs = |block: BasicBlock| bounded.get(&block).copied().unwrap_or(1);
    let unbounded = |block: BasicBlock| !bounded.contains_key(&block);
    if let Some(span) = entry_goto_cycle(body) {
        disprove(&mut report, EBPF | XDP | LINUX_SAFE, span,
            "the entry control flow follows an unconditional cycle");
    }
    let frame = frame_bytes(tcx, instance, body);
    let mut instructions = 0_u64;
    let mut processed = 0_u64;
    let slice_witness = ranges.memory();
    let packet_witness =
        packet::analyze(packet::Analysis { arguments: packet_arguments, body, instance, tcx });
    let borrowed = sorted_locals(&borrowed_locals(body));
    let provenance_entries =
        memory_provenance_entries(tcx, instance, body, argument_provenance, &ranges, &borrowed);
    let implicit_unit_closure_environment = if selection.is_none()
        && tcx.def_kind(instance.def_id()) == DefKind::Closure
        && instance.args.as_closure().tupled_upvars_ty().is_unit()
    {
        body.args_iter().next()
    } else {
        None
    };
    // A closure a body calls reads its environment through the place its
    // caller passes, the frame slot that holds the closure: each capture reads
    // as a part of that slot, and each access through it reads the rules of
    // every other access. A closure the reading starts from takes its
    // environment from the runtime that binds it.
    if selection.is_none()
        && argument_provenance.is_none()
        && tcx.def_kind(instance.def_id()) == DefKind::Closure
    {
        if proven_closure_environment(tcx, instance, body).is_some() {
            disprove(
                &mut report,
                EBPF | XDP | LINUX_SAFE | STATIC_CLOCK | POINTER_ACCELERATORS,
                body.span,
                "the current closed device executor has no binder for a runtime closure environment",
            );
        } else if !instance.args.as_closure().tupled_upvars_ty().is_unit() {
            disprove_unknown_effects(
                &mut report,
                body.span,
                "the closure environment has no compiler-proven local value layout",
            );
        }
    }
    // A caller that hands the body an address as an integer reads the body
    // through a walk that follows it to every step.
    if selection.is_none()
        && !ranges.complete()
        && values.is_some_and(bounds::Arguments::holds_pointer)
    {
        defer(
            &mut report,
            XDP | LINUX_SAFE,
            body.span,
            "this body takes an address as an integer, and its walk ends at its budget",
        );
    }
    for (local, declaration) in body.local_decls.iter_enumerated() {
        let ty = monomorphize(tcx, instance, declaration.ty);
        if selection.is_none() && contains_float(tcx, ty) {
            disprove(
                &mut report,
                EBPF | XDP | VERILOG | LINUX_SAFE | P4,
                declaration.source_info.span,
                "floating-point values are not admitted by the eBPF/XDP/P4 integer subset",
            );
        }
        if selection.is_none()
            && memory_layout(tcx, ty)
                .is_some_and(|layout| layout.bytes.saturating_mul(8) > YOSYS_MAX_EXPRESSION_BITS)
        {
            disprove(
                &mut report,
                VERILOG,
                declaration.source_info.span,
                "this value is wider than the 16777216 bits Yosys elaborates",
            );
        }
        if selection.is_none() && Some(local) != implicit_unit_closure_environment {
            // A non-capturing closure still has one rust-call ABI self
            // argument. It is a compiler-generated reference to a zero-sized
            // environment, distinct from a pointer value in the guest program.
            reject_pointer_accelerators_type(tcx, &mut report, declaration.source_info.span, ty);
        }
    }
    for (block, data) in body.basic_blocks.iter_enumerated() {
        if !reachable.contains(&block) {
            continue;
        }
        // These scalar facts justify removal of an assertion edge. Unlike
        // memory provenance, they intentionally stay within a basic block
        // until they have an all-predecessor dataflow meet. Keeping them
        // block-local is conservative and keeps the traversal order of two
        // branch arms from settling an assertion at their join.
        let mut known_boolean = Locals::new(body.local_decls.len());
        let mut known_nonzero = Locals::new(body.local_decls.len());
        let mut known_overflow = Locals::new(body.local_decls.len());
        let mut provenance = provenance_entries[block.as_usize()]
            .clone()
            .unwrap_or_else(|| Locals::new(body.local_decls.len()));
        for (statement_index, statement) in data.statements.iter().enumerate() {
            let location = Location { block, statement_index };
            let indexes = |place| ranges.index_bound(location, place);
            let registers = |place| ranges.operand(location, &Operand::Copy(place));
            let span = statement.source_info.span;
            let selected = selection.is_none_or(|selection| selection.contains(location));
            matched |= selected;
            if matches!(
                statement.kind,
                StatementKind::Assign(..) | StatementKind::SetDiscriminant { .. }
            ) {
                instructions = instructions.saturating_add(1);
                processed = processed.saturating_add(runs(block));
            }
            if selected {
                let mut places = IndexedPlaces(Vec::new());
                places.visit_statement(statement, location);
                if places
                    .0
                    .into_iter()
                    .any(|place| variable_frame_index(&ranges, location, place, &provenance))
                {
                    require(
                        &mut report,
                        kernel::CAP_PERFMON,
                        span,
                        "R1 variable stack access prohibited for !root",
                    );
                }
                for step in held.get(&location).into_iter().flatten() {
                    // The region a store through a pointer writes.
                    let region = match &statement.kind {
                        StatementKind::Assign(assignment) => {
                            local_memory_provenance(assignment.0, &provenance)
                                .access()
                                .map(|access| access.region)
                        }
                        _ => None,
                    };
                    check_held(&mut report, span, *step, region, argument_provenance.is_none());
                }
            }
            match &statement.kind {
                StatementKind::Assign(assignment) => {
                    let (destination, value) = &**assignment;
                    if selected {
                        let destination_ty =
                            monomorphize(tcx, instance, destination.ty(&body.local_decls, tcx).ty);
                        reject_float_type(tcx, &mut report, span, destination_ty);
                        reject_pointer_accelerators_type(tcx, &mut report, span, destination_ty);
                        add_timing(
                            &mut report,
                            timing_class_for_rvalue(tcx, instance, value),
                            span,
                        );
                    }
                    let mut ignored = Report::new(0);
                    let statement_report = if selected { &mut report } else { &mut ignored };
                    // `check_mem_access`: a pointer the program stores outside
                    // a frame slot leaks its address (`R1 leaks addr into
                    // mem`), which the loader without `CAP_PERFMON` ends.
                    if destination
                        .projection
                        .iter()
                        .any(|projection| matches!(projection, ProjectionElem::Deref))
                        && contains_address(
                            tcx,
                            monomorphize(tcx, instance, destination.ty(&body.local_decls, tcx).ty),
                        )
                        && !local_memory_provenance(*destination, &provenance)
                            .access()
                            .is_some_and(|access| access.region == Region::Stack)
                    {
                        require(
                            statement_report,
                            kernel::CAP_PERFMON,
                            span,
                            "R1 leaks addr into mem",
                        );
                    }
                    let mut write_report = Report::new(0);
                    analyze_place_write(
                        tcx,
                        instance,
                        body,
                        *destination,
                        span,
                        &provenance,
                        &indexes,
                        &registers,
                        &mut write_report,
                    );
                    if slice_witness.write(location) {
                        let capabilities = EBPF | XDP | LINUX_SAFE;
                        write_report.capabilities |= capabilities;
                        write_report.disproven &= !capabilities;
                        for capability in [EBPF, XDP, LINUX_SAFE] {
                            write_report.failures[capability.trailing_zeros() as usize] = None;
                        }
                    }
                    statement_report.merge(write_report);
                    if destination.projection.is_empty() {
                        known_overflow.set(
                            destination.local.as_usize(),
                            constant_overflow(tcx, instance, value),
                        );
                    }
                    let mut memory_report = Report::new(0);
                    analyze_rvalue(
                        tcx,
                        instance,
                        *destination,
                        value,
                        span,
                        body,
                        &borrowed,
                        &mut provenance,
                        &indexes,
                        &registers,
                        &|index| {
                            ranges
                                .operand(location, &Operand::Copy(Place::from(index)))
                                .and_then(|value| value.scalar())
                        },
                        &|operand| {
                            matches!(
                                ranges.operand(location, operand),
                                Some(bounds::Value::Scalar(_))
                            )
                        },
                        &|operand| {
                            ranges
                                .operand(location, operand)
                                .is_some_and(|value| value.holds_pointer())
                        },
                        &|place| {
                            ranges.operand(
                                Location { block, statement_index: statement_index + 1 },
                                &Operand::Copy(place),
                            )
                        },
                        ranges.complete(),
                        &mut memory_report,
                    );
                    if slice_witness.memory(location) || packet_witness.memory(location) {
                        // Relational byte-slice facts establish these
                        // accesses from the caller's live allocation and a
                        // dominating bounds check. They grant zero fixed-size
                        // allocations and zero exact clock claims.
                        let capabilities = EBPF | XDP | LINUX_SAFE;
                        memory_report.capabilities |= capabilities;
                        memory_report.disproven &= !capabilities;
                        for capability in [EBPF, XDP, LINUX_SAFE] {
                            memory_report.failures[capability.trailing_zeros() as usize] = None;
                        }
                    }
                    if memory_report.cycles.is_none() {
                        statement_report.cycles = None;
                    }
                    statement_report.merge(memory_report);
                    if rvalue_moves_value(value) {
                        known_boolean.open_all();
                        known_nonzero.open_all();
                        known_overflow.open_all();
                    } else if destination.projection.is_empty() {
                        let boolean = known_boolean_rvalue(
                            tcx,
                            instance,
                            value,
                            &provenance,
                            &known_boolean,
                            &known_nonzero,
                        );
                        known_boolean.set(destination.local.as_usize(), boolean);
                        let nonzero = known_nonzero_rvalue(tcx, instance, value, &known_nonzero);
                        known_nonzero.set(destination.local.as_usize(), nonzero);
                    } else {
                        known_boolean.set(destination.local.as_usize(), None);
                        known_nonzero.set(destination.local.as_usize(), None);
                        known_overflow.set(destination.local.as_usize(), None);
                    }
                }
                StatementKind::SetDiscriminant { place, .. } => {
                    if selected {
                        analyze_place_write(
                            tcx,
                            instance,
                            body,
                            **place,
                            span,
                            &provenance,
                            &indexes,
                            &registers,
                            &mut report,
                        );
                        add_timing(&mut report, TimingClass::Control, span);
                    }
                }
                StatementKind::StorageLive(local) | StatementKind::StorageDead(local) => {
                    if matches!(statement.kind, StatementKind::StorageDead(_))
                        && returns_frame_slot(&provenance, Some(*local))
                    {
                        disprove(
                            &mut report,
                            XDP | LINUX_SAFE,
                            span,
                            "the return value points into a frame slot that ends, which the Linux verifier ends",
                        );
                    }
                    clear_local_allocation(*local, &mut provenance);
                    known_boolean.set(local.as_usize(), None);
                    known_nonzero.set(local.as_usize(), None);
                    known_overflow.set(local.as_usize(), None);
                }
                StatementKind::ConstEvalCounter | StatementKind::Nop => {}
                StatementKind::PlaceMention(place) => {
                    if selected {
                        analyze_place(
                            tcx,
                            instance,
                            body,
                            **place,
                            span,
                            &provenance,
                            &indexes,
                            &registers,
                            &mut report,
                        );
                    }
                }
                // A promise the compiler keeps, with zero instructions: the
                // statement reads its operand alone.
                StatementKind::Intrinsic(intrinsic)
                    if let NonDivergingIntrinsic::CopyNonOverlapping(copy) = &**intrinsic =>
                {
                    let source = operand_memory_provenance(tcx, instance, &copy.src, &provenance);
                    let target = operand_memory_provenance(tcx, instance, &copy.dst, &provenance);
                    if selected {
                        for operand in [&copy.src, &copy.dst, &copy.count] {
                            analyze_operand(tcx, instance, body, operand, span, &provenance,
                                &indexes, &registers, &mut report);
                        }
                        let element = monomorphize(tcx, instance, copy.src.ty(&body.local_decls, tcx))
                            .builtin_deref(true).and_then(|ty| memory_layout(tcx, ty));
                        let bytes = ranges.operand(location, &copy.count)
                            .and_then(|value| value.scalar()).and_then(|value| value.known())
                            .zip(element).and_then(|(count, layout)| count.checked_mul(layout.bytes));
                        if let Some(bytes) = slice_witness.copy_bytes(location) {
                            let operations = bytes.saturating_mul(2);
                            instructions = instructions.saturating_add(operations);
                            processed = processed.saturating_add(operations.saturating_mul(runs(block)));
                            defer_schedule(&mut report, span,
                                "a memory copy has a bounded extent and an open instruction schedule");
                        } else if let (Some(element), Some(bytes),
                            MemoryProvenance::Proven { access: src, origin: src_origin },
                            MemoryProvenance::Proven { access: dst, origin: dst_origin }) =
                            (element, bytes, source, target)
                        {
                            let layout = MemoryLayout { bytes, align: element.align };
                            let src = MemoryAccess { pointee: layout, ..src };
                            let dst = MemoryAccess { pointee: layout, ..dst };
                            let (a, b) = src.extent();
                            let (c, d) = dst.extent();
                            let separate = bytes == 0 || separate_storage(src_origin, dst_origin)
                                || (same_storage(src_origin, dst_origin)
                                    && (b + i128::from(bytes) <= c || d + i128::from(bytes) <= a));
                            if !src.permits(layout) || !dst.permits_write(layout) {
                                defer_unknown_effects(&mut report, span,
                                    "this memory copy requires aligned readable source and writable destination extents");
                            } else if !separate {
                                if same_storage(src_origin, dst_origin) && a == b && c == d {
                                    disprove_unknown_effects(&mut report, span,
                                        "this nonoverlapping copy reaches overlapping source and destination bytes");
                                } else {
                                    defer_unknown_effects(&mut report, span,
                                        "this memory copy has unresolved source and destination overlap");
                                }
                            }
                            let operations = bytes.saturating_mul(2);
                            instructions = instructions.saturating_add(operations);
                            processed = processed.saturating_add(operations.saturating_mul(runs(block)));
                            defer_schedule(&mut report, span,
                                "a memory copy has a bounded extent and an open instruction schedule");
                        } else {
                            defer_unknown_effects(&mut report, span,
                                "this memory copy requires concrete source, destination and byte count");
                        }
                    }
                    forget_copied_value(target, &borrowed, &mut provenance);
                }
                StatementKind::Intrinsic(intrinsic)
                    if let NonDivergingIntrinsic::Assume(operand) = &**intrinsic =>
                {
                    if selected {
                        analyze_operand(
                            tcx,
                            instance,
                            body,
                            operand,
                            span,
                            &provenance,
                            &indexes,
                            &registers,
                            &mut report,
                        );
                    }
                }
                StatementKind::FakeRead(..)
                | StatementKind::AscribeUserType(..)
                | StatementKind::Coverage(..)
                | StatementKind::Intrinsic(..)
                | StatementKind::BackwardIncompatibleDropHint { .. } => {
                    if selected {
                        disprove_unknown_effects(
                            &mut report,
                            span,
                            "this MIR statement has no closed PolyASM effect model",
                        );
                    }
                }
            }
        }
        let terminator = data.terminator();
        let terminator_span = terminator.source_info.span;
        let location = Location { block, statement_index: data.statements.len() };
        current_call_nulls(tcx, instance, body, block, &ranges, &mut provenance);
        let indexes = |place| ranges.index_bound(location, place);
        let registers = |place| ranges.operand(location, &Operand::Copy(place));
        instructions = instructions.saturating_add(1);
        processed = processed.saturating_add(runs(block));
        if selection.is_some_and(|selection| selection.marker() == location) {
            matched = true;
            if selection.is_some_and(PolyasmStatementSelection::is_direct)
                && let TerminatorKind::Call { args, .. } = &terminator.kind
                && let [argument] = &args[..]
            {
                let operand = &argument.node;
                let ty = monomorphize(tcx, instance, operand.ty(&body.local_decls, tcx));
                reject_float_type(tcx, &mut report, argument.span, ty);
                reject_pointer_accelerators_type(tcx, &mut report, argument.span, ty);
                analyze_operand(
                    tcx,
                    instance,
                    body,
                    operand,
                    argument.span,
                    &provenance,
                    &indexes,
                    &registers,
                    &mut report,
                );
                add_timing(
                    &mut report,
                    if matches!(operand, Operand::Constant(_)) {
                        TimingClass::Constant
                    } else {
                        TimingClass::Integer
                    },
                    argument.span,
                );
            }
            continue;
        }
        if selection.is_some_and(|selection| !selection.contains(location)) {
            continue;
        }
        matched = true;
        for step in held.get(&location).into_iter().flatten() {
            check_held(&mut report, terminator_span, *step, None, argument_provenance.is_none());
        }
        match &terminator.kind {
            TerminatorKind::Goto { target, .. } => {
                if components.scc(*target) == components.scc(block) {
                    if unbounded(block) {
                        defer(
                            &mut report,
                            EBPF | XDP | LINUX_SAFE,
                            terminator_span,
                            "a backward control-flow edge has no compiler-checked finite iteration bound for eBPF/XDP",
                        );
                    }
                    disprove_schedule(
                        &mut report,
                        terminator_span,
                        "a backward control-flow edge makes this schedule dynamic",
                    );
                } else {
                    add_timing(&mut report, TimingClass::Control, terminator_span);
                }
            }
            TerminatorKind::SwitchInt { discr, targets } => {
                analyze_operand(
                    tcx,
                    instance,
                    body,
                    discr,
                    terminator_span,
                    &provenance,
                    &indexes,
                    &registers,
                    &mut report,
                );
                add_timing(&mut report, TimingClass::Control, terminator_span);
                if unbounded(block)
                    && targets
                        .all_targets()
                        .iter()
                        .any(|target| components.scc(*target) == components.scc(block))
                {
                    defer(
                        &mut report,
                        EBPF | XDP | LINUX_SAFE,
                        terminator_span,
                        "a backward branch has no compiler-checked finite iteration bound for eBPF/XDP",
                    );
                }
                disprove_schedule(
                    &mut report,
                    terminator_span,
                    "a runtime branch prevents one exact static schedule",
                );
                let _ = targets;
            }
            TerminatorKind::Call { func, args, destination, target, fn_span, .. } => {
                let spelled = literals.get(fn_span).filter(|spelled| spelled.len() == args.len());
                let direct_callee = named_callee(tcx, instance, body, func).or_else(|| {
                    let functions = handed_functions(tcx, instance, body, func, argument_functions)?;
                    let [callee] = functions.as_slice() else { return None; };
                    (matches!(callee.def, ty::InstanceKind::Item(_))
                        && tcx.def_kind(callee.def_id()) != DefKind::Closure)
                        .then_some((callee.def_id(), callee.args))
                });
                if let Some((def_id, call_args)) = direct_callee
                    && is_polyasm_static_invoke_marker(tcx, def_id)
                {
                    add_timing(&mut report, TimingClass::Call, terminator_span);
                    analyze_place_write(
                        tcx,
                        instance,
                        body,
                        *destination,
                        terminator_span,
                        &provenance,
                        &indexes,
                        &registers,
                        &mut report,
                    );
                    let call_args = monomorphize(tcx, instance, call_args);
                    let selection =
                        if tcx.is_diagnostic_item(sym::polyasm_invoke_static_faster_on, def_id) {
                            polyasm_static_callable_selection_on_with_visiting(
                                tcx,
                                call_args,
                                terminator_span,
                                visiting,
                            )
                            .ok()
                        } else {
                            polyasm_static_callable_selection_with_visiting(
                                tcx,
                                call_args,
                                terminator_span,
                                visiting,
                            )
                        };
                    if let Some(selection) = selection
                        && let Some(mut callee_report) =
                            analyze(tcx, selection.selected(), visiting)
                    {
                        callee_report.processed =
                            callee_report.processed.saturating_mul(runs(block));
                        merge_callee_report(&mut report, callee_report, terminator_span);
                    } else {
                        disprove_unknown_effects(
                            &mut report,
                            terminator_span,
                            "the exact static selection did not retain two closed compiler-checked schedules",
                        );
                    }
                    if unbounded(block)
                        && target
                            .is_some_and(|target| components.scc(target) == components.scc(block))
                    {
                        defer(
                            &mut report,
                            EBPF | XDP | LINUX_SAFE,
                            terminator_span,
                            "a backward call edge has no compiler-checked finite iteration bound for eBPF/XDP",
                        );
                    }
                    if target.is_none_or(|target| components.scc(target) == components.scc(block)) {
                        disprove_schedule(
                            &mut report,
                            terminator_span,
                            "this call does not have a forward-returning control-flow edge",
                        );
                    }
                    continue;
                }
                // The guard of instructions no edge reaches stands for zero
                // instructions of the eBPF lane, which reads its answer as
                // false; the Linux lanes end it below wherever it stands.
                if direct_callee
                    .is_some_and(|(def_id, _)| kernel::is_unreachable_instruction(tcx, def_id))
                {
                    disprove(
                        &mut report,
                        ALL & !(EBPF | XDP | LINUX_SAFE),
                        terminator_span,
                        "the guard of unreachable instructions reads on the eBPF lanes alone",
                    );
                    continue;
                }
                // The marks of the unprivileged loader and of each capability
                // it takes back stand for zero instructions of the eBPF
                // lanes: the program they open reads that loader.
                if let Some((def_id, _)) = direct_callee
                    && (kernel::is_unprivileged_mark(tcx, def_id)
                        || kernel::is_capable_mark(tcx, def_id))
                {
                    disprove(
                        &mut report,
                        ALL & !(EBPF | XDP | LINUX_SAFE),
                        terminator_span,
                        "the mark of a loader reads on the eBPF lanes alone",
                    );
                    let granted = if kernel::is_capable_mark(tcx, def_id) {
                        args.first()
                            .and_then(|argument| ranges.operand(location, &argument.node))
                            .and_then(|value| value.scalar())
                            .and_then(|value| value.known())
                            .map_or(0, kernel::granted)
                    } else {
                        0
                    };
                    report.loader = Some(report.loader.unwrap_or(0) | granted);
                    continue;
                }
                // The mark of the sleepable loader stands for zero
                // instructions of the eBPF lanes: the program it opens loads
                // with `BPF_F_SLEEPABLE`, which the root reads against the
                // program type and the maps of the program.
                if let Some((def_id, _)) = direct_callee
                    && kernel::is_sleepable_mark(tcx, def_id)
                {
                    disprove(
                        &mut report,
                        ALL & !(EBPF | XDP | LINUX_SAFE),
                        terminator_span,
                        "the mark of a loader reads on the eBPF lanes alone",
                    );
                    report.sleepable.get_or_insert(Failure {
                        reason: "Program of this type cannot be sleepable",
                        span: terminator_span,
                    });
                    continue;
                }
                // The mark of a global function stands for zero instructions:
                // the function it opens reads as global wherever it stands.
                if direct_callee.is_some_and(|(def_id, _)| {
                    is_polyasm_compiler_marker(tcx, def_id) || kernel::is_global_mark(tcx, def_id)
                }) {
                    continue;
                }
                if let Some((def_id, call_args)) = direct_callee
                    && instructions::is_execute(tcx, def_id)
                {
                    if instructions::is_input(tcx, def_id) {
                        instructions::check_input(tcx, instance, body, call_args, args,
                            &provenance, &ranges, location, terminator_span, &mut report);
                    } else {
                        instructions::check(
                            tcx, instance, body, args, &provenance, terminator_span, &mut report,
                        );
                    }
                    continue;
                }
                // `check_alu_op`: a division or a remainder by the immediate
                // zero (`BPF_K` with `imm == 0`) ends wherever the walk
                // reaches it (`div by zero`).
                if let Some((def_id, _)) = direct_callee
                    && is_integer_division(tcx, def_id)
                    && let Some(divisor) = args.get(1)
                    && immediate(&divisor.node, spelled.and_then(|spelled| spelled[1]), &immediates)
                        == Some(0)
                {
                    disprove(
                        &mut report,
                        XDP | LINUX_SAFE,
                        terminator_span,
                        "this division takes the immediate zero as its divisor, which the Linux verifier ends",
                    );
                }
                // A call instruction has one deterministic control-transfer
                // tick in addition to the complete transitive callee cost.
                add_timing(
                    &mut report,
                    direct_callee
                        .filter(|(def_id, _)| is_atomic_operation(tcx, *def_id))
                        .map_or(TimingClass::Call, |_| TimingClass::Atomic),
                    terminator_span,
                );
                analyze_place_write(
                    tcx,
                    instance,
                    body,
                    *destination,
                    terminator_span,
                    &provenance,
                    &indexes,
                    &registers,
                    &mut report,
                );
                for argument in args {
                    analyze_operand(
                        tcx,
                        instance,
                        body,
                        &argument.node,
                        terminator_span,
                        &provenance,
                        &indexes,
                        &registers,
                        &mut report,
                    );
                }
                let Some((def_id, call_args)) = direct_callee else {
                    let adapter = handed_functions(tcx, instance, body, func, argument_functions)
                        .and_then(|functions| {
                            let [callee] = functions.as_slice() else { return None; };
                            let ty::InstanceKind::Shim(ty::ShimKind::ClosureOnce { .. }) = callee.def
                                else { return None; };
                            let ty::Closure(_, closure_args) = callee.args.type_at(0).kind()
                                else { return None; };
                            let scalar = |ty: Ty<'_>| matches!(ty.kind(),
                                ty::Bool | ty::Char | ty::Int(_) | ty::Uint(_));
                            (closure_args.as_closure().upvar_tys().is_empty()
                                && args.iter().all(|argument| scalar(monomorphize(tcx, instance,
                                    argument.node.ty(&body.local_decls, tcx))))
                                && scalar(monomorphize(tcx, instance,
                                    destination.ty(&body.local_decls, tcx).ty)))
                                .then_some(*callee)
                        });
                    if let Some(callee) = adapter
                        && let Some(mut callee_report) = analyze(tcx, callee, visiting)
                    {
                        // The compiler's FnOnce adapter owns the zero-sized
                        // closure and the actual RustCall tuple. Its own MIR
                        // performs ABI normalization. Scalar arguments have
                        // every value here, so the report covers every caller
                        // input without manufacturing a capture or memory fact.
                        callee_report.processed = callee_report.processed.saturating_mul(runs(block));
                        if callee_report.exposed {
                            disprove(&mut report, XDP | LINUX_SAFE, terminator_span,
                                "this closure adapter returns address-dependent integer bits with an open caller value");
                        }
                        merge_callee_report(&mut report, callee_report, terminator_span);
                    } else {
                        disprove_unknown_effects(&mut report, terminator_span,
                            "an indirect call has no statically identifiable callee body");
                    }
                    if unbounded(block)
                        && target.is_some_and(|target| components.scc(target) == components.scc(block))
                    {
                        defer(&mut report, EBPF | XDP | LINUX_SAFE, terminator_span,
                            "a backward call edge has no compiler-checked finite iteration bound for eBPF/XDP");
                    }
                    if target.is_none_or(|target| components.scc(target) == components.scc(block)) {
                        disprove_schedule(&mut report, terminator_span,
                            "this call does not have a forward-returning control-flow edge");
                    }
                    continue;
                };
                let call_args = monomorphize(tcx, instance, call_args);
                if exit_calls.contains(&block) {
                    exit_runs
                        .entry((
                            def_id,
                            call_args,
                            args.iter()
                                .map(|argument| {
                                    argument.node.constant().map(|constant| constant.const_)
                                })
                                .collect::<Vec<_>>(),
                        ))
                        .or_default()
                        .push((
                            terminator_span,
                            args.iter()
                                .map(|argument| {
                                    operand_memory_provenance(
                                        tcx,
                                        instance,
                                        &argument.node,
                                        &provenance,
                                    )
                                    .access()
                                    .map(|access| access.region)
                                })
                                .collect(),
                        ));
                }
                // `check_func_arg`, `check_kfunc_args` and
                // `btf_check_func_arg_match`: a register the prototype reads
                // as a scalar ends a call that passes an address the body
                // holds as an integer (`R1 is not a scalar`, `expected=scalar`),
                // `ARG_ANYTHING` apart, which the loader with `allow_ptr_leaks`
                // admits for any register. A probe access of an arena and an
                // intrinsic read the register as a scalar of their own.
                if ranges.pointers() {
                    let passes = |index: usize| {
                        args.get(index)
                            .and_then(|argument| ranges.operand(location, &argument.node))
                            .is_some_and(|value| value.holds_pointer())
                    };
                    let scalar = match kernel::helper(tcx, def_id) {
                        Some(kernel::Helper::Kernel(_, _, prototype)) => {
                            (0..args.len()).any(|index| {
                                passes(index)
                                    && matches!(
                                        prototype.arguments.get(index),
                                        None | Some(
                                            kernel::Argument::Integer
                                                | kernel::Argument::Constant
                                                | kernel::Argument::Size
                                                | kernel::Argument::SizeOrZero
                                                | kernel::Argument::Zero
                                        )
                                    )
                            })
                        }
                        Some(kernel::Helper::Arena(_)) => (0..args.len()).any(passes),
                        Some(kernel::Helper::Runner) => false,
                        None if tcx.intrinsic(def_id).is_some() => {
                            // Full-register memory transfers and CMPXCHG keep
                            // the Linux pointer register category. Their actual
                            // memory access, spill width and destination region
                            // are checked by the operation below.
                            let register_transfer = [sym::atomic_store, sym::atomic_xchg,
                                    sym::atomic_cxchg, sym::atomic_cxchgweak]
                                    .into_iter().any(|name| tcx.is_intrinsic(def_id, name))
                                && memory_layout(tcx, call_args.type_at(0))
                                    .is_some_and(|layout| layout.bytes == 8);
                            args.iter().enumerate().any(|(index, argument)| {
                                !register_transfer && passes(index) && matches!(monomorphize(tcx, instance,
                                    argument.node.ty(&body.local_decls, tcx)).kind(), ty::Int(_) | ty::Uint(_))
                            })
                        }
                        None => kernel::is_global(tcx, def_id) && (0..args.len()).any(passes),
                    };
                    if scalar {
                        disprove(
                            &mut report,
                            XDP | LINUX_SAFE,
                            terminator_span,
                            "R1 is not a scalar: this call passes an address the body holds as an integer where the kernel reads a scalar",
                        );
                    }
                }
                let helper_of = kernel::helper(tcx, def_id);
                if instructions::is_alu(tcx, def_id) {
                    if args.iter().any(|argument| ranges.operand(location, &argument.node)
                        .is_some_and(|value| value.holds_pointer()))
                    {
                        disprove(&mut report, XDP | LINUX_SAFE, terminator_span,
                            "this scalar ALU instruction consumes address-dependent integer bits");
                    }
                    visiting.runtime_rules = true;
                    instructions::check_alu(tcx, call_args, terminator_span, &mut report);
                } else if packet_witness.intrinsic(block) {
                    disprove(
                        &mut report,
                        ALL & !(EBPF | XDP | LINUX_SAFE),
                        terminator_span,
                        "this packet instruction requires a live packet-machine context",
                    );
                } else if packet_witness.rejected(block) {
                    disprove_unknown_effects(
                        &mut report,
                        terminator_span,
                        "this packet instruction lacks its original window or a Linux-supported constant prefix",
                    );
                } else if tcx.is_intrinsic(def_id, sym::write_bytes) {
                    let bytes = slice_witness.bulk_write_bytes(block).or_else(|| {
                        let [_, _, count] = &args[..] else { return None; };
                        let element = memory_layout(tcx, call_args.type_at(0))?;
                        ranges.operand(location, &count.node)
                            .and_then(|value| value.scalar()).and_then(|value| value.known())
                            .and_then(|count| count.checked_mul(element.bytes))
                    });
                    let valid = slice_witness.bulk_write(block) || (|| {
                        let [pointer, _, _] = &args[..] else { return false; };
                        let Some(element) = memory_layout(tcx, call_args.type_at(0)) else { return false; };
                        let Some(bytes) = bytes else { return false; };
                        let Some(access) = operand_memory_provenance(tcx, instance, &pointer.node, &provenance).access() else { return false; };
                        let layout = MemoryLayout { bytes, align: element.align };
                        MemoryAccess { pointee: layout, ..access }.permits_write(layout)
                    })();
                    if !valid {
                        defer_unknown_effects(&mut report, terminator_span,
                            "this byte fill requires an aligned writable region covering its byte count");
                    }
                    if let Some(bytes) = bytes {
                        instructions = instructions.saturating_add(bytes);
                        processed = processed.saturating_add(bytes.saturating_mul(runs(block)));
                    }
                    disprove(&mut report, ALL & !(EBPF | XDP | LINUX_SAFE | WASM | RUST | NATIVE | LLVM_BRIDGE),
                        terminator_span, "a byte fill uses the memory lowering of a software lane");
                    defer_schedule(&mut report, terminator_span,
                        "a byte fill has a bounded extent and an open instruction schedule");
                } else if tcx.is_diagnostic_item(sym::ptr_read_volatile, def_id)
                    || tcx.is_intrinsic(def_id, sym::volatile_load)
                {
                    let target = args.first().map(|argument| {
                        operand_memory_provenance(tcx, instance, &argument.node, &provenance)
                    });
                    let local_memory = target.is_some_and(|target| {
                        !target.is_fixed_static()
                            && target.access().is_some_and(|access| {
                                matches!(access.region, Region::Stack | Region::Value)
                            })
                    });
                    let width = memory_layout(tcx, call_args.type_at(0)).map(|layout| layout.bytes);
                    let fixed_static_address = args.len() == 1
                        && target.is_some_and(MemoryProvenance::is_fixed_static);
                    if local_memory
                        && matches!(call_args.type_at(0).kind(), ty::Int(_) | ty::Uint(_))
                        && matches!(width, Some(1 | 2 | 4 | 8))
                        && let [pointer] = &args[..]
                        && let Operand::Copy(place) | Operand::Move(place) = &pointer.node
                        && place.projection.is_empty()
                    {
                        // A volatile access to ordinary owned storage keeps
                        // its width, byte initialization and pointer bounds.
                        disprove(
                            &mut report,
                            ALL & !(EBPF | XDP | LINUX_SAFE),
                            terminator_span,
                            "a volatile memory load has a scalar eBPF lowering",
                        );
                        analyze_place_access(
                            tcx, instance, body, tcx.mk_place_deref(*place),
                            terminator_span, &provenance, &indexes, &registers,
                            &mut report, false, false, false,
                        );
                    } else if fixed_static_address && volatile_ebpf_type(call_args.type_at(0)) {
                        disprove(
                            &mut report,
                            XDP | LINUX_SAFE | POINTER_ACCELERATORS,
                            terminator_span,
                            "a fixed guest-memory volatile read is supported only by user-space eBPF",
                        );
                    } else {
                        disprove_unknown_effects(
                            &mut report,
                            terminator_span,
                            if fixed_static_address {
                                "a volatile read requires a native-width 32-bit or 64-bit integer scalar"
                            } else {
                                "a volatile read requires one compiler-proven fixed static address"
                            },
                        );
                    }
                } else if tcx.is_intrinsic(def_id, sym::volatile_store) {
                    // The kernel lanes read a volatile store as the store of
                    // its width through the pointer (`BPF_STX`), held to every
                    // rule of a store through that pointer (`check_mem_access`):
                    // the program carries the store the source spells. Every
                    // other lane holds the volatile rules of its own machine.
                    disprove(
                        &mut report,
                        ALL & !(XDP | LINUX_SAFE),
                        terminator_span,
                        "a volatile store reads as a plain store on the kernel lanes alone",
                    );
                    let width = memory_layout(tcx, call_args.type_at(0)).map(|layout| layout.bytes);
                    if let [pointer, _] = &args[..]
                        && let Operand::Copy(place) | Operand::Move(place) = &pointer.node
                        && place.projection.is_empty()
                        && matches!(call_args.type_at(0).kind(), ty::Int(_) | ty::Uint(_))
                        && matches!(width, Some(1 | 2 | 4 | 8))
                    {
                        analyze_place_access(
                            tcx,
                            instance,
                            body,
                            tcx.mk_place_deref(*place),
                            terminator_span,
                            &provenance,
                            &indexes,
                            &registers,
                            &mut report,
                            true,
                            false,
                            false,
                        );
                    } else {
                        disprove(
                            &mut report,
                            XDP | LINUX_SAFE,
                            terminator_span,
                            "a volatile store takes an integer of 1, 2, 4 or 8 bytes through a pointer",
                        );
                    }
                } else if let Some(operands) = [
                    (sym::atomic_xadd, 2),
                    (sym::atomic_xsub, 2),
                    (sym::atomic_and, 2),
                    (sym::atomic_or, 2),
                    (sym::atomic_xor, 2),
                    (sym::atomic_xchg, 2),
                    (sym::atomic_cxchg, 3),
                    (sym::atomic_cxchgweak, 3),
                ]
                .into_iter()
                .find_map(|(name, operands)| tcx.is_intrinsic(def_id, name).then_some(operands))
                {
                    // The eBPF machine spells these six operations on four and
                    // eight bytes, the set both eBPF checkers admit. A fetching
                    // subtraction reads as the fetching addition of the negated
                    // operand, the `NEG` and `BPF_ADD | BPF_FETCH` the BPF
                    // backend selects for `atomicrmw sub`.
                    let value_ty = call_args.type_at(0);
                    let target = args.first().map(|argument| {
                        operand_memory_provenance(tcx, instance, &argument.node, &provenance)
                    });
                    let access = target.and_then(MemoryProvenance::access);
                    if let Some(access) = access {
                        check_null_access(&mut report, terminator_span, access);
                    }
                    let supported_integer = matches!(
                        value_ty.kind(),
                        ty::Uint(ty::UintTy::U32 | ty::UintTy::U64)
                            | ty::Int(ty::IntTy::I32 | ty::IntTy::I64)
                    );
                    let operands_match = args.iter().skip(1).all(|argument| {
                        monomorphize(tcx, instance, argument.node.ty(&body.local_decls, tcx))
                            == value_ty
                    });
                    let writable = memory_layout(tcx, value_ty)
                        .zip(access)
                        .is_some_and(|(layout, access)| access.permits_write(layout));
                    if args.len() != operands || !supported_integer || !operands_match || !writable
                    {
                        disprove_unknown_effects(
                            &mut report,
                            terminator_span,
                            "an atomic read-modify-write requires one writable, aligned 32-bit or 64-bit integer allocation",
                        );
                    } else {
                        disprove(
                            &mut report,
                            POINTER_ACCELERATORS,
                            terminator_span,
                            "this atomic linear-memory operation is outside the pointer-accelerator memory model",
                        );
                        // The Linux verifier admits an atomic on a frame slot
                        // and on a map value, and ends one on the context, the
                        // packet and the kernel objects (`atomic_ptr_type_ok`).
                        if !access.is_some_and(MemoryAccess::admits_atomic) {
                            disprove(
                                &mut report,
                                XDP | LINUX_SAFE,
                                terminator_span,
                                "the Linux verifier admits an atomic on a frame slot or a map value alone",
                            );
                        }
                    }
                } else if tcx.is_intrinsic(def_id, sym::atomic_store) {
                    let value_ty = call_args.type_at(0);
                    let target = args.first().map(|argument| {
                        operand_memory_provenance(tcx, instance, &argument.node, &provenance)
                    });
                    // A store of 1, 2, 4 or 8 bytes: `BPF_STX` of `BPF_B`,
                    // `BPF_H`, `BPF_W` or `BPF_DW`, or the store-release of
                    // that size (`BPF_STORE_REL`).
                    let supported_integer = matches!(
                        value_ty.kind(),
                        ty::Uint(
                            ty::UintTy::U8 | ty::UintTy::U16 | ty::UintTy::U32 | ty::UintTy::U64
                        ) | ty::Int(
                            ty::IntTy::I8 | ty::IntTy::I16 | ty::IntTy::I32 | ty::IntTy::I64
                        )
                    );
                    if let Some(access) = target.and_then(MemoryProvenance::access) {
                        check_null_access(&mut report, terminator_span, access);
                    }
                    let writable = memory_layout(tcx, value_ty)
                        .zip(target.and_then(MemoryProvenance::access))
                        .is_some_and(|(layout, access)| access.permits_write(layout));
                    // A volatile atomic store keeps the volatile rules.
                    let volatile = call_args
                        .get(2)
                        .and_then(|argument| argument.as_const())
                        .and_then(|constant| constant.try_to_value())
                        .and_then(|value| {
                            value.try_to_bits(tcx, ty::TypingEnv::fully_monomorphized())
                        });
                    if args.len() != 2 || !supported_integer || volatile != Some(0) || !writable {
                        disprove_unknown_effects(
                            &mut report,
                            terminator_span,
                            "atomic store requires one writable, aligned integer allocation of 8 to 64 bits",
                        );
                    } else {
                        disprove(
                            &mut report,
                            POINTER_ACCELERATORS,
                            terminator_span,
                            "this atomic linear-memory operation is outside the pointer-accelerator memory model",
                        );
                        disprove_atomic_access(
                            &mut report,
                            terminator_span,
                            target,
                            call_args.const_at(1),
                            memory_layout(tcx, value_ty).map_or(0, |layout| layout.bytes),
                        );
                    }
                } else if tcx.is_intrinsic(def_id, sym::atomic_load) {
                    let value_ty = call_args.type_at(0);
                    let access = args.first().and_then(|argument| {
                        operand_memory_provenance(tcx, instance, &argument.node, &provenance)
                            .access()
                    });
                    if let Some(access) = access {
                        check_null_access(&mut report, terminator_span, access);
                    }
                    // A load of 1, 2, 4 or 8 bytes: `BPF_LDX` of `BPF_B`,
                    // `BPF_H`, `BPF_W` or `BPF_DW`, or the load-acquire of that
                    // size (`BPF_LOAD_ACQ`).
                    let supported_integer = matches!(
                        value_ty.kind(),
                        ty::Uint(
                            ty::UintTy::U8 | ty::UintTy::U16 | ty::UintTy::U32 | ty::UintTy::U64
                        ) | ty::Int(
                            ty::IntTy::I8 | ty::IntTy::I16 | ty::IntTy::I32 | ty::IntTy::I64
                        )
                    );
                    let readable = memory_layout(tcx, value_ty)
                        .zip(access)
                        .is_some_and(|(layout, access)| access.permits(layout));
                    // A volatile atomic load keeps the volatile read rule above.
                    let volatile = call_args
                        .get(2)
                        .and_then(|argument| argument.as_const())
                        .and_then(|constant| constant.try_to_value())
                        .and_then(|value| {
                            value.try_to_bits(tcx, ty::TypingEnv::fully_monomorphized())
                        });
                    if args.len() != 1 || !supported_integer || volatile != Some(0) || !readable {
                        disprove_unknown_effects(
                            &mut report,
                            terminator_span,
                            "atomic load requires one readable, aligned integer allocation of 8 to 64 bits",
                        );
                    } else {
                        disprove(
                            &mut report,
                            POINTER_ACCELERATORS,
                            terminator_span,
                            "this atomic linear-memory operation is outside the pointer-accelerator memory model",
                        );
                        disprove_atomic_access(
                            &mut report,
                            terminator_span,
                            args.first().map(|argument| {
                                operand_memory_provenance(
                                    tcx,
                                    instance,
                                    &argument.node,
                                    &provenance,
                                )
                            }),
                            call_args.const_at(1),
                            memory_layout(tcx, value_ty).map_or(0, |layout| layout.bytes),
                        );
                    }
                } else if let Some(load) = matches!(helper_of, Some(kernel::Helper::Kernel(..)))
                    .then(|| {
                        kernel::member_load(tcx, instance, body, terminator.source_info.scope)
                    })
                    .flatten()
                {
                    // The probe load of a direct member load stands for the
                    // load instruction the source spells
                    // (`check_ptr_to_btf_access`), apart from the helper.
                    check_member_load(tcx, &ranges, location, &load, &mut report, terminator_span);
                } else if let Some(helper) = helper_of {
                    if matches!(helper, kernel::Helper::Kernel(_, "loop", _)) {
                        visiting.runtime_rules = true;
                    }
                    check_helper_call(
                        tcx,
                        instance,
                        body,
                        &ranges,
                        location,
                        helper,
                        args,
                        &provenance,
                        &mut report,
                        terminator_span,
                    );
                    if let kernel::Helper::Kernel(_, name, prototype) = helper
                        && prototype.arguments.len() == args.len()
                    {
                        for (index, argument) in prototype.arguments.iter().enumerate() {
                            if let kernel::Argument::Callback { arguments } = *argument {
                                check_callback(
                                    tcx,
                                    instance,
                                    body,
                                    &args[index].node,
                                    argument_functions,
                                    arguments,
                                    args,
                                    &provenance,
                                    (name == "loop").then_some(slice_witness.callback(block)),
                                    runs(block),
                                    visiting,
                                    &mut report,
                                    terminator_span,
                                );
                            }
                        }
                    }
                } else if let Ok(Some(callee)) = Instance::try_resolve(
                    tcx,
                    ty::TypingEnv::fully_monomorphized(),
                    def_id,
                    call_args,
                ) {
                    // `add_subprog_and_kfunc`: a call of a function the program
                    // keeps apart asks for `CAP_BPF`.
                    if is_call_instruction(tcx, callee, target.is_some()) {
                        require(
                            &mut report,
                            kernel::CAP_BPF,
                            terminator_span,
                            "loading/calling other bpf or kernel functions are allowed for CAP_BPF and CAP_SYS_ADMIN",
                        );
                    }
                    if tcx.is_polyasm_explicit_endian_helper(callee.def_id()) {
                        disprove_schedule(
                            &mut report,
                            terminator_span,
                            "a sysroot byte-order conversion has no target-independent clock model",
                        );
                    } else if let Some(step) =
                        pointer_step(tcx, instance, body, &ranges, location, func, args)
                    {
                        add_timing(&mut report, TimingClass::Integer, terminator_span);
                        let moved = match (
                            operand_memory_provenance(tcx, instance, &args[0].node, &provenance),
                            step,
                        ) {
                            (
                                MemoryProvenance::Proven { access, .. },
                                Some((low, high, stride)),
                            ) => access.shift(low, high, stride),
                            _ => None,
                        };
                        // `adjust_ptr_min_max_vals`: the kernel ends arithmetic
                        // on a pointer that may hold null, and the privileged
                        // loader holds non-null the value of an array at a
                        // constant key.
                        if ranges.memory().arguments(block)
                            .is_some_and(|arguments| arguments.nullable_pointer(0))
                        {
                            disprove(&mut report, XDP | LINUX_SAFE, terminator_span,
                                "pointer arithmetic retains a null alternative in the current stored value");
                        }
                        match operand_memory_provenance(tcx, instance, &args[0].node, &provenance)
                            .access()
                            .and_then(|access| access.null)
                        {
                            Some(Null { elided: false, .. }) => disprove(
                                &mut report,
                                XDP | LINUX_SAFE,
                                terminator_span,
                                "R0 pointer arithmetic on map_value_or_null prohibited",
                            ),
                            Some(Null { elided: true, .. }) => require(
                                &mut report,
                                kernel::CAP_BPF,
                                terminator_span,
                                "R0 pointer arithmetic on map_value_or_null prohibited",
                            ),
                            None => {}
                        }
                        // `check_reg_sane_offset`: the verifier tracks a pointer
                        // within `BPF_MAX_VAR_OFF` of the start of its region.
                        let within = |(low, high): (i128, i128)| {
                            low > -(LINUX_MAX_VARIABLE_OFFSET as i128)
                                && high < LINUX_MAX_VARIABLE_OFFSET as i128
                        };
                        // A pointer the program makes of an integer holds the
                        // scalar register of that integer, which the step
                        // moves by an addition of scalars; the step itself
                        // stays within `BPF_MAX_VAR_OFF` (`check_reg_sane_offset`
                        // of the offset register).
                        let scalar =
                            operand_memory_provenance(tcx, instance, &args[0].node, &provenance)
                                == MemoryProvenance::Unknown
                                && matches!(
                                    ranges.operand(location, &args[0].node),
                                    Some(bounds::Value::Scalar(_))
                                );
                        // `adjust_ptr_min_max_vals` of `PTR_TO_BTF_ID`: the
                        // kernel moves a BTF register by a scalar the step
                        // holds within `BPF_MAX_VAR_OFF`, and ends the
                        // arithmetic on one that may hold null.
                        let btf = match ranges.operand(location, &args[0].node) {
                            Some(bounds::Value::Pointer(
                                _,
                                Some(kernel::RegisterType::BtfId { nullable, .. }),
                            )) if moved.is_none() => Some(nullable),
                            _ => None,
                        };
                        if btf == Some(true) {
                            disprove(
                                &mut report,
                                XDP | LINUX_SAFE,
                                terminator_span,
                                "R1 pointer arithmetic on ptr_or_null_ prohibited, null-check it first",
                            );
                        }
                        let source = operand_memory_provenance(
                            tcx, instance, &args[0].node, &provenance,
                        );
                        let sane = if scalar || btf.is_some() {
                            step.map(|(low, high, _)| within((low, high)))
                        } else {
                            let direct = source.access().zip(step).and_then(|(access, (low, high, _))| {
                                let (first, last) = access.extent();
                                Some((first.checked_add(low)?, last.checked_add(high)?))
                            });
                            let memory = step.and_then(|(low, high, _)| ranges.memory().arguments(block)
                                .and_then(|arguments| arguments.moved_offset(low, high)));
                            if direct.is_some_and(within) || memory.is_some_and(within) {
                                Some(true)
                            } else {
                                direct.or(memory).map(within)
                            }
                        };
                        match sane {
                            Some(false) => disprove(
                                &mut report,
                                XDP | LINUX_SAFE,
                                terminator_span,
                                "this pointer arithmetic moves the pointer past the offset the Linux verifier tracks",
                            ),
                            None => defer(
                                &mut report,
                                XDP | LINUX_SAFE,
                                terminator_span,
                                "this pointer arithmetic requires a closed allocation offset and scalar range",
                            ),
                            Some(true) => {},
                        }
                        // `adjust_ptr_min_max_vals`: the kernel ends a
                        // subtraction from a frame pointer for every loader
                        // (`R1 subtraction from stack pointer prohibited`).
                        if is_pointer_subtraction(tcx, func)
                            && operand_memory_provenance(tcx, instance, &args[0].node, &provenance)
                                .access()
                                .is_some_and(|access| access.region == Region::Stack)
                        {
                            disprove(
                                &mut report,
                                XDP | LINUX_SAFE,
                                terminator_span,
                                "R1 subtraction from stack pointer prohibited",
                            );
                        }
                        let source =
                            operand_memory_provenance(tcx, instance, &args[0].node, &provenance);
                        let immediate = immediate(
                            &args[1].node,
                            spelled.and_then(|spelled| spelled[1]),
                            &immediates,
                        )
                        .is_some();
                        if map_pointer(tcx, source) {
                            // `adjust_ptr_min_max_vals` of `CONST_PTR_TO_MAP`:
                            // the kernel admits the addition of the known zero
                            // alone, and `sanitize_ptr_alu` ends a step by a
                            // register for the loader without `CAP_PERFMON`.
                            if is_pointer_subtraction(tcx, func) || !matches!(step, Some((0, 0, _)))
                            {
                                disprove(
                                    &mut report,
                                    XDP | LINUX_SAFE,
                                    terminator_span,
                                    "R1 pointer arithmetic on map_ptr prohibited",
                                );
                            }
                            if !immediate {
                                require(
                                    &mut report,
                                    kernel::CAP_PERFMON,
                                    terminator_span,
                                    "R1 has pointer with unsupported alu operation",
                                );
                            }
                        } else if let Some(reason) = unprivileged_step(
                            source.access(),
                            moved,
                            ranges
                                .operand(location, &args[1].node)
                                .and_then(|value| value.scalar()),
                            immediate,
                        ) {
                            require(&mut report, kernel::CAP_PERFMON, terminator_span, reason);
                        }
                    } else if kernel::is_global(tcx, callee.def_id()) {
                        visiting.runtime_rules = true;
                        // `check_func_call` of a global function: the call
                        // passes arguments that match the prototype, and the
                        // kernel checks the function once on its own, its
                        // call chain counted from zero frames
                        // (`check_max_stack_depth_subprog`).
                        check_global_call(
                            tcx,
                            instance,
                            body,
                            location,
                            callee,
                            args,
                            &provenance,
                            &mut report,
                            terminator_span,
                        );
                        if let Some(mut callee_report) = analyze_global(tcx, callee, visiting) {
                            // `do_check_subprogs` walks the function once for
                            // the whole program, apart from the walks of its
                            // callers, so its instructions count once in the
                            // program ([`Visiting::processed`]), however many
                            // calls name it.
                            callee_report.call_frames = 0;
                            callee_report.processed = 0;
                            merge_callee_report(&mut report, callee_report, terminator_span);
                        } else {
                            disprove_unknown_effects(
                                &mut report,
                                terminator_span,
                                "recursive or unresolved call graphs have no finite static schedule",
                            );
                        }
                    } else if let Some(inputs) = direct_callee
                        .and_then(|(called, _)| call_inputs(tcx, callee, called, args.len()))
                        && let Some(mut callee_report) = analyze_callee(
                        tcx,
                        callee,
                        Facts {
                            functions: args.iter().map(|argument| {
                                handed_functions(tcx, instance, body, &argument.node, argument_functions)
                            }).collect(),
                            discriminants: args
                                .iter()
                                .map(|argument| match &argument.node {
                                    Operand::Copy(place) | Operand::Move(place)
                                        if place.projection.is_empty() =>
                                    {
                                        discriminants[place.local.as_usize()]
                                    }
                                    operand => constant_discriminant(tcx, instance, operand),
                                })
                                .collect(),
                            immediates: args
                                .iter()
                                .enumerate()
                                .map(|(index, argument)| {
                                    immediate(
                                        &argument.node,
                                        spelled.and_then(|spelled| spelled[index]),
                                        &immediates,
                                    )
                                })
                                .collect(),
                            provenance: args
                                .iter()
                                .map(|argument| {
                                    match operand_memory_provenance(
                                        tcx,
                                        instance,
                                        &argument.node,
                                        &provenance,
                                    ) {
                                        // A buffer register the walk holds
                                        // non-null past its null check.
                                        MemoryProvenance::Unknown => {
                                            let ty = monomorphize(
                                                tcx,
                                                instance,
                                                argument.node.ty(&body.local_decls, tcx),
                                            );
                                            ty.builtin_deref(true)
                                                .zip(ranges.operand(location, &argument.node))
                                                .and_then(|(pointee, value)| {
                                                    iterator_buffer(
                                                        tcx,
                                                        pointee,
                                                        ty.is_raw_ptr(),
                                                        &value,
                                                    )
                                                })
                                                .unwrap_or(MemoryProvenance::Unknown)
                                        }
                                        proven => proven,
                                    }
                                })
                                .collect(),
                            packet: packet_witness.arguments(block).cloned(),
                            slices: slice_witness.arguments(block).cloned(),
                            values: ranges.arguments(block),
                        }.for_call(&inputs),
                        visiting,
                    ) {
                        callee_report.processed =
                            callee_report.processed.saturating_mul(runs(block));
                        // The walk of the caller follows the address the callee
                        // answers as an integer into the place the call writes.
                        if callee_report.exposed
                            && !target.is_some_and(|target| {
                                ranges
                                    .operand(
                                        Location { block: target, statement_index: 0 },
                                        &Operand::Copy(*destination),
                                    )
                                    .is_some_and(|value| value.holds_pointer())
                            })
                        {
                            disprove(
                                &mut report,
                                XDP | LINUX_SAFE,
                                terminator_span,
                                "this call answers an address as an integer the walk of the caller leaves open",
                            );
                        }
                        if (tcx.is_diagnostic_item(sym::ptr_const_is_null, callee.def_id())
                            || tcx.is_diagnostic_item(sym::ptr_is_null, callee.def_id()))
                            && args.first().is_some_and(|argument| {
                                operand_memory_provenance(
                                    tcx,
                                    instance,
                                    &argument.node,
                                    &provenance,
                                ) == MemoryProvenance::Unknown
                            })
                        {
                            open_null_comparison(&mut callee_report, terminator_span);
                        }
                        merge_callee_report(&mut report, callee_report, terminator_span);
                    } else {
                        disprove_unknown_effects(
                            &mut report,
                            terminator_span,
                            "recursive or unresolved call graphs have no finite static schedule",
                        );
                    }
                } else {
                    disprove_unknown_effects(
                        &mut report,
                        terminator_span,
                        "the called function cannot be resolved after monomorphization",
                    );
                }
                if unbounded(block)
                    && target.is_some_and(|target| components.scc(target) == components.scc(block))
                {
                    defer(
                        &mut report,
                        EBPF | XDP | LINUX_SAFE,
                        terminator_span,
                        "a backward call edge has no compiler-checked finite iteration bound for eBPF/XDP",
                    );
                }
                if target.is_none_or(|target| components.scc(target) == components.scc(block)) {
                    disprove_schedule(
                        &mut report,
                        terminator_span,
                        "this call does not have a forward-returning control-flow edge",
                    );
                }
            }
            TerminatorKind::Assert { cond, expected, target, msg, .. } => {
                analyze_operand(
                    tcx,
                    instance,
                    body,
                    cond,
                    terminator_span,
                    &provenance,
                    &indexes,
                    &registers,
                    &mut report,
                );
                add_timing(&mut report, TimingClass::Control, terminator_span);
                let condition =
                    known_bool_operand(tcx, instance, cond, &known_boolean, &known_overflow);
                let pointer_check_proven = match &**msg {
                    AssertKind::MisalignedPointerDereference { required, found } => constant_integer(tcx, instance, required)
                        .and_then(|(required, _, _)| u64::try_from(required).ok())
                        .is_some_and(|required| {
                            let provenance =
                                operand_memory_provenance(tcx, instance, found, &provenance);
                            required != 0
                                && provenance
                                    .access()
                                    .is_some_and(|access| effective_alignment(access) >= required)
                        }),
                    _ => false,
                };
                if condition != Some(*expected)
                    && !pointer_check_proven
                    && !slice_witness.assertion(block)
                    && !packet_witness.assertion(block)
                    && !ranges.assertion(block)
                    && !exhaustive.as_ref().is_some_and(|reached| reached.holds(instance, block))
                {
                    // The reason names the reading the assertion stands on:
                    // a walk that ends at its budget, and a callee whose
                    // caller passes the values of zero arguments, read every
                    // operand as unknown.
                    let reason = if !ranges.complete() {
                        "an assertion of a body whose bounds walk ends at its budget may enter an unmodelled panic path"
                    } else if argument_provenance.is_some()
                        && values.is_none()
                        && body.arg_count > 0
                    {
                        "an assertion of a callee whose caller passes zero argument values may enter an unmodelled panic path"
                    } else {
                        "an unresolved or failing assertion may enter an unmodelled panic path"
                    };
                    disprove(&mut report, ALL & !WASM, terminator_span, reason);
                } else if components.scc(*target) == components.scc(block) {
                    if unbounded(block) {
                        defer(
                            &mut report,
                            EBPF | XDP | LINUX_SAFE,
                            terminator_span,
                            "a backward assertion edge has no compiler-checked finite iteration bound for eBPF/XDP",
                        );
                    }
                    disprove_schedule(
                        &mut report,
                        terminator_span,
                        "a backward assertion edge prevents one exact static schedule",
                    );
                }
            }
            TerminatorKind::Return => {
                add_timing(&mut report, TimingClass::Control, terminator_span);
                if returns_frame_slot(&provenance, None) {
                    disprove(
                        &mut report,
                        XDP | LINUX_SAFE,
                        terminator_span,
                        "the return value points into this frame, which the Linux verifier ends",
                    );
                }
            }
            TerminatorKind::Unreachable => {
                add_timing(&mut report, TimingClass::Control, terminator_span)
            }
            TerminatorKind::Drop { place, target, .. }
                if !monomorphize(tcx, instance, place.ty(&body.local_decls, tcx).ty)
                    .needs_drop(tcx, ty::TypingEnv::fully_monomorphized()) =>
            {
                // Generic iterator MIR retains a drop terminator for its
                // callable until monomorphization. A concrete drop-free
                // closure contributes only its forward control edge.
                add_timing(&mut report, TimingClass::Control, terminator_span);
                if components.scc(*target) == components.scc(block) {
                    if unbounded(block) {
                        defer(&mut report, EBPF | XDP | LINUX_SAFE, terminator_span,
                            "a backward drop-free edge has no compiler-checked finite iteration bound");
                    }
                    disprove_schedule(&mut report, terminator_span,
                        "a backward drop-free edge makes this schedule dynamic");
                }
            }
            // The drop of a value whose type carries drop glue runs that glue
            // there, the call `drop_in_place::<T>(&raw mut place)` the
            // compiled program makes, so the walk reads it as that call: the
            // body of the glue under the address of the place.
            TerminatorKind::Drop { place, target, .. } => {
                add_timing(&mut report, TimingClass::Call, terminator_span);
                let ty = monomorphize(tcx, instance, place.ty(&body.local_decls, tcx).ty);
                let address = place_address_provenance(
                    tcx,
                    instance,
                    body,
                    *place,
                    &provenance,
                    &|index| {
                        ranges
                            .operand(location, &Operand::Copy(Place::from(index)))
                            .and_then(|value| value.scalar())
                    },
                    &indexes,
                    true,
                );
                let facts = Facts {
                    functions: vec![None],
                    discriminants: vec![None],
                    immediates: vec![None],
                    provenance: vec![address],
                    packet: None,
                    slices: None,
                    values: None,
                };
                if let Some(mut callee_report) =
                    analyze_callee(tcx, Instance::resolve_drop_glue(tcx, ty), facts, visiting)
                {
                    callee_report.processed = callee_report.processed.saturating_mul(runs(block));
                    merge_callee_report(&mut report, callee_report, terminator_span);
                } else {
                    disprove_unknown_effects(
                        &mut report,
                        terminator_span,
                        "recursive or unresolved call graphs have no finite static schedule",
                    );
                }
                if components.scc(*target) == components.scc(block) {
                    if unbounded(block) {
                        defer(
                            &mut report,
                            EBPF | XDP | LINUX_SAFE,
                            terminator_span,
                            "a backward call edge has no compiler-checked finite iteration bound for eBPF/XDP",
                        );
                    }
                    disprove_schedule(
                        &mut report,
                        terminator_span,
                        "this call does not have a forward-returning control-flow edge",
                    );
                }
            }
            TerminatorKind::UnwindResume
            | TerminatorKind::UnwindTerminate(..)
            | TerminatorKind::CoroutineDrop
            | TerminatorKind::FalseEdge { .. }
            | TerminatorKind::FalseUnwind { .. }
            | TerminatorKind::InlineAsm { .. }
            | TerminatorKind::TailCall { .. }
            | TerminatorKind::Yield { .. } => disprove_unknown_effects(
                &mut report,
                terminator_span,
                "this control-flow operation has effects outside the PolyASM warrant model",
            ),
        }
    }
    // `save_aux_ptr_type`: one instruction the kernel reaches with pointers of
    // two types ends the load where one of them names the context or a kernel
    // object (`reg_type_mismatch`), the instruction a run that ends in `exit`
    // reads on each path that reaches it.
    for runs in exit_runs.values() {
        let mismatch = |first: Region, second: Region| {
            let apart = |region: Region| matches!(region, Region::Context(_) | Region::Fields);
            first != second && (apart(first) || apart(second))
        };
        if let Some((span, _)) = runs.iter().find(|(_, regions)| {
            runs.iter().any(|(_, others)| {
                regions.iter().zip(others).any(|(region, other)| {
                    region.zip(*other).is_some_and(|(region, other)| mismatch(region, other))
                })
            })
        }) {
            disprove(
                &mut report,
                XDP | LINUX_SAFE,
                *span,
                "same insn cannot be used with different pointers",
            );
        }
    }
    if selection.is_none() {
        // `check_max_stack_depth` reads the depth off every call instruction
        // of the program, the calls on a path the kernel walks as dead among
        // them.
        let mut known = FxHashMap::default();
        let dead_frames = body
            .basic_blocks
            .indices()
            .filter(|block| instantiated.contains(block) && !reachable.contains(block))
            .filter_map(|block| resolved_callee(tcx, instance, body, block))
            .filter(|callee| !kernel::is_global(tcx, callee.def_id()))
            .map(|callee| static_frames(tcx, callee, &mut known))
            .max()
            .unwrap_or(0);
        report.call_frames = report.call_frames.max(dead_frames).saturating_add(1);
        // `add_subprog_and_kfunc` and `check_cfg` read every instruction: a
        // call instruction and a back-edge ask for `CAP_BPF` on a path the
        // walk reads as dead as well. A body of zero generic arguments holds
        // every block its graph reaches as an instruction, the blocks a
        // constant condition skips among them.
        let instruction_blocks: FxHashSet<BasicBlock> = if instance.args.is_empty() {
            rustc_middle::mir::traversal::reachable(body).map(|(block, _)| block).collect()
        } else {
            instantiated.clone()
        };
        if let Some(block) = body.basic_blocks.indices().find(|block| {
            let returns = matches!(
                body.basic_blocks[*block].terminator().kind,
                TerminatorKind::Call { target: Some(_), .. }
            );
            instruction_blocks.contains(block)
                && !reachable.contains(block)
                && resolved_callee(tcx, instance, body, *block)
                    .is_some_and(|callee| is_call_instruction(tcx, callee, returns))
        }) {
            require(
                &mut report,
                kernel::CAP_BPF,
                body.basic_blocks[block].terminator().source_info.span,
                "loading/calling other bpf or kernel functions are allowed for CAP_BPF and CAP_SYS_ADMIN",
            );
        }
        if let Some(span) = spelled_call_instruction(tcx, instance.def_id()) {
            require(
                &mut report,
                kernel::CAP_BPF,
                span,
                "loading/calling other bpf or kernel functions are allowed for CAP_BPF and CAP_SYS_ADMIN",
            );
        }
        let instruction_graph =
            rustc_data_structures::graph::scc::Sccs::<BasicBlock, BasicBlock>::new(
                &ReachableBlocks { body, reachable: &instruction_blocks },
            );
        if let Some(block) = body.basic_blocks.indices().find(|block| {
            instruction_blocks.contains(block)
                && body.basic_blocks[*block].terminator().successors().any(|successor| {
                    instruction_blocks.contains(&successor)
                        && instruction_graph.scc(successor) == instruction_graph.scc(*block)
                })
        }) {
            require(
                &mut report,
                kernel::CAP_BPF,
                body.basic_blocks[block].terminator().source_info.span,
                "back-edge from insn: the Linux verifier admits a loop for CAP_BPF alone",
            );
        }
        // `bpf_check_cfg`: the guard of instructions no edge reaches ends the
        // load wherever it stands, on a path the walk reads as dead and in a
        // function such a path calls among them.
        let mut scanned = FxHashSet::default();
        if let Some(block) = body.basic_blocks.indices().find(|block| {
            instantiated.contains(block)
                && resolved_callee(tcx, instance, body, *block).is_some_and(|callee| {
                    kernel::is_unreachable_instruction(tcx, callee.def_id())
                        || (!reachable.contains(block)
                            && holds_unreachable_instruction(tcx, callee, &mut scanned))
                })
        }) {
            disprove(
                &mut report,
                XDP | LINUX_SAFE,
                body.basic_blocks[block].terminator().source_info.span,
                "the Linux verifier ends a program that holds instructions no edge reaches",
            );
        }
        if let Some(span) = reference_leak(tcx, instance, body, &reachable) {
            disprove(
                &mut report,
                XDP | LINUX_SAFE,
                span,
                "Unreleased reference: the program reaches an exit holding an object it owns",
            );
        }
        report.frame = frame;
        report.frames = report.frames.saturating_add(1);
        report.stack = report.stack.saturating_add(frame);
        report.instructions = report.instructions.saturating_add(instructions);
        report.processed = report.processed.saturating_add(processed);
        check_frame_limits(
            tcx,
            instance,
            body,
            implicit_unit_closure_environment.is_some(),
            argument_provenance.is_none(),
            &mut report,
        );
        if argument_provenance.is_none() {
            check_loader(tcx, instance, body, &mut report);
        }
    }
    visiting.open.remove(&instance.def_id());
    matched.then_some(report)
}

/// Whether the path from `block` runs to `exit` through jumps alone, with
/// zero calls and zero branches on the way.
fn runs_to_exit(body: &Body<'_>, mut block: BasicBlock) -> bool {
    let mut seen = FxHashSet::default();
    while seen.insert(block) {
        match body.basic_blocks[block].terminator().kind {
            TerminatorKind::Return => return true,
            TerminatorKind::Goto { target, .. } => block = target,
            _ => return false,
        }
    }
    false
}

/// `check_reference_leak`: the first place where the body leaves an object
/// it owns behind (`Unreleased reference`). A local that holds an owned
/// object (`kernel::is_referenced`) takes it from an assignment, a call that
/// answers it or the caller that passes it, and hands it on when the body
/// moves it: into a release kfunc, into a call that takes it, into an
/// aggregate or into the answer of the body. The walk follows the blocks the
/// kernel walks, each holding the locals that may still own their object, and
/// the end of the storage of such a local and the exit of the body leave the
/// object behind.
fn reference_leak<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    reachable: &FxHashSet<BasicBlock>,
) -> Option<Span> {
    let owned: Vec<bool> = body
        .local_decls
        .iter()
        .map(|declaration| kernel::is_referenced(tcx, monomorphize(tcx, instance, declaration.ty)))
        .collect();
    if !owned.iter().any(|owned| *owned) {
        return None;
    }
    let hands_on = |operand: &Operand<'tcx>, held: &mut Vec<bool>| {
        if let Operand::Move(place) = operand
            && place.projection.is_empty()
        {
            held[place.local.as_usize()] = false;
        }
    };
    let mut entries: Vec<Option<Vec<bool>>> = vec![None; body.basic_blocks.len()];
    let mut start = vec![false; body.local_decls.len()];
    for argument in body.args_iter() {
        start[argument.as_usize()] = owned[argument.as_usize()];
    }
    entries[START_BLOCK.as_usize()] = Some(start);
    let mut pending = VecDeque::from([START_BLOCK]);
    while let Some(block) = pending.pop_front() {
        let Some(mut held) = entries[block.as_usize()].clone() else {
            continue;
        };
        let data = &body.basic_blocks[block];
        for statement in &data.statements {
            match &statement.kind {
                StatementKind::Assign(assignment) => {
                    let (place, value) = &**assignment;
                    for operand in rvalue_operands(value) {
                        hands_on(operand, &mut held);
                    }
                    if place.projection.is_empty() && owned[place.local.as_usize()] {
                        held[place.local.as_usize()] = true;
                    }
                }
                StatementKind::StorageDead(local) if held[local.as_usize()] => {
                    return Some(statement.source_info.span);
                }
                StatementKind::StorageLive(local) | StatementKind::StorageDead(local) => {
                    held[local.as_usize()] = false;
                }
                _ => {}
            }
        }
        let terminator = data.terminator();
        match &terminator.kind {
            TerminatorKind::Return => {
                if held
                    .iter()
                    .enumerate()
                    .any(|(local, held)| *held && local != RETURN_PLACE.as_usize())
                {
                    return Some(terminator.source_info.span);
                }
                continue;
            }
            TerminatorKind::Call { args, destination, .. } => {
                for argument in args {
                    hands_on(&argument.node, &mut held);
                }
                if destination.projection.is_empty() && owned[destination.local.as_usize()] {
                    held[destination.local.as_usize()] = true;
                }
            }
            _ => {}
        }
        for successor in terminator.successors() {
            if !reachable.contains(&successor) {
                continue;
            }
            let entry = &mut entries[successor.as_usize()];
            let changed = match entry {
                Some(entry) => {
                    let mut changed = false;
                    for (current, incoming) in entry.iter_mut().zip(&held) {
                        if *incoming && !*current {
                            *current = true;
                            changed = true;
                        }
                    }
                    changed
                }
                None => {
                    *entry = Some(held.clone());
                    true
                }
            };
            if changed {
                pending.push_back(successor);
            }
        }
    }
    None
}

/// Checks a call of a helper: on the Linux lanes a kernel helper the way
/// `check_helper_call` checks it, and on the eBPF lane a helper of the uBPF
/// runner, whose every registered index the uBPF checker admits.
fn check_helper_call<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    ranges: &bounds::Ranges<'_, 'tcx>,
    location: Location,
    helper: kernel::Helper,
    args: &[rustc_span::Spanned<Operand<'tcx>>],
    provenance: &Locals<MemoryProvenance>,
    report: &mut Report,
    span: Span,
) {
    report.cycles = None;
    let index = match helper {
        kernel::Helper::Runner => {
            disprove(
                report,
                ALL & !EBPF,
                span,
                "a helper of the uBPF runner runs on the uBPF machine alone",
            );
            return;
        }
        kernel::Helper::Arena(access) => {
            check_arena_access(
                tcx, instance, ranges, location, access, args, provenance, report, span,
            );
            return;
        }
        kernel::Helper::Kernel(index, ..) => index,
    };
    // `get_func_proto` answers one prototype of the helper per program: the
    // call holds the first form whose arguments it satisfies, and the root
    // reads that form against the program type, the expected attach type
    // and the attach target of the program.
    let before = *report;
    let mut first = None;
    for (index, name, prototype) in kernel::forms(index) {
        *report = before;
        check_kernel_call(
            tcx, instance, body, ranges, location, index, name, prototype, args, provenance,
            report, span,
        );
        if report.disproven & !before.disproven & (XDP | LINUX_SAFE) == 0 {
            return;
        }
        first.get_or_insert(*report);
    }
    if let Some(first) = first {
        *report = first;
    }
}

/// Checks the direct load of a member of a kernel struct that the source
/// spells through `btf_member` (`check_mem_access` of `PTR_TO_BTF_ID`,
/// `check_ptr_to_btf_access`): the loader holds `CAP_PERFMON`
/// (`allow_ptr_leaks`), the base is a BTF register the kernel holds non-null
/// at a known offset whose struct holds `T` at its first byte, and the
/// struct `T` holds a member at the constant offset of the load that the
/// load reads ([`kernel::holds_member`], `btf_struct_access`).
fn check_member_load<'tcx>(
    tcx: TyCtxt<'tcx>,
    ranges: &bounds::Ranges<'_, 'tcx>,
    location: Location,
    load: &kernel::MemberLoad<'tcx>,
    report: &mut Report,
    span: Span,
) {
    report.cycles = None;
    disprove(
        report,
        ALL & !(XDP | LINUX_SAFE),
        span,
        "a load of a kernel object runs inside the Linux kernel alone",
    );
    require(
        report,
        kernel::CAP_PERFMON,
        span,
        "'struct' access is allowed only to CAP_PERFMON and CAP_SYS_ADMIN",
    );
    let walked = kernel::kernel_struct(tcx, load.object);
    let reason = match load.base.as_ref().and_then(|base| ranges.operand(location, base)) {
        Some(bounds::Value::Pointer(
            true,
            Some(kernel::RegisterType::BtfId { nullable, object, moved, .. }),
        )) => {
            if nullable {
                Some("R1 invalid mem access 'ptr_or_null_'")
            } else if moved {
                Some("R1 is ptr_ at an offset the walk of the body leaves open")
            } else if walked.is_none_or(|walked| {
                object.is_some_and(|object| !kernel::nests(tcx, object, walked.as_str()))
            }) {
                Some("this load walks a struct other than the BTF type of the register")
            } else {
                None
            }
        }
        _ => Some("R1 invalid mem access 'scalar'"),
    };
    let reason = reason.or_else(|| {
        let off = load
            .off
            .as_ref()
            .and_then(|off| ranges.operand(location, off))
            .and_then(|off| off.scalar())
            .and_then(|off| off.known());
        match (off, load.width(tcx)) {
            (Some(off), Some(width))
                if kernel::holds_member(tcx, load.object, off, width, load.member.is_raw_ptr()) =>
            {
                None
            }
            (Some(_), Some(_)) => Some("access beyond struct: no member holds the bytes of this load"),
            _ => Some("R1 is ptr_ invalid variable offset"),
        }
    });
    if let Some(reason) = reason {
        disprove(report, XDP | LINUX_SAFE, span, reason);
    }
}

/// Checks a call of a kernel helper or a kfunc against the prototype
/// `prototype`, the entry `index` of the helper set, the way
/// `check_helper_call` and `check_kfunc_call` check it.
fn check_kernel_call<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    ranges: &bounds::Ranges<'_, 'tcx>,
    location: Location,
    index: usize,
    name: &'static str,
    prototype: &'static kernel::Prototype,
    args: &[rustc_span::Spanned<Operand<'tcx>>],
    provenance: &Locals<MemoryProvenance>,
    report: &mut Report,
    span: Span,
) {
    // `check_max_stack_depth`: the root reads the frames above each
    // function that holds a tail call (`has_tail_call`).
    report.tail_call |= name == "tail_call";
    // `get_func_proto` of the program type: the root reads the helper
    // off the program type of the program, and `btf_kfunc_flags` the
    // kfunc off the hooks of the sets that hold it.
    if prototype.reads_program() {
        report.helpers[index / 64] |= 1 << (index % 64);
        report.helper.get_or_insert(Failure {
            reason: if kernel::is_kfunc(index) {
                "calling kernel function is not allowed: the program type answers zero kfunc set for this kfunc"
            } else {
                "unknown func: the program type answers zero prototype for this helper"
            },
            span,
        });
    }
    if kernel::is_kfunc(index) {
        check_kfunc_capabilities(report, prototype.capabilities, span);
        disprove(
            report,
            ALL & !(XDP | LINUX_SAFE),
            span,
            "a kfunc runs inside the Linux kernel alone",
        );
    } else {
        // `get_func_proto` answers the helpers of each switch of
        // `bpf_base_func_proto` to the loader that holds its
        // capabilities.
        require(
            report,
            prototype.capabilities,
            span,
            "unknown func: the helper asks for a capability of the loader",
        );
        disprove(
            report,
            ALL & !(XDP | LINUX_SAFE),
            span,
            "a kernel helper runs inside the Linux kernel alone",
        );
    }
    let arguments = prototype.arguments;
    if args.len() != arguments.len() {
        disprove(
            report,
            XDP | LINUX_SAFE,
            span,
            "this call passes a register count other than the prototype of the helper",
        );
        return;
    }
    // `process_map_ptr_arg`: the map the call names, whose key size and value
    // size bound the key and the value the call passes.
    let mut map = None;
    for (index, argument) in arguments.iter().enumerate() {
        let (written, largest) = match argument {
            kernel::Argument::Anything
            | kernel::Argument::Size
            | kernel::Argument::SizeOrZero
            | kernel::Argument::Ignored
            | kernel::Argument::Callback { .. } => {
                continue;
            }
            kernel::Argument::StackOrNull => {
                // `check_func_arg_reg_off` of `PTR_TO_STACK`: a frame slot at a
                // constant offset, non-null, or null (`register_is_null`).
                let frame = operand_memory_provenance(tcx, instance, &args[index].node, provenance)
                    .access()
                    .is_some_and(|access| {
                        access.region == Region::Stack
                            && access.null.is_none()
                            && access.low == access.high
                    });
                if !frame && !null_operand(tcx, instance, body, location, &args[index].node) {
                    disprove(
                        report,
                        XDP | LINUX_SAFE,
                        span,
                        "R3 type=scalar expected=fp: this argument holds a value other than null or a frame slot at a constant offset",
                    );
                }
                continue;
            }
            kernel::Argument::Integer => {
                // `check_kfunc_args` of `KF_ARG_ANYTHING`: the register holds a
                // scalar (`SCALAR_VALUE`), and every pointer ends the call.
                if operand_memory_provenance(tcx, instance, &args[index].node, provenance)
                    .has_nonzero_address()
                {
                    disprove(report, XDP | LINUX_SAFE, span, "R1 is not a scalar");
                }
                continue;
            }
            kernel::Argument::Constant => {
                // `check_kfunc_args` of a `__k` parameter: a scalar register
                // (`SCALAR_VALUE`) the kernel holds at one known value
                // (`tnum_is_const`).
                let known = ranges
                    .operand(location, &args[index].node)
                    .and_then(|value| value.scalar())
                    .and_then(|value| value.known())
                    .is_some();
                if !known
                    || operand_memory_provenance(tcx, instance, &args[index].node, provenance)
                        .has_nonzero_address()
                {
                    disprove(report, XDP | LINUX_SAFE, span, "R2 must be a known constant");
                }
                continue;
            }
            kernel::Argument::Timer => {
                // `process_timer_func`: the 16 bytes of the `struct bpf_timer`
                // field of a map value, a map value (`PTR_TO_MAP_VALUE`) that
                // holds a timer, non-null, at a constant offset whose 16 bytes
                // stand inside the value.
                let reason = match operand_memory_provenance(
                    tcx,
                    instance,
                    &args[index].node,
                    provenance,
                )
                .access()
                {
                    Some(access)
                        if access.region == Region::Value
                            && access.null.is_none_or(|null| null.elided)
                            && access.low == access.high =>
                    {
                        let (low, high) = access.extent();
                        if low < 0
                            || high + i128::from(TIMER_BYTES) > i128::from(access.allocation.bytes)
                        {
                            Some(
                                "this timer exceeds the value it stands in, which the Linux verifier ends",
                            )
                        } else {
                            None
                        }
                    }
                    Some(access) if access.region == Region::Value && access.low != access.high => {
                        Some(
                            "R1 doesn't have constant offset. bpf_timer has to be at the constant offset",
                        )
                    }
                    _ => Some(
                        "R1 type=scalar expected=map_value: this timer names a region other than a compiler-proven map value",
                    ),
                };
                if let Some(reason) = reason {
                    disprove(report, XDP | LINUX_SAFE, span, reason);
                }
                continue;
            }
            kernel::Argument::Map | kernel::Argument::SocketMap => {
                map = operand_map(tcx, instance, &args[index].node, provenance);
                let reason = match map {
                    // `resolve_map_arg_type`: a map of sockets, whose value
                    // argument reads as a socket.
                    Some(map) if *argument == kernel::Argument::SocketMap => map.socket_write(),
                    Some(map) => map.call(name),
                    None if operand_memory_provenance(
                        tcx,
                        instance,
                        &args[index].node,
                        provenance,
                    )
                    .access()
                    .is_some_and(|access| access.null.is_some()) =>
                    {
                        Some("R1 type=map_ptr_or_null expected=map_ptr")
                    }
                    None => Some("R1 type=scalar expected=map_ptr"),
                };
                if let Some(reason) = reason {
                    disprove(report, XDP | LINUX_SAFE, span, reason);
                    return;
                }
                continue;
            }
            kernel::Argument::PerCpu => {
                // `check_reg_type` of `ARG_PTR_TO_PERCPU_BTF_ID`: the per-CPU
                // pointer of a kernel variable (`PTR_TO_BTF_ID | MEM_PERCPU`,
                // the address of its `static`), non-null, at the offset zero
                // (`__check_ptr_off_reg`).
                let variable =
                    percpu_operand(tcx, instance, &args[index].node, provenance).is_some();
                if !variable {
                    disprove(
                        report,
                        XDP | LINUX_SAFE,
                        span,
                        "R1 type=scalar expected=percpu_ptr_: this argument names a register other than the address of a per-CPU kernel variable",
                    );
                }
                continue;
            }
            kernel::Argument::Btf(object) => {
                // `check_reg_type` of `ARG_PTR_TO_BTF_ID`: a BTF register of
                // `btf_ptr_types`, non-null, as its load or its argument slot
                // answered it (`__check_ptr_off_reg`), whose BTF type is the
                // struct the prototype names (`btf_struct_ids_match`).
                let reason = match ranges.operand(location, &args[index].node) {
                    Some(bounds::Value::Pointer(
                        true,
                        Some(kernel::RegisterType::BtfId {
                            nullable, object: named, moved, ..
                        }),
                    )) => {
                        if nullable {
                            Some("R1 type=ptr_or_null_ expected=ptr_, trusted_ptr_, rcu_ptr_")
                        } else if moved {
                            Some(
                                "R1 is ptr_ at an offset past the start of its object, which the Linux verifier ends",
                            )
                        } else if !named.is_some_and(|named| kernel::nests(tcx, named, object)) {
                            Some(
                                "R1 is of type other than the struct the prototype names, which the Linux verifier ends",
                            )
                        } else {
                            None
                        }
                    }
                    _ => Some(
                        "R1 type=scalar expected=ptr_, trusted_ptr_, rcu_ptr_: this argument names a register other than a compiler-proven kernel object",
                    ),
                };
                if let Some(reason) = reason {
                    disprove(report, XDP | LINUX_SAFE, span, reason);
                }
                continue;
            }
            kernel::Argument::Trusted(object) => {
                // `check_kfunc_args` of `KF_ARG_PTR_TO_BTF_ID`: a BTF register,
                // non-null, trusted (`is_trusted_reg`), at the offset zero,
                // whose BTF type is the struct the parameter names
                // (`process_kf_arg_ptr_to_btf_id`), or the map the program
                // names where that struct is `struct bpf_map` (`reg2btf_ids`
                // of `CONST_PTR_TO_MAP`).
                if *object == "bpf_map"
                    && operand_map(tcx, instance, &args[index].node, provenance).is_some()
                {
                    continue;
                }
                let reason = match ranges.operand(location, &args[index].node) {
                    Some(bounds::Value::Pointer(
                        true,
                        Some(kernel::RegisterType::BtfId {
                            nullable,
                            trusted,
                            object: named,
                            moved,
                            ..
                        }),
                    )) => {
                        if nullable {
                            Some("Possibly NULL pointer passed to trusted arg0")
                        } else if !trusted {
                            Some("arg#0 pointer type STRUCT must be referenced or trusted")
                        } else if moved {
                            Some(
                                "R1 is ptr_ at an offset past the start of its object, which the Linux verifier ends",
                            )
                        } else if !named.is_some_and(|named| kernel::nests(tcx, named, object)) {
                            Some(
                                "kernel function arg#0 expected pointer to the struct its BTF names",
                            )
                        } else {
                            None
                        }
                    }
                    _ => Some(
                        "arg#0 expected pointer to STRUCT: this argument names a register other than a compiler-proven kernel object",
                    ),
                };
                if let Some(reason) = reason {
                    disprove(report, XDP | LINUX_SAFE, span, reason);
                }
                continue;
            }
            kernel::Argument::AnyMap => {
                // `check_kfunc_args` of a `__map` parameter: the map the
                // program names, of any map type, non-null.
                if operand_map(tcx, instance, &args[index].node, provenance).is_none() {
                    disprove(report, XDP | LINUX_SAFE, span, "expected pointer to STRUCT bpf_map");
                }
                continue;
            }
            kernel::Argument::ConstStr => {
                // `check_arg_const_str`: the value of a read-only array map
                // at a constant offset, whose bytes from that offset hold a
                // zero inside the value.
                let memory =
                    operand_memory_provenance(tcx, instance, &args[index].node, provenance);
                let reason = match memory {
                    MemoryProvenance::Proven { access, origin }
                        if access.region == Region::Value
                            && access.null.is_none()
                            && !map_pointer(tcx, memory) =>
                    {
                        let (low, high) = access.extent();
                        if access.writable {
                            Some("this string does not point to a readonly map'")
                        } else if low != high {
                            Some("this string is not a constant address'")
                        } else {
                            match constant_bytes(tcx, origin) {
                                None => Some("this string does not point to a readonly map'"),
                                Some(bytes) => match usize::try_from(low)
                                    .ok()
                                    .and_then(|start| bytes.get(start..))
                                {
                                    Some(rest) if !rest.is_empty() => (!rest.contains(&0))
                                        .then_some("string is not zero-terminated"),
                                    Some(_) | None => Some(
                                        "invalid access to map value: the string starts outside the value",
                                    ),
                                },
                            }
                        }
                    }
                    _ => Some("this argument doesn't point to a const string"),
                };
                if let Some(reason) = reason {
                    disprove(report, XDP | LINUX_SAFE, span, reason);
                }
                continue;
            }
            kernel::Argument::Zero => {
                // `register_is_null`: the register holds the constant zero.
                let zero = ranges
                    .operand(location, &args[index].node)
                    .and_then(|value| value.scalar())
                    .and_then(|value| value.known())
                    == Some(0);
                if !zero {
                    disprove(
                        report,
                        XDP | LINUX_SAFE,
                        span,
                        "this helper takes the constant zero here (non-zero flags), which the Linux verifier holds the register against",
                    );
                }
                continue;
            }
            kernel::Argument::SockCommon | kernel::Argument::SockCommonOrNull => {
                // `check_func_arg` of `ARG_PTR_TO_BTF_ID_SOCK_COMMON |
                // PTR_MAYBE_NULL`: null, a scalar the kernel holds at zero
                // (`register_is_null`), skips the type check, and
                // `check_reg_type` folds `PTR_MAYBE_NULL` off the register
                // type.
                let maybe_null = *argument == kernel::Argument::SockCommonOrNull;
                if maybe_null
                    && (null_operand(tcx, instance, body, location, &args[index].node)
                        || ranges
                            .operand(location, &args[index].node)
                            .and_then(|value| value.scalar())
                            .and_then(|value| value.known())
                            == Some(0))
                {
                    continue;
                }
                // `check_reg_type` of `ARG_PTR_TO_BTF_ID_SOCK_COMMON`: a socket
                // the kernel types apart (`PTR_TO_SOCKET`,
                // `PTR_TO_SOCK_COMMON`), non-null, at the offset zero
                // (`__check_ptr_off_reg`), a BTF register of
                // `btf_id_sock_common_types` (`PTR_TO_BTF_ID`, `PTR_TO_BTF_ID |
                // PTR_TRUSTED`), non-null, as its load or its argument slot
                // answered it, whose kernel struct holds `struct sock_common`
                // at its first byte (`btf_struct_ids_match`), or the context of
                // the program type whose context is the socket (`ARG_PTR_TO_CTX`
                // of `bpf_sk_storage_get_cg_sock_proto`).
                let btf = match ranges.operand(location, &args[index].node) {
                    Some(bounds::Value::Pointer(
                        true,
                        Some(kernel::RegisterType::BtfId { nullable, object, moved, .. }),
                    )) => Some(if nullable && !maybe_null {
                        Some(
                            "R1 type=ptr_or_null_ expected=sock_common, sock, tcp_sock, xdp_sock, ptr_, trusted_ptr_",
                        )
                    } else if moved {
                        Some(
                            "R1 is ptr_ at an offset past the start of its object, which the Linux verifier ends",
                        )
                    } else if !object
                        .is_some_and(|object| kernel::nests(tcx, object, "sock_common"))
                    {
                        Some("R1 is of type other than sock_common, which the Linux verifier ends")
                    } else {
                        None
                    }),
                    _ => None,
                };
                let reason = match operand_memory_provenance(
                    tcx,
                    instance,
                    &args[index].node,
                    provenance,
                )
                .access()
                {
                    _ if let Some(reason) = btf => reason,
                    Some(access) if matches!(access.region, Region::Socket(_)) => {
                        if access.null.is_some() && !maybe_null {
                            Some(
                                "R2 type=sock_or_null expected=sock_common, sock, tcp_sock, xdp_sock, ptr_, trusted_ptr_",
                            )
                        } else if access.extent() != (0, 0) || access.low != access.high {
                            Some("dereference of modified sock ptr R2 off disallowed")
                        } else {
                            None
                        }
                    }
                    Some(access)
                        if matches!(access.region, Region::Context(context) if context.is_socket())
                            && access.extent() == (0, 0)
                            && access.low == access.high
                            && access.null.is_none() =>
                    {
                        None
                    }
                    _ => Some(
                        "R2 type=scalar expected=sock_common, sock, tcp_sock, xdp_sock, ptr_, trusted_ptr_: this argument names a register other than a compiler-proven socket",
                    ),
                };
                if let Some(reason) = reason {
                    disprove(report, XDP | LINUX_SAFE, span, reason);
                }
                continue;
            }
            kernel::Argument::Sock => {
                // `check_reg_type` of `ARG_PTR_TO_SOCK_COMMON`: a socket the
                // kernel types apart (`PTR_TO_SOCK_COMMON`, `PTR_TO_SOCKET`,
                // `PTR_TO_TCP_SOCK`), non-null, at the offset zero
                // (`__check_ptr_off_reg`).
                let reason = match operand_memory_provenance(
                    tcx,
                    instance,
                    &args[index].node,
                    provenance,
                )
                .access()
                {
                    Some(access) if matches!(access.region, Region::Socket(_)) => {
                        if access.null.is_some() {
                            Some(
                                "R1 type=sock_common_or_null expected=sock_common, sock, tcp_sock, xdp_sock",
                            )
                        } else if access.extent() != (0, 0) || access.low != access.high {
                            Some("dereference of modified sock_common ptr R1 off disallowed")
                        } else {
                            None
                        }
                    }
                    _ => Some(
                        "R1 type=scalar expected=sock_common, sock, tcp_sock, xdp_sock: this argument names a register other than a compiler-proven socket",
                    ),
                };
                if let Some(reason) = reason {
                    disprove(report, XDP | LINUX_SAFE, span, reason);
                }
                continue;
            }
            kernel::Argument::Context | kernel::Argument::ContextOrNull => {
                // `check_func_arg_reg_off` of `PTR_TO_CTX`: the context at the
                // offset the loader hands it over at, or null where the
                // prototype admits it (`register_is_null`).
                let unmoved =
                    operand_memory_provenance(tcx, instance, &args[index].node, provenance)
                        .access()
                        .is_some_and(|access| {
                            matches!(access.region, Region::Context(_))
                                && access.extent() == (0, 0)
                                && access.low == access.high
                                && access.null.is_none()
                        });
                let null = *argument == kernel::Argument::ContextOrNull
                    && ranges
                        .operand(location, &args[index].node)
                        .and_then(|value| value.scalar())
                        .and_then(|value| value.known())
                        == Some(0);
                if !unmoved && !null {
                    disprove(
                        report,
                        XDP | LINUX_SAFE,
                        span,
                        "R1 type=scalar expected=ctx, or a ctx pointer the program moves",
                    );
                }
                continue;
            }
            kernel::Argument::Fixed(bytes) | kernel::Argument::Output(bytes)
            | kernel::Argument::Object(bytes) => (true, *bytes),
            kernel::Argument::MapKey
            | kernel::Argument::MapValue
            | kernel::Argument::MapValueWritten
            | kernel::Argument::MapValueOrNull => {
                // `check_func_arg` of `ARG_PTR_TO_MAP_VALUE_OR_NULL`: null, a
                // scalar the kernel holds at zero (`register_is_null`), skips
                // the memory check.
                if *argument == kernel::Argument::MapValueOrNull
                    && (null_operand(tcx, instance, body, location, &args[index].node)
                        || ranges
                            .operand(location, &args[index].node)
                            .and_then(|value| value.scalar())
                            .and_then(|value| value.known())
                            == Some(0))
                {
                    continue;
                }
                let Some(map) = map else {
                    return;
                };
                let bytes = if *argument == kernel::Argument::MapKey {
                    map.key_size
                } else {
                    map.value_size
                };
                (*argument == kernel::Argument::MapValueWritten, u64::from(bytes))
            }
            kernel::Argument::Read
            | kernel::Argument::ReadOrNull
            | kernel::Argument::Written
            | kernel::Argument::WrittenOrNull
            | kernel::Argument::Memory => {
                // `check_mem_size_reg`: the size argument after the memory
                // bounds the access, from zero or one up to its largest
                // value.
                let zero = arguments.get(index + 1) == Some(&kernel::Argument::SizeOrZero);
                let Some(size) = args
                    .get(index + 1)
                    .and_then(|size| ranges.operand(location, &size.node))
                    .and_then(|size| size.scalar())
                else {
                    disprove(
                        report,
                        XDP | LINUX_SAFE,
                        span,
                        "the size of this helper memory holds an open value",
                    );
                    continue;
                };
                let reason = if size.smin() < 0 {
                    Some(
                        "the size of this helper memory may be negative, which the Linux verifier ends",
                    )
                } else if size.umin() == 0 && !zero {
                    Some(
                        "the size of this helper memory may be zero, which the Linux verifier ends",
                    )
                } else if size.umax() >= LINUX_MAX_VARIABLE_SIZE {
                    Some(
                        "the size of this helper memory is unbounded, which the Linux verifier ends",
                    )
                } else {
                    None
                };
                if let Some(reason) = reason {
                    disprove(report, XDP | LINUX_SAFE, span, reason);
                    continue;
                }
                (
                    matches!(
                        argument,
                        kernel::Argument::Written
                            | kernel::Argument::WrittenOrNull
                            | kernel::Argument::Memory
                    ),
                    size.umax(),
                )
            }
        };
        // `check_func_arg` of `ARG_PTR_TO_MEM | PTR_MAYBE_NULL`: null, a scalar
        // the kernel holds at zero (`register_is_null`), skips the type check,
        // and `check_helper_mem_access` admits it for the size zero alone
        // (`Allow zero-byte read from NULL`).
        if matches!(argument, kernel::Argument::ReadOrNull | kernel::Argument::WrittenOrNull)
            && ranges
                .operand(location, &args[index].node)
                .and_then(|value| value.scalar())
                .and_then(|value| value.known())
                == Some(0)
        {
            if largest != 0 {
                disprove(
                    report,
                    XDP | LINUX_SAFE,
                    span,
                    "R1 type=scalar expected=fp, pkt, pkt_meta, map_key, map_value, mem, ringbuf_mem, buf, trusted_ptr_",
                );
            }
            continue;
        }
        let reason = {
            // `check_helper_mem_access`: a frame slot or a map value, non-null,
            // holds every byte up to the largest size, writable where the
            // helper writes it.
            let memory = operand_memory_provenance(tcx, instance, &args[index].node, provenance);
            match memory.access() {
                Some(_) if map_pointer(tcx, memory) => Some(
                    "R2 type=map_ptr expected=fp, pkt, pkt_meta, map_key, map_value, mem, ringbuf_mem, buf, trusted_ptr_",
                ),
                Some(access) if access.null.is_some_and(|null| !null.elided) => Some(
                    "R2 type=map_value_or_null expected=fp, pkt, pkt_meta, map_key, map_value, mem, ringbuf_mem, buf, trusted_ptr_",
                ),
                Some(access)
                    if matches!(access.region, Region::Stack | Region::Value)
                        || matches!(access.region, Region::Context(context) if context.is_memory()) =>
                {
                    if access.null.is_some() {
                        require(
                            report,
                            kernel::CAP_BPF,
                            span,
                            "R2 type=map_value_or_null expected=fp, pkt, pkt_meta, map_key, map_value, mem, ringbuf_mem, buf, trusted_ptr_",
                        );
                    }
                    let (low, high) = access.extent();
                    if low < 0 || high + i128::from(largest) > i128::from(access.allocation.bytes) {
                        Some(
                            "this helper memory exceeds its allocation, which the Linux verifier ends",
                        )
                    } else if written && !access.writable && access.region != Region::Stack {
                        // A frame slot takes every write of the program
                        // (`check_stack_range_initialized`), and a map value
                        // the writes of its map (`write into map
                        // forbidden`).
                        Some("this helper writes read-only memory, which the Linux verifier ends")
                    } else if access.address_only
                        && access.region == Region::Value
                        && matches!(
                            argument,
                            kernel::Argument::Read
                                | kernel::Argument::ReadOrNull
                                | kernel::Argument::Memory
                                | kernel::Argument::Object(_)
                                | kernel::Argument::MapKey
                                | kernel::Argument::MapValue
                                | kernel::Argument::MapValueOrNull
                        )
                    {
                        // `check_map_access_type`: a helper reads a map value
                        // through a pointer that holds the authority of a
                        // load, and the value of a map the program writes
                        // alone (`BPF_F_WRONLY_PROG`), which the body holds as
                        // bytes it leaves unread (`MaybeUninit`), holds none.
                        Some("read from map forbidden")
                    } else if matches!(argument, kernel::Argument::Fixed(_) | kernel::Argument::Output(_))
                        && effective_alignment(access) < largest
                    {
                        Some(
                            "this helper memory breaks the alignment of its size, which the Linux verifier ends",
                        )
                    } else {
                        None
                    }
                }
                Some(_) | None => Some(
                    "this helper memory names a region other than a compiler-proven frame slot or map value",
                ),
            }
        };
        if let Some(reason) = reason {
            disprove(report, XDP | LINUX_SAFE, span, reason);
        }
    }
    // `check_bpf_snprintf_call`: the kernel reads the format of
    // `bpf_snprintf` at the load against the count of `u64` arguments its size
    // names (`bpf_bprintf_prepare`).
    if name == "snprintf" && !snprintf_format(tcx, instance, ranges, location, args, provenance) {
        disprove(report, XDP | LINUX_SAFE, span, "Invalid format string");
    }
}

/// `check_bpf_snprintf_call`: the size of the arguments of `bpf_snprintf`, a
/// whole count of `u64` slots (`data_len % 8`) the walk holds at one known
/// value, and its format, the constant string of a read-only map value, read
/// the way `bpf_bprintf_prepare` reads it at the load.
fn snprintf_format<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    ranges: &bounds::Ranges<'_, 'tcx>,
    location: Location,
    args: &[rustc_span::Spanned<Operand<'tcx>>],
    provenance: &Locals<MemoryProvenance>,
) -> bool {
    let (Some(format), Some(size)) = (args.get(2), args.get(4)) else {
        return false;
    };
    let Some(size) = ranges
        .operand(location, &size.node)
        .and_then(|size| size.scalar())
        .and_then(|size| size.known())
    else {
        return false;
    };
    if size % 8 != 0 {
        return false;
    }
    let MemoryProvenance::Proven { access, origin } =
        operand_memory_provenance(tcx, instance, &format.node, provenance)
    else {
        return false;
    };
    let (low, high) = access.extent();
    let Some(bytes) = constant_bytes(tcx, origin) else {
        return false;
    };
    let Some(format) =
        usize::try_from(low).ok().filter(|_| low == high).and_then(|start| bytes.get(start..))
    else {
        return false;
    };
    bprintf_format(format, size / 8)
}

/// `bpf_bprintf_prepare` without arguments to copy: whether the format, up to
/// its zero byte, holds printable or space ASCII bytes and bytes from `0x80`
/// alone, and at most `arguments` conversions, each of the flags, the width
/// and the conversion the kernel admits (`%%`, `%p` alone, `%pK`, `%px`,
/// `%ps`, `%pS`, `%pB`, `%pks`, `%pus`, `%pi4`, `%pI4`, `%pi6`, `%pI6`, `%s`,
/// `%c`, and `%i`, `%d`, `%u`, `%x`, `%X` with up to two `l`).
fn bprintf_format(format: &[u8], arguments: u64) -> bool {
    // `isspace` and `ispunct` of the kernel `ctype` table, the Latin-1 half
    // among them.
    let space = |c: u8| matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | 0xa0);
    let punct =
        |c: u8| c.is_ascii_punctuation() || matches!(c, 0xa1..=0xbf) || c == 0xd7 || c == 0xf7;
    let at = |i: usize| format.get(i).copied().unwrap_or(0);
    let size = format.iter().position(|byte| *byte == 0).unwrap_or(format.len());
    let mut conversions = 0_u64;
    let mut i = 0;
    while i < size {
        let c = at(i);
        if c.is_ascii() && !matches!(c, 0x20..=0x7e) && !space(c) {
            return false;
        }
        if c != b'%' {
            i += 1;
            continue;
        }
        if at(i + 1) == b'%' {
            i += 2;
            continue;
        }
        if conversions >= arguments {
            return false;
        }
        i += 1;
        if !at(i).is_ascii() {
            return false;
        }
        while matches!(at(i), b'0' | b'+' | b'-' | b' ') {
            i += 1;
        }
        if matches!(at(i), b'1'..=b'9') {
            i += 1;
            while at(i).is_ascii_digit() {
                i += 1;
            }
        }
        let next = at(i + 1);
        match at(i) {
            b'p' if next == 0 || space(next) || punct(next) => {}
            b'p' if matches!(next, b'k' | b'u') && at(i + 2) == b's' => {
                i += 2;
                let after = at(i + 1);
                if after != 0 && !space(after) && !punct(after) {
                    return false;
                }
            }
            b'p' if matches!(next, b'K' | b'x' | b's' | b'S' | b'B') => i += 1,
            b'p' => {
                if !matches!(next, b'i' | b'I') || !matches!(at(i + 2), b'4' | b'6') {
                    return false;
                }
                i += 2;
            }
            b's' => {
                if next != 0 && !space(next) && !punct(next) {
                    return false;
                }
            }
            b'c' => {}
            _ => {
                if at(i) == b'l' {
                    i += 1;
                }
                if at(i) == b'l' {
                    i += 1;
                }
                if !matches!(at(i), b'i' | b'd' | b'u' | b'x' | b'X') {
                    return false;
                }
            }
        }
        conversions += 1;
        i += 1;
    }
    true
}

/// `push_callback_call`: the kernel walks the callback a helper takes, a
/// static function of the program (`callback function not static`), in a
/// frame of its own below the frame of the call, which the call chain of the
/// call counts (`check_max_stack_depth`), from the registers the helper hands
/// it (`set_callee_state_fn`). A callback holds zero tail calls (`cannot tail
/// call within callback`), and `prepare_func_exit` holds its answer to a
/// scalar inside the range the helper sets (`callback_ret_range`), the check
/// the body spells as the exit through [`ended`] of the `bounded` wrapper of
/// that range, which the callee report carries. The reading takes each
/// scalar the callback receives unknown and the frame slot of the caller the
/// call hands it as its context, the states every iteration of the kernel
/// walk covers (`is_state_visited`), and the walk of the caller reads the
/// frame slots the call reaches unknown past the call.
fn check_callback<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    callback: &Operand<'tcx>,
    argument_functions: Option<&[Option<Vec<Instance<'tcx>>>]>,
    handed: &[kernel::Handed],
    args: &[rustc_span::Spanned<Operand<'tcx>>],
    provenance: &Locals<MemoryProvenance>,
    loop_states: Option<Option<&slices::Callback>>,
    runs: u64,
    visiting: &mut Visiting<'tcx>,
    report: &mut Report,
    span: Span,
) {
    let Some(callbacks) = handed_functions(tcx, instance, body, callback, argument_functions) else {
        disprove(
            report,
            XDP | LINUX_SAFE,
            span,
            "R2 type=scalar expected=func: this argument holds a function the body hands over through a value the reading leaves open",
        );
        return;
    };
    // `set_map_elem_callback_state`: the map whose elements the callback
    // walks holds the callback of its map type.
    let mut walked = None;
    for register in handed {
        if let kernel::Handed::Key(index) | kernel::Handed::Value(index) = *register {
            let Some(map) = args
                .get(index)
                .and_then(|argument| operand_map(tcx, instance, &argument.node, provenance))
            else {
                return;
            };
            if !map.walks() {
                disprove(report, XDP | LINUX_SAFE, span, "callback function not allowed for map");
                return;
            }
            walked = Some(map);
        }
    }
    // `set_timer_callback_state`: the callback of a timer reads the map, the
    // key and the value the timer belongs to, read off the timer argument of
    // the call, the first one, whose value carries its map.
    let timer_map_def = handed
        .iter()
        .any(|register| {
            matches!(
                register,
                kernel::Handed::TimerMap | kernel::Handed::TimerKey | kernel::Handed::TimerValue
            )
        })
        .then(|| {
            match args.first().map(|argument| {
                operand_memory_provenance(tcx, instance, &argument.node, provenance)
            }) {
                Some(MemoryProvenance::Proven {
                    origin: MemoryOrigin::MapValue(def_id), ..
                }) => Some(def_id),
                _ => None,
            }
        })
        .flatten();
    let timer_map = timer_map_def.and_then(|def_id| kernel::map(tcx, def_id));
    // The map the timer belongs to as the callback reads it in `r1`
    // (`CONST_PTR_TO_MAP`): a pointer to the start of its static, non-null.
    let timer_map_pointer = timer_map_def
        .and_then(|def_id| {
            let layout =
                memory_layout(tcx, tcx.type_of(def_id).instantiate_identity().skip_norm_wip())?;
            Some(MemoryProvenance::Proven {
                access: MemoryAccess {
                    address_only: false,
                    erased: None,
                    allocation: layout,
                    offset: 0,
                    pointee: layout,
                    region: Region::Value,
                    writable: false,
                    low: 0,
                    high: 0,
                    stride: 1 << 63,
                    instruction: None,
                    null: None,
                },
                origin: MemoryOrigin::FixedStatic(def_id),
            })
        })
        .unwrap_or(MemoryProvenance::Unknown);
    for callee in callbacks {
        if kernel::is_global(tcx, callee.def_id()) {
            disprove(report, XDP | LINUX_SAFE, span, "callback function not static");
            continue;
        }
        let callee_body = tcx.instance_mir(callee.def);
        // The key and the value of the element: `key_size` bytes the callback
        // reads alone and the bytes of a lookup of the map, each at the offset
        // zero, non-null, from an 8-byte boundary, read through the pointee of
        // the parameter that takes it.
        // The key and the value carry the map they belong to, the way the
        // kernel keeps the `map_ptr` of the register beside them, so a timer
        // the callback arms in the value reads that map again.
        let element = |position: usize, bytes: u64, writable: bool, map: Option<DefId>| {
            let pointee = callee_body
                .args_iter()
                .nth(position)
                .and_then(|parameter| {
                    monomorphize(tcx, callee, callee_body.local_decls[parameter].ty)
                        .builtin_deref(true)
                })
                .and_then(|pointee| memory_layout(tcx, pointee));
            pointee.map_or(MemoryProvenance::Unknown, |pointee| MemoryProvenance::Proven {
                access: MemoryAccess {
                    address_only: false,
                    erased: None,
                    allocation: MemoryLayout { align: MAP_VALUE_ALIGNMENT, bytes },
                    offset: 0,
                    pointee,
                    region: Region::Value,
                    writable,
                    low: 0,
                    high: 0,
                    stride: 1 << 63,
                    instruction: None,
                    null: None,
                },
                origin: map.map_or(MemoryOrigin::Kernel, MemoryOrigin::MapValue),
            })
        };
        let facts = Facts {
            functions: vec![None; handed.len()],
            discriminants: vec![None; handed.len()],
            immediates: vec![None; handed.len()],
            provenance: handed
                .iter()
                .enumerate()
                .map(|(position, handed)| match *handed {
                    kernel::Handed::Scalar => MemoryProvenance::Unknown,
                    kernel::Handed::Passed(index) => {
                        args.get(index).map_or(MemoryProvenance::Unknown, |argument| {
                            operand_memory_provenance(tcx, instance, &argument.node, provenance)
                        })
                    }
                    kernel::Handed::Key(_) => walked.map_or(MemoryProvenance::Unknown, |map| {
                        element(position, u64::from(map.key_size), false, None)
                    }),
                    kernel::Handed::Value(index) => match walked.and_then(|map| map.lookup()) {
                        Some(kernel::Lookup::Value { bytes, writable }) => element(
                            position,
                            bytes,
                            writable,
                            args.get(index).and_then(|argument| {
                                operand_map_def(tcx, instance, &argument.node, provenance)
                            }),
                        ),
                        Some(kernel::Lookup::Map(_)) | None => MemoryProvenance::Unknown,
                    },
                    kernel::Handed::TimerMap => timer_map_pointer,
                    kernel::Handed::TimerKey => timer_map
                        .map_or(MemoryProvenance::Unknown, |map| {
                            element(position, u64::from(map.key_size), false, None)
                        }),
                    kernel::Handed::TimerValue => match timer_map.and_then(|map| map.lookup()) {
                        Some(kernel::Lookup::Value { bytes, writable }) => {
                            element(position, bytes, writable, timer_map_def)
                        }
                        Some(kernel::Lookup::Map(_)) | None => MemoryProvenance::Unknown,
                    },
                })
                .collect(),
            packet: None,
            slices: None,
            values: None,
        };
        let entries = match loop_states {
            Some(Some(states)) if states.function == callee.def_id() && states.complete => {
                states.entries.iter().cloned().map(Some).collect::<Vec<_>>()
            }
            // An open iteration sequence supplies an open memory state,
            // covering every callback entry instead of reusing the first.
            Some(_) => vec![Some(slices::Arguments::unknown(handed.len()))],
            None => vec![None],
        };
        for entry in entries {
            let mut facts = facts.clone();
            if let Some(entry) = entry {
                let integers = entry.integers();
                facts.immediates = integers.iter().map(|value| value.map(u128::from)).collect();
                facts.values = Some(bounds::Arguments::constants(&integers));
                facts.slices = Some(entry);
            }
            if let Some(memory) = &facts.slices
                && let Some(issue) = initialization::callback(
                    tcx, callee, &facts.provenance, facts.values.as_ref(), memory,
                    visiting.bounds.runtime_semantics(),
                )
            {
                let reject = if issue.certain { disprove } else { defer };
                reject(report, issue.capabilities, issue.span,
                    "this callback read requires initialized bytes on every reachable path");
            }
        // `push_async_cb`: the kernel walks a timer callback apart from the
        // call that arms it, from the registers the callback takes, and
        // prunes a walk of the callback whose entry state equals the entry
        // of a walk it holds already (`is_state_visited`). A callback that
        // arms itself again walks once more under the timer of each map it
        // arms, and the arming under the map of a walk on the stack ends at
        // that walk.
        let armed = timer_map_def.is_some().then(|| (callee, facts.provenance.clone()));
        if let Some(armed) = &armed
            && visiting.armed.contains(armed)
        {
            continue;
        }
        let reopened = armed.is_some() && visiting.open.remove(&callee.def_id());
        if let Some(armed) = armed {
            visiting.armed.push(armed);
        }
        let analyzed = analyze_callee(tcx, callee, facts, visiting);
        if timer_map_def.is_some() {
            visiting.armed.pop();
        }
        if reopened {
            visiting.open.insert(callee.def_id());
        }
        match analyzed {
            Some(mut callee_report) => {
                if callee_report.tail_call {
                    disprove(report, XDP | LINUX_SAFE, span, "cannot tail call within callback");
                }
                // `prepare_func_exit`: the callback answers a scalar.
                if callee_report.exposed {
                    disprove(
                        report,
                        XDP | LINUX_SAFE,
                        span,
                        "At callback return the register R0 is not a known value",
                    );
                }
                callee_report.processed = callee_report.processed.saturating_mul(runs);
                merge_callee_report(report, callee_report, span);
            }
            None => disprove_unknown_effects(
                report,
                span,
                "recursive or unresolved call graphs have no finite static schedule",
            ),
        }
        }
    }
}

/// The compiler identity carried by a reified function or a capture-free
/// closure. The instance matches the ordinary code generation resolution.
fn reified_function<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    operand: &Operand<'tcx>,
) -> Option<Instance<'tcx>> {
    let typing_env = ty::TypingEnv::fully_monomorphized();
    let operand_ty = monomorphize(tcx, instance, operand.ty(&body.local_decls, tcx));
    match *operand_ty.kind() {
        ty::FnDef(def_id, args) => {
            Instance::resolve_for_fn_ptr(tcx, typing_env, def_id, args.no_bound_vars()?)
        }
        ty::Closure(def_id, args) if args.as_closure().upvar_tys().is_empty() => {
            Some(Instance::resolve_closure(tcx, def_id, args, ty::ClosureKind::FnOnce))
        }
        ty::FnPtr(..) => {
            let Operand::Constant(constant) = operand else { return None; };
            let constant = monomorphize(tcx, instance, constant.const_);
            let ConstValue::Scalar(Scalar::Ptr(pointer, _)) =
                constant.eval(tcx, typing_env, DUMMY_SP).ok()? else { return None; };
            let (provenance, _) = pointer.prov_and_relative_offset();
            match tcx.try_get_global_alloc(provenance.alloc_id())? {
                GlobalAlloc::Function { instance } => Some(instance),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The functions `operand` holds where each value the body writes into it
/// reifies a function item (`BPF_PSEUDO_FUNC`, the `ld_imm64` of a function
/// of the program): a constant function, a caller-supplied set, or a local
/// whose complete set of assignments carries such functions. Address-taken
/// storage and unknown assignments keep the target set open.
fn handed_functions<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    operand: &Operand<'tcx>,
    arguments: Option<&[Option<Vec<Instance<'tcx>>>]>,
) -> Option<Vec<Instance<'tcx>>> {
    if !matches!(monomorphize(tcx, instance, operand.ty(&body.local_decls, tcx)).kind(),
        ty::FnDef(..) | ty::FnPtr(..) | ty::Closure(..)) {
        return None;
    }
    let mut locals = match operand {
        Operand::Constant(_) => return reified_function(tcx, instance, body, operand).map(|function| vec![function]),
        Operand::Copy(place) | Operand::Move(place) if place.projection.is_empty() => {
            vec![place.local]
        }
        Operand::Copy(_) | Operand::Move(_) | Operand::RuntimeChecks(_) => return None,
    };
    let borrowed = borrowed_locals(body);
    let mut seen = FxHashSet::default();
    let mut functions = Vec::new();
    while let Some(local) = locals.pop() {
        if !seen.insert(local) {
            continue;
        }
        if local == RETURN_PLACE || borrowed.contains(&local) {
            return None;
        }
        let mut assigned = local.as_usize() <= body.arg_count;
        if assigned {
            functions.extend(arguments?.get(local.as_usize() - 1)?.as_ref()?.iter().copied());
        }
        for data in body.basic_blocks.iter() {
            for statement in &data.statements {
                let StatementKind::Assign(assignment) = &statement.kind else {
                    continue;
                };
                let (place, value) = &**assignment;
                if place.local != local {
                    continue;
                }
                if !place.projection.is_empty() {
                    return None;
                }
                assigned = true;
                match value {
                    Rvalue::Cast(kind, source, _)
                        if matches!(kind, CastKind::PointerCoercion(
                            PointerCoercion::ReifyFnPointer(_) | PointerCoercion::ClosureFnPointer(_), _)) =>
                    {
                        functions.push(reified_function(tcx, instance, body, source)?);
                    }
                    Rvalue::Use(Operand::Copy(source) | Operand::Move(source), _)
                        if source.projection.is_empty() =>
                    {
                        locals.push(source.local);
                    }
                    Rvalue::Use(constant @ Operand::Constant(_), _) => {
                        functions.push(reified_function(tcx, instance, body, constant)?)
                    }
                    _ => return None,
                }
            }
            match &data.terminator().kind {
                TerminatorKind::Call { destination, .. } if destination.local == local => {
                    return None;
                }
                TerminatorKind::InlineAsm { .. } => return None,
                _ => {}
            }
        }
        if !assigned {
            return None;
        }
    }
    let mut unique = Vec::new();
    for function in functions {
        if !unique.contains(&function) { unique.push(function); }
    }
    (!unique.is_empty()).then_some(unique)
}

/// Whether `operand` holds null at `location`: the constant zero, or a local
/// whose assignment reaching `location` reads the constant zero or calls
/// `ptr::null` or `ptr::null_mut` (`register_is_null`).
fn null_operand<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    location: Location,
    operand: &Operand<'tcx>,
) -> bool {
    let constant_null = |operand: &Operand<'tcx>| {
        let Operand::Constant(constant) = operand else {
            return false;
        };
        monomorphize(tcx, instance, constant.const_)
            .try_eval_bits(tcx, ty::TypingEnv::fully_monomorphized())
            == Some(0)
    };
    if constant_null(operand) {
        return true;
    }
    let (Operand::Copy(place) | Operand::Move(place)) = operand else {
        return false;
    };
    if !place.projection.is_empty() {
        return false;
    }
    match reaching_assignment(body, location.block, location.statement_index, place.local) {
        Some((_, _, Definition::Call(func, _))) => {
            func.const_fn_def().is_some_and(|(def_id, _)| {
                tcx.is_diagnostic_item(sym::ptr_null, def_id)
                    || tcx.is_diagnostic_item(sym::ptr_null_mut, def_id)
            })
        }
        Some((_, _, Definition::Statement(Rvalue::Use(operand, _)))) => constant_null(operand),
        Some((_, _, Definition::Statement(Rvalue::Cast(_, operand, _)))) => constant_null(operand),
        _ => false,
    }
}

/// The bytes the program reads in place at `origin`, where the compiler holds
/// them: a constant allocation, or the initializer of an immutable static
/// outside the maps whose bytes hold zero pointers and zero uninitialized
/// bytes.
fn constant_bytes<'tcx>(tcx: TyCtxt<'tcx>, origin: MemoryOrigin) -> Option<&'tcx [u8]> {
    let allocation = match origin {
        MemoryOrigin::Constant(alloc_id) => tcx.global_alloc(alloc_id).unwrap_memory(),
        MemoryOrigin::FixedStatic(def_id)
            if kernel::map(tcx, def_id).is_none()
                && matches!(
                    tcx.def_kind(def_id),
                    DefKind::Static { mutability: hir::Mutability::Not, nested: false, .. }
                )
                && tcx
                    .type_of(def_id)
                    .instantiate_identity()
                    .skip_norm_wip()
                    .is_freeze(tcx, ty::TypingEnv::fully_monomorphized()) =>
        {
            tcx.eval_static_initializer(def_id).ok()?
        }
        _ => return None,
    };
    let inner = allocation.inner();
    let whole = rustc_middle::mir::interpret::alloc_range(rustc_abi::Size::ZERO, inner.size());
    (inner.provenance().range_empty(whole, &tcx)
        && inner.init_mask().is_range_initialized(whole).is_ok())
    .then(|| inner.inspect_with_uninit_and_ptr_outside_interpreter(0..inner.len()))
}

/// Checks a probe access of an arena, which the Linux lanes read as the one
/// instruction it spells: `check_mem_access` admits a load, a store and an
/// atomic through an arena pointer at any offset (`PTR_TO_ARENA`), of a width
/// the instruction encodes, and every arithmetic moves the pointer. An arena
/// pointer stands in a program that names its arena, which
/// `check_map_prog_compatibility` admits for the loader that holds `CAP_BPF`
/// and `CAP_PERFMON` alone. The address the access takes is a scalar of the
/// program: a register that holds a pointer of another region ends the
/// access (`same insn cannot be used with different pointers`). Every other
/// lane reads the access as a construct of the Linux JIT alone.
fn check_arena_access<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    ranges: &bounds::Ranges<'_, 'tcx>,
    location: Location,
    access: kernel::ArenaAccess,
    args: &[rustc_span::Spanned<Operand<'tcx>>],
    provenance: &Locals<MemoryProvenance>,
    report: &mut Report,
    span: Span,
) {
    disprove(
        report,
        ALL & !(XDP | LINUX_SAFE),
        span,
        "an arena access runs on the Linux JIT alone",
    );
    require(
        report,
        kernel::CAP_BPF | kernel::CAP_PERFMON,
        span,
        "CAP_BPF and CAP_PERFMON are required to use arena",
    );
    let width = args
        .get(1)
        .and_then(|width| ranges.operand(location, &width.node))
        .and_then(|width| width.scalar())
        .and_then(|width| width.known());
    if !width.is_some_and(|width| access.takes(width)) {
        disprove(
            report,
            XDP | LINUX_SAFE,
            span,
            "this arena access takes a width outside the instruction encodings (invalid atomic operand size)",
        );
    }
    if args.first().is_none_or(|address| {
        operand_memory_provenance(tcx, instance, &address.node, provenance).has_nonzero_address()
    }) {
        disprove(
            report,
            XDP | LINUX_SAFE,
            span,
            "same insn cannot be used with different pointers",
        );
    }
}

/// Records the capabilities a kfunc call asks of the loader, each with the
/// message the kernel ends the load with: `add_subprog_and_kfunc` asks
/// `CAP_BPF` of every kfunc call, and `check_kfunc_call` asks `CAP_SYS_BOOT`
/// of a kfunc of `KF_DESTRUCTIVE` and `CAP_PERFMON` (`allow_ptr_leaks`) of a
/// kfunc of `KF_PERFMON`.
fn check_kfunc_capabilities(report: &mut Report, capabilities: u8, span: Span) {
    for (capability, reason) in [
        (
            kernel::CAP_BPF,
            "loading/calling other bpf or kernel functions are allowed for CAP_BPF and CAP_SYS_ADMIN",
        ),
        (kernel::CAP_SYS_BOOT, "destructive kfunc calls require CAP_SYS_BOOT capability"),
        (kernel::CAP_PERFMON, "this kfunc is allowed only to CAP_PERFMON and CAP_SYS_ADMIN"),
    ] {
        if capabilities & capability != 0 {
            require(report, capability, span, reason);
        }
    }
}

/// The places of a statement that index an array or a slice.
struct IndexedPlaces<'tcx>(Vec<Place<'tcx>>);

impl<'tcx> MirVisitor<'tcx> for IndexedPlaces<'tcx> {
    fn visit_place(&mut self, place: &Place<'tcx>, _: PlaceContext, _: Location) {
        if place.projection.iter().any(|projection| matches!(projection, ProjectionElem::Index(_)))
        {
            self.0.push(*place);
        }
    }
}

/// Whether `place` indexes frame bytes at an index the walk leaves open: the
/// loader without `CAP_PERFMON` ends a frame access at a variable offset
/// (`variable stack access prohibited for !root`).
fn variable_frame_index<'tcx>(
    ranges: &bounds::Ranges<'_, 'tcx>,
    location: Location,
    place: Place<'tcx>,
    provenance: &Locals<MemoryProvenance>,
) -> bool {
    let mut dereferenced = false;
    for projection in place.projection.iter() {
        match projection {
            ProjectionElem::Deref => dereferenced = true,
            ProjectionElem::Index(index) => {
                let frame = !dereferenced
                    || local_memory_provenance(place, provenance)
                        .access()
                        .is_some_and(|access| access.region == Region::Stack);
                let known = ranges
                    .operand(location, &Operand::Copy(Place::from(index)))
                    .and_then(|value| value.scalar())
                    .and_then(|value| value.known());
                if frame && known.is_none() {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// The first call the source of `def_id` spells of a function the program
/// keeps apart (`#[inline(never)]`, or a global function) that returns to it:
/// the call instructions `add_subprog_and_kfunc` reads on every path of the
/// source, the paths a constant condition skips among them.
fn spelled_call_instruction(tcx: TyCtxt<'_>, def_id: DefId) -> Option<Span> {
    struct Calls<'tcx> {
        tcx: TyCtxt<'tcx>,
        found: Option<Span>,
    }

    impl<'v> Visitor<'v> for Calls<'_> {
        fn visit_expr(&mut self, expression: &'v hir::Expr<'v>) {
            if self.found.is_none()
                && let hir::ExprKind::Call(callee, _) = expression.kind
                && let hir::ExprKind::Path(hir::QPath::Resolved(_, path)) = callee.kind
                && let hir::def::Res::Def(DefKind::Fn | DefKind::AssocFn, callee) = path.res
                && !self.tcx.fn_sig(callee).skip_binder().skip_binder().output().is_never()
                && (kernel::is_global(self.tcx, callee)
                    || self.tcx.codegen_fn_attrs(callee).inline == InlineAttr::Never)
            {
                self.found = Some(expression.span);
            }
            intravisit::walk_expr(self, expression);
        }
    }

    let body = tcx.hir_maybe_body_owned_by(def_id.as_local()?)?;
    let mut calls = Calls { tcx, found: None };
    calls.visit_body(body);
    calls.found
}

/// Whether a call of `callee` stands as a call instruction of the program
/// (`BPF_PSEUDO_CALL`): a global function, or a function the program keeps
/// apart from its caller (`#[inline(never)]`) that returns to it.
fn is_call_instruction<'tcx>(tcx: TyCtxt<'tcx>, callee: Instance<'tcx>, returns: bool) -> bool {
    matches!(callee.def, ty::InstanceKind::Item(_))
        && (kernel::is_global(tcx, callee.def_id())
            || (returns && tcx.codegen_fn_attrs(callee.def_id()).inline == InlineAttr::Never))
}

/// The message the loader without `CAP_PERFMON` ends a pointer step with
/// (`bypass_spec_v1` off), or `None` where it admits the step. A step by a
/// register (`BPF_X`) takes `sanitize_ptr_alu`: a scalar with mixed signed
/// bounds ends it, and a pointer other than a frame slot or a map value ends
/// it. Every step takes `sanitize_check_bounds`: a frame pointer lands at a
/// constant offset inside the 512 bytes below the frame pointer, and a map
/// value pointer lands inside the value. The frame pointer the body derives
/// from the start of its frame bytes (`r10`) stands for the frame pointer
/// itself.
fn unprivileged_step(
    source: Option<MemoryAccess>,
    moved: Option<MemoryAccess>,
    count: Option<bounds::Scalar>,
    immediate: bool,
) -> Option<&'static str> {
    let (Some(source), Some(moved)) = (source, moved) else {
        return Some("R1 pointer arithmetic prohibited");
    };
    let constant = count.is_some_and(|count| count.known().is_some());
    let mixed = count.is_none_or(|count| count.smin() < 0 && count.smax() >= 0);
    let (low, high) = moved.extent();
    match source.region {
        _ if !immediate && !constant && mixed => Some(
            "R1 has unknown scalar with mixed signed bounds, pointer arithmetic with it prohibited for !root",
        ),
        Region::Stack => {
            let bytes = i128::from(moved.allocation.bytes);
            if source.extent() == (0, 0) && low == bytes && high == bytes {
                None
            } else if low != high {
                Some("R1 variable stack access prohibited for !root")
            } else if low >= bytes || low - bytes < -i128::from(LINUX_MAX_STACK_BYTES) {
                Some("R1 stack pointer arithmetic goes out of range, prohibited for !root")
            } else {
                None
            }
        }
        Region::Value => (low < 0 || high >= i128::from(moved.allocation.bytes)).then_some(
            "R0 pointer arithmetic of map value goes out of range, prohibited for !root",
        ),
        Region::Fields | Region::Context(_) | Region::Socket(_) => {
            (!immediate).then_some("R1 has pointer with unsupported alu operation")
        }
    }
}

/// Checks the program against the loader it opens with: the unprivileged
/// loader loads a program whose every instruction asks for the capabilities
/// it takes back alone. `bpf_prog_load` asks the capabilities of the program
/// type the context names and loads `BPF_MAXINSNS` instructions without
/// `CAP_BPF`; a pointer the program returns leaks its address (`R0 leaks
/// addr as return value`), and an argument other than a scalar, the context,
/// the global data of a map value or a map value names memory of the kernel.
fn check_loader<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    report: &mut Report,
) {
    let Some(held) = report.loader else {
        return;
    };
    let span = body.span;
    for argument in body.args_iter() {
        let ty = monomorphize(tcx, instance, body.local_decls[argument].ty);
        let context = match *ty.kind() {
            ty::Ref(_, pointee, _) => memory_layout(tcx, pointee)
                .and_then(|layout| kernel::context(tcx, pointee, layout.bytes)),
            _ => None,
        };
        // A reference to a kernel struct names kernel memory, and every other
        // reference names the global data the loader keeps in a map value.
        let global_data = match *ty.kind() {
            ty::Ref(_, pointee, _) => !kernel::is_kernel_object(tcx, pointee),
            _ => false,
        };
        if let Some(context) = context {
            require(
                report,
                kernel::program_capabilities(context.program()),
                span,
                "the unprivileged loader loads a socket filter and a cgroup/skb program alone (EPERM)",
            );
        } else if !global_data && nullable_reference(tcx, ty).is_none() && contains_address(tcx, ty)
        {
            require(
                report,
                kernel::CAP_BPF | kernel::CAP_PERFMON,
                span,
                "this argument names kernel memory, which the loader reads with CAP_PERFMON alone",
            );
        }
    }
    if contains_address(tcx, monomorphize(tcx, instance, body.local_decls[RETURN_PLACE].ty)) {
        require(report, kernel::CAP_PERFMON, span, "R0 leaks addr as return value");
    }
    if report.instructions > kernel::UNPRIVILEGED_MAX_INSTRUCTIONS {
        require(
            report,
            kernel::CAP_BPF,
            span,
            "the program exceeds the 4096 instructions of BPF_MAXINSNS (E2BIG)",
        );
    }
    for (index, failure) in report.privileged.into_iter().enumerate() {
        if held & (1 << index) == 0
            && let Some(failure) = failure
        {
            disprove(report, XDP | LINUX_SAFE, failure.span, failure.reason);
        }
    }
}

/// Holds one frame and the call chain below it to the limits of the two eBPF
/// checkers and of the Verilog design.
fn check_frame_limits<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    unit_environment: bool,
    root: bool,
    report: &mut Report,
) {
    let span = body.span;
    if report.frame > UBPF_MAIN_FRAME_BYTES {
        disprove(report, EBPF, span, "this frame exceeds the 512 bytes of the uBPF main frame");
    }
    if report.frames > UBPF_MAX_FRAMES {
        disprove(report, EBPF, span, "this call chain exceeds the 8 frames uBPF runs");
    }
    if report.call_frames > LINUX_MAX_FRAMES {
        disprove(
            report,
            XDP | LINUX_SAFE,
            span,
            "this call chain exceeds the 16 frames the Linux verifier admits",
        );
    }
    if report.frames > VERILOG_MAX_FRAMES {
        disprove(
            report,
            VERILOG,
            span,
            "this call chain exceeds the 64 records the return stack of the Verilog design holds",
        );
    }
    if report.stack > LINUX_MAX_STACK_BYTES {
        disprove(
            report,
            XDP | LINUX_SAFE,
            span,
            "the frames of this call chain exceed the 512 bytes the Linux verifier admits",
        );
    }
    if report.instructions >= UBPF_MAX_INSTRUCTIONS {
        disprove(report, EBPF, span, "this program reaches the 65536 instructions uBPF loads");
    }
    if report.processed > LINUX_MAX_PROCESSED {
        defer(
            report,
            XDP | LINUX_SAFE,
            span,
            "this instruction-visit upper bound exceeds 1000000 while the kernel's actual exploration remains open",
        );
    }
    let arguments = argument_registers(tcx, instance, body, unit_environment);
    if arguments > BPF_MAX_ARGUMENTS {
        disprove(
            report,
            EBPF,
            span,
            "this function takes more arguments than the registers R1 to R5 carry",
        );
    }
    // The Linux verifier enters a program with its context in R1 alone
    // (`init_func_state`), and a local function takes R1 to R5 and the 7
    // outgoing slots of its caller. Every other argument a program takes from
    // its loader names a value the program reaches past its entry in place of
    // a register: a reference the global data of a map value, which a
    // `ld_imm64` loads (`BPF_PSEUDO_MAP_VALUE`), and a scalar the answer of a
    // helper, a field of the context or the address of an arena variable,
    // which `check_ld_imm` marks unknown.
    let arguments = if root && !kernel::is_global(tcx, instance.def_id()) {
        program_registers(tcx, instance, body, unit_environment)
    } else {
        arguments
    };
    let linux = if root { BPF_MAX_ARGUMENTS } else { LINUX_MAX_ARGUMENTS };
    if arguments > linux {
        disprove(
            report,
            XDP | LINUX_SAFE,
            span,
            if root {
                "this program takes more arguments than the registers R1 to R5 carry"
            } else {
                "this function takes more arguments than R1 to R5 and the 7 outgoing slots carry"
            },
        );
    }
}

/// The argument registers a program takes from its loader: one for the
/// context, and zero for every other argument, a value the program reaches
/// past its entry.
fn program_registers<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    unit_environment: bool,
) -> usize {
    body.args_iter()
        .skip(usize::from(unit_environment))
        .map(|local| {
            let ty = monomorphize(tcx, instance, body.local_decls[local].ty);
            let context = ty.builtin_deref(true).is_some_and(|pointee| {
                memory_layout(tcx, pointee)
                    .and_then(|layout| kernel::context(tcx, pointee, layout.bytes))
                    .is_some()
            });
            if context { value_registers(tcx, ty) } else { 0 }
        })
        .sum()
}

/// The argument registers a body takes, each field of a spread argument
/// tuple read as one argument, and zero for the unit environment of a
/// non-capturing closure.
fn argument_registers<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    unit_environment: bool,
) -> usize {
    let mut registers = 0;
    for local in body.args_iter().skip(usize::from(unit_environment)) {
        let ty = monomorphize(tcx, instance, body.local_decls[local].ty);
        registers += match ty.kind() {
            ty::Tuple(fields) if Some(local) == body.spread_arg => {
                fields.iter().map(|field| value_registers(tcx, field)).sum()
            }
            _ => value_registers(tcx, ty),
        };
    }
    registers
}

/// Whether a value of `ty` is one pointer register: a reference, a raw or a
/// function pointer, or a struct laid out as one of them (`NonNull`), whose
/// moves the kernel reads as moves of that register.
fn one_pointer<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> bool {
    ty.is_any_ptr()
        || tcx.layout_of(ty::TypingEnv::fully_monomorphized().as_query_input(ty)).is_ok_and(
            |layout| {
                matches!(
                    layout.backend_repr,
                    rustc_abi::BackendRepr::Scalar(scalar)
                        if matches!(scalar.primitive(), rustc_abi::Primitive::Pointer(_))
                )
            },
        )
}

/// The 64-bit registers one argument value takes: zero for a zero-sized
/// value, two for a pair of scalars and for a value of 9 to 16 bytes, and one
/// for every other value, which a larger value fills with its address.
fn value_registers<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> usize {
    let Ok(layout) = tcx.layout_of(ty::TypingEnv::fully_monomorphized().as_query_input(ty)) else {
        return 1;
    };
    match layout.backend_repr {
        _ if layout.is_zst() => 0,
        rustc_abi::BackendRepr::ScalarPair { .. } => 2,
        _ if (9..=16).contains(&layout.size.bytes()) => 2,
        _ => 1,
    }
}

/// Whether the return place points into a frame slot of this body, or into
/// `local` alone where one is named.
fn returns_frame_slot(provenance: &Locals<MemoryProvenance>, local: Option<Local>) -> bool {
    matches!(
        provenance[RETURN_PLACE.as_usize()],
        MemoryProvenance::Proven { origin: MemoryOrigin::Local(origin), .. }
            if local.is_none_or(|local| local == origin)
    )
}

#[derive(Default)]
struct BorrowedLocals {
    locals: FxHashSet<Local>,
}

impl<'tcx> MirVisitor<'tcx> for BorrowedLocals {
    fn visit_local(&mut self, local: Local, context: PlaceContext, _: Location) {
        if context.is_borrow() || context.is_address_of() {
            self.locals.insert(local);
        }
    }
}

fn borrowed_locals(body: &Body<'_>) -> FxHashSet<Local> {
    let mut borrowed = BorrowedLocals::default();
    borrowed.visit_body(body);
    borrowed.locals
}

/// The bytes of the frame a body takes: every array local and every local the
/// body borrows lives in the frame, each in whole 8-byte slots, and locals
/// whose storage every path holds live apart share their slots, the way the
/// compiler colors the slots of its frame by the lifetimes `StorageLive` and
/// `StorageDead` mark (`StackColoring`), so the frame holds the largest sum
/// of the locals some path holds live at one point. A local the body leaves
/// outside both statements stands live throughout.
fn frame_bytes<'tcx>(tcx: TyCtxt<'tcx>, instance: Instance<'tcx>, body: &Body<'tcx>) -> u64 {
    let borrowed = borrowed_locals(body);
    let mut bytes = vec![0_u64; body.local_decls.len()];
    for local in body.vars_and_temps_iter() {
        let ty = monomorphize(tcx, instance, body.local_decls[local].ty);
        if matches!(ty.kind(), ty::Array(..)) || borrowed.contains(&local) {
            bytes[local.as_usize()] =
                memory_layout(tcx, ty).map_or(0, |layout| layout.bytes.next_multiple_of(8));
        }
    }
    let mut marked = vec![false; body.local_decls.len()];
    for data in body.basic_blocks.iter() {
        for statement in &data.statements {
            if let StatementKind::StorageLive(local) | StatementKind::StorageDead(local) =
                statement.kind
            {
                marked[local.as_usize()] = true;
            }
        }
    }
    let always = bytes
        .iter()
        .zip(&marked)
        .filter(|(_, marked)| !**marked)
        .fold(0_u64, |total, (bytes, _)| total.saturating_add(*bytes));
    // The marked locals whose storage some path holds live at the entry of
    // each block (`MaybeStorageLive`).
    let mut entries: Vec<Option<Vec<bool>>> = vec![None; body.basic_blocks.len()];
    entries[START_BLOCK.as_usize()] = Some(vec![false; body.local_decls.len()]);
    let mut pending = VecDeque::from([START_BLOCK]);
    let mut largest = always;
    while let Some(block) = pending.pop_front() {
        let Some(mut live) = entries[block.as_usize()].clone() else {
            continue;
        };
        let data = &body.basic_blocks[block];
        let mut held = live
            .iter()
            .zip(&bytes)
            .filter(|(live, _)| **live)
            .fold(always, |total, (_, bytes)| total.saturating_add(*bytes));
        largest = largest.max(held);
        for statement in &data.statements {
            match statement.kind {
                StatementKind::StorageLive(local) if !live[local.as_usize()] => {
                    live[local.as_usize()] = true;
                    held = held.saturating_add(bytes[local.as_usize()]);
                    largest = largest.max(held);
                }
                StatementKind::StorageDead(local) if live[local.as_usize()] => {
                    live[local.as_usize()] = false;
                    held = held.saturating_sub(bytes[local.as_usize()]);
                }
                _ => {}
            }
        }
        for successor in data.terminator().successors() {
            let entry = &mut entries[successor.as_usize()];
            let changed = match entry {
                None => {
                    *entry = Some(live.clone());
                    true
                }
                Some(known) => {
                    let mut changed = false;
                    for (known, live) in known.iter_mut().zip(&live) {
                        if *live && !*known {
                            *known = true;
                            changed = true;
                        }
                    }
                    changed
                }
            };
            if changed {
                pending.push_back(successor);
            }
        }
    }
    largest
}

/// The function a call names: the constant function item it calls, or the
/// function item the type of its callee operand names. A value of a function
/// item type is zero-sized and names exactly one function, so a call of it
/// (the `FnOnce::call_once` shim of a function item, `f(x)` on a generic
/// `F` that monomorphizes to one) calls that function directly.
fn named_callee<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    func: &Operand<'tcx>,
) -> Option<(DefId, ty::GenericArgsRef<'tcx>)> {
    func.const_fn_def().or_else(|| {
        match monomorphize(tcx, instance, func.ty(&body.local_decls, tcx)).kind() {
            ty::FnDef(def_id, args) => Some((*def_id, args.no_bound_vars()?)),
            _ => None,
        }
    })
}

/// The function the call that ends `block` names, resolved for `instance`.
fn resolved_callee<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    block: BasicBlock,
) -> Option<Instance<'tcx>> {
    let TerminatorKind::Call { func, .. } = &body.basic_blocks[block].terminator().kind else {
        return None;
    };
    let (def_id, args) = named_callee(tcx, instance, body, func)?;
    let args = monomorphize(tcx, instance, args);
    Instance::try_resolve(tcx, ty::TypingEnv::fully_monomorphized(), def_id, args).ok().flatten()
}

/// The control-flow graph of the blocks a walk reaches: an edge into or out of
/// a block no path reaches closes zero loops.
struct ReachableBlocks<'a, 'tcx> {
    body: &'a Body<'tcx>,
    reachable: &'a FxHashSet<BasicBlock>,
}

impl rustc_data_structures::graph::DirectedGraph for ReachableBlocks<'_, '_> {
    type Node = BasicBlock;

    fn num_nodes(&self) -> usize {
        self.body.basic_blocks.len()
    }
}

impl rustc_data_structures::graph::Successors for ReachableBlocks<'_, '_> {
    fn successors(&self, node: BasicBlock) -> impl Iterator<Item = BasicBlock> {
        let reached = self.reachable.contains(&node);
        self.body.basic_blocks[node]
            .terminator()
            .successors()
            .filter(move |successor| reached && self.reachable.contains(successor))
    }
}

/// Whether `instance` calls the guard of instructions no edge reaches in any
/// block, or in any function its blocks call.
fn holds_unreachable_instruction<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    scanned: &mut FxHashSet<Instance<'tcx>>,
) -> bool {
    let def_id = instance.def_id();
    if !scanned.insert(instance)
        || !matches!(instance.def, ty::InstanceKind::Item(_))
        || tcx.intrinsic(def_id).is_some()
        || tcx.is_foreign_item(def_id)
        || !tcx.is_mir_available(def_id)
    {
        return false;
    }
    let body = tcx.instance_mir(instance.def);
    let discriminants = vec![None; body.local_decls.len()];
    let instantiated = instantiated_reachable_blocks(tcx, instance, body, &discriminants);
    body.basic_blocks.indices().filter(|block| instantiated.contains(block)).any(|block| {
        resolved_callee(tcx, instance, body, block).is_some_and(|callee| {
            kernel::is_unreachable_instruction(tcx, callee.def_id())
                || holds_unreachable_instruction(tcx, callee, scanned)
        })
    })
}

/// The frames of the deepest chain of call instructions `instance` holds,
/// its own frame among them: every call of the body counts, the calls on
/// paths a walk reads as dead among them, the way `check_max_stack_depth`
/// reads the depth off the call instructions. A chain that reaches its own
/// body again grows past every limit.
fn static_frames<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    known: &mut FxHashMap<Instance<'tcx>, u32>,
) -> u32 {
    if let Some(frames) = known.get(&instance) {
        return *frames;
    }
    let def_id = instance.def_id();
    if !matches!(instance.def, ty::InstanceKind::Item(_))
        || tcx.intrinsic(def_id).is_some()
        || tcx.is_foreign_item(def_id)
        || !tcx.is_mir_available(def_id)
    {
        return 0;
    }
    known.insert(instance, u32::MAX);
    let body = tcx.instance_mir(instance.def);
    let discriminants = vec![None; body.local_decls.len()];
    let instantiated = instantiated_reachable_blocks(tcx, instance, body, &discriminants);
    let deepest = body
        .basic_blocks
        .indices()
        .filter(|block| instantiated.contains(block))
        .filter_map(|block| resolved_callee(tcx, instance, body, block))
        .map(|callee| {
            // The chain of a global function counts from zero frames again.
            if kernel::is_global(tcx, callee.def_id()) {
                0
            } else {
                static_frames(tcx, callee, known)
            }
        })
        .max()
        .unwrap_or(0);
    let frames = deepest.saturating_add(1);
    known.insert(instance, frames);
    frames
}

/// The frames of a function as `check_max_stack_depth` reads them for a
/// tail call: the bytes of its own frame and of the functions the program
/// inlines into it (`round_up_stack_depth` of the JIT, to 16 bytes), whether
/// it holds a tail call (`has_tail_call`), and the largest sum of frames from
/// its entry down to the caller of a local function that holds one.
#[derive(Copy, Clone)]
struct TailFrames {
    frame: u64,
    tail_call: bool,
    above: Option<u64>,
}

fn tail_call_frames<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    known: &mut FxHashMap<Instance<'tcx>, TailFrames>,
) -> TailFrames {
    if let Some(frames) = known.get(&instance) {
        return *frames;
    }
    let mut frames = TailFrames { frame: 0, tail_call: false, above: None };
    let def_id = instance.def_id();
    if !matches!(instance.def, ty::InstanceKind::Item(_))
        || tcx.intrinsic(def_id).is_some()
        || tcx.is_foreign_item(def_id)
        || !tcx.is_mir_available(def_id)
    {
        return frames;
    }
    known.insert(instance, frames);
    let body = tcx.instance_mir(instance.def);
    let discriminants = vec![None; body.local_decls.len()];
    let instantiated = instantiated_reachable_blocks(tcx, instance, body, &discriminants);
    let mut inlined = 0;
    let mut below = None;
    for block in body.basic_blocks.indices().filter(|block| instantiated.contains(block)) {
        let TerminatorKind::Call { func, target, .. } = &body.basic_blocks[block].terminator().kind
        else {
            continue;
        };
        if let Some((callee, _)) = func.const_fn_def()
            && let Some(kernel::Helper::Kernel(_, name, _)) = kernel::helper(tcx, callee)
        {
            frames.tail_call |= name == "tail_call";
            continue;
        }
        let Some(callee) = resolved_callee(tcx, instance, body, block) else {
            continue;
        };
        let callee_frames = tail_call_frames(tcx, callee, known);
        if is_call_instruction(tcx, callee, target.is_some()) {
            below = below.max(callee_frames.above.max(callee_frames.tail_call.then_some(0)));
        } else {
            inlined = inlined.max(callee_frames.frame);
            frames.tail_call |= callee_frames.tail_call;
            below = below.max(callee_frames.above);
        }
    }
    frames.frame = frame_bytes(tcx, instance, body).saturating_add(inlined).next_multiple_of(16);
    frames.above = below.map(|below: u64| below.saturating_add(frames.frame));
    known.insert(instance, frames);
    frames
}

// A chain of actual unconditional edges from entry needs no scalar or
// reachability approximation. All other cycles keep their inferred bound.
fn entry_goto_cycle(body: &Body<'_>) -> Option<Span> {
    let mut seen = FxHashSet::default();
    let mut block = START_BLOCK;
    while seen.insert(block) {
        let TerminatorKind::Goto { target, .. } = body.basic_blocks[block].terminator().kind
            else { return None; };
        block = target;
    }
    Some(body.basic_blocks[block].terminator().source_info.span)
}

/// The upper number of visits of each block in a component whose counters
/// close every cycle. Removing a counter header exposes its nested cyclic
/// components, whose bounds multiply the visits of their own blocks alone.
fn bounded_loops<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    components: &rustc_data_structures::graph::scc::Sccs<BasicBlock, BasicBlock>,
    reachable: &FxHashSet<BasicBlock>,
    ranges: &bounds::Ranges<'_, 'tcx>,
) -> FxHashMap<BasicBlock, u64> {
    let mut members = FxIndexMap::<BasicBlock, Vec<BasicBlock>>::default();
    for block in body.basic_blocks.indices() {
        members.entry(components.scc(block)).or_default().push(block);
    }
    let borrowed = borrowed_locals(body);
    let mut bounded = FxHashMap::default();
    for (component, blocks) in &members {
        if !cyclic_blocks(body, blocks) {
            continue;
        }
        let inside = |block: BasicBlock| components.scc(block) == *component;
        let mut visits = FxHashMap::<BasicBlock, u64>::default();
        for &header in blocks {
            let candidate = loop_runs(tcx, instance, body, blocks, &inside, reachable, &borrowed, ranges, header, 0)
                .or_else(|| range_runs(tcx, instance, body, &inside, ranges, header)
                    .map(|runs| blocks.iter().map(|&block| (block, runs)).collect()));
            if let Some(candidate) = candidate {
                for (block, count) in candidate {
                    visits.entry(block).and_modify(|old| *old = (*old).min(count)).or_insert(count);
                }
            }
        }
        // The walk keeps the iterations apart where a syntactic counter
        // leaves the component open; countdowns also keep their own walk.
        let walked = visits.is_empty().then(|| ranges.iterations(&inside, &|_| false, false, &[]))
            .flatten();
        let walked = match (walked, countdown_runs(tcx, instance, body, blocks, &inside, ranges)) {
            (Some(runs), Some(countdown)) => Some(runs.min(countdown)),
            (runs, countdown) => runs.or(countdown),
        };
        if let Some(count) = walked {
            for &block in blocks {
                visits.entry(block).and_modify(|old| *old = (*old).min(count)).or_insert(count);
            }
        }
        bounded.extend(visits);
    }
    bounded
}

fn cyclic_blocks(body: &Body<'_>, blocks: &[BasicBlock]) -> bool {
    blocks.len() > 1 || body.basic_blocks[blocks[0]].terminator().successors()
        .any(|successor| successor == blocks[0])
}

/// Cyclic components of the induced graph after removing a set of blocks.
fn inner_cycles(
    body: &Body<'_>,
    blocks: &[BasicBlock],
    removed: impl Fn(BasicBlock) -> bool,
) -> Vec<Vec<BasicBlock>> {
    if acyclic(body, blocks, &removed) {
        return Vec::new();
    }
    let reachable: FxHashSet<_> = blocks.iter().copied().filter(|&block| !removed(block)).collect();
    let components = rustc_data_structures::graph::scc::Sccs::<BasicBlock, BasicBlock>::new(
        &ReachableBlocks { body, reachable: &reachable },
    );
    let mut members = FxIndexMap::<BasicBlock, Vec<BasicBlock>>::default();
    for &block in blocks {
        if reachable.contains(&block) {
            members.entry(components.scc(block)).or_default().push(block);
        }
    }
    members.into_values().filter(|members| cyclic_blocks(body, members)).collect()
}

/// The number of times the blocks of one component run, read through
/// `header` as the loop test.
fn loop_runs<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    blocks: &[BasicBlock],
    inside: &dyn Fn(BasicBlock) -> bool,
    reachable: &FxHashSet<BasicBlock>,
    borrowed: &FxHashSet<Local>,
    ranges: &bounds::Ranges<'_, 'tcx>,
    header: BasicBlock,
    depth: u32,
) -> Option<FxHashMap<BasicBlock, u64>> {
    let data = &body.basic_blocks[header];
    let TerminatorKind::SwitchInt { discr: Operand::Copy(test) | Operand::Move(test), targets } =
        &data.terminator().kind
    else {
        return None;
    };
    let mut values = targets.iter();
    let (Some((0, zero)), None) = (values.next(), values.next()) else {
        return None;
    };
    let positive = targets.otherwise();
    if !test.projection.is_empty() || inside(zero) == inside(positive) {
        return None;
    }
    let continuing = if inside(positive) { positive } else { zero };
    let (index, Definition::Statement(Rvalue::BinaryOp(operation, operands))) =
        last_assignment(data, data.statements.len(), test.local)?
    else {
        return None;
    };
    let operation = if inside(positive) { *operation } else {
        match operation {
            BinOp::Lt => BinOp::Ge,
            BinOp::Le => BinOp::Gt,
            BinOp::Gt => BinOp::Le,
            BinOp::Ge => BinOp::Lt,
            BinOp::Eq => BinOp::Ne,
            BinOp::Ne => BinOp::Eq,
            _ => return None,
        }
    };
    let pointer = tcx.data_layout.pointer_size().bits();
    let ty = monomorphize(tcx, instance, operands.0.ty(&body.local_decls, tcx));
    let (bits, signed) = match ty.kind() {
        ty::Uint(width) => (width.bit_width().unwrap_or(pointer) as u32, false),
        ty::Int(width) => (width.bit_width().unwrap_or(pointer) as u32, true),
        _ => return None,
    };
    let location = Location { block: header, statement_index: index };
    // The value of an integer constant, negative where its signed type reads
    // it so.
    let constant = |operand: &Operand<'tcx>| {
        let (value, bits, signed) = constant_integer(tcx, instance, operand)?;
        if signed && bits < 128 {
            Some(((value << (128 - bits)) as i128) >> (128 - bits))
        } else {
            i128::try_from(value).ok()
        }
    };
    // The completed numeric walk can close a bound assembled through byte
    // views. The literal fallback requires equal stores and a dominating one.
    let bound = |operand: &Operand<'tcx>| {
        if let Some(value) = constant(operand) {
            return Some(value);
        }
        if let Some(scalar) = ranges.operand(location, operand).and_then(|value| value.scalar())
            && scalar.bit_width() == bits && scalar.known().is_some() {
            return Some(if signed { i128::from(scalar.smin()) } else { i128::from(scalar.umin()) });
        }
        let (Operand::Copy(place) | Operand::Move(place)) = operand else { return None };
        let local = place.as_local()?;
        if local.as_usize() <= body.arg_count || borrowed.contains(&local) {
            return None;
        }
        let dominators = body.basic_blocks.dominators();
        let mut value = None;
        let mut dominates = false;
        for (block, data) in body.basic_blocks.iter_enumerated() {
            if matches!(&data.terminator().kind, TerminatorKind::Call { destination, .. }
                if destination.local == local) {
                return None;
            }
            for (at, statement) in data.statements.iter().enumerate() {
                if let StatementKind::SetDiscriminant { place, .. } = &statement.kind
                    && place.local == local {
                    return None;
                }
                let StatementKind::Assign(assignment) = &statement.kind else { continue };
                if assignment.0.local != local { continue; }
                if !assignment.0.projection.is_empty() { return None; }
                let Rvalue::Use(operand, _) = &assignment.1 else { return None };
                let assigned = constant(operand)?;
                if value.is_some_and(|value| value != assigned) { return None; }
                value = Some(assigned);
                dominates |= if block == header { at < index } else { dominators.dominates(block, header) };
            }
        }
        dominates.then_some(value).flatten()
    };
    let mut written_inside = FxHashSet::default();
    let mut written_outside = FxHashSet::default();
    for (block, data) in body.basic_blocks.iter_enumerated() {
        let written = if inside(block) { &mut written_inside } else { &mut written_outside };
        for statement in &data.statements {
            if let StatementKind::Assign(assignment) = &statement.kind {
                written.insert(assignment.0.local);
            }
        }
        if let TerminatorKind::Call { destination, .. } = &data.terminator().kind {
            written.insert(destination.local);
        }
    }
    let counter_of = |operand: &Operand<'tcx>| {
        ranges.loop_counter(location, operand, |local| {
            written_inside.contains(&local)
                && (local.as_usize() <= body.arg_count || written_outside.contains(&local))
                && local != RETURN_PLACE && !borrowed.contains(&local)
        }).or_else(|| copied_local(data, index, operand))
    };
    // The loop goes on while the counter stays below `limit`, in the order
    // of its type: the signed jumps for a signed counter.
    let (counter, limit, unequal) = match operation {
        BinOp::Lt => (counter_of(&operands.0)?, bound(&operands.1)?, false),
        BinOp::Le => (counter_of(&operands.0)?, bound(&operands.1)?.checked_add(1)?, false),
        BinOp::Gt => (counter_of(&operands.1)?, bound(&operands.0)?, false),
        BinOp::Ge => (counter_of(&operands.1)?, bound(&operands.0)?.checked_add(1)?, false),
        BinOp::Ne => (counter_of(&operands.0)?, bound(&operands.1)?, true),
        _ => return None,
    };
    if counter == RETURN_PLACE || borrowed.contains(&counter) {
        return None;
    }
    let (minimum, maximum) = match (bits, signed) {
        (128.., false) => (0, i128::MAX),
        (128.., true) => (i128::MIN, i128::MAX),
        (bits, false) => (0, (1_i128 << bits) - 1),
        (bits, true) => (-(1_i128 << (bits - 1)), (1_i128 << (bits - 1)) - 1),
    };

    // A store of the counter outside the component writes a constant, or a
    // value the loop reads as any value of its type, and so does an argument.
    // Inside it, each block stores the counter at most once, and every store
    // adds a positive constant to the value the counter holds right before
    // it, so the counter rises at every store and never wraps.
    let mut start: Option<(i128, i128)> =
        (counter.as_usize() <= body.arg_count).then_some((minimum, maximum));
    let mut step: Option<u128> = None;
    let mut increments = FxHashMap::default();
    for (block, data) in body.basic_blocks.iter_enumerated() {
        let mut stores = Vec::new();
        for (index, statement) in data.statements.iter().enumerate() {
            match &statement.kind {
                StatementKind::Assign(assignment) if assignment.0.local == counter => {
                    if !assignment.0.projection.is_empty() {
                        return None;
                    }
                    stores.push((index, Definition::Statement(&assignment.1)));
                }
                StatementKind::StorageLive(local) | StatementKind::StorageDead(local)
                    if *local == counter && inside(block) =>
                {
                    return None;
                }
                StatementKind::SetDiscriminant { place, .. } if place.local == counter => {
                    return None;
                }
                _ => {}
            }
        }
        if let TerminatorKind::Call { func, args, destination, .. } = &data.terminator().kind
            && destination.local == counter
        {
            if !destination.projection.is_empty() {
                return None;
            }
            stores.push((data.statements.len(), Definition::Call(func, args)));
        }
        if !inside(block) {
            for (_, definition) in stores {
                let (low, high) = match definition {
                    Definition::Statement(Rvalue::Use(operand, _)) => {
                        constant_integer(tcx, instance, operand).and_then(|(value, _, _)| {
                            let mask = u128::MAX >> (128 - bits);
                            let value = value & mask;
                            let value = if signed {
                                ((value << (128 - bits)) as i128) >> (128 - bits)
                            } else { i128::try_from(value).ok()? };
                            Some((value, value))
                        })
                    }
                    _ => None,
                }
                .unwrap_or((minimum, maximum));
                start = Some(start.map_or((low, high), |(min, max)| (min.min(low), max.max(high))));
            }
            continue;
        }
        let [(index, definition)] = stores[..] else {
            if stores.is_empty() {
                continue;
            }
            return None;
        };
        let added = ranges.loop_increment(Location { block, statement_index: index }, counter, bits)
            .or_else(|| increment(tcx, instance, body, block, index, definition, counter, block, 2))?;
        step = Some(step.map_or(added, |step| step.min(added)));
        increments.insert(block, added);
    }
    let ((low, high), step) = (start?, step?);
    let mut visits: FxHashMap<BasicBlock, u64> = blocks.iter().map(|&block| (block, 1)).collect();
    let children = inner_cycles(body, blocks, |block| block == header);
    let mut nested = FxHashMap::default();
    for (child, members) in children.iter().enumerate() {
        // Each recursion removes one header. The depth budget leaves a
        // larger hierarchy open while preserving every existing byte rule.
        if depth >= 16 { return None; }
        let member_set: FxHashSet<_> = members.iter().copied().collect();
        let mut child_visits = FxHashMap::<BasicBlock, u64>::default();
        for &child_header in members {
            if let Some(candidate) = loop_runs(tcx, instance, body, members,
                &|block| member_set.contains(&block), reachable, borrowed, ranges, child_header, depth + 1) {
                for (block, count) in candidate {
                    child_visits.entry(block).and_modify(|old| *old = (*old).min(count)).or_insert(count);
                }
            }
        }
        if child_visits.len() != members.len() { return None; }
        for (block, count) in child_visits {
            visits.insert(block, count);
            nested.insert(block, child);
        }
    }
    // Every cycle which avoids a positive outer increment belongs entirely
    // to one terminating child. In particular, a path through a child which
    // returns to the outer header must perform an outer increment.
    for cycle in inner_cycles(body, blocks, |block| increments.contains_key(&block)) {
        let child = *nested.get(&cycle[0])?;
        if cycle.iter().any(|block| nested.get(block) != Some(&child)) { return None; }
    }
    // A nested block can update this counter repeatedly between header
    // comparisons. Its own visit bound weights the maximum total increase.
    let total = increments.iter().try_fold(0_u128, |total, (block, added)| {
        total.checked_add(added.checked_mul(u128::from(visits[block]))?)
    })?;
    let total = i128::try_from(total).ok()?;
    if limit.checked_sub(1).and_then(|last| last.checked_add(total))
        .is_none_or(|next| next > maximum)
        || (unequal && (total != 1 || high >= limit)) {
        return None;
    }
    // Multiple entrances may reach a block before the first comparison.
    // That segment has the same child bounds; a possible initial wrap widens
    // the starting counter to the minimum of its actual integer type.
    let initial_wrap = high.checked_add(total).is_none_or(|next| next > maximum);
    let mut low = if initial_wrap { minimum } else { low };
    // A sole increment dominating the comparison also executes on the
    // initial entrance. Count that prefix before the first comparison while
    // retaining the extra pre-comparison segment below.
    if !initial_wrap && increments.len() == 1 {
        let (&increment, &added) = increments.iter().next()?;
        if increment != header && body.basic_blocks.dominators().dominates(increment, header) {
            low = low.checked_add(i128::try_from(added).ok()?)?;
        }
    }
    let span = u128::try_from(limit.checked_sub(low)?.max(0)).ok()?;
    let iterations = u64::try_from(span.div_ceil(step)).ok()?;
    let predecessors = body.basic_blocks.predecessors();
    let enters_header = blocks.iter().all(|&block| block == header
        || block != START_BLOCK && predecessors[block].iter().all(|&from| !reachable.contains(&from) || inside(from)));
    let paths = if enters_header && low == high && increments.len() == 1
        && monomorphize(tcx, instance, body.local_decls[counter].ty) == ty {
        let (&increment, &added) = increments.iter().next()?;
        (increment != header && !nested.contains_key(&increment)).then(|| {
            counter_paths(tcx, instance, body, blocks, inside, header, continuing, counter, low,
                added, iterations, increment, &children, &nested, borrowed)
        }).flatten()
    } else { None };
    for (block, count) in &mut visits {
        // The failed final comparison visits the header alone. A component
        // entered through that header executes its body on passing edges;
        // other entrances retain one additional pre-comparison segment.
        let segments = if *block == header || !enters_header {
            iterations.checked_add(1)?
        } else {
            paths.as_ref().map_or(iterations, |paths| paths[block])
        };
        *count = count.checked_mul(segments)?;
    }
    Some(visits)
}

/// The visits selected by the exact values of one unborrowed counter. A
/// sole increment outside nested cycles makes each returning iteration
/// carry the next value. Open input branches keep both outgoing paths.
fn counter_paths<'tcx>(
    tcx: TyCtxt<'tcx>, instance: Instance<'tcx>, body: &Body<'tcx>,
    blocks: &[BasicBlock], inside: &dyn Fn(BasicBlock) -> bool,
    header: BasicBlock, continuing: BasicBlock, counter: Local, initial: i128, step: u128,
    iterations: u64, increment: BasicBlock, children: &[Vec<BasicBlock>],
    nested: &FxHashMap<BasicBlock, usize>, borrowed: &FxHashSet<Local>,
) -> Option<FxHashMap<BasicBlock, u64>> {
    // This optional refinement has its own finite work allowance; larger
    // counters keep the closed structural upper bounds computed above.
    if iterations > 256 || iterations.checked_mul(blocks.len() as u64)? > 65536 {
        return None;
    }
    let changed_at = last_assignment(&body.basic_blocks[increment],
        body.basic_blocks[increment].statements.len(), counter)
        .map_or(body.basic_blocks[increment].statements.len(), |(at, _)| at);
    let step = i128::try_from(step).ok()?;
    let mut counts: FxHashMap<BasicBlock, u64> = blocks.iter().map(|&block| (block, 0)).collect();
    for iteration in 0..iterations {
        let value = initial.checked_add(i128::from(iteration).checked_mul(step)?)?;
        let mut pending = vec![(continuing, false)];
        let mut visited = FxHashSet::default();
        let mut visited_children = FxHashSet::default();
        let mut reached = FxHashSet::default();
        while let Some((block, changed)) = pending.pop() {
            if block == header || !inside(block) || !visited.insert((block, changed)) {
                continue;
            }
            if let Some(&child) = nested.get(&block) {
                if visited_children.insert((child, changed)) {
                    for &member in &children[child] {
                        reached.insert(member);
                        for successor in body.basic_blocks[member].terminator().successors() {
                            if nested.get(&successor) != Some(&child) {
                                pending.push((successor, changed));
                            }
                        }
                    }
                }
                continue;
            }
            reached.insert(block);
            let data = &body.basic_blocks[block];
            let before = if changed { value.checked_add(step)? } else { value };
            let after = changed || block == increment;
            if let TerminatorKind::SwitchInt { discr, targets } = &data.terminator().kind
                && let Some((value, _, _)) = counter_operand(tcx, instance, body, block,
                    data.statements.len(), discr, counter, before,
                    (block == increment).then_some((changed_at, step)), borrowed, 12) {
                pending.push((targets.target_for_value(value), after));
            } else {
                pending.extend(data.terminator().successors().map(|successor| (successor, after)));
            }
        }
        for block in reached {
            *counts.get_mut(&block)? += 1;
        }
    }
    Some(counts)
}

/// A scalar expression of the current counter and literal operands in this
/// block. Reads across other blocks and writes through memory remain open.
fn counter_operand<'tcx>(
    tcx: TyCtxt<'tcx>, instance: Instance<'tcx>, body: &Body<'tcx>,
    block: BasicBlock, index: usize, operand: &Operand<'tcx>,
    counter: Local, before: i128, increment: Option<(usize, i128)>,
    borrowed: &FxHashSet<Local>, depth: u32,
) -> Option<(u128, u32, bool)> {
    if let Some(value) = constant_integer(tcx, instance, operand) { return Some(value); }
    if depth == 0 { return None; }
    let (Operand::Copy(place) | Operand::Move(place)) = operand else { return None };
    let local = place.as_local()?;
    if borrowed.contains(&local) { return None; }
    if local == counter {
        let ty = monomorphize(tcx, instance, body.local_decls[local].ty);
        let pointer = tcx.data_layout.pointer_size().bits();
        let (bits, signed) = match ty.kind() {
            ty::Int(width) => (width.bit_width().unwrap_or(pointer) as u32, true),
            ty::Uint(width) => (width.bit_width().unwrap_or(pointer) as u32, false),
            _ => return None,
        };
        let value = if let Some((at, added)) = increment && index > at {
            before.checked_add(added)?
        } else { before };
        let mask = u128::MAX >> (128 - bits);
        return Some((value as u128 & mask, bits, signed));
    }
    let (at, Definition::Statement(value)) = last_assignment(&body.basic_blocks[block], index, local)?
        else { return None };
    let read = |operand| counter_operand(tcx, instance, body, block, at, operand,
        counter, before, increment, borrowed, depth - 1);
    match value {
        Rvalue::Use(operand, _) => read(operand),
        Rvalue::BinaryOp(operation, operands) => {
            let (lhs, bits, signed) = read(&operands.0)?;
            let (rhs, rhs_bits, rhs_signed) = read(&operands.1)?;
            if bits != rhs_bits || signed != rhs_signed { return None; }
            let order = if signed {
                let shift = 128 - bits;
                (((lhs << shift) as i128) >> shift).cmp(&(((rhs << shift) as i128) >> shift))
            } else { lhs.cmp(&rhs) };
            let boolean = match operation {
                BinOp::Eq => order.is_eq(),
                BinOp::Ne => !order.is_eq(),
                BinOp::Lt => order.is_lt(),
                BinOp::Le => !order.is_gt(),
                BinOp::Gt => order.is_gt(),
                BinOp::Ge => !order.is_lt(),
                BinOp::BitAnd => return Some((lhs & rhs, bits, signed)),
                BinOp::BitOr => return Some((lhs | rhs, bits, signed)),
                BinOp::BitXor => return Some((lhs ^ rhs, bits, signed)),
                _ => return None,
            };
            Some((u128::from(boolean), 1, false))
        }
        Rvalue::UnaryOp(UnOp::Not, operand) => {
            let (value, bits, signed) = read(operand)?;
            Some((!value & (u128::MAX >> (128 - bits)), bits, signed))
        }
        _ => None,
    }
}

/// The number of times the blocks of one component run, read through
/// `header` as the switch that ends a `for` loop over a `Range` of integers: the
/// `Iterator::next` of the range answers `Some` while its start stays below
/// its end and steps the start up by one each time, so a range the loop
/// takes from `start..end` answers at most `end - start` items and `None`
/// after them, the exit of the loop. The range holds the bounds the walk of
/// the body reads at each store before the loop, and the loop changes it
/// through that call alone. The `Iterator::next` of an array iterator
/// (`array::IntoIter<T, N>`) answers at most `N` items from every state the
/// iterator holds, since its live range stays inside the array (`IndexRange`
/// within `0..=N`), so the loop over it holds that bound whatever store
/// before the loop fills it.
fn range_runs<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    inside: &impl Fn(BasicBlock) -> bool,
    ranges: &bounds::Ranges<'_, 'tcx>,
    header: BasicBlock,
) -> Option<u64> {
    let data = &body.basic_blocks[header];
    let TerminatorKind::SwitchInt {
        discr: Operand::Copy(switched) | Operand::Move(switched),
        targets,
    } = &data.terminator().kind
    else {
        return None;
    };
    if !switched.projection.is_empty() {
        return None;
    }
    // `None` leaves the component, and every other target of the switch
    // stays inside it or ends in `unreachable`.
    let unreachable = |block: BasicBlock| {
        matches!(body.basic_blocks[block].terminator().kind, TerminatorKind::Unreachable)
    };
    let mut exits = false;
    for (value, target) in targets.iter() {
        match value {
            0 if !inside(target) => exits = true,
            _ if inside(target) || unreachable(target) => {}
            _ => return None,
        }
    }
    let otherwise = targets.otherwise();
    if !exits || !(inside(otherwise) || unreachable(otherwise)) {
        return None;
    }
    let (index, Definition::Statement(Rvalue::Discriminant(answer))) =
        last_assignment(data, data.statements.len(), switched.local)?
    else {
        return None;
    };
    if !answer.projection.is_empty() {
        return None;
    }
    let (call, _, Definition::Call(func, args)) =
        reaching_assignment(body, header, index, answer.local)?
    else {
        return None;
    };
    if !inside(call) {
        return None;
    }
    let (def_id, generic_args) = func.const_fn_def()?;
    let generic_args = monomorphize(tcx, instance, generic_args);
    if !tcx.is_lang_item(def_id, LangItem::IteratorNext) {
        return None;
    }
    let ty::Adt(range, range_args) = generic_args.type_at(0).kind() else {
        return None;
    };
    let items = if tcx
        .get_diagnostic_name(range.did())
        .is_some_and(|name| name.as_str() == "ArrayIntoIter")
    {
        Some(range_args.const_at(1).try_to_target_usize(tcx)?)
    } else if tcx.is_lang_item(range.did(), LangItem::Range) {
        None
    } else {
        return None;
    };
    let signed = match range_args.type_at(0).kind() {
        _ if items.is_some() => false,
        ty::Int(_) => true,
        ty::Uint(_) => false,
        _ => return None,
    };
    // `next(&mut it)`: the argument a reference to the whole local `it`,
    // taken in the block of the call.
    let [argument] = &args[..] else { return None };
    let (Operand::Copy(reference) | Operand::Move(reference)) = &argument.node else {
        return None;
    };
    if !reference.projection.is_empty() {
        return None;
    }
    let call_data = &body.basic_blocks[call];
    let (_, Definition::Statement(Rvalue::Ref(_, BorrowKind::Mut { .. }, iterator))) =
        last_assignment(call_data, call_data.statements.len(), reference.local)?
    else {
        return None;
    };
    if !iterator.projection.is_empty() {
        return None;
    }
    // The reference names the range at the call alone, and it is the one
    // reference the body takes to the range, so the call is the one
    // instruction that changes it inside the loop.
    let mut uses =
        ReferenceUses { reference: reference.local, iterator: iterator.local, uses: 0, borrows: 0 };
    uses.visit_body(body);
    if (uses.uses, uses.borrows) != (2, 1) {
        return None;
    }
    // Each store of the range outside the loop holds bounds the walk reads.
    let mut start: Option<i128> = None;
    let mut end: Option<i128> = None;
    for (block, data) in body.basic_blocks.iter_enumerated() {
        for (statement_index, statement) in data.statements.iter().enumerate() {
            let StatementKind::Assign(assignment) = &statement.kind else { continue };
            if assignment.0.local != iterator.local {
                continue;
            }
            if inside(block) || !assignment.0.projection.is_empty() {
                return None;
            }
            if items.is_some() {
                continue;
            }
            let location = Location { block, statement_index };
            let bounds = match &assignment.1 {
                Rvalue::Use(operand, _) => match ranges.operand(location, operand)? {
                    bounds::Value::Fields(fields) if fields.len() == 2 => {
                        (fields[0].scalar()?, fields[1].scalar()?)
                    }
                    _ => return None,
                },
                Rvalue::Aggregate(_, operands) if operands.len() == 2 => {
                    let mut operands = operands.iter();
                    let mut bound = || ranges.operand(location, operands.next()?)?.scalar();
                    (bound()?, bound()?)
                }
                _ => return None,
            };
            let (low, high) = if signed {
                (i128::from(bounds.0.smin()), i128::from(bounds.1.smax()))
            } else {
                (i128::from(bounds.0.umin()), i128::from(bounds.1.umax()))
            };
            start = Some(start.map_or(low, |start| start.min(low)));
            end = Some(end.map_or(high, |end| end.max(high)));
        }
        if let TerminatorKind::Call { destination, .. } = &data.terminator().kind
            && destination.local == iterator.local
            && (items.is_none() || inside(block))
        {
            return None;
        }
    }
    let items = match items {
        Some(items) => items,
        None => u64::try_from(end?.checked_sub(start?)?.max(0)).ok()?,
    };
    items.checked_add(1)
}

/// The unsigned integer a loop takes down at a `may_goto`: a local of the
/// body, or the place a reference parameter of the body names.
#[derive(Copy, Clone, Eq, Hash, PartialEq)]
enum Counter {
    Local(Local),
    Referent(Local),
}

/// The functions and the references a reading of the steps of a counter
/// follows at most, one inside the other.
const COUNTDOWN_DEPTH: u32 = 8;

/// The number of times the blocks of one component run, read through the
/// counters the component takes down at `may_goto`. A step of a counter is a
/// checked subtraction of a positive constant from it ([`counter_step`]): a
/// block that holds one, or the edge that takes an answer of a call that
/// steps its counter on every path to that answer ([`countdown`]). The
/// component writes each counter it steps through steps alone, in its own
/// blocks and in every function it hands a reference to the counter
/// ([`counter_descends`]), so each cycle that passes a step takes a counter
/// down by one at least and none takes one up: where every cycle of the
/// component passes a step, the component ends after as many cycles as its
/// counters hold. The kernel walks such a loop until the state at each
/// `may_goto` lies within a state an earlier iteration took there
/// (`is_state_visited`, `RANGE_WITHIN`), each pass through a `may_goto`
/// reading the scalars it holds imprecise as unknown where they differ from
/// the pass before (`widen_imprecise_scalars`), so the component runs as many
/// iterations as that walk takes ([`bounds::Ranges::iterations`]).
fn countdown_runs<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    blocks: &[BasicBlock],
    inside: &impl Fn(BasicBlock) -> bool,
    ranges: &bounds::Ranges<'_, 'tcx>,
) -> Option<u64> {
    let mut counters = Vec::new();
    let mut steps = FxHashSet::default();
    let mut points = FxHashSet::default();
    for &block in blocks {
        let data = &body.basic_blocks[block];
        for index in 0..data.statements.len() {
            if let Some(place) = counter_step(tcx, instance, body, block, index)
                && let Some(counter) = counter(body, place, COUNTDOWN_DEPTH)
            {
                if !counters.contains(&counter) {
                    counters.push(counter);
                }
                steps.extend(data.terminator().successors().map(|successor| (block, successor)));
                points.insert(block);
            }
        }
        let TerminatorKind::Call { args, destination, target: Some(target), .. } =
            &data.terminator().kind
        else {
            continue;
        };
        let next = &body.basic_blocks[*target];
        let TerminatorKind::SwitchInt {
            discr: Operand::Copy(answer) | Operand::Move(answer),
            targets,
        } = &next.terminator().kind
        else {
            continue;
        };
        // The switch reads the answer of this call alone: the call is the sole
        // way into its block.
        if !destination.projection.is_empty()
            || answer.as_local() != Some(destination.local)
            || stores_local(next, destination.local)
            || body.basic_blocks.predecessors()[*target][..] != [block]
        {
            continue;
        }
        let Some(callee) = resolved_callee(tcx, instance, body, block) else {
            continue;
        };
        for (index, argument) in args.iter().enumerate() {
            let (Operand::Copy(reference) | Operand::Move(reference)) = &argument.node else {
                continue;
            };
            let Some(reference) = reference.as_local() else {
                continue;
            };
            if !counter_reference(monomorphize(tcx, instance, body.local_decls[reference].ty)) {
                continue;
            }
            let (Some(counter), Some(exhausted)) =
                (referent(body, reference, COUNTDOWN_DEPTH), countdown(tcx, callee, index))
            else {
                continue;
            };
            if !counters.contains(&counter) {
                counters.push(counter);
            }
            // An answer the callee gives on a path without a step leaves the
            // edge that reads it outside the steps.
            for (value, successor) in targets.iter() {
                if !exhausted.contains(&value) {
                    steps.insert((*target, successor));
                }
            }
            if exhausted.iter().all(|value| targets.iter().any(|(explicit, _)| explicit == *value))
            {
                steps.insert((*target, targets.otherwise()));
            }
            points.insert(block);
        }
    }
    if points.is_empty()
        || !counters.iter().all(|counter| counter_descends(tcx, instance, body, *counter, inside))
        || !acyclic_without(body, blocks, |from, to| steps.contains(&(from, to)))
    {
        return None;
    }
    let hidden: Vec<(Local, bool)> = counters
        .iter()
        .map(|counter| match *counter {
            Counter::Local(local) => (local, false),
            Counter::Referent(reference) => (reference, true),
        })
        .collect();
    ranges.iterations(inside, &|block| points.contains(&block), true, &hidden)
}

/// Whether `ty` is a mutable reference to an unsigned integer, the reference a
/// function takes to step a counter.
fn counter_reference(ty: Ty<'_>) -> bool {
    matches!(ty.kind(), ty::Ref(_, pointee, ty::Mutability::Mut) if matches!(pointee.kind(), ty::Uint(_)))
}

/// The place the statement at `index` of `block` steps: `place = move (t.0)`
/// right after the checked subtraction `t = SubWithOverflow(copy place, c)` of
/// a positive constant `c` from an unsigned place and its overflow assertion,
/// the sole way into `block`, with zero other writes of the place, of the
/// reference it goes through and of `t` between them. The assertion holds the
/// place above `c` on every path that reaches the store, so each step takes
/// the place down by `c`.
fn counter_step<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    block: BasicBlock,
    index: usize,
) -> Option<Place<'tcx>> {
    let data = &body.basic_blocks[block];
    let StatementKind::Assign(assignment) = &data.statements[index].kind else {
        return None;
    };
    let (place, Rvalue::Use(Operand::Copy(result) | Operand::Move(result), _)) = &**assignment
    else {
        return None;
    };
    if !matches!(place.projection.as_slice(), [] | [ProjectionElem::Deref])
        || !matches!(result.projection.as_slice(), [ProjectionElem::Field(field, _)] if field.as_usize() == 0)
    {
        return None;
    }
    let [predecessor] = body.basic_blocks.predecessors()[block][..] else {
        return None;
    };
    let previous = &body.basic_blocks[predecessor];
    let TerminatorKind::Assert {
        cond: Operand::Copy(flag) | Operand::Move(flag),
        expected: false,
        target,
        ..
    } = &previous.terminator().kind
    else {
        return None;
    };
    if *target != block
        || flag.local != result.local
        || !matches!(flag.projection.as_slice(), [ProjectionElem::Field(field, _)] if field.as_usize() == 1)
    {
        return None;
    }
    let (at, Definition::Statement(Rvalue::BinaryOp(BinOp::SubWithOverflow, operands))) =
        last_assignment(previous, previous.statements.len(), result.local)?
    else {
        return None;
    };
    let (Operand::Copy(subtracted) | Operand::Move(subtracted)) = &operands.0 else {
        return None;
    };
    let (step, _, signed) = constant_integer(tcx, instance, &operands.1)?;
    let touches = |statement: &Statement<'tcx>| {
        matches!(
            &statement.kind,
            StatementKind::Assign(assignment)
                if assignment.0.local == place.local || assignment.0.local == result.local
        )
    };
    (subtracted == place
        && !signed
        && step != 0
        && !previous.statements[at + 1..].iter().any(touches)
        && !data.statements[..index].iter().any(touches))
    .then_some(*place)
}

/// The counter `place` names: a local of the body, or the place a reference
/// names ([`referent`]).
fn counter(body: &Body<'_>, place: Place<'_>, depth: u32) -> Option<Counter> {
    match place.projection.as_slice() {
        [] => Some(Counter::Local(place.local)),
        [ProjectionElem::Deref] => referent(body, place.local, depth),
        _ => None,
    }
}

/// The counter the reference `reference` names: the place a parameter names,
/// where the body assigns the parameter nowhere, or else the counter the sole
/// assignment of the reference borrows or copies.
fn referent(body: &Body<'_>, reference: Local, depth: u32) -> Option<Counter> {
    let depth = depth.checked_sub(1)?;
    let mut assignments =
        body.basic_blocks.iter().flat_map(|data| &data.statements).filter_map(|statement| {
            match &statement.kind {
                StatementKind::Assign(assignment) if assignment.0.local == reference => {
                    Some(&**assignment)
                }
                _ => None,
            }
        });
    let first = assignments.next();
    if assignments.next().is_some()
        || body.basic_blocks.iter().any(|data| {
            matches!(
                &data.terminator().kind,
                TerminatorKind::Call { destination, .. } if destination.local == reference
            )
        })
    {
        return None;
    }
    match first {
        None => (reference != RETURN_PLACE && reference.as_usize() <= body.arg_count)
            .then_some(Counter::Referent(reference)),
        Some((place, value)) if place.projection.is_empty() => match value {
            Rvalue::Ref(_, BorrowKind::Mut { .. }, borrowed) => counter(body, *borrowed, depth),
            Rvalue::Use(Operand::Copy(source) | Operand::Move(source), _) => {
                referent(body, source.as_local()?, depth)
            }
            _ => None,
        },
        Some(_) => None,
    }
}

/// Whether the component `inside` names takes the counter down alone: a
/// counter a reference parameter names descends where every use of the
/// parameter does ([`reference_descends`]); a local counter takes steps alone
/// inside the component, keeps its storage there, and each mutable reference
/// the body takes of it descends.
fn counter_descends<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    counter: Counter,
    inside: &impl Fn(BasicBlock) -> bool,
) -> bool {
    let local = match counter {
        Counter::Referent(reference) => {
            return reference_descends(tcx, instance, body, reference, COUNTDOWN_DEPTH);
        }
        Counter::Local(local) => local,
    };
    for (block, data) in body.basic_blocks.iter_enumerated() {
        for (index, statement) in data.statements.iter().enumerate() {
            match &statement.kind {
                StatementKind::Assign(assignment) => {
                    let (place, value) = &**assignment;
                    if place.local == local
                        && inside(block)
                        && counter_step(tcx, instance, body, block, index) != Some(*place)
                    {
                        return false;
                    }
                    match value {
                        Rvalue::Ref(_, BorrowKind::Mut { .. }, borrowed)
                            if borrowed.local == local =>
                        {
                            if !borrowed.projection.is_empty()
                                || !place.projection.is_empty()
                                || !reference_descends(
                                    tcx,
                                    instance,
                                    body,
                                    place.local,
                                    COUNTDOWN_DEPTH,
                                )
                            {
                                return false;
                            }
                        }
                        Rvalue::RawPtr(_, borrowed) if borrowed.local == local => return false,
                        _ => {}
                    }
                }
                StatementKind::StorageLive(storage) | StatementKind::StorageDead(storage)
                    if *storage == local && inside(block) =>
                {
                    return false;
                }
                _ => {}
            }
        }
        if let TerminatorKind::Call { destination, .. } = &data.terminator().kind
            && destination.local == local
            && inside(block)
        {
            return false;
        }
    }
    true
}

/// How a statement or a terminator reads the reference `reference`: whether
/// it names the reference at all, and whether each place it names through the
/// reference loads the value there.
struct CounterUses {
    reference: Local,
    named: bool,
    loads: bool,
}

impl<'tcx> MirVisitor<'tcx> for CounterUses {
    fn visit_place(&mut self, place: &Place<'tcx>, context: PlaceContext, _: Location) {
        if place.local != self.reference {
            return;
        }
        self.named = true;
        self.loads &= place.projection.first() == Some(&ProjectionElem::Deref)
            && matches!(
                context,
                PlaceContext::NonMutatingUse(
                    rustc_middle::mir::visit::NonMutatingUseContext::Copy
                        | rustc_middle::mir::visit::NonMutatingUseContext::Move
                        | rustc_middle::mir::visit::NonMutatingUseContext::Inspect
                        | rustc_middle::mir::visit::NonMutatingUseContext::SharedBorrow
                        | rustc_middle::mir::visit::NonMutatingUseContext::FakeBorrow
                        | rustc_middle::mir::visit::NonMutatingUseContext::PlaceMention
                )
            );
    }
}

/// Whether every use the body makes of the reference `reference` leaves the
/// place it names as high as it stands or steps it down: a load through it, a
/// step of `*reference` ([`counter_step`]), a copy or a mutable reborrow into a
/// local whose uses descend in turn, and an argument of a call of a function
/// whose parameter descends ([`parameter_descends`]).
fn reference_descends<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    reference: Local,
    depth: u32,
) -> bool {
    let Some(depth) = depth.checked_sub(1) else {
        return false;
    };
    let whole = Place::from(reference);
    let deref = whole.project_deeper(&[ProjectionElem::Deref], tcx);
    let uses = |visit: &dyn Fn(&mut CounterUses)| {
        let mut uses = CounterUses { reference, named: false, loads: true };
        visit(&mut uses);
        uses
    };
    for (block, data) in body.basic_blocks.iter_enumerated() {
        for (index, statement) in data.statements.iter().enumerate() {
            let location = Location { block, statement_index: index };
            let read = uses(&|uses| uses.visit_statement(statement, location));
            if !read.named || read.loads {
                continue;
            }
            let descends = match &statement.kind {
                StatementKind::StorageLive(_) | StatementKind::StorageDead(_) => true,
                StatementKind::Assign(assignment) => {
                    let (place, value) = &**assignment;
                    let value_uses = uses(&|uses| uses.visit_rvalue(value, location));
                    if place.local == reference {
                        // The definition of the reference, or a step through it.
                        (!value_uses.named || value_uses.loads)
                            && (place.projection.is_empty()
                                || (*place == deref
                                    && counter_step(tcx, instance, body, block, index)
                                        == Some(*place)))
                    } else {
                        match value {
                            Rvalue::Use(Operand::Copy(source) | Operand::Move(source), _)
                                if *source == whole =>
                            {
                                place.projection.is_empty()
                                    && reference_descends(tcx, instance, body, place.local, depth)
                            }
                            Rvalue::Ref(_, BorrowKind::Mut { .. }, source) if *source == deref => {
                                place.projection.is_empty()
                                    && reference_descends(tcx, instance, body, place.local, depth)
                            }
                            _ => false,
                        }
                    }
                }
                _ => false,
            };
            if !descends {
                return false;
            }
        }
        let terminator = data.terminator();
        let location = Location { block, statement_index: data.statements.len() };
        let read = uses(&|uses| uses.visit_terminator(terminator, location));
        if !read.named || read.loads {
            continue;
        }
        let TerminatorKind::Call { func, args, destination, .. } = &terminator.kind else {
            return false;
        };
        if destination.local == reference || uses(&|uses| uses.visit_operand(func, location)).named
        {
            return false;
        }
        for (index, argument) in args.iter().enumerate() {
            let argument_uses = uses(&|uses| uses.visit_operand(&argument.node, location));
            if !argument_uses.named || argument_uses.loads {
                continue;
            }
            let (Operand::Copy(source) | Operand::Move(source)) = &argument.node else {
                return false;
            };
            if *source != whole
                || !resolved_callee(tcx, instance, body, block)
                    .is_some_and(|callee| parameter_descends(tcx, callee, index, depth))
            {
                return false;
            }
        }
    }
    true
}

/// Whether the function `callee` leaves the place its parameter `index` names
/// as high as it stands or steps it down: a function of the program with a
/// body, which assigns the parameter nowhere and whose every use of it
/// descends ([`reference_descends`]).
fn parameter_descends<'tcx>(
    tcx: TyCtxt<'tcx>,
    callee: Instance<'tcx>,
    index: usize,
    depth: u32,
) -> bool {
    let ty::InstanceKind::Item(def_id) = callee.def else {
        return false;
    };
    if tcx.is_foreign_item(def_id)
        || tcx.intrinsic(def_id).is_some()
        || !tcx.is_mir_available(def_id)
    {
        return false;
    }
    let body = tcx.instance_mir(callee.def);
    if index >= body.arg_count {
        return false;
    }
    let parameter = Local::from_usize(index + 1);
    let assigned = body.basic_blocks.iter().any(|data| {
        data.statements.iter().any(|statement| {
            matches!(
                &statement.kind,
                StatementKind::Assign(assignment) if assignment.0 == Place::from(parameter)
            )
        }) || matches!(
            &data.terminator().kind,
            TerminatorKind::Call { destination, .. } if destination.local == parameter
        )
    });
    !assigned && reference_descends(tcx, callee, body, parameter, depth)
}

/// The answers the function `callee` gives on a path that takes zero steps of
/// the counter its parameter `index` names, or `None` where the function
/// writes that counter other than through steps or answers other than
/// constants. Every other answer follows a step of the counter
/// ([`counter_step`]): a step earlier in its block, or in a block that
/// dominates it.
fn countdown<'tcx>(tcx: TyCtxt<'tcx>, callee: Instance<'tcx>, index: usize) -> Option<Vec<u128>> {
    if !parameter_descends(tcx, callee, index, COUNTDOWN_DEPTH) {
        return None;
    }
    let body = tcx.instance_mir(callee.def);
    let counter =
        Place::from(Local::from_usize(index + 1)).project_deeper(&[ProjectionElem::Deref], tcx);
    let mut steps = Vec::new();
    for (block, data) in body.basic_blocks.iter_enumerated() {
        for index in 0..data.statements.len() {
            if counter_step(tcx, callee, body, block, index) == Some(counter) {
                steps.push((block, index));
            }
        }
    }
    let dominators = body.basic_blocks.dominators();
    let mut exhausted = Vec::new();
    for (block, data) in body.basic_blocks.iter_enumerated() {
        if let TerminatorKind::Call { destination, .. } = &data.terminator().kind
            && destination.local == RETURN_PLACE
        {
            return None;
        }
        for (index, statement) in data.statements.iter().enumerate() {
            let StatementKind::Assign(assignment) = &statement.kind else {
                continue;
            };
            if assignment.0.local != RETURN_PLACE {
                continue;
            }
            let Rvalue::Use(Operand::Constant(constant), _) = &assignment.1 else {
                return None;
            };
            if !assignment.0.projection.is_empty() {
                return None;
            }
            let value = monomorphize(tcx, callee, constant.const_)
                .try_eval_bits(tcx, ty::TypingEnv::fully_monomorphized())?;
            let stepped = steps.iter().any(|&(at, step)| {
                if at == block { step < index } else { dominators.dominates(at, block) }
            });
            if !stepped && !exhausted.contains(&value) {
                exhausted.push(value);
            }
        }
    }
    Some(exhausted)
}

/// Whether the blocks of a component, with the edges `cut` names taken out,
/// hold zero cycles.
fn acyclic_without(
    body: &Body<'_>,
    blocks: &[BasicBlock],
    cut: impl Fn(BasicBlock, BasicBlock) -> bool,
) -> bool {
    let mut incoming: FxHashMap<BasicBlock, usize> =
        blocks.iter().map(|&block| (block, 0)).collect();
    let cut = &cut;
    let edges = |block: BasicBlock| {
        body.basic_blocks[block].terminator().successors().filter(move |&to| !cut(block, to))
    };
    for &block in blocks {
        for successor in edges(block) {
            if let Some(count) = incoming.get_mut(&successor) {
                *count += 1;
            }
        }
    }
    let mut ready: Vec<BasicBlock> =
        blocks.iter().copied().filter(|block| incoming[block] == 0).collect();
    let mut ordered = 0;
    while let Some(block) = ready.pop() {
        ordered += 1;
        for successor in edges(block) {
            if let Some(count) = incoming.get_mut(&successor) {
                *count -= 1;
                if *count == 0 {
                    ready.push(successor);
                }
            }
        }
    }
    ordered == blocks.len()
}

/// The places of a body that name the local `reference`, past its storage
/// markers, and the references and addresses the body takes of the local
/// `iterator`.
struct ReferenceUses {
    reference: Local,
    iterator: Local,
    uses: u32,
    borrows: u32,
}

impl<'tcx> MirVisitor<'tcx> for ReferenceUses {
    fn visit_local(&mut self, local: Local, context: PlaceContext, _: Location) {
        if local == self.reference && !matches!(context, PlaceContext::NonUse(_)) {
            self.uses += 1;
        }
        if local == self.iterator && (context.is_borrow() || context.is_address_of()) {
            self.borrows += 1;
        }
    }
}

/// The value one assignment stores.
#[derive(Copy, Clone)]
enum Definition<'a, 'tcx> {
    Call(&'a Operand<'tcx>, &'a [rustc_span::Spanned<Operand<'tcx>>]),
    Statement(&'a Rvalue<'tcx>),
}

/// The last whole assignment of `local` in the statements of `data` before
/// `before`.
fn last_assignment<'a, 'tcx>(
    data: &'a rustc_middle::mir::BasicBlockData<'tcx>,
    before: usize,
    local: Local,
) -> Option<(usize, Definition<'a, 'tcx>)> {
    let (index, assignment) =
        data.statements[..before].iter().enumerate().rev().find_map(|(index, statement)| {
            match &statement.kind {
                StatementKind::Assign(assignment) if assignment.0.local == local => {
                    Some((index, &**assignment))
                }
                _ => None,
            }
        })?;
    assignment.0.projection.is_empty().then_some((index, Definition::Statement(&assignment.1)))
}

/// The assignment of `local` that reaches `index` of `block`: the last one
/// before it in `block`, or else the one of the single predecessor that
/// passes straight into `block`, with the block and index it sits at.
fn reaching_assignment<'a, 'tcx>(
    body: &'a Body<'tcx>,
    block: BasicBlock,
    index: usize,
    local: Local,
) -> Option<(BasicBlock, usize, Definition<'a, 'tcx>)> {
    let data = &body.basic_blocks[block];
    if data.statements[..index].iter().any(|statement| {
        matches!(&statement.kind, StatementKind::Assign(assignment) if assignment.0.local == local)
    }) {
        let (index, definition) = last_assignment(data, index, local)?;
        return Some((block, index, definition));
    }
    let [predecessor] = body.basic_blocks.predecessors()[block][..] else { return None };
    let previous = &body.basic_blocks[predecessor];
    match &previous.terminator().kind {
        TerminatorKind::Call { func, args, destination, target: Some(target), .. }
            if *target == block && destination.local == local =>
        {
            destination.projection.is_empty().then_some((
                predecessor,
                previous.statements.len(),
                Definition::Call(func, args),
            ))
        }
        TerminatorKind::Assert { target, .. } | TerminatorKind::Goto { target, .. }
            if *target == block =>
        {
            let (index, definition) = last_assignment(previous, previous.statements.len(), local)?;
            Some((predecessor, index, definition))
        }
        _ => None,
    }
}

/// The local an operand at `index` of `data` reads, through one copy in the
/// same block.
fn copied_local(
    data: &rustc_middle::mir::BasicBlockData<'_>,
    index: usize,
    operand: &Operand<'_>,
) -> Option<Local> {
    let (Operand::Copy(place) | Operand::Move(place)) = operand else { return None };
    if !place.projection.is_empty() {
        return None;
    }
    Some(match last_assignment(data, index, place.local) {
        Some((
            _,
            Definition::Statement(Rvalue::Use(Operand::Copy(source) | Operand::Move(source), _)),
        )) if source.projection.is_empty() => source.local,
        _ => place.local,
    })
}

/// The positive constant the store `definition` at `index` of `block` adds to
/// `counter`, read through at most `hops` temporaries.
///
/// The store reads the counter in `store`, the block of the store, or in the
/// single predecessor that passes straight into it and stores the counter
/// nowhere, so the store adds to the value the counter holds right before it.
fn increment<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    block: BasicBlock,
    index: usize,
    definition: Definition<'_, 'tcx>,
    counter: Local,
    store: BasicBlock,
    hops: u32,
) -> Option<u128> {
    let data = &body.basic_blocks[block];
    // A constant above zero in the order of its type.
    let positive = |operand: &Operand<'tcx>| match constant_integer(tcx, instance, operand) {
        Some((value, bits, true)) => {
            let value = ((value << (128 - bits)) as i128) >> (128 - bits);
            (value > 0).then_some(value as u128)
        }
        Some((value, _, false)) if value > 0 => Some(value),
        _ => None,
    };
    // A read of the counter at `index` of `block`. A read in a block before
    // the store comes from a block that stores the counter nowhere.
    let reads = |operand: &Operand<'tcx>| {
        (copied_local(data, index, operand)? == counter
            && (block == store || !stores_local(data, counter)))
        .then_some(())
    };
    let sum = |lhs: &Operand<'tcx>, rhs: &Operand<'tcx>| {
        reads(lhs).and_then(|()| positive(rhs)).or_else(|| reads(rhs).and_then(|()| positive(lhs)))
    };
    match definition {
        Definition::Statement(Rvalue::BinaryOp(BinOp::Add | BinOp::AddUnchecked, operands)) => {
            sum(&operands.0, &operands.1)
        }
        Definition::Statement(Rvalue::Use(Operand::Copy(place) | Operand::Move(place), _))
            if hops > 0 =>
        {
            let (source, source_index, source_definition) =
                reaching_assignment(body, block, index, place.local)?;
            match (place.projection.as_ref(), source_definition) {
                ([], _) => increment(
                    tcx,
                    instance,
                    body,
                    source,
                    source_index,
                    source_definition,
                    counter,
                    store,
                    hops - 1,
                ),
                // `counter = move (sum.0)` after `sum = AddWithOverflow(counter, c)`.
                (
                    [ProjectionElem::Field(field, _)],
                    Definition::Statement(Rvalue::BinaryOp(BinOp::AddWithOverflow, operands)),
                ) if field.as_usize() == 0 => increment(
                    tcx,
                    instance,
                    body,
                    source,
                    source_index,
                    Definition::Statement(&Rvalue::BinaryOp(BinOp::Add, operands.clone())),
                    counter,
                    store,
                    0,
                ),
                _ => None,
            }
        }
        Definition::Call(func, args) => {
            let (def_id, _) = func.const_fn_def()?;
            if tcx.crate_name(def_id.krate) != sym::core
                || !matches!(tcx.item_name(def_id), sym::wrapping_add | sym::unchecked_add)
            {
                return None;
            }
            let [lhs, rhs] = args else { return None };
            sum(&lhs.node, &rhs.node)
        }
        _ => None,
    }
}

/// Whether a block stores `local` in a statement or through its call.
fn stores_local(data: &rustc_middle::mir::BasicBlockData<'_>, local: Local) -> bool {
    data.statements.iter().any(|statement| {
        matches!(&statement.kind, StatementKind::Assign(assignment) if assignment.0.local == local)
    }) || matches!(
        &data.terminator().kind,
        TerminatorKind::Call { destination, .. } if destination.local == local
    )
}

/// Whether the blocks of a component, with the `removed` ones taken out,
/// hold zero cycles.
fn acyclic(body: &Body<'_>, blocks: &[BasicBlock], removed: impl Fn(BasicBlock) -> bool) -> bool {
    let kept: Vec<BasicBlock> = blocks.iter().copied().filter(|&block| !removed(block)).collect();
    let mut incoming: FxHashMap<BasicBlock, usize> = kept.iter().map(|&block| (block, 0)).collect();
    for &block in &kept {
        for successor in body.basic_blocks[block].terminator().successors() {
            if let Some(count) = incoming.get_mut(&successor) {
                *count += 1;
            }
        }
    }
    let mut ready: Vec<BasicBlock> =
        kept.iter().copied().filter(|block| incoming[block] == 0).collect();
    let mut ordered = 0;
    while let Some(block) = ready.pop() {
        ordered += 1;
        for successor in body.basic_blocks[block].terminator().successors() {
            if let Some(count) = incoming.get_mut(&successor) {
                *count -= 1;
                if *count == 0 {
                    ready.push(successor);
                }
            }
        }
    }
    ordered == kept.len()
}

fn is_polyasm_compiler_marker(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    [
        sym::polyasm_bind_static_clock,
        sym::polyasm_offload,
        sym::polyasm_request_offload,
        sym::polyasm_require_always,
        sym::polyasm_require_not_always,
        sym::polyasm_require_statement,
    ]
    .into_iter()
    .any(|item| tcx.is_diagnostic_item(item, def_id))
}

fn is_polyasm_static_invoke_marker(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    tcx.is_diagnostic_item(sym::polyasm_invoke_static_faster, def_id)
        || tcx.is_diagnostic_item(sym::polyasm_invoke_static_faster_exact, def_id)
        || tcx.is_diagnostic_item(sym::polyasm_invoke_static_faster_on, def_id)
}

fn is_atomic_operation(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    tcx.opt_item_name(def_id).is_some_and(|name| name.as_str().contains("atomic"))
}

// Byte reversal is a fixed permutation of integer bits. Both interchange
// frontends split a 128-bit value into two Bswap64 operations and exchange
// their halves. Each resulting eBPF END has a legal 64-bit immediate.
fn bswap_report<'tcx>(tcx: TyCtxt<'tcx>, def_id: DefId, args: ty::GenericArgsRef<'tcx>) -> Report {
    let span = tcx.def_span(def_id);
    let bytes = memory_layout(tcx, args.type_at(0)).map(|layout| layout.bytes);
    if !matches!(args.type_at(0).kind(), ty::Uint(_) | ty::Int(_))
        || !matches!(bytes, Some(1 | 2 | 4 | 8 | 16)) {
        return bodyless_callee_report(
            span,
            "byte reversal requires a concrete integer of 8 through 128 bits",
        );
    }
    let mut report = Report::new(0);
    let bpf = EBPF | XDP | LINUX_SAFE;
    defer(
        &mut report,
        ALL & !(bpf | VERILOG | WASM | RUST | NATIVE | LLVM_BRIDGE | STATIC_MEMORY | STATIC_MEMORY_UPPER),
        span,
        "byte reversal retains an open schedule outside integer gate and scalar software lowering",
    );
    report.cycles = None;
    report
}

/// A count of the set, leading or trailing bits, a reversal or a rotation of
/// the bits of one integer: a fixed network of gates over its bits, which
/// Yosys synthesizes and the Verilog design evaluates in one step, one
/// instruction of the software lanes, and on the eBPF lanes the fixed run of
/// scalar instructions the BPF backend expands it into, since the eBPF
/// instruction set spells zero such instruction (`Expand` of `ISD::CTPOP`,
/// `ISD::CTLZ`, `ISD::CTTZ`, `ISD::BITREVERSE`, `ISD::ROTL` and `ISD::ROTR`,
/// `BPFISelLowering.cpp`): shifts, masks, additions, a negation and a
/// multiplication of scalar registers, which the uBPF validator and the Linux
/// verifier admit on every scalar (`adjust_scalar_min_max_vals`), with zero
/// memory. The devices spell zero such instruction.
fn bit_report<'tcx>(tcx: TyCtxt<'tcx>, def_id: DefId, args: ty::GenericArgsRef<'tcx>) -> Report {
    let span = tcx.def_span(def_id);
    if !matches!(args.type_at(0).kind(), ty::Uint(_) | ty::Int(_))
        || memory_layout(tcx, args.type_at(0)).is_none_or(|layout| layout.bytes == 0 || layout.bytes > 16)
    {
        return bodyless_callee_report(
            span,
            "a bit count, reversal or rotation requires an integer of at most 128 bits",
        );
    }
    let mut report = Report::new(1);
    let bpf = memory_layout(tcx, args.type_at(0)).filter(|layout| layout.bytes <= 8)
        .map_or(0, |_| EBPF | XDP | LINUX_SAFE);
    defer(
        &mut report,
        ALL & !(VERILOG
            | WASM
            | RUST
            | NATIVE
            | LLVM_BRIDGE
            | STATIC_MEMORY
            | STATIC_MEMORY_UPPER
            | bpf),
        span,
        "a bit count, reversal or rotation is one instruction of the software lanes, a run of scalar instructions of the eBPF lanes and one gate network of the Verilog design alone",
    );
    let slots = if tcx.is_intrinsic(def_id, sym::rotate_left)
        || tcx.is_intrinsic(def_id, sym::rotate_right)
    {
        BPF_ROTATION_SLOTS
    } else {
        BPF_BIT_COUNT_SLOTS
    };
    report.instructions = slots;
    report.processed = slots;
    report.cycles = None;
    report
}

/// Holds an atomic load or store of `bytes` bytes to the memory each eBPF
/// checker admits it on. A relaxed load or store reads as the plain load or
/// store of the slot (`BPF_LDX`, `BPF_STX`), which both checkers admit
/// wherever the memory stands proven. An ordered load or store reads as a
/// load-acquire or a store-release (`BPF_LOAD_ACQ`, `BPF_STORE_REL`): the
/// uBPF validator takes the encoding of `BPF_W` and `BPF_DW` alone, its
/// opcode table holding zero `BPF_ATOMIC` of `BPF_B` and `BPF_H`, and the
/// Linux verifier admits it at every size on a frame slot and on a map value
/// and ends it on packet or context memory (`atomic_ptr_type_ok`).
fn disprove_atomic_access(
    report: &mut Report,
    span: Span,
    target: Option<MemoryProvenance>,
    ordering: ty::Const<'_>,
    bytes: u64,
) {
    let relaxed = ordering.try_to_value().is_some_and(|value| {
        value.try_to_leaf().is_none()
            && value
                .to_branch()
                .first()
                .and_then(|field| field.try_to_value())
                .and_then(|field| field.try_to_leaf())
                .is_some_and(|leaf| {
                    matches!(leaf.to_atomic_ordering(), ty::AtomicOrdering::Relaxed)
                })
    });
    if !relaxed
        && !target.and_then(MemoryProvenance::access).is_some_and(MemoryAccess::admits_atomic)
    {
        disprove(
            report,
            XDP | LINUX_SAFE,
            span,
            "the Linux verifier admits a load-acquire or a store-release on a frame slot or a map value alone",
        );
    }
    if !relaxed && bytes < 4 {
        disprove(
            report,
            EBPF,
            span,
            "the uBPF validator takes a load-acquire or a store-release of 4 or 8 bytes alone (unknown opcode)",
        );
    }
}

fn bodyless_callee_report(span: Span, reason: &'static str) -> Report {
    let mut report = Report::new(0);
    disprove(&mut report, ALL, span, reason);
    report.cycles = None;
    report
}

fn known_bool_operand<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    operand: &Operand<'tcx>,
    known_boolean: &Locals<Option<bool>>,
    known_overflow: &Locals<Option<bool>>,
) -> Option<bool> {
    match operand {
        Operand::Constant(constant) => {
            let constant = monomorphize(tcx, instance, constant.const_);
            (constant.ty() == tcx.types.bool)
                .then(|| constant.try_eval_bool(tcx, ty::TypingEnv::fully_monomorphized()))
                .flatten()
        }
        Operand::Copy(place) | Operand::Move(place) => {
            if place.projection.is_empty() {
                known_boolean.get(place.local.as_usize()).copied().flatten()
            } else {
                let [ProjectionElem::Field(field, _)] = place.projection.as_ref() else {
                    return None;
                };
                (field.as_usize() == 1)
                    .then(|| known_overflow.get(place.local.as_usize()).copied().flatten())
                    .flatten()
            }
        }
        Operand::RuntimeChecks(checks) => Some(runtime_checks(tcx, *checks)),
    }
}

/// The value a runtime check answers in the program the body spells. The
/// undefined-behavior checks of core (`ub_checks`, the
/// `assert_unsafe_precondition!` of an unsafe operation) guard an operation
/// the program holds defined, and core marks each of them optional: the
/// program carries zero instructions for them, so they answer false on every
/// lane, the way a build without debug assertions answers them. Every other
/// runtime check answers the value of the session.
fn runtime_checks(tcx: TyCtxt<'_>, checks: RuntimeChecks) -> bool {
    match checks {
        RuntimeChecks::UbChecks => false,
        other => other.value(tcx.sess),
    }
}

fn known_boolean_rvalue<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    value: &Rvalue<'tcx>,
    provenance: &Locals<MemoryProvenance>,
    known_boolean: &Locals<Option<bool>>,
    known_nonzero: &Locals<Option<bool>>,
) -> Option<bool> {
    match value {
        Rvalue::Use(operand, _) => {
            known_bool_operand(tcx, instance, operand, known_boolean, &Locals::new(0))
        }
        Rvalue::BinaryOp(operation, operands) => {
            let lhs =
                known_bool_operand(tcx, instance, &operands.0, known_boolean, &Locals::new(0));
            let rhs =
                known_bool_operand(tcx, instance, &operands.1, known_boolean, &Locals::new(0));
            if let (Some((lhs, lhs_bits, lhs_signed)), Some((rhs, rhs_bits, rhs_signed))) = (
                constant_integer(tcx, instance, &operands.0),
                constant_integer(tcx, instance, &operands.1),
            ) && lhs_bits == rhs_bits
                && lhs_signed == rhs_signed
            {
                // These MIR constants contain concrete type projections at
                // times, such as `size_of::<T>()`, that become integers only
                // after instance substitution. Comparing them at their actual
                // signed width excludes dead generic panic branches.
                let ordering = if lhs_signed {
                    let shift = 128_u32.checked_sub(lhs_bits)?;
                    (((lhs << shift) as i128) >> shift).cmp(&(((rhs << shift) as i128) >> shift))
                } else {
                    lhs.cmp(&rhs)
                };
                match operation {
                    BinOp::Eq => return Some(ordering.is_eq()),
                    BinOp::Ne => return Some(!ordering.is_eq()),
                    BinOp::Lt => return Some(ordering.is_lt()),
                    BinOp::Le => return Some(!ordering.is_gt()),
                    BinOp::Gt => return Some(ordering.is_gt()),
                    BinOp::Ge => return Some(!ordering.is_lt()),
                    _ => {}
                }
            }
            match operation {
                BinOp::BitAnd => match (lhs, rhs) {
                    (Some(false), _) | (_, Some(false)) => Some(false),
                    (Some(true), Some(true)) => Some(true),
                    _ => None,
                },
                BinOp::Eq | BinOp::Ne => {
                    let pointer_is_lhs =
                        operand_memory_provenance(tcx, instance, &operands.0, provenance)
                            .has_nonzero_address()
                            && constant_integer(tcx, instance, &operands.1)
                                .is_some_and(|(value, _, _)| value == 0);
                    let pointer_is_rhs =
                        operand_memory_provenance(tcx, instance, &operands.1, provenance)
                            .has_nonzero_address()
                            && constant_integer(tcx, instance, &operands.0)
                                .is_some_and(|(value, _, _)| value == 0);
                    let nonzero_is_lhs =
                        known_nonzero_operand(tcx, instance, &operands.0, known_nonzero)
                            == Some(true)
                            && constant_integer(tcx, instance, &operands.1)
                                .is_some_and(|(value, _, _)| value == 0);
                    let nonzero_is_rhs =
                        known_nonzero_operand(tcx, instance, &operands.1, known_nonzero)
                            == Some(true)
                            && constant_integer(tcx, instance, &operands.0)
                                .is_some_and(|(value, _, _)| value == 0);
                    (pointer_is_lhs || pointer_is_rhs || nonzero_is_lhs || nonzero_is_rhs)
                        .then_some(matches!(operation, BinOp::Ne))
                }
                _ => None,
            }
        }
        Rvalue::UnaryOp(UnOp::Not, operand) => {
            known_bool_operand(tcx, instance, operand, known_boolean, &Locals::new(0))
                .map(|value| !value)
        }
        _ => None,
    }
}

fn known_nonzero_rvalue<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    value: &Rvalue<'tcx>,
    known_nonzero: &Locals<Option<bool>>,
) -> Option<bool> {
    match value {
        Rvalue::Use(operand, _) => known_nonzero_operand(tcx, instance, operand, known_nonzero),
        Rvalue::BinaryOp(BinOp::BitOr, operands) => {
            let lhs = known_nonzero_operand(tcx, instance, &operands.0, known_nonzero);
            let rhs = known_nonzero_operand(tcx, instance, &operands.1, known_nonzero);
            match (lhs, rhs) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (Some(false), Some(false)) => Some(false),
                _ => None,
            }
        }
        _ => None,
    }
}

fn known_nonzero_operand<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    operand: &Operand<'tcx>,
    known_nonzero: &Locals<Option<bool>>,
) -> Option<bool> {
    match operand {
        Operand::Constant(_) => {
            constant_integer(tcx, instance, operand).map(|(value, _, _)| value != 0)
        }
        Operand::Copy(place) | Operand::Move(place) if place.projection.is_empty() => {
            known_nonzero.get(place.local.as_usize()).copied().flatten()
        }
        Operand::Copy(_) | Operand::Move(_) | Operand::RuntimeChecks(_) => None,
    }
}

fn constant_overflow<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    value: &Rvalue<'tcx>,
) -> Option<bool> {
    let Rvalue::BinaryOp(operation, operands) = value else {
        return None;
    };
    if !matches!(
        operation,
        BinOp::AddWithOverflow | BinOp::SubWithOverflow | BinOp::MulWithOverflow
    ) {
        return None;
    }
    let (lhs, bits, signed) = constant_integer(tcx, instance, &operands.0)?;
    let (rhs, rhs_bits, rhs_signed) = constant_integer(tcx, instance, &operands.1)?;
    if bits != rhs_bits || signed != rhs_signed {
        return None;
    }
    if signed {
        let shift = 128_u32.checked_sub(bits)?;
        let lhs = ((lhs << shift) as i128) >> shift;
        let rhs = ((rhs << shift) as i128) >> shift;
        let value = match operation {
            BinOp::AddWithOverflow => lhs.checked_add(rhs),
            BinOp::SubWithOverflow => lhs.checked_sub(rhs),
            BinOp::MulWithOverflow => lhs.checked_mul(rhs),
            _ => unreachable!(),
        };
        let min = if bits == 128 { i128::MIN } else { -(1_i128 << (bits - 1)) };
        let max = if bits == 128 { i128::MAX } else { (1_i128 << (bits - 1)) - 1 };
        Some(value.is_none_or(|value| value < min || value > max))
    } else {
        let max = if bits == 128 { u128::MAX } else { (1_u128 << bits) - 1 };
        let value = match operation {
            BinOp::AddWithOverflow => lhs.checked_add(rhs),
            BinOp::SubWithOverflow => lhs.checked_sub(rhs),
            BinOp::MulWithOverflow => lhs.checked_mul(rhs),
            _ => unreachable!(),
        };
        Some(value.is_none_or(|value| value > max))
    }
}

fn constant_integer<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    operand: &Operand<'tcx>,
) -> Option<(u128, u32, bool)> {
    let Operand::Constant(constant) = operand else {
        return None;
    };
    let constant = monomorphize(tcx, instance, constant.const_);
    let value = constant.try_eval_bits(tcx, ty::TypingEnv::fully_monomorphized())?;
    let ty = monomorphize(tcx, instance, constant.ty());
    let (bits, signed) = match ty.kind() {
        ty::Int(ty::IntTy::I8) => (8, true),
        ty::Int(ty::IntTy::I16) => (16, true),
        ty::Int(ty::IntTy::I32) => (32, true),
        ty::Int(ty::IntTy::I64) => (64, true),
        ty::Int(ty::IntTy::I128) => (128, true),
        ty::Int(ty::IntTy::Isize) => (tcx.data_layout.pointer_size().bits() as u32, true),
        ty::Uint(ty::UintTy::U8) => (8, false),
        ty::Uint(ty::UintTy::U16) => (16, false),
        ty::Uint(ty::UintTy::U32) => (32, false),
        ty::Uint(ty::UintTy::U64) => (64, false),
        ty::Uint(ty::UintTy::U128) => (128, false),
        ty::Uint(ty::UintTy::Usize) => (tcx.data_layout.pointer_size().bits() as u32, false),
        _ => return None,
    };
    Some((value, bits, signed))
}

fn timing_class_for_rvalue<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    value: &Rvalue<'tcx>,
) -> TimingClass {
    match value {
        Rvalue::BinaryOp(operation, operands) => {
            if matches!(
                operation,
                BinOp::Eq | BinOp::Lt | BinOp::Le | BinOp::Ne | BinOp::Ge | BinOp::Gt | BinOp::Cmp
            ) {
                TimingClass::Compare
            } else {
                let ty = monomorphize(
                    tcx,
                    instance,
                    operands.0.ty(&tcx.instance_mir(instance.def).local_decls, tcx),
                );
                if contains_float(tcx, ty) { TimingClass::Float } else { TimingClass::Integer }
            }
        }
        Rvalue::UnaryOp(_, operand) => {
            let ty = monomorphize(
                tcx,
                instance,
                operand.ty(&tcx.instance_mir(instance.def).local_decls, tcx),
            );
            if contains_float(tcx, ty) { TimingClass::Float } else { TimingClass::Integer }
        }
        Rvalue::Ref(..)
        | Rvalue::RawPtr(..)
        | Rvalue::Reborrow(..)
        | Rvalue::CopyForDeref(..)
        | Rvalue::Discriminant(..)
        | Rvalue::ThreadLocalRef(..) => TimingClass::Memory,
        Rvalue::Use(Operand::Constant(..), _) | Rvalue::Repeat(..) => TimingClass::Constant,
        Rvalue::Use(..)
        | Rvalue::Cast(..)
        | Rvalue::WrapUnsafeBinder(..)
        | Rvalue::Aggregate(..) => TimingClass::Integer,
    }
}

fn analyze_rvalue<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    destination: Place<'tcx>,
    value: &Rvalue<'tcx>,
    span: Span,
    body: &Body<'tcx>,
    borrowed: &[Local],
    provenance: &mut Locals<MemoryProvenance>,
    indexes: &dyn Fn(Place<'tcx>) -> Option<u64>,
    registers: &dyn Fn(Place<'tcx>) -> Option<bounds::Value>,
    index: &dyn Fn(Local) -> Option<bounds::Scalar>,
    scalars: &dyn Fn(&Operand<'tcx>) -> bool,
    pointers: &dyn Fn(&Operand<'tcx>) -> bool,
    register: &dyn Fn(Place<'tcx>) -> Option<bounds::Value>,
    tracked: bool,
    report: &mut Report,
) {
    clear_indirect_local_value(destination, provenance);
    let next = destination.projection.is_empty().then(|| {
        assigned_memory_provenance(
            tcx,
            instance,
            body,
            destination,
            value,
            provenance,
            index,
            indexes,
            register,
        )
    });
    match value {
        Rvalue::Ref(_, kind, place) => {
            disprove(
                report,
                POINTER_ACCELERATORS,
                span,
                "pointer values are not admitted by pointer-accelerator lowering",
            );
            analyze_place_access(
                tcx,
                instance,
                body,
                *place,
                span,
                provenance,
                indexes,
                registers,
                report,
                matches!(kind, BorrowKind::Mut { .. }),
                true,
                false,
            );
        }
        Rvalue::RawPtr(_, place) => {
            disprove(
                report,
                POINTER_ACCELERATORS,
                span,
                "pointer values are not admitted by pointer-accelerator lowering",
            );
            // Forming a raw address performs no write. `&raw mut *p`
            // preserves p itself, including its original access authority.
            // Other projections still check the address calculation and
            // intermediate pointer loads. A subsequent store checks write
            // permission against the retained provenance.
            if !matches!(place.projection.as_slice(), [ProjectionElem::Deref]) {
                analyze_place_access(
                    tcx, instance, body, *place, span, provenance, indexes, registers,
                    report, false, true, false,
                );
            }
        }
        Rvalue::Reborrow(_, mutability, place) => {
            disprove(
                report,
                POINTER_ACCELERATORS,
                span,
                "pointer values are not admitted by pointer-accelerator lowering",
            );
            analyze_place_access(
                tcx,
                instance,
                body,
                *place,
                span,
                provenance,
                indexes,
                registers,
                report,
                *mutability == hir::Mutability::Mut,
                true,
                false,
            );
        }
        Rvalue::Use(operand, _) => match operand {
            // A load the walk of the body reads as a pointer register, the
            // socket a context load answers among them.
            Operand::Copy(place) | Operand::Move(place) if pointers(operand) => {
                analyze_place_access(
                    tcx, instance, body, *place, span, provenance, indexes, registers, report,
                    false, false, true,
                );
            }
            _ => analyze_operand(
                tcx, instance, body, operand, span, provenance, indexes, registers, report,
            ),
        },
        Rvalue::Cast(kind, operand, target) => {
            analyze_operand(
                tcx, instance, body, operand, span, provenance, indexes, registers, report,
            );
            // A pointer the program makes of an integer holds the scalar
            // register of that integer, and a cast of it to an integer or to
            // another pointer hands the same scalar on: the kernel lanes read
            // zero address in it.
            let scalar = scalars(operand);
            // The cast moves the register as it stands, and the kernel keeps
            // its pointer type: a walk that follows the integer
            // (`bounds::Value::Pointer`, `tracked`) reads each step that takes
            // it against the rules of that pointer register, and a walk that
            // ends at its budget leaves the integer open.
            if matches!(kind, CastKind::PointerExposeProvenance) && !scalar && !tracked {
                defer(
                    report,
                    XDP | LINUX_SAFE,
                    span,
                    "this cast hands out an address as an integer the walk of the body leaves open",
                );
            }
            if matches!(kind, CastKind::PointerExposeProvenance) && !scalar {
                // `bpf_allow_ptr_leaks`: an address the program reads as a
                // scalar leaks it.
                require(report, kernel::CAP_PERFMON, span, "R1 leaks addr");
            }
            if matches!(
                kind,
                CastKind::PointerCoercion(
                    PointerCoercion::ReifyFnPointer(_) | PointerCoercion::ClosureFnPointer(_),
                    _
                )
            ) {
                // `BPF_PSEUDO_FUNC`: a function the program hands over.
                require(
                    report,
                    kernel::CAP_BPF,
                    span,
                    "loading/calling other bpf or kernel functions are allowed for CAP_BPF and CAP_SYS_ADMIN",
                );
            }
            let source_provenance = operand_memory_provenance(tcx, instance, operand, provenance);
            let source_ty = monomorphize(tcx, instance, operand.ty(&body.local_decls, tcx));
            let target_ty = monomorphize(tcx, instance, *target);
            // A conversion between two addressless values holds zero provenance
            // to preserve, so an integer read back from its own bytes is closed
            // exactly as the explicit little-endian call that spelled it is.
            if source_provenance == MemoryProvenance::Unknown
                && matches!(
                    kind,
                    CastKind::PtrToPtr
                        | CastKind::PointerCoercion(..)
                        | CastKind::PointerExposeProvenance
                        | CastKind::Transmute
                )
                && (contains_address(tcx, source_ty) || contains_address(tcx, target_ty))
            {
                // Wasm carries the address bits through this cast and keeps
                // its normal linear-memory bounds checks on later accesses.
                // The cast keeps those checks in force, the native, Rust and
                // compiler-bridge lanes carry the address bits as a
                // dereference of an open provenance does, and a device with a
                // stricter pointer provenance rule keeps its own rule. The
                // Linux verifier types a register by the value it holds, and
                // a cast from one pointer type to another emits zero
                // instructions: the kernel lanes keep the register as the
                // source holds it, and each access, helper argument, store,
                // comparison and exit reads its open provenance on its own.
                // A scalar register keeps its scalar through every cast, and
                // an address the walk follows as an integer keeps its pointer
                // register. A function item the body reifies is the
                // `ld_imm64` of `BPF_PSEUDO_FUNC`, which loads the register
                // `PTR_TO_FUNC`: a helper argument of a callback, a call
                // through it, a store, a comparison and an exit each read the
                // rule of that register where they stand.
                let function = matches!(kind, CastKind::PointerCoercion(
                    PointerCoercion::ReifyFnPointer(_) | PointerCoercion::ClosureFnPointer(_), _))
                    && reified_function(tcx, instance, body, operand).is_some();
                let register = if scalar
                    || function
                    || one_pointer(tcx, source_ty) && one_pointer(tcx, target_ty)
                    || matches!(kind, CastKind::PointerExposeProvenance) && tracked
                    || matches!(kind, CastKind::Transmute)
                        && tracked
                        && source_ty.is_raw_ptr()
                        && matches!(target_ty.kind(), ty::Int(_) | ty::Uint(_))
                        && memory_layout(tcx, source_ty).zip(memory_layout(tcx, target_ty))
                            .is_some_and(|(source, target)| source.bytes == target.bytes
                                && source.bytes == tcx.data_layout.pointer_size().bytes())
                {
                    XDP | LINUX_SAFE
                } else {
                    0
                };
                disprove(
                    report,
                    ALL & !(WASM | RUST | NATIVE | LLVM_BRIDGE | register
                        | if function { EBPF | VERILOG } else { 0 }),
                    span,
                    "this cast does not preserve a compiler-proven memory provenance",
                );
            }
        }
        Rvalue::WrapUnsafeBinder(operand, _) => {
            analyze_operand(
                tcx, instance, body, operand, span, provenance, indexes, registers, report,
            );
            disprove_unknown_effects(
                report,
                span,
                "unsafe-binder values have no closed PolyASM effect model",
            );
        }
        Rvalue::BinaryOp(operation, operands) => {
            analyze_operand(
                tcx,
                instance,
                body,
                &operands.0,
                span,
                provenance,
                indexes,
                registers,
                report,
            );
            analyze_operand(
                tcx,
                instance,
                body,
                &operands.1,
                span,
                provenance,
                indexes,
                registers,
                report,
            );
            let ty = monomorphize(
                tcx,
                instance,
                operands.0.ty(&tcx.instance_mir(instance.def).local_decls, tcx),
            );
            if contains_float(tcx, ty) {
                disprove(
                    report,
                    EBPF | XDP | VERILOG | LINUX_SAFE | P4,
                    span,
                    "floating-point arithmetic is outside the eBPF/XDP/P4 integer subset",
                );
            }
            if matches!(
                operation,
                BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge | BinOp::Cmp
            ) && matches!(ty.kind(), ty::RawPtr(..) | ty::Ref(..) | ty::FnPtr(..))
            {
                require(report, kernel::CAP_PERFMON, span, "R1 pointer comparison prohibited");
            }
            if matches!(operation, BinOp::Div | BinOp::Rem) {
                disprove(
                    report,
                    P4,
                    span,
                    "division and remainder are not admitted by the P4 warrant",
                );
                // Both eBPF checkers admit unsigned and signed division and
                // remainder on 32-bit and 64-bit registers (`BPF_DIV`,
                // `BPF_MOD`, and the signed forms with `off = 1`): the uBPF
                // validator and the Linux verifier take each of them, and
                // the eBPF machine answers a zero divisor and `MIN / -1` the
                // way both define them. A wider integer stays outside the
                // eBPF registers.
                let in_register = match ty.kind() {
                    ty::Int(width) => width.bit_width().is_none_or(|bits| bits <= 64),
                    ty::Uint(width) => width.bit_width().is_none_or(|bits| bits <= 64),
                    _ => false,
                };
                if !in_register {
                    disprove(
                        report,
                        EBPF | XDP | LINUX_SAFE,
                        span,
                        "division and remainder wider than 64 bits are outside the eBPF registers",
                    );
                }
            }
            // The Verilog design multiplies within one 64-bit word: a 64-bit
            // product checked for overflow asks for its widening multiply and
            // a wider product for its multiply-high unit, and the design
            // carries neither.
            let bits = match ty.kind() {
                ty::Int(width) => width.bit_width(),
                ty::Uint(width) => width.bit_width(),
                _ => None,
            }
            .unwrap_or(tcx.data_layout.pointer_size().bits());
            if matches!(operation, BinOp::Mul | BinOp::MulUnchecked | BinOp::MulWithOverflow)
                && (bits > VERILOG_PRODUCT_BITS
                    || (*operation == BinOp::MulWithOverflow && bits * 2 > VERILOG_PRODUCT_BITS))
            {
                disprove(
                    report,
                    VERILOG,
                    span,
                    "this product needs a multiply wider than the 64-bit word of the Verilog design",
                );
            }
        }
        Rvalue::UnaryOp(_, operand) | Rvalue::Repeat(operand, _) => {
            analyze_operand(
                tcx, instance, body, operand, span, provenance, indexes, registers, report,
            );
        }
        Rvalue::Aggregate(kind, operands) => {
            for operand in operands {
                analyze_operand(
                    tcx, instance, body, operand, span, provenance, indexes, registers, report,
                );
            }
        }
        Rvalue::CopyForDeref(place) | Rvalue::Discriminant(place) => {
            analyze_place(
                tcx, instance, body, *place, span, provenance, indexes, registers, report,
            );
        }
        Rvalue::ThreadLocalRef(_) => disprove_unknown_effects(
            report,
            span,
            "thread-local storage has no closed static hardware address",
        ),
    }
    release_moved_operands(tcx, instance, body, borrowed, rvalue_operands(value), provenance);
    if let Some(next) = next {
        provenance.set(destination.local.as_usize(), next);
    }
}

fn analyze_operand<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    operand: &Operand<'tcx>,
    span: Span,
    provenance: &Locals<MemoryProvenance>,
    indexes: &dyn Fn(Place<'tcx>) -> Option<u64>,
    registers: &dyn Fn(Place<'tcx>) -> Option<bounds::Value>,
    report: &mut Report,
) {
    if let Operand::Copy(place) | Operand::Move(place) = operand {
        analyze_place(tcx, instance, body, *place, span, provenance, indexes, registers, report);
    }
}

fn analyze_place<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    place: Place<'tcx>,
    span: Span,
    provenance: &Locals<MemoryProvenance>,
    indexes: &dyn Fn(Place<'tcx>) -> Option<u64>,
    registers: &dyn Fn(Place<'tcx>) -> Option<bounds::Value>,
    report: &mut Report,
) {
    analyze_place_access(
        tcx, instance, body, place, span, provenance, indexes, registers, report, false, false,
        false,
    );
}

fn analyze_place_write<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    place: Place<'tcx>,
    span: Span,
    provenance: &Locals<MemoryProvenance>,
    indexes: &dyn Fn(Place<'tcx>) -> Option<u64>,
    registers: &dyn Fn(Place<'tcx>) -> Option<bounds::Value>,
    report: &mut Report,
) {
    analyze_place_access(
        tcx, instance, body, place, span, provenance, indexes, registers, report, true, false,
        false,
    );
}

fn analyze_place_access<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    place: Place<'tcx>,
    span: Span,
    provenance: &Locals<MemoryProvenance>,
    indexes: &dyn Fn(Place<'tcx>) -> Option<u64>,
    registers: &dyn Fn(Place<'tcx>) -> Option<bounds::Value>,
    report: &mut Report,
    write: bool,
    address: bool,
    typed: bool,
) {
    if place
        .projection
        .iter()
        .any(|projection| matches!(projection, ProjectionElem::Subslice { .. }))
    {
        disprove(
            report,
            ALL & !WASM,
            span,
            "dynamic indexing has no compiler-proven fixed memory extent",
        );
        return;
    }
    if place.projection.iter().any(|projection| matches!(projection, ProjectionElem::Index(_))) {
        match indexes(place) {
            Some(bound) => {
                // The Linux verifier tracks a variable offset below
                // `BPF_MAX_VAR_OFF` alone.
                if bound >= LINUX_MAX_VARIABLE_OFFSET {
                    disprove(
                        report,
                        XDP | LINUX_SAFE,
                        span,
                        "this index reaches past the variable offset the Linux verifier tracks",
                    );
                }
            }
            None => disprove(
                report,
                ALL & !WASM,
                span,
                "dynamic indexing has no compiler-proven fixed memory extent",
            ),
        }
        return;
    }
    if !place.projection.iter().any(|projection| matches!(projection, ProjectionElem::Deref)) {
        return;
    }
    disprove(
        report,
        POINTER_ACCELERATORS,
        span,
        "pointer values are not admitted by pointer-accelerator lowering",
    );
    let mut place_ty =
        PlaceTy::from_ty(monomorphize(tcx, instance, body.local_decls[place.local].ty));
    let mut dereferences = 0;
    for (at, projection) in place.projection.iter().enumerate() {
        if matches!(projection, ProjectionElem::Deref) {
            dereferences += 1;
            let pointee = place_ty
                .ty
                .builtin_deref(true)
                .and_then(|ty| memory_layout(tcx, monomorphize(tcx, instance, ty)));
            // A pointer to a kernel struct that the body loads from memory,
            // or whose provenance stays open, holds the kernel object of the
            // BTF register the walk of the body reads there.
            let object = || {
                place_ty
                    .ty
                    .builtin_deref(true)
                    .map(|pointee| monomorphize(tcx, instance, pointee))
                    .and_then(|pointee| {
                        let value = registers(Place {
                            local: place.local,
                            projection: tcx.mk_place_elems(&place.projection[..at]),
                        })?;
                        iterator_buffer(tcx, pointee, place_ty.ty.is_raw_ptr(), &value).or_else(
                            || {
                                kernel::is_kernel_object(tcx, pointee)
                                    .then(|| btf_object(tcx, pointee, &value, None))
                                    .flatten()
                            },
                        )
                    })
                    .unwrap_or(MemoryProvenance::Unknown)
            };
            let source = match dereferences {
                1 => match local_memory_provenance(place, provenance) {
                    MemoryProvenance::Unknown => object(),
                    proven => proven,
                },
                _ => object(),
            };
            match source {
                // A static reads as the global data the loader keeps in a
                // map value, which the Linux verifier loads and stores within
                // the value (`BPF_PSEUDO_MAP_VALUE`).
                MemoryProvenance::Proven { access, .. } if pointee.is_some() => {
                    check_null_access(report, span, access);
                    // `check_ptr_to_map_access`: a load through a map reads
                    // the fields of the kernel's `struct bpf_map`, which the
                    // static of the map leaves untyped.
                    if !address && map_pointer(tcx, source) {
                        disprove(
                            report,
                            XDP | LINUX_SAFE,
                            span,
                            "this access reads the kernel's struct bpf_map, which the analysis leaves untyped",
                        );
                    }
                    // `check_ptr_to_btf_access` of `MEM_PERCPU`: the address of
                    // a per-CPU kernel variable names its copies, which a load
                    // or a store through it leaves (`access percpu memory`).
                    if !address
                        && let MemoryProvenance::Proven {
                            origin: MemoryOrigin::FixedStatic(def_id), ..
                        } = source
                        && kernel::percpu_variable(
                            tcx,
                            tcx.type_of(def_id).instantiate_identity().skip_norm_wip(),
                        )
                        .is_some()
                    {
                        disprove(
                            report,
                            XDP | LINUX_SAFE,
                            span,
                            "R1 is ptr_ access percpu memory: a load or a store through the per-CPU pointer of a kernel variable",
                        );
                    }
                    if let Region::Context(context) = access.region
                        && !address
                        && dereferences == 1
                    {
                        check_context_access(
                            report,
                            span,
                            access,
                            context,
                            pointee.unwrap(),
                            write,
                            typed,
                        );
                    }
                    if let Region::Socket(sock) = access.region
                        && !address
                        && dereferences == 1
                    {
                        check_socket_access(report, span, access, sock, pointee.unwrap(), write);
                    }
                    if write && !access.writable {
                        disprove_invalid_pointer_write(report, span);
                    } else if !access.permits(pointee.unwrap()) {
                        disprove_invalid_pointer_layout(report, span);
                    }
                }
                MemoryProvenance::Proven { .. } | MemoryProvenance::Null | MemoryProvenance::Unknown => {
                    disprove(
                        report,
                        EBPF | XDP
                            | VERILOG
                            | LINUX_SAFE
                            | STATIC_MEMORY
                            | STATIC_MEMORY_UPPER
                            | STATIC_CLOCK
                            | ACCELERATOR
                            | CUDA
                            | DPA
                            | PTX
                            | P4,
                        span,
                        "this dereference has no compiler-proven in-bounds memory provenance",
                    );
                    report.cycles = None;
                }
            }
        }
        place_ty = place_ty.projection_ty(tcx, projection);
    }
}

/// `check_mem_access` on `PTR_TO_CTX`: the register holds the context the way
/// the loader hands it over (`check_ptr_off_reg`), the instruction adds its
/// constant offset, and the program type admits the access at that offset and
/// width (`check_ctx_access`). A load the type answers with a pointer reads a
/// value the kernel types apart from the scalar the body takes; a load of a
/// socket the walk of the body reads as that socket register (`typed`) holds
/// it as the kernel types it.
fn check_context_access(
    report: &mut Report,
    span: Span,
    access: MemoryAccess,
    context: kernel::Context,
    pointee: MemoryLayout,
    write: bool,
    typed: bool,
) {
    let instruction = access.instruction.unwrap_or(0);
    require(
        report,
        kernel::context_capabilities(context, instruction, write),
        span,
        "the program type admits this context access for CAP_BPF alone",
    );
    // A context the kernel reads as a region of memory takes the bounds and
    // the alignment of its region alone, which the access checks below.
    if context.is_memory() {
        return;
    }
    // A context moved by a constant reads the access at the moved offset where
    // the program type admits it.
    let fixed = context.takes_fixed_offset() && access.low == access.high;
    let off = if fixed {
        i64::try_from(access.offset).ok().and_then(|offset| offset.checked_add(access.low))
    } else {
        Some(instruction)
    };
    let reason = if !fixed
        && (access.offset != 0 || access.low != instruction || access.high != instruction)
    {
        Some("this access goes through a moved context pointer, which the Linux verifier ends")
    } else {
        let size = i64::try_from(pointee.bytes).ok();
        match size
            .zip(off)
            .and_then(|(size, off)| kernel::context_access(context, off, size, write))
        {
            Some(kernel::Field::Scalar) => None,
            Some(kernel::Field::Pointer)
                if typed
                    && size
                        .zip(off)
                        .and_then(|(size, off)| kernel::context_socket(context, off, size))
                        .is_some() =>
            {
                None
            }
            Some(kernel::Field::Pointer) => {
                Some("this context load answers a kernel pointer, which the body reads as a scalar")
            }
            None => Some(
                "the program type admits zero context access of this width at this offset, which the Linux verifier ends",
            ),
        }
    };
    if let Some(reason) = reason {
        disprove(report, XDP | LINUX_SAFE, span, reason);
    }
}

/// `check_mem_access` on a socket pointer (`type_is_sk_pointer`): the
/// register holds the socket the context load answered (`__check_ptr_off_reg`
/// holds its offset at zero), the instruction adds its constant offset, and
/// `check_sock_access` admits a load of the field at that offset and width; the
/// kernel ends every store (`R1 cannot write into sock`).
fn check_socket_access(
    report: &mut Report,
    span: Span,
    access: MemoryAccess,
    sock: kernel::Sock,
    pointee: MemoryLayout,
    write: bool,
) {
    let off = access.instruction.unwrap_or(0);
    let reason = if write {
        Some("R1 cannot write into sock")
    } else if access.offset != 0 || access.low != off || access.high != off {
        Some("dereference of modified sock ptr R1 disallowed")
    } else if !i64::try_from(pointee.bytes)
        .is_ok_and(|size| kernel::socket_access(sock, off, size, false))
    {
        Some("R1 invalid sock access")
    } else {
        None
    };
    if let Some(reason) = reason {
        disprove(report, XDP | LINUX_SAFE, span, reason);
    }
}

/// `check_mem_access`: the kernel ends an access through a pointer that may
/// hold null, and the privileged loader holds non-null the value of an array
/// at a constant key.
fn check_null_access(report: &mut Report, span: Span, access: MemoryAccess) {
    match access.null {
        Some(Null { elided: false, .. }) => {
            disprove(report, XDP | LINUX_SAFE, span, "R0 invalid mem access 'map_value_or_null'")
        }
        Some(Null { elided: true, .. }) => {
            require(report, kernel::CAP_BPF, span, "R0 invalid mem access 'map_value_or_null'")
        }
        None => {}
    }
}

fn local_memory_provenance(
    place: Place<'_>,
    provenance: &Locals<MemoryProvenance>,
) -> MemoryProvenance {
    provenance.get(place.local.as_usize()).copied().unwrap_or(MemoryProvenance::Unknown)
}

fn place_address_provenance<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    place: Place<'tcx>,
    provenance: &Locals<MemoryProvenance>,
    index: &dyn Fn(Local) -> Option<bounds::Scalar>,
    indexes: &dyn Fn(Place<'tcx>) -> Option<u64>,
    writable: bool,
) -> MemoryProvenance {
    let pointee = monomorphize(tcx, instance, place.ty(&body.local_decls, tcx).ty);
    let writable =
        writable || matches!(pointee.kind(), ty::Adt(definition, _) if definition.is_unsafe_cell());
    let mut ty = monomorphize(tcx, instance, body.local_decls[place.local].ty);
    let mut projections = place.projection.iter();
    let mut base = Place::from(place.local);
    let mut fact = if projections
        .clone()
        .next()
        .is_some_and(|projection| matches!(projection, ProjectionElem::Deref))
    {
        projections.next();
        base = base.project_deeper(&[ProjectionElem::Deref], tcx);
        let Some(pointee) = ty.builtin_deref(true).map(|ty| monomorphize(tcx, instance, ty)) else {
            return MemoryProvenance::Unknown;
        };
        let Some(layout) = memory_layout(tcx, pointee) else {
            return MemoryProvenance::Unknown;
        };
        ty = pointee;
        let fact = local_memory_provenance(place, provenance).restrict_write(writable);
        match pointee.kind() {
            // A slice pointer reaches its elements from the first one, the
            // access its provenance holds. A slice tail a field projection
            // names stands at its zero-byte place, where its first element
            // stands.
            ty::Slice(element) => {
                let Some(element) = memory_layout(tcx, *element) else {
                    return MemoryProvenance::Unknown;
                };
                match fact {
                    MemoryProvenance::Proven { access, origin } if access.pointee == layout => {
                        MemoryProvenance::Proven {
                            access: access.project(0, element).unwrap_or_else(|| {
                                MemoryAccess { pointee: element, ..access }
                                    .without_dereference_authority()
                            }),
                            origin,
                        }
                    }
                    _ => fact.retarget(element),
                }
            }
            _ => fact.retarget(layout),
        }
    } else {
        let Some(layout) = memory_layout(tcx, ty) else {
            return MemoryProvenance::Unknown;
        };
        MemoryProvenance::Proven {
            access: MemoryAccess {
                address_only: false,
                erased: None,
                allocation: frame_slot(layout),
                offset: 0,
                pointee: layout,
                region: Region::Stack,
                writable,
                low: 0,
                high: 0,
                stride: 1 << 63,
                instruction: None,
                null: None,
            },
            origin: MemoryOrigin::Local(place.local),
        }
    };
    for projection in projections {
        base = base.project_deeper(&[projection], tcx);
        // `adjust_ptr_min_max_vals` of `BPF_ADD`: the address of an element
        // moves the pointer by the index scaled to the element bytes, across
        // the bounds the walk holds for the index. `regs_refine_cond_op` of
        // `BPF_JLT` holds the index below the length it compares against.
        let step = match projection {
            ProjectionElem::Index(local) => {
                let Some(index) = index(local) else {
                    return MemoryProvenance::Unknown;
                };
                let largest = indexes(base).map_or(index.umax(), |bound| bound.min(index.umax()));
                Some((index.umin() as i128, largest as i128, index.alignment()))
            }
            ProjectionElem::ConstantIndex { offset, from_end: false, .. } => {
                Some((offset as i128, offset as i128, 1 << 63))
            }
            _ => None,
        };
        if let Some((low, high, alignment)) = step {
            let (ty::Array(element, _) | ty::Slice(element)) = *ty.kind() else {
                return MemoryProvenance::Unknown;
            };
            let Some(layout) = memory_layout(tcx, element) else {
                return MemoryProvenance::Unknown;
            };
            let bytes = i128::from(layout.bytes);
            fact = match fact {
                MemoryProvenance::Proven { access, origin } => match *ty.kind() {
                    // An array reaches its elements from its first one; a
                    // slice pointer holds that access already.
                    ty::Array(..) => access.project(0, layout),
                    _ => Some(access),
                }
                .and_then(|access| {
                    access.shift(low * bytes, high * bytes, alignment.saturating_mul(layout.bytes))
                })
                .map_or(MemoryProvenance::Unknown, |access| MemoryProvenance::Proven {
                    access,
                    origin,
                }),
                MemoryProvenance::Null | MemoryProvenance::Unknown => MemoryProvenance::Unknown,
            };
            ty = element;
            continue;
        }
        let ProjectionElem::Field(field, _) = projection else {
            return MemoryProvenance::Unknown;
        };
        let Some((offset, field_ty, pointee)) = field_projection_index(tcx, ty, field.as_usize())
        else {
            return MemoryProvenance::Unknown;
        };
        fact = match fact {
            MemoryProvenance::Proven { access, origin } => {
                access.project(offset, pointee).map_or(MemoryProvenance::Unknown, |access| {
                    MemoryProvenance::Proven { access, origin }
                })
            }
            MemoryProvenance::Null | MemoryProvenance::Unknown => MemoryProvenance::Unknown,
        };
        ty = field_ty;
    }
    fact
}

fn operand_memory_provenance<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    operand: &Operand<'tcx>,
    provenance: &Locals<MemoryProvenance>,
) -> MemoryProvenance {
    match operand {
        Operand::Copy(place) | Operand::Move(place) if place.projection.is_empty() => {
            local_memory_provenance(*place, provenance)
        }
        // The payload of a `Some` holds the reference its nullable reference
        // names.
        Operand::Copy(place) | Operand::Move(place)
            if let [
                ProjectionElem::Downcast(_, variant),
                ProjectionElem::Field(field, payload),
            ] = place.projection.as_slice()
                && variant.as_u32() == 1
                && field.as_u32() == 0
                && monomorphize(tcx, instance, *payload).is_ref() =>
        {
            local_memory_provenance(*place, provenance)
        }
        Operand::Copy(place) | Operand::Move(place) => {
            captured_frame_slot(tcx, instance, *place).unwrap_or(MemoryProvenance::Unknown)
        }
        Operand::Constant(constant) => {
            let constant = monomorphize(tcx, instance, constant.const_);
            let typing_env = ty::TypingEnv::fully_monomorphized();
            if constant.ty().is_raw_ptr() && constant.try_eval_bits(tcx, typing_env) == Some(0) {
                return MemoryProvenance::Null;
            }
            // A thin pointer names its allocation at its offset, and a slice
            // or a string names the start of its allocation, read as its
            // first element.
            let (alloc_id, offset, pointee) = match constant.eval(tcx, typing_env, DUMMY_SP) {
                Ok(ConstValue::Scalar(Scalar::Ptr(pointer, _))) => {
                    let (pointer_provenance, offset) = pointer.prov_and_relative_offset();
                    let Some(pointee) = constant.ty().builtin_deref(true) else {
                        return MemoryProvenance::Unknown;
                    };
                    (pointer_provenance.alloc_id(), offset, pointee)
                }
                Ok(ConstValue::Slice { alloc_id, .. }) => {
                    let pointee = match constant.ty().builtin_deref(true).map(|ty| *ty.kind()) {
                        Some(ty::Slice(element)) => element,
                        Some(ty::Str) => tcx.types.u8,
                        _ => return MemoryProvenance::Unknown,
                    };
                    (alloc_id, rustc_abi::Size::ZERO, pointee)
                }
                _ => return MemoryProvenance::Unknown,
            };
            let def_id = match tcx.try_get_global_alloc(alloc_id) {
                Some(GlobalAlloc::Static(def_id)) => def_id,
                // A constant allocation holds immutable bytes the program
                // reads in place, the read-only global data of `.rodata`
                // (`BPF_F_RDONLY_PROG`, frozen). A zero-sized one holds no
                // bytes, and the compiler spells its address as an aligned
                // integer.
                Some(GlobalAlloc::Memory(memory))
                    if memory.inner().mutability == hir::Mutability::Not
                        && memory.inner().size() != rustc_abi::Size::ZERO =>
                {
                    let Some(pointee) = memory_layout(tcx, pointee) else {
                        return MemoryProvenance::Unknown;
                    };
                    return MemoryProvenance::Proven {
                        access: MemoryAccess {
                            address_only: false,
                            erased: None,
                            allocation: MemoryLayout {
                                align: memory.inner().align.bytes(),
                                bytes: memory.inner().size().bytes(),
                            },
                            offset: offset.bytes(),
                            pointee,
                            region: Region::Value,
                            writable: false,
                            low: 0,
                            high: 0,
                            stride: 1 << 63,
                            instruction: None,
                            null: None,
                        },
                        origin: MemoryOrigin::Constant(alloc_id),
                    };
                }
                _ => return MemoryProvenance::Unknown,
            };
            let allocation = GlobalAlloc::Static(def_id);
            if tcx.is_thread_local_static(def_id) || tcx.is_foreign_item(def_id) {
                MemoryProvenance::Unknown
            } else {
                let (bytes, align) = allocation.size_and_align(tcx, typing_env);
                let Some(pointee) = memory_layout(tcx, pointee) else {
                    return MemoryProvenance::Unknown;
                };
                MemoryProvenance::Proven {
                    access: MemoryAccess {
                        address_only: false,
                        erased: None,
                        allocation: MemoryLayout { align: align.bytes(), bytes: bytes.bytes() },
                        offset: offset.bytes(),
                        pointee,
                        // The loader keeps the global data of a program in a
                        // map value.
                        region: Region::Value,
                        writable: matches!(
                            tcx.def_kind(def_id),
                            DefKind::Static { mutability: hir::Mutability::Mut, .. }
                        ),
                        low: 0,
                        high: 0,
                        stride: 1 << 63,
                        instruction: None,
                        null: None,
                    },
                    origin: MemoryOrigin::FixedStatic(def_id),
                }
            }
        }
        Operand::RuntimeChecks(_) => MemoryProvenance::Unknown,
    }
}

/// The provenance of the reference a closure reads out of its environment
/// where the closure borrows a place of an enclosing body with zero
/// dereferences: the capture names a local of an enclosing body or a part of
/// the environment of an enclosing closure, a frame slot of a caller that
/// outlives the call (`PTR_TO_STACK` of a caller frame), of the type of the
/// place it borrows. `place` reads capture `k` of the environment, the first
/// argument of the closure (`(*_1).k`, or `_1.k` of an environment the
/// closure takes by value).
fn captured_frame_slot<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    place: Place<'tcx>,
) -> Option<MemoryProvenance> {
    let closure = instance.def_id().as_local()?;
    if !matches!(instance.def, ty::InstanceKind::Item(_))
        || tcx.def_kind(closure) != DefKind::Closure
        || place.local != Local::from_u32(1)
    {
        return None;
    }
    let (ProjectionElem::Field(field, _), [] | [ProjectionElem::Deref]) =
        place.projection.split_last().map(|(last, rest)| (*last, rest))?
    else {
        return None;
    };
    let capture = tcx.closure_captures(closure).get(field.as_usize())?;
    if !capture.is_by_ref()
        || capture
            .place
            .projections
            .iter()
            .any(|projection| matches!(projection.kind, HirProjectionKind::Deref))
    {
        return None;
    }
    let reference =
        monomorphize(tcx, instance, *instance.args.as_closure().upvar_tys().get(field.as_usize())?);
    let layout = memory_layout(tcx, reference.builtin_deref(true)?)?;
    Some(MemoryProvenance::Proven {
        access: MemoryAccess {
            address_only: false,
            erased: None,
            allocation: layout,
            offset: 0,
            pointee: layout,
            region: Region::Stack,
            writable: reference.ref_mutability() == Some(hir::Mutability::Mut),
            low: 0,
            high: 0,
            stride: 1 << 63,
            instruction: None,
            null: None,
        },
        origin: MemoryOrigin::CallerStack,
    })
}

/// The pointee and the mutability of the reference an `Option` of a reference
/// holds where it holds one: the nullable pointer (`PTR_TO_MAP_VALUE_OR_NULL`)
/// a `Some` check settles.
fn nullable_reference<'tcx>(
    tcx: TyCtxt<'tcx>,
    ty: Ty<'tcx>,
) -> Option<(Ty<'tcx>, hir::Mutability)> {
    let ty::Adt(definition, args) = ty.kind() else {
        return None;
    };
    if !tcx.is_lang_item(definition.did(), LangItem::Option) {
        return None;
    }
    match *args.type_at(0).kind() {
        ty::Ref(_, pointee, mutability) => Some((pointee, mutability)),
        _ => None,
    }
}

fn volatile_ebpf_type(ty: Ty<'_>) -> bool {
    matches!(
        ty.kind(),
        ty::Uint(ty::UintTy::U32 | ty::UintTy::U64 | ty::UintTy::Usize)
            | ty::Int(ty::IntTy::I32 | ty::IntTy::I64 | ty::IntTy::Isize)
    )
}

fn monomorphize<'tcx, T>(tcx: TyCtxt<'tcx>, instance: Instance<'tcx>, value: T) -> T
where
    T: TypeFoldable<TyCtxt<'tcx>> + Copy,
{
    instance.instantiate_mir_and_normalize_erasing_regions(
        tcx,
        ty::TypingEnv::fully_monomorphized(),
        EarlyBinder::bind(tcx, value),
    )
}

fn contains_address<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> bool {
    contains_address_inner(tcx, ty, &mut FxHashSet::default())
}

fn contains_address_inner<'tcx>(
    tcx: TyCtxt<'tcx>,
    ty: Ty<'tcx>,
    visiting: &mut FxHashSet<Ty<'tcx>>,
) -> bool {
    match ty.kind() {
        ty::Bool | ty::Char | ty::Float(_) | ty::Int(_) | ty::Never | ty::Uint(_) => false,
        ty::Tuple(fields) => {
            fields.iter().any(|field| contains_address_inner(tcx, field, visiting))
        }
        ty::Array(element, _) | ty::Pat(element, _) | ty::Slice(element) => {
            contains_address_inner(tcx, *element, visiting)
        }
        ty::Adt(definition, args) if visiting.insert(ty) => {
            let result = definition.variants().iter().any(|variant| {
                variant.fields.iter().any(|field| {
                    // A field spelled through a projection, such as the
                    // storage of `Atomic<u32>`, reads as its concrete type.
                    match tcx.try_normalize_erasing_regions(
                        ty::TypingEnv::fully_monomorphized(),
                        field.ty(tcx, args),
                    ) {
                        Ok(field) => contains_address_inner(tcx, field, visiting),
                        Err(_) => true,
                    }
                })
            });
            visiting.remove(&ty);
            result
        }
        _ => true,
    }
}

/// Whether a value of `ty` lets a callee write memory of its caller: a
/// mutable reference, a raw pointer, or a shared reference to memory with
/// interior mutability, alone or inside the value.
fn hands_write_access<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> bool {
    hands_write_access_inner(tcx, ty, &mut FxHashSet::default())
}

fn hands_write_access_inner<'tcx>(
    tcx: TyCtxt<'tcx>,
    ty: Ty<'tcx>,
    visiting: &mut FxHashSet<Ty<'tcx>>,
) -> bool {
    match ty.kind() {
        ty::Bool
        | ty::Char
        | ty::Float(_)
        | ty::FnDef(..)
        | ty::Int(_)
        | ty::Never
        | ty::Str
        | ty::Uint(_) => false,
        ty::Ref(_, pointee, hir::Mutability::Not) => {
            !pointee.is_freeze(tcx, ty::TypingEnv::fully_monomorphized())
                || hands_write_access_inner(tcx, *pointee, visiting)
        }
        ty::Tuple(fields) => {
            fields.iter().any(|field| hands_write_access_inner(tcx, field, visiting))
        }
        ty::Array(element, _) | ty::Pat(element, _) | ty::Slice(element) => {
            hands_write_access_inner(tcx, *element, visiting)
        }
        ty::Adt(definition, args) if visiting.insert(ty) => {
            let result = definition.variants().iter().any(|variant| {
                variant.fields.iter().any(|field| {
                    match tcx.try_normalize_erasing_regions(
                        ty::TypingEnv::fully_monomorphized(),
                        field.ty(tcx, args),
                    ) {
                        Ok(field) => hands_write_access_inner(tcx, field, visiting),
                        Err(_) => true,
                    }
                })
            });
            visiting.remove(&ty);
            result
        }
        _ => true,
    }
}

fn contains_float<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> bool {
    contains_float_inner(tcx, ty, &mut FxHashSet::default())
}

fn contains_float_inner<'tcx>(
    tcx: TyCtxt<'tcx>,
    ty: Ty<'tcx>,
    visiting: &mut FxHashSet<DefId>,
) -> bool {
    match ty.kind() {
        ty::Float(_) => true,
        ty::Tuple(fields) => fields.iter().any(|field| contains_float_inner(tcx, field, visiting)),
        ty::Array(element, _)
        | ty::Pat(element, _)
        | ty::Slice(element)
        | ty::Ref(_, element, _)
        | ty::RawPtr(element, _) => contains_float_inner(tcx, *element, visiting),
        ty::Adt(definition, args) if visiting.insert(definition.did()) => {
            let result = definition.variants().iter().any(|variant| {
                variant.fields.iter().any(|field| {
                    contains_float_inner(tcx, field.ty(tcx, args).skip_norm_wip(), visiting)
                })
            });
            visiting.remove(&definition.did());
            result
        }
        // A repeated definition is either a finite nested instantiation such
        // as Wrapper<Wrapper<f32>>, or an expanding pointer-linked type such as
        // Node<T> -> *const Node<(T,)> . Inspect the finite type arguments at
        // that boundary and keep the definition expanded once.
        ty::Adt(_, args) => {
            args.types().any(|argument| contains_float_inner(tcx, argument, visiting))
        }
        _ => false,
    }
}

fn add_cycles(report: &mut Report, cycles: u64) {
    let Some(total) = report.cycles else { return };
    report.cycles = total.checked_add(cycles);
    if report.cycles.is_none() {
        disprove_schedule(
            report,
            Span::default(),
            "the exact static schedule exceeds the representable cycle count",
        );
    }
}

fn add_timing(report: &mut Report, class: TimingClass, span: Span) {
    if !report.timing.add(class, 1) {
        disprove_schedule(
            report,
            span,
            "the normalized board timing count exceeds the representable cycle count",
        );
    }
    add_cycles(report, 1);
}

/// The verdict of the kernel on one step of a body that holds an address as
/// an integer (`bounds::Held`): the register stays the pointer the program
/// reads it from. The loader with `allow_ptr_leaks`, which the exposure asks
/// for (`CAP_PERFMON`), moves, compares, negates, cuts, spills and stores it
/// and hands it to `ARG_ANYTHING`; every loader ends the arithmetic of a
/// scalar on it (`adjust_ptr_min_max_vals`) and the exit of a program that
/// answers it, and the walk reads the arithmetic of the pointer itself on the
/// pointer type the integer leaves open. A store that spills it into a frame
/// slot of a caller or through a pointer of an open region, and a step the
/// walk reads it past as a scalar, leave the register open. A callee that
/// answers it hands it to its caller (`Report::exposed`).
fn check_held(
    report: &mut Report,
    span: Span,
    step: bounds::Held,
    region: Option<Region>,
    root: bool,
) {
    let reason = match step {
        bounds::Held::FillWidth(false) => {
            defer(report, XDP | LINUX_SAFE, span, "a register fill may read part of a pointer spill after the memory states merge");
            return;
        }
        bounds::Held::FillWidth(true) => "a pointer register fill requires an eight-byte read of the complete eight-byte spill",
        bounds::Held::SpillWidth => "a pointer register spill requires the complete eight-byte eBPF slot",
        bounds::Held::CallerFrameSpill => "the Linux verifier rejects a stack pointer spilled into the caller's frame",
        bounds::Held::Lost => {
            "the walk reads an address the program holds as an integer as a scalar past this step, while the kernel keeps its pointer register"
        }
        bounds::Held::Arithmetic(
            BinOp::Add
            | BinOp::AddUnchecked
            | BinOp::AddWithOverflow
            | BinOp::Sub
            | BinOp::SubUnchecked
            | BinOp::SubWithOverflow,
        ) => {
            "R1 pointer arithmetic on an address the program holds as an integer, whose pointer type the walk leaves open"
        }
        bounds::Held::Arithmetic(BinOp::BitAnd | BinOp::BitOr | BinOp::BitXor) => {
            "R1 bitwise operator on pointer prohibited"
        }
        bounds::Held::Arithmetic(_) => "R1 pointer arithmetic with this operator prohibited",
        bounds::Held::Answer if root => {
            "R0 leaks addr as return value: the exit answers an address the program holds as an integer"
        }
        bounds::Held::Answer => {
            report.exposed = true;
            return;
        }
        bounds::Held::Stored
            if matches!(region, Some(Region::Value | Region::Context(_) | Region::Fields)) =>
        {
            return;
        }
        bounds::Held::Stored => {
            "this store spills an address the program holds as an integer into a frame slot the walk names apart"
        }
    };
    disprove(report, XDP | LINUX_SAFE, span, reason);
}

fn merge_callee_report(report: &mut Report, callee: Report, span: Span) {
    if callee.frame > UBPF_LOCAL_FRAME_BYTES {
        disprove(
            report,
            EBPF,
            span,
            "this local function frame exceeds the 256 bytes of a uBPF local function frame",
        );
    }
    report.frames = report.frames.max(callee.frames);
    report.call_frames = report.call_frames.max(callee.call_frames);
    report.stack = report.stack.max(callee.stack);
    report.instructions = report.instructions.saturating_add(callee.instructions);
    report.processed = report.processed.saturating_add(callee.processed);
    let cycles = match (report.cycles, callee.cycles) {
        (Some(lhs), Some(rhs)) => match lhs.checked_add(rhs) {
            Some(cycles) => Some(cycles),
            None => {
                disprove_schedule(
                    report,
                    span,
                    "the exact static schedule exceeds the representable cycle count",
                );
                None
            }
        },
        _ => None,
    };
    report.merge(callee);
    report.cycles = cycles;
    for class in 0..INSTRUCTION_CLASS_COUNT {
        let Some(total) = report.timing.0[class].checked_add(callee.timing.0[class]) else {
            disprove_schedule(
                report,
                span,
                "the normalized board timing count exceeds the representable cycle count",
            );
            return;
        };
        report.timing.0[class] = total;
    }
}

fn polyasm_u64_const<'tcx>(tcx: TyCtxt<'tcx>, constant: ty::Const<'tcx>) -> Option<u64> {
    let value = constant.try_to_value()?;
    if value.ty != tcx.types.u64 {
        return None;
    }
    value.try_to_bits(tcx, ty::TypingEnv::fully_monomorphized())?.try_into().ok()
}

impl Report {
    fn new(cycles: u64) -> Self {
        Self {
            capabilities: ALL,
            disproven: 0,
            cycles: Some(cycles),
            timing: TimingCounts::new(),
            failures: [None; CAPABILITY_COUNT],
            frame: 0,
            frames: 0,
            call_frames: 0,
            stack: 0,
            instructions: 0,
            processed: 0,
            loader: None,
            privileged: [None; kernel::CAPABILITIES],
            helpers: [0; kernel::HELPER_WORDS],
            helper: None,
            sleepable: None,
            maps: 0,
            arena: None,
            arenas: false,
            tail_call: false,
            exposed: false,
        }
    }

    /// Records an arena map the program names.
    fn name_arena(&mut self, def_id: DefId) {
        match self.arena {
            None => self.arena = Some(def_id),
            Some(arena) => self.arenas |= arena != def_id,
        }
    }

    fn failure(self, capability: u32) -> Option<Failure> {
        debug_assert!(capability.is_power_of_two());
        self.failures[capability.trailing_zeros() as usize]
    }

    fn merge(&mut self, other: Self) {
        for shift in 0..CAPABILITY_COUNT {
            let capability = 1 << shift;
            if (other.disproven & capability != 0 && self.disproven & capability == 0)
                || (self.capabilities & capability != 0 && other.capabilities & capability == 0)
            {
                self.failures[shift] = other.failures[shift];
            }
        }
        self.capabilities &= other.capabilities;
        self.disproven |= other.disproven;
        self.loader = match (self.loader, other.loader) {
            (Some(held), Some(other)) => Some(held | other),
            (held, other) => held.or(other),
        };
        for (failure, other) in self.privileged.iter_mut().zip(other.privileged) {
            if failure.is_none() {
                *failure = other;
            }
        }
        for (helpers, other) in self.helpers.iter_mut().zip(other.helpers) {
            *helpers |= other;
        }
        self.helper = self.helper.or(other.helper);
        self.sleepable = self.sleepable.or(other.sleepable);
        self.maps |= other.maps;
        if let Some(arena) = other.arena {
            self.name_arena(arena);
        }
        self.arenas |= other.arenas;
        self.tail_call |= other.tail_call;
    }

    fn warrant(self, capability: u32) -> Warrant {
        debug_assert!(capability.is_power_of_two());
        if self.capabilities & capability != 0 {
            Warrant::Proven
        } else if self.disproven & capability != 0 {
            Warrant::Disproven
        } else {
            Warrant::Deferred
        }
    }
}

impl TimingCounts {
    const fn new() -> Self {
        Self([0; INSTRUCTION_CLASS_COUNT])
    }

    fn add(&mut self, class: TimingClass, count: u64) -> bool {
        let slot = &mut self.0[class as usize];
        let Some(total) = slot.checked_add(count) else { return false };
        *slot = total;
        true
    }

    fn dominates(self, other: Self) -> bool {
        self.0.into_iter().zip(other.0).all(|(lhs, rhs)| lhs <= rhs)
    }

    fn schedule(self, board: &FpgaBoard) -> Option<u64> {
        self.0.into_iter().zip(board.cycles_table()).try_fold(0_u64, |total, (count, cycles)| {
            total.checked_add(count.checked_mul(u64::from(cycles))?)
        })
    }
}

fn static_clock_board(architecture: Architecture) -> Option<&'static FpgaBoard> {
    match architecture {
        Architecture::FpgaBoard(board) => Some(board),
        _ => None,
    }
}

fn defer(report: &mut Report, capabilities: u32, span: Span, reason: &'static str) {
    let deferred = capabilities & !report.disproven;
    report.capabilities &= !deferred;
    for (shift, failure) in report.failures.iter_mut().enumerate() {
        if deferred & (1 << shift) != 0 {
            failure.get_or_insert(Failure { reason, span });
        }
    }
}

/// Records the first instruction that asks the capabilities `capabilities`
/// of the loader: the unprivileged loader ends it unless it takes them back.
fn require(report: &mut Report, capabilities: u8, span: Span, reason: &'static str) {
    for (index, failure) in report.privileged.iter_mut().enumerate() {
        if capabilities & (1 << index) != 0 {
            failure.get_or_insert(Failure { reason, span });
        }
    }
}

fn disprove(report: &mut Report, capabilities: u32, span: Span, reason: &'static str) {
    let newly_disproven = capabilities & !report.disproven;
    report.capabilities &= !capabilities;
    report.disproven |= capabilities;
    for (shift, failure) in report.failures.iter_mut().enumerate() {
        if newly_disproven & (1 << shift) != 0 {
            *failure = Some(Failure { reason, span });
        }
    }
}

fn defer_schedule(report: &mut Report, span: Span, reason: &'static str) {
    defer(report, STATIC_CLOCK, span, reason);
    report.cycles = None;
}

fn disprove_schedule(report: &mut Report, span: Span, reason: &'static str) {
    disprove(report, STATIC_CLOCK, span, reason);
    report.cycles = None;
}

fn defer_unknown_effects(report: &mut Report, span: Span, reason: &'static str) {
    defer(report, ALL, span, reason);
    report.cycles = None;
}

/// The frame, call chain, argument and instruction limits of the eBPF
/// checkers and of the Verilog design settle on MIR.
fn defer_machine_limits(report: &mut Report, span: Span) {
    defer(
        report,
        EBPF | XDP | LINUX_SAFE | VERILOG,
        span,
        "the frame, call chain, argument and instruction limits settle on MIR",
    );
}

fn disprove_unknown_effects(report: &mut Report, span: Span, reason: &'static str) {
    disprove(report, ALL, span, reason);
    report.cycles = None;
}

fn property(tcx: TyCtxt<'_>, ty: Ty<'_>) -> Option<Property> {
    let ty::Adt(definition, _) = ty.kind() else {
        return None;
    };
    let did = definition.did();
    for (name, property) in [
        ("polyasm_property_accelerator", Property::Capability(ACCELERATOR)),
        ("polyasm_property_cuda", Property::Capability(CUDA)),
        ("polyasm_property_dpa", Property::Capability(DPA)),
        ("polyasm_property_ebpf", Property::Capability(EBPF)),
        ("polyasm_property_llvm_bridge", Property::Capability(LLVM_BRIDGE)),
        ("polyasm_property_linux_safe", Property::Capability(LINUX_SAFE)),
        ("polyasm_property_native", Property::Capability(NATIVE)),
        ("polyasm_property_p4", Property::Capability(P4)),
        ("polyasm_property_ptx", Property::Capability(PTX)),
        ("polyasm_property_rust", Property::Capability(RUST)),
        ("polyasm_property_static_clock", Property::StaticClock),
        ("polyasm_property_static_memory", Property::Capability(STATIC_MEMORY)),
        ("polyasm_property_static_memory_upper", Property::Capability(STATIC_MEMORY_UPPER)),
        ("polyasm_property_verilog", Property::Capability(VERILOG)),
        ("polyasm_property_wasm", Property::Capability(WASM)),
        ("polyasm_property_xdp", Property::Capability(XDP)),
    ] {
        if tcx.is_diagnostic_item(Symbol::intern(name), did) {
            return Some(property);
        }
    }
    None
}

fn architecture(tcx: TyCtxt<'_>, ty: Ty<'_>) -> Option<Architecture> {
    let ty::Adt(definition, _) = ty.kind() else {
        return None;
    };
    let did = definition.did();
    for (name, architecture) in [
        ("polyasm_arch_aarch64", Architecture::Aarch64),
        ("polyasm_arch_cxl", Architecture::Cxl),
        ("polyasm_arch_dpu", Architecture::Dpu),
        ("polyasm_arch_ebpf", Architecture::Ebpf),
        ("polyasm_arch_fpga", Architecture::Fpga),
        ("polyasm_arch_gpu", Architecture::Gpu),
        ("polyasm_arch_host", Architecture::Host),
        ("polyasm_arch_npu", Architecture::Npu),
        ("polyasm_arch_polyasm", Architecture::Polyasm),
        ("polyasm_arch_riscv64", Architecture::Riscv64),
        ("polyasm_arch_wasm32", Architecture::Wasm32),
        ("polyasm_arch_x86_64", Architecture::X86_64),
        ("polyasm_arch_xdp", Architecture::Xdp),
    ] {
        if tcx.is_diagnostic_item(Symbol::intern(name), did) {
            return Some(architecture);
        }
    }
    for board in FPGA_BOARDS {
        if tcx.is_diagnostic_item(Symbol::intern(board.diagnostic_item()), did) {
            return Some(Architecture::FpgaBoard(board));
        }
    }
    None
}

fn accepts(architecture: Architecture, property: u32) -> bool {
    match architecture {
        Architecture::Host | Architecture::Polyasm => true,
        Architecture::Aarch64 | Architecture::Riscv64 | Architecture::X86_64 => matches!(
            property,
            NATIVE | RUST | STATIC_CLOCK | STATIC_MEMORY | STATIC_MEMORY_UPPER | WASM
        ),
        Architecture::Cxl => {
            matches!(property, STATIC_MEMORY | STATIC_MEMORY_UPPER | WASM)
        }
        Architecture::Dpu | Architecture::Gpu | Architecture::Npu => {
            matches!(property, ACCELERATOR | STATIC_CLOCK | STATIC_MEMORY | STATIC_MEMORY_UPPER)
        }
        Architecture::Ebpf => matches!(
            property,
            EBPF | LINUX_SAFE | STATIC_CLOCK | STATIC_MEMORY | STATIC_MEMORY_UPPER
        ),
        Architecture::Fpga => {
            matches!(property, STATIC_CLOCK | STATIC_MEMORY | STATIC_MEMORY_UPPER | VERILOG)
        }
        Architecture::FpgaBoard(_) => {
            matches!(property, STATIC_CLOCK | STATIC_MEMORY | STATIC_MEMORY_UPPER | VERILOG)
        }
        Architecture::Wasm32 => {
            matches!(property, STATIC_CLOCK | STATIC_MEMORY | STATIC_MEMORY_UPPER | WASM)
        }
        Architecture::Xdp => matches!(
            property,
            LINUX_SAFE | STATIC_CLOCK | STATIC_MEMORY | STATIC_MEMORY_UPPER | XDP
        ),
    }
}
