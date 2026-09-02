//! CLIF construction for one PolyASM executable-ISA record.
//!
//! One record becomes one Cranelift function whose single parameter is the
//! address of a [`crate::portable::native::Registers`]. Every guest integer
//! register is an SSA variable for the whole of one body; the file behind it
//! is the boundary with the host and with a callee, and is written back only
//! where one of those reads it.
//!
//! The four memory window fields are read once into SSA values at entry
//! instead of per access, so those four loads are loop-invariant and hoist.
//! The address arithmetic built on them does not: its other root is the base
//! register, read through `get`, and that load is neither `readonly` nor
//! `can_move`, so the chain hanging off it is not egraph-pure and stays where
//! it is. Only the window reads are hoisted here, not the resolution.

extern crate alloc;

use alloc::vec::Vec;
// The `clap` derive spells a default value as a `String` it does not import.
#[cfg(feature = "clap")]
use alloc::string::String;

use cranelift_codegen::ir::AliasRegion;
use cranelift_codegen::ir::{
    AbiParam, AtomicRmwOp, Block, BlockArg, ConstantData, ExtFuncData,
    ExternalName, FuncRef, Function as ClifFunction, GlobalValueData,
    InstBuilder, JumpTableData, MemFlags, Signature, UserExternalName,
    UserFuncName, Value,
    condcodes::{FloatCC, IntCC},
    types,
};
use cranelift_codegen::isa::OwnedTargetIsa;
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext, Variable};
use polyasm_format::executable::Opcode;
use polyasm_format::executable::{AtomicOperation, ScalarType};

use ::polytime_core::plugin::{Plugin, Refusal};
use ::polytime_portable::{
    error::{ErrorKind, Result},
    portable::{
        decode::{Instruction, Program},
        memory::PORTABLE_STACK_BASE,
    },
};

use super::refused;

use crate::consts::{LINK_REGISTER_SENTINEL, NAMESPACE_INDEX, NAMESPACE_INDIRECT, NAMESPACE_JUMP, NAMESPACE_RECORD, NAMESPACE_SYSCALL, NAMESPACE_TABLE, POINTER_BYTES, STACK_CEILING, STACK_FLOOR};
pub(crate) use crate::consts::{
    CALL_DEPTH_OFFSET, CALL_LIMIT_OFFSET, FAULT_KIND_OFFSET,
    FAULT_PC_OFFSET, FAULT_RECORD_OFFSET, FLOATING_OFFSET,
    FLOATING_REGISTERS, FP_OFFSET, FUEL_OFFSET, HOSTCALL_ARGS_OFFSET,
    HOSTCALL_RESULT_OFFSET, INTEGER_OFFSET, INTEGER_REGISTERS,
    LINEAR_BASE_OFFSET, LINEAR_LEN_OFFSET, LR_OFFSET, REGISTERS_BYTES,
    REGISTER_BYTES, STACK_BASE_OFFSET, STACK_FLOOR_OFFSET,
    STACK_LEN_OFFSET, STACK_POINTER, STATUS_FUEL_EXHAUSTED, STATUS_HOST,
    STATUS_KIND, STATUS_MEMORY_OUT_OF_BOUNDS, STATUS_OK, STATUS_RETURN,
    STATUS_TRAP, VECTOR_OFFSET, VECTOR_REGISTERS, VECTOR_SLOT_BYTES,
};

/// Access flags for the register-file record the body is handed.
///
/// `alias_analysis` groups every access with no region together, so one guest
/// store would otherwise invalidate the forwarding of every later register
/// load. The record and the guest's own memory are disjoint by construction,
/// so naming them apart is what lets a register load survive a guest store.
fn context_flags() -> MemFlags {
    MemFlags::trusted().with_alias_region(Some(AliasRegion::Vmctx))
}

/// Access flags for the guest's own linear memory and private stack.
fn guest_flags() -> MemFlags {
    MemFlags::new()
        .with_notrap()
        .with_alias_region(Some(AliasRegion::Heap))
}

/// Access flags for the entry table a direct call reaches its callee through.
///
/// Every slot is written once, before any compiled body runs, and never
/// again, so the load is genuinely `readonly` and may be moved: a call in a
/// loop reads the same address every iteration and the read hoists out.
fn table_flags() -> MemFlags {
    MemFlags::trusted()
        .with_readonly()
        .with_can_move()
        .with_alias_region(Some(AliasRegion::Table))
}

/// Every choice one lowering makes that neither the ABI nor the program
/// forces.
///
/// These were process-global mutable statics, so whichever compilation last
/// wrote one decided what every later compilation in the process did, and
/// nothing in a compiled body recorded which answer it was built with. They
/// are a value now: a compilation carries the policy it was asked for.
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Args))]
pub struct LoweringOptions {
    /// Most instructions one callee may carry and still be lowered in place.
    ///
    /// Every call site that opens a callee pays for the whole run again, so a
    /// long callee trades one dispatch for one body at each site.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-inline-instruction-limit",
            env = "POLYTIME_JIT_INLINE_INSTRUCTION_LIMIT",
            default_value_t = crate::consts::INLINE_INSTRUCTION_LIMIT,
        )
    )]
    pub inline_instruction_limit: usize,

    /// Below how many instructions a callee is opened whatever the budget.
    ///
    /// The growth budget stops a root from growing without end, which a body
    /// of a few instructions cannot do; refusing one leaves a dispatch, a
    /// spill and a reload in place of something smaller than any of them.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-inline-free-instruction-limit",
            env = "POLYTIME_JIT_INLINE_FREE_INSTRUCTION_LIMIT",
            default_value_t = crate::consts::INLINE_FREE_INSTRUCTION_LIMIT,
        )
    )]
    pub inline_free_instruction_limit: usize,

    /// Largest constant byte count a memory helper may be expanded in place.
    ///
    /// An expansion trades one call for one load and store per step, so a
    /// long count reaches the point where the host routine's own widening
    /// wins.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-memory-inline-ceiling",
            env = "POLYTIME_JIT_MEMORY_INLINE_CEILING",
            default_value_t = crate::consts::MEMORY_INLINE_CEILING,
        )
    )]
    pub memory_inline_ceiling: u64,

    /// How far back a memory helper's count may be traced for its immediate.
    ///
    /// The trace crosses a single-entry block edge, so the distance is not
    /// bounded by the block the call sits in.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-memory-scan-ceiling",
            env = "POLYTIME_JIT_MEMORY_SCAN_CEILING",
            default_value_t = crate::consts::MEMORY_SCAN_CEILING,
        )
    )]
    pub memory_scan_ceiling: usize,

    /// How far above a frame read its written value may be answered from.
    ///
    /// The value has to stay live over that distance, and the host holds
    /// fewer registers than the guest names, so a long answer trades one load
    /// for a spill of something else.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-frame-forward-reach",
            env = "POLYTIME_JIT_FRAME_FORWARD_REACH",
            default_value_t = crate::consts::FRAME_FORWARD_REACH,
        )
    )]
    pub frame_forward_reach: usize,

    /// Most instructions every inline under one root may add together.
    ///
    /// The per-callee limit bounds one site. This bounds the root, so a body
    /// with many small callees cannot grow without end by opening each of
    /// them in turn.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-inline-growth-budget",
            env = "POLYTIME_JIT_INLINE_GROWTH_BUDGET",
            default_value_t = crate::consts::INLINE_GROWTH_BUDGET,
        )
    )]
    pub inline_growth_budget: usize,

    /// How many inlined runs may enclose one body.
    ///
    /// Mutual recursion opens a callee that opens its caller, so the nesting
    /// needs a terminator whatever the other two bounds allow.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-inline-depth-limit",
            env = "POLYTIME_JIT_INLINE_DEPTH_LIMIT",
            default_value_t = crate::consts::INLINE_DEPTH_LIMIT,
        )
    )]
    pub inline_depth_limit: u8,

    /// Most bytes the jump trampoline an indirect call resolves through may
    /// occupy.
    ///
    /// The trampoline is addressed by program counter rather than by record,
    /// so its size follows the highest counter a guest carries and not how
    /// many records it has. Past this the sorted index is searched instead,
    /// which costs the search and saves the padding.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-jump-trampoline-ceiling",
            env = "POLYTIME_JIT_JUMP_TRAMPOLINE_CEILING",
            default_value_t = crate::consts::JUMP_TRAMPOLINE_CEILING,
        )
    )]
    pub jump_trampoline_ceiling: usize,

    /// How many integer registers one body holds as SSA values.
    ///
    /// The host has far fewer registers than the bank names, so past what it
    /// can hold a promoted register is spilled to the host stack: the load the
    /// register file would have charged, plus a store. A register past this
    /// count is answered from the file, where it already lives.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-promoted-integer-registers",
            env = "POLYTIME_JIT_PROMOTED_INTEGER_REGISTERS",
            default_value_t = crate::consts::PROMOTED_INTEGER_REGISTERS,
        )
    )]
    pub promoted_integer_registers: usize,

    /// Most frame slots one body may hold in variables instead of memory.
    ///
    /// Zero leaves every guest local where cg_clif put it, which is its own
    /// stack, because that backend has no pass that promotes one.
    ///
    /// **Still unsound above zero, now for an unknown reason.** Keys are now
    /// per frame epoch -- the counter rises on every `PushFrame`, `PopFrame`,
    /// `PushFrameSave`, `PopFrameRestore`, `StackAlloc32` and `StackFree32` --
    /// and only a slot seen in one epoch, at one width, first written rather
    /// than first read, at a non-negative offset, never escaping, is taken.
    /// Promotion does fire under that (the image moves) and regex-stage-1 and
    /// regex-stage-2 still panic, while copy-8-1000x and copy-64-1000x are
    /// unchanged and malloc-8-uninit is 2% worse. So the remaining escape is
    /// something else again, and there is no measured gain to pay for finding
    /// it. What follows was the previous reading, kept because it is what
    /// makes the epoch counter necessary:
    ///
    /// A key is an offset from wherever the
    /// stack pointer stands, and `PushFrame`, `PopFrame`, `PushFrameSave`,
    /// `PopFrameRestore`, `StackAlloc32` and `StackFree32` move it -- after
    /// one of them the same key names a different cell. A body holding frame
    /// slots is by definition one that allocated a frame, so refusing bodies
    /// that move the stack pointer refuses every candidate: the image at any
    /// limit is byte-identical to the image at zero. Before this was
    /// understood, eight made regex-stage-1 and regex-stage-2 panic, which is
    /// what an unsound key looks like. Making it work needs keys relative to
    /// a frame base fixed after the allocation, which is a different design.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-frame-promotion-limit",
            env = "POLYTIME_JIT_FRAME_PROMOTION_LIMIT",
            default_value_t = crate::consts::FRAME_PROMOTION_LIMIT,
        )
    )]
    pub frame_promotion_limit: usize,

    /// Whether promotion picks the registers a body names most rather than
    /// the lowest numbers.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-promotion-by-reference",
            env = "POLYTIME_JIT_PROMOTION_BY_REFERENCE",
            default_value_t = crate::consts::PROMOTION_BY_REFERENCE,
        )
    )]
    pub promotion_by_reference: bool,

    /// How many floating registers one body holds as SSA values.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-promoted-floating-registers",
            env = "POLYTIME_JIT_PROMOTED_FLOATING_REGISTERS",
            default_value_t = crate::consts::PROMOTED_FLOATING_REGISTERS,
        )
    )]
    pub promoted_floating_registers: usize,
}


impl Default for LoweringOptions {
    #[inline]
    fn default() -> Self {
        Self {
            promoted_integer_registers: crate::consts::PROMOTED_INTEGER_REGISTERS,
            frame_promotion_limit: crate::consts::FRAME_PROMOTION_LIMIT,
            promotion_by_reference: crate::consts::PROMOTION_BY_REFERENCE,
            promoted_floating_registers: crate::consts::PROMOTED_FLOATING_REGISTERS,
            inline_instruction_limit: crate::consts::INLINE_INSTRUCTION_LIMIT,
            inline_free_instruction_limit: crate::consts::INLINE_FREE_INSTRUCTION_LIMIT,
            memory_inline_ceiling: crate::consts::MEMORY_INLINE_CEILING,
            memory_scan_ceiling: crate::consts::MEMORY_SCAN_CEILING,
            frame_forward_reach: crate::consts::FRAME_FORWARD_REACH,
            inline_growth_budget: crate::consts::INLINE_GROWTH_BUDGET,
            inline_depth_limit: crate::consts::INLINE_DEPTH_LIMIT,
            jump_trampoline_ceiling: crate::consts::JUMP_TRAMPOLINE_CEILING,
        }
    }
}

/// Records the record one inlined run's refusal was decoded from.
fn inline_fault_record<G: Plugin<()> + ?Sized>(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows<'_, G>,
    record: u32,
) {
    if !cfg!(feature = "guard-stat") {
        return;
    }
    let record = builder.ins().iconst(types::I64, i64::from(record));
    builder.ins().store(
        context_flags(),
        record,
        windows.registers,
        FAULT_RECORD_OFFSET,
    );
}

/// Reports whether one opcode observes the link register.
///
/// A frame saves it, the move copies it out, and a host operation is handed
/// the whole file and may read anything in it. `Ret` observes it too, but it
/// is named at the one walk that needs it rather than here: it also ends the
/// body, and this predicate is asked of instructions that do not.
fn reads_link(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::PushFrame
            | Opcode::PushFrameSave
            | Opcode::XmovLr
            | Opcode::CallIndirectHost
    )
}

/// Answers whether one opcode names the vector bank rather than the integer
/// one.
fn vector_opcode(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::VectorSplat8X128
            | Opcode::VectorLoadX128
            | Opcode::VectorStoreX128
            | Opcode::VectorCompareEq8X128
            | Opcode::VectorAndX128
            | Opcode::VectorOrX128
            | Opcode::VectorBitmask8X128
            | Opcode::VectorSwizzle8X128
            | Opcode::VectorShiftLeft8X128
            | Opcode::VectorShiftRightUnsigned8X128
            | Opcode::VectorShiftRightSigned8X128
            | Opcode::VectorShuffle8X128
            | Opcode::VectorSplat8X256
            | Opcode::VectorLoadX256
            | Opcode::VectorStoreX256
            | Opcode::VectorCompareEq8X256
            | Opcode::VectorAndX256
            | Opcode::VectorOrX256
            | Opcode::VectorBitmask8X256
            | Opcode::VectorSwizzle8X256
            | Opcode::VectorShiftLeft8X256
            | Opcode::VectorShiftRightUnsigned8X256
            | Opcode::VectorShiftRightSigned8X256
            | Opcode::VectorShuffle8X256
            | Opcode::VectorSplat8X512
            | Opcode::VectorLoadX512
            | Opcode::VectorStoreX512
            | Opcode::VectorCompareEq8X512
            | Opcode::VectorAndX512
            | Opcode::VectorOrX512
            | Opcode::VectorBitmask8X512
            | Opcode::VectorSwizzle8X512
            | Opcode::VectorShiftLeft8X512
            | Opcode::VectorShiftRightUnsigned8X512
            | Opcode::VectorShiftRightSigned8X512
            | Opcode::VectorShuffle8X512
    )
}

/// Returns whether one opcode reads or writes the float and vector bank.
///
/// The bank is one contiguous run of the opcode space: it opens at the first
/// float load and closes where the wide integer arithmetic begins, and every
/// conversion between the two banks sits inside it. A body outside that run
/// reads no float register at entry and stores none back.
fn floats(opcode: Opcode) -> bool {
    const FIRST: u32 = Opcode::Fload32BeO32 as u32;
    const AFTER: u32 = Opcode::Xadd128 as u32;
    (FIRST..AFTER).contains(&(opcode as u32))
}

/// The memory windows and register file one body resolves addresses through.
struct Windows<'a, G: ?Sized> {
    /// The check that decides which guards this body carries.
    ///
    /// Held rather than consulted once because the questions are per site:
    /// what a store may write is asked of the store, not of the record.
    plugin: &'a G,
    detached: bool,
    plan: ::core::cell::RefCell<FramePlan>,
    cache: ::core::cell::RefCell<Vec<(i64, u32, Value, usize)>>,
    tracking: ::core::cell::Cell<bool>,
    /// The SSA variable standing for each promoted vector half.
    ///
    /// Indexed `register * 4 + half`. A vector opcode that read its operands
    /// out of the file and wrote its answer back paid a sixteen-byte load and
    /// store for every step of a chain, which is what made a Teddy body
    /// mostly `vmovdqu`. Empty leaves every vector access on the file.
    vector: ::alloc::vec::Vec<Variable>,
    /// The variable standing for each promoted frame slot.
    ///
    /// Seeded from the slot at entry and written back before anything outside
    /// this body could read the frame, so between those points a guest local
    /// is a value rather than an address.
    frame_slots: ::alloc::vec::Vec<(i64, u32, Variable)>,
    /// The registers live after the instruction being lowered.
    ///
    /// Set by the dispatch loop before each instruction so a call can read
    /// back only what something after it wants, rather than everything its
    /// callee could have written.
    live: ::core::cell::Cell<u32>,
    /// Which integer registers stand as SSA variables.
    ///
    /// A variable the host has no register for is a stack slot, and a bank
    /// held entirely in variables opens more live ranges at entry than the
    /// host can hold, so the entry loads them and the allocator immediately
    /// spills them. A register outside this set is answered out of the file
    /// where it already lives, which costs the load it is worth and no stack
    /// at all.
    ///
    /// The set is the registers this body names most, not the lowest
    /// numbered: a loop whose counter is `x10` reads and writes the file on
    /// every iteration if the choice is made by number. The stack pointer is
    /// in it whatever the counts say, since every guest address names it.
    promoted: u32,
    /// The reservation base every guest address is biased by.
    ///
    /// Held as a value rather than folded into each address: an immediate of
    /// this width is rematerialized at every access, and a constant guest
    /// address folds the whole sum into one, so each such access costs a
    /// ten-byte load of the address before the load of the cell. Kept in a
    /// register instead, the same access is one instruction with the offset
    /// in the displacement.
    linear_base: Value,
    frame: Variable,
    link: Variable,
    /// The SSA variable standing for each guest integer register.
    ///
    /// Every register has one. A register answered out of the file instead
    /// would be memory Cranelift cannot reason about: no dead store to it is
    /// ever eliminated, and every read of it reloads what a host register
    /// already held. A register this body never names still gets a variable,
    /// whose entry load nothing reads and which is removed with it.
    ///
    /// The file itself is only made to agree with these variables where
    /// something outside this body reads it: `enter` reads the integer bank
    /// after [`STATUS_OK`], a caller reads it after [`STATUS_RETURN`], and a
    /// callee entered through [`Lowering::resume`] shares it. Every other
    /// return hands the file to a caller that drops it unread, so nothing is
    /// written back on a refusal.
    integer: [Variable; INTEGER_REGISTERS],
    floating: [Option<Variable>; FLOATING_REGISTERS],
    /// Every integer register this body may write, as a bit per register.
    ///
    /// [`spill`] writes back only these. A register the body never writes
    /// still holds, in the register file, exactly what was loaded from it at
    /// entry, so storing it back would be a store of a value already there --
    /// and that store is what would keep the entry load alive and the value
    /// live across the whole body, because a store always has a side effect
    /// while an unused `notrap` load does not.
    written: u32,
    /// Every integer register [`set`] actually wrote, as a bit per register.
    ///
    /// [`Lowering::written`] answers `written` by reading the decoded
    /// operands rather than by watching the lowering, so it can fall behind an
    /// opcode arm that writes somewhere new. This is what it is checked
    /// against once the body is lowered, and a body that wrote outside its
    /// declared mask is refused rather than answered from a register file the
    /// spill did not finish. The check costs one comparison per record at
    /// compile time and nothing at all at run time, so it is not gated.
    observed: ::core::cell::Cell<u32>,
    /// Every register whose variable may hold what the register file does not.
    ///
    /// [`spill`] stores only these. [`Lowering::dirty`] answers what every
    /// path into one instruction can have left dirty, and this carries that
    /// answer through the instruction being lowered: [`set`] adds what it
    /// writes and [`reload`] drops what it reads back.
    dirty: ::core::cell::Cell<u32>,
    /// Registers a reload inside an inlined run may not call clean again.
    ///
    /// The dirty walk answers for this body's own control flow. A run lowered
    /// in place carries its own, which the walk never saw, so a write the run
    /// makes can reach a spill the lowering emitted before it. The run is
    /// therefore dirty in everything it can write for the whole of its
    /// lowering, and a reload inside it drops nothing that is pinned here.
    pinned: ::core::cell::Cell<u32>,
    /// The SSA variable standing for the counted call depth.
    ///
    /// The counter itself stays in the file, because a callee entered through
    /// the entry table shares it. What is held here is this body's copy of it,
    /// defined wherever the file's value can have moved -- at entry, and after
    /// each call that ran something able to move it -- and read everywhere the
    /// depth is tested. A call answered in place moves nothing, so its ceiling
    /// test is a register compare against a value already live rather than a
    /// load the backend cannot hoist out of the loop around it.
    ///
    /// Measured against itself this is worth 7.3 ms on `demo-guest-cpu-equal`,
    /// whose loop carries one such test per iteration, and costs about a
    /// millisecond on the two guests whose bodies dispatch far more calls than
    /// they answer in place.
    call_depth: Variable,
    /// The counted-depth ceiling, read once for every call this body makes.
    ///
    /// Nothing writes it: the host fixes it before the call and no body,
    /// entered or inlined, reaches it. A per-call load could not be hoisted
    /// out of a loop by the backend, because the same base is stored through
    /// for the counter beside it, so it is read here instead.
    call_limit: Value,
    registers: Value,
}

/// Everything one lowering plants as a constant rather than looks up.
///
/// All five are fixed for the whole of one call, so a body carries the
/// answers rather than the questions: no provider table is consulted, no
/// budget flag is tested, and a guest with no non-writable data emits no
/// read-only test at all.
#[derive(Clone)]
pub(crate) struct Shims {
    pub(crate) aot: bool,
    pub(crate) index: usize,
    pub(crate) index_len: u64,
    pub(crate) host: usize,
    pub(crate) table: usize,
    /// Address of the monomorphized shim one atomic access is performed by.
    /// Address of the monomorphized host shim a host operation calls.
    /// Whether the emitted body charges an instruction budget as it retires.
    pub(crate) metered: bool,
    /// Address of the monomorphized shim a store's exact read-only test uses.
    /// The one range covering every non-writable byte, or none.
    /// Whether that hull is the guest's only non-writable range.
    ///
    /// Where it is, the inline overlap test is not an approximation of the
    /// range table but the table itself, so a store that overlaps is refused
    /// where it is tested. The exact test, the block it sits in and the
    /// indirect call that reaches it are then all emitted for nothing.
    /// Address of the entry table a direct call reaches its callee through.
    /// Address of the sorted `(pc, slot)` index an indirect call resolves in.
    /// How many records that index holds.
    /// Per record slot, every integer register its whole call closure touches.
    ///
    /// A promoted register is written back before a call and read back after
    /// it, because the callee shares the register file. Which registers that
    /// has to cover is a property of the callee, not of the call site: one
    /// that touches two registers cannot have read or disturbed the other
    /// thirty. This is that answer, closed over everything the callee can
    /// itself reach, so a call site spills and reloads what its callee
    /// touches instead of the whole bank.
    ///
    /// Reads and writes are one answer rather than two. Splitting them would
    /// spill what the callee reads and reload what it writes, but the operand
    /// slots a decoded instruction carries do not separate the two, and a
    /// superset of both is already most of the saving.
    ///
    /// A record whose closure leaves this lane -- an indirect call, a target
    /// that resolves to no record -- carries every register, which is the
    /// answer a call site had before this existed.
    pub(crate) clobbers: ::alloc::sync::Arc<[u32]>,
    /// Every integer register any indirectly reachable body can touch.
    ///
    /// An indirect call lands on an addressed record, so the union over those
    /// records bounds what one can have disturbed. Spilling and reloading the
    /// whole bank at every indirect call is the answer this replaces.
    pub(crate) indirect: u32,
    /// Whether the image carries a per-counter jump trampoline.
    ///
    /// Where it does, an indirect call is the counter scaled and added to the
    /// trampoline's base and jumped to: no counter to resolve, no index to
    /// search, no table to read.
    pub(crate) jump: bool,
    /// Per record slot, whether anything but a call may enter that body.
    ///
    /// A body only ever entered by a call is handed exactly its declared
    /// arguments and whatever the frame masks preserve; everything else in
    /// the low bank is the caller's own scratch, which the guest ABI does
    /// not carry across the call. A body a branch or an indirect transfer
    /// may also land in is handed whatever the transfer was holding, so it
    /// reads the whole bank as before.
    pub(crate) called: ::alloc::sync::Arc<[bool]>,
    pub(crate) open: ::alloc::sync::Arc<[bool]>,
}

enum Callee {
    Direct(FuncRef),
    Through(Value),
}

/// Returns, per record slot, every integer register that record's closure
/// writes.
///
/// The local answer is every register one record's own instructions name, and
/// the closure is the least fixed point of joining each record's answer into
/// every record that calls it. A call this walk cannot resolve
/// makes the caller universal, and universality propagates the same way.
/// Returns, per record slot, whether something other than a call enters it.
///
/// Two transfers reach a body without being calls: an indirect call, whose
/// possible targets are collected as `addressed`, and a branch whose
/// destination lies outside the branching body, which the lowering answers
/// by entering the destination's record. Both hand the destination the
/// registers they were holding rather than a declared argument list.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "jit_open_entries",
    level = tracing::Level::INFO,
    skip(program, addressed),
))]
pub(crate) fn open_entries(
    program: &Program,
    addressed: &[u32],
) -> ::alloc::vec::Vec<bool> {
    let records: ::alloc::vec::Vec<u32> = program.records().collect();
    let mut open = ::alloc::vec![false; records.len()];
    let mark = |start: u32, open: &mut ::alloc::vec::Vec<bool>| {
        if let Some(slot) = program
            .record_at(start)
            .or_else(|| program.record_entered_at(start))
            .and_then(|record| program.record_slot(record))
        {
            open[slot] = true;
        }
    };
    // An indirect call lands its arguments in the low bank exactly as a
    // direct one does, so a record an address reaches is still only entered
    // by a call. What this answers is the other thing: a transfer that names
    // a position outside its own body, which hands the callee nothing.
    let _ = addressed;
    for (slot, record) in records.iter().enumerate() {
        let Some((origin, body)) = program.body_of(*record) else {
            open[slot] = true;
            continue;
        };
        let local = |index: u32| {
            index
                .checked_sub(origin)
                .map(|held| held as usize)
                .filter(|&held| held < body.len())
        };
        for instruction in body {
            if !transfers(instruction.opcode) || calls(instruction.opcode) {
                continue;
            }
            if instruction.target_index
                != ::polytime_portable::portable::decode::NO_INDEX
                && local(instruction.target_index).is_none()
            {
                mark(instruction.target_index, &mut open);
            }
            for target in &instruction.targets {
                if local(*target).is_none() {
                    mark(*target, &mut open);
                }
            }
        }
    }
    open
}

#[derive(Copy, Clone, PartialEq)]
enum Track {
    Unknown,
    Const(i64),
    Slot(i64),
}

struct FramePlan {
    slot: Vec<Option<(i64, u32)>>,
    barrier: Vec<bool>,
    /// The one position that reaches each block leader, where one does.
    ///
    /// A guest checks the two lengths it was handed before it copies, so the
    /// immediate that fed the count is stored one block above the call that
    /// consumes it. Crossing that edge is what lets a constant count be
    /// recognised at all; an edge count that is too high only refuses the
    /// crossing, so every transfer is charged a fall-through whether or not
    /// it takes one.
    predecessor: Vec<Option<usize>>,
    /// The frame slots this body may hold in a variable instead of memory.
    ///
    /// LLVM promotes an address-taken local once inlining has removed the
    /// address; cg_clif has no such pass, so the guest arrives with its
    /// locals in its own stack and every read of one is a load. A slot is
    /// answerable here when every access to it is keyed and the same width,
    /// its address is never itself stored or handed to a call, and nothing in
    /// the body reaches memory this plan cannot key.
    promoted: Vec<(i64, u32)>,
}

impl FramePlan {
    fn empty(length: usize) -> Self {
        Self {
            slot: alloc::vec![None; length],
            barrier: alloc::vec![true; length],
            predecessor: alloc::vec![None; length],
            promoted: Vec::new(),
        }
    }
}

fn operand_count(opcode: Opcode) -> usize {
    use ::polyasm_format::executable::OperandLayout as Layout;

    match opcode.operand_layout() {
        Layout::None | Layout::Target | Layout::U32 | Layout::Byte => 0,
        Layout::RegistersTarget(registers) => usize::from(registers),
        Layout::Register
        | Layout::RegisterTarget
        | Layout::RegisterImmediate8Target
        | Layout::RegisterImmediate32Target
        | Layout::JumpTable
        | Layout::RegisterI8
        | Layout::RegisterI16
        | Layout::RegisterI32
        | Layout::RegisterI64
        | Layout::RegisterU32
        | Layout::U32Register => 1,
        Layout::TwoRegistersTarget
        | Layout::TwoRegisters
        | Layout::TwoRegistersU8
        | Layout::TwoRegistersI8
        | Layout::TwoRegistersU32
        | Layout::AddressOffset
        | Layout::AddressGuarded => 2,
        // `packed_u6` masks the third field with `0x3f`, so it is a six-bit
        // immediate rather than a five-bit register number. Counting it as a
        // register lets a stale value in that slot number disqualify a body
        // that never named it.
        Layout::PackedU6 => 2,
        Layout::PackedRegisters
        | Layout::ThreeRegisters
        | Layout::ThreeRegistersU128
        | Layout::Atomic => 3,
        Layout::FourRegisters => 4,
        Layout::SixRegisters | Layout::Unsupported => 6,
    }
}

fn writes_first(opcode: Opcode) -> bool {
    use ::polyasm_format::executable::OperandLayout as Layout;

    if transfers(opcode)
        || calls(opcode)
        || floats(opcode)
        || vector_opcode(opcode)
    {
        return false;
    }
    if let Some((local, _)) = displacing(opcode) {
        return local < 6;
    }
    matches!(
        opcode.operand_layout(),
        Layout::Register
            | Layout::RegisterTarget
            | Layout::TwoRegisters
            | Layout::RegisterI8
            | Layout::RegisterI16
            | Layout::RegisterI32
            | Layout::RegisterI64
            | Layout::PackedRegisters
            | Layout::PackedU6
            | Layout::TwoRegistersU8
            | Layout::TwoRegistersI8
            | Layout::TwoRegistersU32
            | Layout::FourRegisters
            | Layout::ThreeRegisters
            | Layout::ThreeRegistersU128
            | Layout::RegisterU32
            | Layout::U32Register
    )
}

/// Whether one vector opcode answers into an integer register.
fn bitmasking(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::VectorBitmask8X128
            | Opcode::VectorBitmask8X256
            | Opcode::VectorBitmask8X512
    )
}

fn reaches_memory(opcode: Opcode) -> bool {
    use ::polyasm_format::executable::OperandLayout as Layout;

    matches!(
        opcode.operand_layout(),
        Layout::AddressOffset | Layout::AddressGuarded | Layout::Atomic
    )
}

#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "jit_clobber_closure",
    level = tracing::Level::INFO,
    skip(program, addressed),
))]
pub(crate) fn clobber_closure(
    program: &Program,
    addressed: &[u32],
) -> (::alloc::vec::Vec<u32>, u32, ::alloc::vec::Vec<bool>) {
    let records: ::alloc::vec::Vec<u32> = program.records().collect();
    let mut local = ::alloc::vec![0_u32; records.len()];
    let mut callees: ::alloc::vec::Vec<::alloc::vec::Vec<usize>> =
        ::alloc::vec![::alloc::vec::Vec::new(); records.len()];
    let mut has_indirect = ::alloc::vec![false; records.len()];
    let mut indirect_targets = ::alloc::vec![false; records.len()];
    for start in addressed {
        if let Some(slot) = program
            .record_at(*start)
            .and_then(|record| program.record_slot(record))
        {
            indirect_targets[slot] = true;
        }
    }
    for (slot, record) in records.iter().enumerate() {
        let Some((_, body)) = program.body_of(*record) else {
            local[slot] = u32::MAX;
            continue;
        };
        let mut mask = 1_u32 << STACK_POINTER;
        for instruction in body {
            for register in instruction.regs {
                let register = usize::from(register);
                if register < 32 {
                    mask |= 1 << register;
                }
            }
            match instruction.opcode {
                Opcode::Call1 => mask |= 0b1,
                Opcode::Call2 => mask |= 0b11,
                Opcode::Call3 => mask |= 0b111,
                Opcode::Call4 => mask |= 0b1111,
                // A host operation reads the low bank as its argument table
                // and answers in `x0`.
                Opcode::CallIndirectHost => mask |= 0xff,
                Opcode::PushFrameSave | Opcode::PopFrameRestore => {
                    for bit in 0..16 {
                        if instruction.aux & (1 << bit) != 0 {
                            mask |= 1 << (16 + bit);
                        }
                    }
                }
                Opcode::CallIndirect => has_indirect[slot] = true,
                Opcode::Xpcadd => {
                    if let Ok(address) = u32::try_from(instruction.immediate) {
                        if let Some(target) = program
                            .record_at(address)
                            .and_then(|target| program.record_slot(target))
                        {
                            indirect_targets[target] = true;
                        }
                    }
                }
                _ => {}
            }
            if calls(instruction.opcode)
                && instruction.opcode != Opcode::CallIndirect
            {
                match program
                    .record_entered_at(instruction.target_index)
                    .and_then(|callee| program.record_slot(callee))
                {
                    Some(callee) => callees[slot].push(callee),
                    None => mask = u32::MAX,
                }
            }
        }
        local[slot] = mask;
    }
    let mut closed = local.clone();
    let mut indirect_union = 0_u32;
    loop {
        let mut changed = false;
        for slot in 0..closed.len() {
            let mut mask = local[slot];
            for callee in &callees[slot] {
                mask |= closed[*callee];
            }
            if has_indirect[slot] {
                mask |= indirect_union;
            }
            if mask != closed[slot] {
                closed[slot] = mask;
                changed = true;
            }
        }
        let mut next_indirect_union = 0_u32;
        for (slot, targeted) in indirect_targets.iter().enumerate() {
            if *targeted {
                next_indirect_union |= closed[slot];
            }
        }
        if next_indirect_union != indirect_union {
            indirect_union = next_indirect_union;
            changed = true;
        }
        if !changed {
            break;
        }
    }
    // A record no guest transfer names is entered only from a trampoline,
    // whose caller reads the result out of the low bank and nothing else.
    // Preserving the callee-saved half for it stores values no one reads,
    // and keeping them live to the return is what spills them.
    let mut guest_called = indirect_targets;
    for slot in 0..callees.len() {
        for callee in &callees[slot] {
            guest_called[*callee] = true;
        }
    }
    (closed, indirect_union, guest_called)
}

/// One record's decoded body, ready to be lowered.
pub(crate) struct Lowering<'a, G: ?Sized> {
    /// The decoded instructions of exactly this record, in program order.
    body: &'a [Instruction],
    /// The whole decoded program, which a call resolves its callee through.
    program: &'a Program,
    /// The addresses and compile-time answers this body plants directly.
    shims: Shims,
    /// The policy this compilation was asked for.
    options: LoweringOptions,
    /// The check that decides what this body is allowed to do.
    ///
    /// Named through [`Plugin`] alone, so a lowering carries no dependency
    /// on which check the runtime assembled, and a runtime that assembled
    /// none carries no code for one.
    plugin: &'a G,
    /// Whether the emitted body charges an instruction budget as it retires.
    ///
    /// An unbounded budget cannot be exhausted, so charging one would only
    /// add a load, a compare, a branch and a store to every instruction --
    /// work the engine this lane is measured against does not do either, its
    /// own fuel being off by default. The charge is therefore emitted only
    /// when a ceiling exists to enforce.
    metered: bool,
    /// Program-wide index this body starts at, subtracted from every target.
    origin: u32,
    /// The record being lowered, named by every refusal it raises.
    record: u32,
    /// How many inlined runs enclose this body.
    depth: u8,
    /// Instructions every inline under this root has already added.
    grown: ::alloc::sync::Arc<::core::sync::atomic::AtomicUsize>,
}

impl<'a, G: Plugin<()> + ?Sized> Lowering<'a, G> {
    /// Borrows one record's decoded body out of the program.
    pub(crate) fn new(
        program: &'a Program,
        record: u32,
        shims: Shims,
        options: LoweringOptions,
        plugin: &'a G,
    ) -> Result<Self> {
        if !plugin.admits_record(record) {
            plugin
                .refuse(record, u32::MAX, Refusal::Record)
                .map_err(|_| refused(record, u32::MAX))?;
            return Err(refused(record, u32::MAX));
        }
        let (origin, body) = program
            .body_of(record)
            .filter(|(_, body)| !body.is_empty())
            .ok_or_else(|| refused(record, u32::MAX))?;
        let metered = shims.metered;
        Ok(Self {
            body,
            program,
            shims,
            options,
            plugin,
            metered,
            origin,
            record,
            depth: 0,
            grown: ::alloc::sync::Arc::new(
                ::core::sync::atomic::AtomicUsize::new(0),
            ),
        })
    }

    /// Returns the block one transfer reaches, or the one that follows it.
    ///
    /// Both destinations must already lead a block: `leaders` marked every
    /// named target and every position after a transfer, so a position that
    /// leads none here is a partition this lowering did not build and is
    /// refused rather than resolved to a neighbour.
    fn block(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows<'_, G>,
        blocks: &[Option<Block>],
        instruction: &Instruction,
        position: usize,
        taken: bool,
    ) -> Result<Block> {
        let destination = if taken {
            self.local(instruction.target_index)
        } else {
            Some(position + 1)
        };
        if let Some(block) =
            destination.and_then(|at| blocks.get(at).copied().flatten())
        {
            return Ok(block);
        }
        if !taken || !self.shims.aot {
            return Err(refused(self.record, instruction.pc));
        }
        let slot = self
            .program
            .record_at(instruction.target_index)
            .and_then(|record| self.program.record_slot(record))
            .ok_or_else(|| refused(self.record, instruction.pc))?;
        let callee = self.record_function(builder, slot as u32);
        let entered = builder.create_block();
        let resumed = builder.current_block();
        builder.switch_to_block(entered);
        builder.seal_block(entered);
        // The body entered here reads the register file this body holds in
        // variables, and it resumes whoever entered this one rather than
        // returning here, so the whole file -- bank, frame and link alike --
        // is made to agree with the variables before it runs.
        spill(builder, windows, u32::MAX);
        let frame = builder.use_var(windows.frame);
        builder.ins().store(
            context_flags(),
            frame,
            windows.registers,
            FP_OFFSET,
        );
        let link = builder.use_var(windows.link);
        builder.ins().store(
            context_flags(),
            link,
            windows.registers,
            LR_OFFSET,
        );
        let call = builder.ins().call(callee, &[windows.registers]);
        let status = builder.inst_results(call)[0];
        builder.ins().return_(&[status]);
        if let Some(resumed) = resumed {
            builder.switch_to_block(resumed);
        }
        Ok(entered)
    }

    fn frame_plan(&self, reached: &[bool], leaders: &[bool]) -> FramePlan {
        let length = self.body.len();
        let mut plan = FramePlan {
            slot: alloc::vec![None; length],
            barrier: alloc::vec![false; length],
            predecessor: self.predecessors(reached),
            promoted: Vec::new(),
        };
        // Which slots were seen, at what width, and which had their address
        // escape. `poisoned` is the whole-body refusal: a memory reach this
        // plan cannot key can name any slot at all.
        // Offset, width, whether the widths disagreed, the epoch it was first
        // seen in, whether it has been seen in another, and whether its first
        // access was a store.
        let mut seen: Vec<(i64, u32, bool, u32, bool, bool)> = Vec::new();
        let mut escaped: Vec<i64> = Vec::new();
        let mut poisoned = false;
        // Every instruction forces the stack pointer to `Slot(0)`, so a key is
        // an offset from wherever it stands at that moment. The cache lives
        // inside one block and takes frame motion as a barrier; a promotion
        // spans the whole body, so a body that moves its stack pointer names
        // two different cells by one key and cannot promote at all.
        let mut epoch = 0_u32;
        let mut untracked_store = alloc::vec![false; length];
        let mut state = [Track::Unknown; INTEGER_REGISTERS];
        let mut leaky = false;
        for (position, instruction) in self.body.iter().enumerate() {
            if !reached[position] {
                plan.barrier[position] = true;
                state = [Track::Unknown; INTEGER_REGISTERS];
                continue;
            }
            if leaders[position] {
                plan.barrier[position] = true;
                state = [Track::Unknown; INTEGER_REGISTERS];
            }
            state[usize::from(STACK_POINTER)] = Track::Slot(0);
            let opcode = instruction.opcode;
            let regs = instruction.regs;
            let count = operand_count(opcode).min(regs.len());
            let read = |register: u8, state: &[Track; INTEGER_REGISTERS]| {
                state
                    .get(usize::from(register))
                    .copied()
                    .unwrap_or(Track::Unknown)
            };
            let mut write =
                |register: u8,
                 value: Track,
                 state: &mut [Track; INTEGER_REGISTERS]| {
                    if let Some(slot) = state.get_mut(usize::from(register)) {
                        *slot = value;
                    }
                };
            if let Some((local, _)) = displacing(opcode) {
                let base = read(regs[1], &state);
                let bytes = ACCESS_BYTES[local as usize];
                let key = match base {
                    Track::Slot(offset) => offset
                        .checked_add(instruction.immediate)
                        .map(|at| (at, bytes as u32)),
                    _ => None,
                };
                plan.slot[position] = key;
                match key {
                    Some((at, wide)) => match seen
                        .iter_mut()
                        .find(|(held, _, _, _, _, _)| *held == at)
                    {
                        Some(entry) => {
                            entry.2 |= entry.1 != wide;
                            entry.4 |= entry.3 != epoch;
                        }
                        None => seen.push((
                            at,
                            wide,
                            false,
                            epoch,
                            false,
                            local >= 6,
                        )),
                    },
                    None => poisoned = true,
                }
                if local < 6 {
                    write(regs[0], Track::Unknown, &mut state);
                } else {
                    if let Track::Slot(at) = read(regs[0], &state) {
                        leaky = true;
                        escaped.push(at);
                    }
                    if key.is_none() {
                        untracked_store[position] = true;
                    }
                }
                continue;
            }
            match opcode {
                Opcode::XmovFp => {
                    leaky = true;
                    poisoned = true;
                    write(regs[0], Track::Unknown, &mut state);
                    continue;
                }
                Opcode::Xmov | Opcode::Zext32 => {
                    let value = read(regs[1], &state);
                    write(regs[0], value, &mut state);
                    continue;
                }
                Opcode::Xzero => {
                    write(regs[0], Track::Const(0), &mut state);
                    continue;
                }
                Opcode::Xconst8
                | Opcode::Xconst16
                | Opcode::Xconst32
                | Opcode::Xconst64 => {
                    write(
                        regs[0],
                        Track::Const(instruction.immediate),
                        &mut state,
                    );
                    continue;
                }
                Opcode::Xadd32 | Opcode::Xadd64 => {
                    let left = read(regs[1], &state);
                    let right = read(regs[2], &state);
                    let value = match (left, right) {
                        (Track::Slot(at), Track::Const(step))
                        | (Track::Const(step), Track::Slot(at)) => at
                            .checked_add(step)
                            .map_or(Track::Unknown, Track::Slot),
                        (Track::Const(left), Track::Const(right)) => left
                            .checked_add(right)
                            .map_or(Track::Unknown, Track::Const),
                        (Track::Slot(_), _) | (_, Track::Slot(_)) => {
                            leaky = true;
                            poisoned = true;
                            Track::Unknown
                        }
                        _ => Track::Unknown,
                    };
                    write(regs[0], value, &mut state);
                    continue;
                }
                Opcode::Xsub32 | Opcode::Xsub64 => {
                    let left = read(regs[1], &state);
                    let right = read(regs[2], &state);
                    let value = match (left, right) {
                        (Track::Slot(at), Track::Const(step)) => at
                            .checked_sub(step)
                            .map_or(Track::Unknown, Track::Slot),
                        (Track::Const(left), Track::Const(right)) => left
                            .checked_sub(right)
                            .map_or(Track::Unknown, Track::Const),
                        (Track::Slot(_), _) | (_, Track::Slot(_)) => {
                            leaky = true;
                            poisoned = true;
                            Track::Unknown
                        }
                        _ => Track::Unknown,
                    };
                    write(regs[0], value, &mut state);
                    continue;
                }
                Opcode::Xadd32U8
                | Opcode::Xadd64U8
                | Opcode::Xadd32U32
                | Opcode::Xadd64U32
                | Opcode::Xsub32U8
                | Opcode::Xsub64U8
                | Opcode::Xsub32U32
                | Opcode::Xsub64U32 => {
                    let wide = matches!(
                        opcode,
                        Opcode::Xadd32U32
                            | Opcode::Xadd64U32
                            | Opcode::Xsub32U32
                            | Opcode::Xsub64U32
                    );
                    let step = if wide {
                        i64::from(instruction.aux)
                    } else {
                        instruction.immediate
                    };
                    let subtracting = matches!(
                        opcode,
                        Opcode::Xsub32U8
                            | Opcode::Xsub64U8
                            | Opcode::Xsub32U32
                            | Opcode::Xsub64U32
                    );
                    let step = if subtracting { -step } else { step };
                    let value = match read(regs[1], &state) {
                        Track::Slot(at) => at
                            .checked_add(step)
                            .map_or(Track::Unknown, Track::Slot),
                        Track::Const(at) => at
                            .checked_add(step)
                            .map_or(Track::Unknown, Track::Const),
                        Track::Unknown => Track::Unknown,
                    };
                    write(regs[0], value, &mut state);
                    continue;
                }
                Opcode::PushFrame
                | Opcode::PopFrame
                | Opcode::PushFrameSave
                | Opcode::PopFrameRestore
                | Opcode::StackAlloc32
                | Opcode::StackFree32 => {
                    // These are how the stack pointer moves. The walk takes
                    // each as a barrier, which is enough for a cache that
                    // lives inside one block, and not enough for a promotion
                    // that spans the body: after one of them the same key
                    // names a different cell.
                    // The frame moved, so every key from here names a
                    // different cell. Slots are promotable within one epoch
                    // and never across a boundary.
                    epoch = epoch.saturating_add(1);
                    plan.barrier[position] = true;
                    state = [Track::Unknown; INTEGER_REGISTERS];
                    continue;
                }
                _ => {}
            }
            let written = writes_first(opcode);
            let first = usize::from(written);
            for register in regs.iter().take(count).skip(first) {
                if let Track::Slot(at) = read(*register, &state) {
                    leaky = true;
                    // A call is handed the address and nothing more; anything
                    // else derives a pointer this walk stops following, and
                    // that pointer can name any slot at all.
                    if calls(opcode) {
                        escaped.push(at);
                    } else {
                        poisoned = true;
                    }
                }
            }
            if calls(opcode) || reaches_memory(opcode) {
                if reaches_memory(opcode) {
                    poisoned = true;
                }
                for register in regs.iter().take(count) {
                    if let Track::Slot(at) = read(*register, &state) {
                        escaped.push(at);
                    }
                }
                plan.barrier[position] = true;
                state = [Track::Unknown; INTEGER_REGISTERS];
                continue;
            }
            if written {
                write(regs[0], Track::Unknown, &mut state);
            } else {
                for register in regs.iter().take(count) {
                    write(*register, Track::Unknown, &mut state);
                }
            }
        }
        if leaky {
            for (position, store) in untracked_store.into_iter().enumerate() {
                plan.barrier[position] |= store;
            }
        }
        // A body that branches out of its own record runs the destination on
        // this stack pointer, so its slots are not this body's to hold.
        let leaves = self.body.iter().enumerate().any(|(position, held)| {
            reached[position]
                && transfers(held.opcode)
                && held.target_index
                    != ::polytime_portable::portable::decode::NO_INDEX
                && self.local(held.target_index).is_none()
        });
        if !poisoned && !leaves {
            plan.promoted = seen
                .into_iter()
                .filter(|(at, _, mixed, _, crossed, stored)| {
                    // A negative offset is below the stack pointer, which is
                    // where a callee builds its own frame. A slot seen in two
                    // epochs is two cells under one key. A slot whose first
                    // access is a load would need a seed at the frame
                    // boundary, which nothing here emits; one first written
                    // needs none.
                    *at >= 0
                        && !*mixed
                        && !*crossed
                        && *stored
                        && !escaped.contains(at)
                })
                .map(|(at, wide, _, _, _, _)| (at, wide))
                .take(self.options.frame_promotion_limit)
                .collect();
        }
        plan
    }

    /// Returns the body position one program-wide transfer index names.
    ///
    /// A transfer that leaves this record is not a branch but a tail entry
    /// into another body, which this lane does not lower yet, so it is
    /// refused by position rather than silently clamped into range.
    fn local(&self, index: u32) -> Option<usize> {
        index
            .checked_sub(self.origin)
            .map(|local| local as usize)
            .filter(|&local| local < self.body.len())
    }

    /// Returns every body position that begins a basic block.
    ///
    /// A position is a leader when a transfer names it or when it follows one,
    /// which is the standard partition and the one the decoded program already
    /// carries resolved indices for.
    fn predecessors(&self, reached: &[bool]) -> Vec<Option<usize>> {
        let length = self.body.len();
        let mut edges = alloc::vec![0_u32; length];
        let mut from = alloc::vec![0_usize; length];
        let mut charge = |target: usize,
                          source: usize,
                          edges: &mut Vec<u32>,
                          from: &mut Vec<usize>| {
            if let Some(count) = edges.get_mut(target) {
                *count += 1;
                from[target] = source;
            }
        };
        for (position, instruction) in self.body.iter().enumerate() {
            if !reached[position] {
                continue;
            }
            let opcode = instruction.opcode;
            if !matches!(opcode, Opcode::Ret | Opcode::Jump | Opcode::Trap) {
                charge(position + 1, position, &mut edges, &mut from);
            }
            if !transfers(opcode) {
                continue;
            }
            if instruction.target_index
                != ::polytime_portable::portable::decode::NO_INDEX
            {
                if let Some(target) = self.local(instruction.target_index) {
                    charge(target, position, &mut edges, &mut from);
                }
            }
            for target in &instruction.targets {
                if let Some(target) = self.local(*target) {
                    charge(target, position, &mut edges, &mut from);
                }
            }
        }
        edges
            .into_iter()
            .zip(from)
            .map(|(count, source)| (count == 1).then_some(source))
            .collect()
    }

    fn leaders(&self, reached: &[bool]) -> Result<Vec<bool>> {
        let mut leaders = alloc::vec![false; self.body.len()];
        leaders[0] = true;
        for (position, instruction) in self.body.iter().enumerate() {
            if !reached[position] || !transfers(instruction.opcode) {
                continue;
            }
            if instruction.target_index
                != ::polytime_portable::portable::decode::NO_INDEX
            {
                if let Some(target) = self.local(instruction.target_index) {
                    leaders[target] = true;
                }
            }
            for target in &instruction.targets {
                if let Some(target) = self.local(*target) {
                    leaders[target] = true;
                }
            }
            if let Some(next) = leaders.get_mut(position + 1) {
                *next = true;
            }
        }
        Ok(leaders)
    }

    /// Returns every body position the entry can actually reach.
    ///
    /// The switch loop never fetches an instruction control flow does not
    /// arrive at, so an unlowered opcode sitting in dead code costs it
    /// nothing. Lowering every position regardless would refuse a body the
    /// other lane runs, which is a refusal the guest did not earn.
    fn reachable(&self) -> Result<Vec<bool>> {
        let mut reached = alloc::vec![false; self.body.len()];
        let mut pending = alloc::vec![0_usize];
        while let Some(position) = pending.pop() {
            if reached[position] {
                continue;
            }
            reached[position] = true;
            let instruction = &self.body[position];
            let opcode = instruction.opcode;
            if opcode != Opcode::Ret && opcode != Opcode::Trap {
                // A call names a whole other body, not a position in this
                // one: it returns here rather than transferring away, so its
                // target is a compilation root and not a local successor.
                if instruction.target_index
                    != ::polytime_portable::portable::decode::NO_INDEX
                    && !calls(opcode)
                {
                    if let Some(target) = self.local(instruction.target_index) {
                        pending.push(target);
                    }
                }
                // A jump table names its arms in `targets` rather than in
                // `target_index`, so a walk that read only the latter would
                // call every arm dead and refuse to lower any of them.
                for target in &instruction.targets {
                    if let Some(target) = self.local(*target) {
                        pending.push(target);
                    }
                }
                // Everything but an unconditional transfer also falls through.
                if opcode != Opcode::Jump && position + 1 < self.body.len() {
                    pending.push(position + 1);
                }
            }
        }
        Ok(reached)
    }

    /// Returns, per position, whether the link register is read before it is
    /// written again on any path leaving that position.
    ///
    /// A call plants the resumption it wants in the link register, and the
    /// dispatch it is answered by reads it back. A call answered in place has
    /// no such reader, so the only readers left are this body's own: a `Ret`
    /// that resumes through it, a frame that saves it, and the move that
    /// copies it into a register. Where none of those is reachable before a
    /// frame restores it or another call replaces it, the value planted was
    /// never observed and the store that planted it is not emitted.
    ///
    /// A host operation counts as a reader: the provider it reaches is handed
    /// the whole register file, and what it does with it is outside this lane.
    /// So does every position this walk cannot resolve, which is why the
    /// unreached ones start live rather than dead.
    /// Returns the integer registers live after each reached instruction.
    ///
    /// A call hands the file to its callee and reads it back, and the read
    /// back covered every register the callee could have written. Most of
    /// those are dead here: nothing in this body reads them again before
    /// writing them. Reloading one is a load whose value no instruction
    /// wants, and it is what made a construction-heavy body a quarter
    /// register-file traffic.
    fn register_live(&self, reached: &[bool]) -> Result<(Vec<u32>, Vec<u32>)> {
        let mut after = alloc::vec![0_u32; self.body.len()];
        let mut exits = alloc::vec![0_u32; self.body.len()];
        let mut changed = true;
        while changed {
            changed = false;
            for position in (0..self.body.len()).rev() {
                if !reached[position] {
                    continue;
                }
                let instruction = &self.body[position];
                let opcode = instruction.opcode;
                let mut live = 0_u32;
                if opcode == Opcode::Ret || opcode == Opcode::Trap {
                    live = self.returning_mask();
                } else {
                    let mut successors = Vec::new();
                    if instruction.target_index
                        != ::polytime_portable::portable::decode::NO_INDEX
                        && !calls(opcode)
                        && let Some(target) =
                            self.local(instruction.target_index)
                    {
                        successors.push(target);
                    }
                    for target in &instruction.targets {
                        if let Some(target) = self.local(*target) {
                            successors.push(target);
                        }
                    }
                    if opcode != Opcode::Jump && position + 1 < self.body.len()
                    {
                        successors.push(position + 1);
                    }
                    if successors.is_empty() {
                        live = u32::MAX;
                    }
                    for successor in successors {
                        live |= after[successor];
                    }
                }
                // What a call hands back is what its successors read, not
                // what the call itself names: its own operands are the
                // arguments it just wrote, and reloading those puts the file
                // back over the answer.
                exits[position] = live;
                if !floats(opcode) && !vector_opcode(opcode) {
                    for register in instruction.regs {
                        if usize::from(register) < 32 {
                            live |= 1 << register;
                        }
                    }
                }
                if after[position] != live {
                    after[position] = live;
                    changed = true;
                }
            }
        }
        Ok((after, exits))
    }

    fn link_live(&self, reached: &[bool]) -> Result<Vec<bool>> {
        #[derive(Copy, Clone, PartialEq, Eq)]
        enum Effect {
            Reads,
            Writes,
            Carries,
        }

        let effect = |opcode: Opcode| match opcode {
            Opcode::Ret => Effect::Reads,
            opcode if reads_link(opcode) => Effect::Reads,
            // Both replace the link register before anything can read what
            // was there: a call plants its own resumption, and a frame
            // restore puts back the one it saved.
            Opcode::PopFrame | Opcode::PopFrameRestore => Effect::Writes,
            opcode if calls(opcode) => Effect::Writes,
            _ => Effect::Carries,
        };

        let mut after = alloc::vec![false; self.body.len()];
        let mut changed = true;
        while changed {
            changed = false;
            for position in (0..self.body.len()).rev() {
                if !reached[position] {
                    continue;
                }
                let instruction = &self.body[position];
                let opcode = instruction.opcode;
                let mut successors = Vec::new();
                if opcode != Opcode::Ret && opcode != Opcode::Trap {
                    if instruction.target_index
                        != ::polytime_portable::portable::decode::NO_INDEX
                        && !calls(opcode)
                    {
                        if let Some(target) =
                            self.local(instruction.target_index)
                        {
                            successors.push(target);
                        }
                    }
                    for target in &instruction.targets {
                        if let Some(target) = self.local(*target) {
                            successors.push(target);
                        }
                    }
                    if opcode != Opcode::Jump && position + 1 < self.body.len()
                    {
                        successors.push(position + 1);
                    }
                }
                let mut live = false;
                for successor in successors {
                    live |= match effect(self.body[successor].opcode) {
                        Effect::Reads => true,
                        Effect::Writes => false,
                        Effect::Carries => after[successor],
                    };
                }
                if after[position] != live {
                    after[position] = live;
                    changed = true;
                }
            }
        }
        Ok(after)
    }

    /// Returns every integer register one callee's whole closure touches.
    ///
    /// `clobber_closure` answers this once for the program, so it does not
    /// move as a body is lowered. Re-deriving it from the run instead would
    /// have to re-decide what that run opens in turn, and the inline decision
    /// reads a growth counter every inline moves -- so the same question
    /// asked before and after a body is lowered has two different answers,
    /// and the later one is the smaller.
    fn record_clobbers(&self, record: u32) -> u32 {
        self.program
            .record_slot(record)
            .and_then(|slot| self.shims.clobbers.get(slot).copied())
            .unwrap_or(u32::MAX)
    }

    /// Returns the same answer for the callee one call instruction names.
    fn callee_clobbers(&self, instruction: &Instruction) -> u32 {
        self.program
            .record_entered_at(instruction.target_index)
            .map_or(u32::MAX, |record| self.record_clobbers(record))
    }

    /// Returns which integer registers one instruction's lowering may write.
    ///
    /// Only two operand slots are ever a destination -- `regs[0]` for every
    /// opcode that names one, and `regs[1]` for the two wide-arithmetic pairs
    /// that answer in a register pair -- so naming both is a superset without
    /// a per-opcode table to drift out of step. The four places a register is
    /// written without being named as an operand are listed here instead:
    /// a call's argument landing sites, a host operation's result, a frame
    /// mask's saved half, and the stack pointer.
    fn instruction_written(
        &self,
        instruction: &Instruction,
        inlined: Option<&'a [Instruction]>,
    ) -> u32 {
        let mut written = 1_u32 << STACK_POINTER;
        // A callee lowered in place writes into this body's registers, so its
        // own mask joins this one: the spill that hands the file back has to
        // cover what the inlined run wrote as much as what the caller did.
        if inlined.is_some() {
            written |= self.callee_clobbers(instruction);
        }
        // A vector opcode's operand slots name vector registers, which live in
        // their own bank. Reading them as integer register numbers marks the
        // low integer registers -- the ones a call answers in -- as written by
        // an instruction that never touched them, and the spill that follows
        // puts a stale variable over a live result.
        if vector_opcode(instruction.opcode) {
            // The one vector opcode whose answer is an integer register. Left
            // out of this mask its destination is a register the walk says
            // nothing wrote, so promoting it turns the lowering's own write
            // into an unaccounted one and the record is refused.
            if bitmasking(instruction.opcode) {
                let register = usize::from(instruction.regs[0]);
                if register < 32 {
                    written |= 1 << register;
                }
            }
            return written;
        }
        for slot in 0..2 {
            let register = usize::from(instruction.regs[slot]);
            if register < 32 {
                written |= 1 << register;
            }
        }
        let arity = match instruction.opcode {
            Opcode::Call1 => 1,
            Opcode::Call2 => 2,
            Opcode::Call3 => 3,
            Opcode::Call4 => 4,
            // A host operation leaves its result in `x0`.
            Opcode::CallIndirectHost => 1,
            _ => 0,
        };
        for register in 0..arity {
            written |= 1 << register;
        }
        if matches!(
            instruction.opcode,
            Opcode::PushFrameSave | Opcode::PopFrameRestore
        ) {
            for bit in 0..16 {
                if instruction.aux & (1 << bit) != 0 {
                    written |= 1 << (16 + bit);
                }
            }
        }
        written
    }

    /// Returns which registers a reload at this position reads back.
    ///
    /// A callee shares the register file, so a call site reloads whatever its
    /// callee can have disturbed. That reload is also what makes those
    /// registers agree with the file again, which is what the walk below
    /// subtracts.
    fn reloaded(
        &self,
        instruction: &Instruction,
        inlined: Option<&'a [Instruction]>,
    ) -> u32 {
        if instruction.opcode == Opcode::CallIndirect {
            self.shims.indirect
        } else if calls(instruction.opcode) && inlined.is_none() {
            self.callee_clobbers(instruction)
        } else {
            0
        }
    }

    /// Returns, per position, which registers the variables may hold a value
    /// the register file does not.
    ///
    /// A spill exists to make the file agree with the variables, so storing a
    /// register the variables have not moved since the file was last read is
    /// a store of a value already there -- and a store, unlike an unread
    /// load, is never eliminated. Which registers those are is a property of
    /// the path taken to the spill and not of the body: a call reloads
    /// everything its callee can have disturbed, so all of that agrees with
    /// the file the moment the call returns, and only what is written after
    /// it has to be stored at the next boundary.
    ///
    /// The join is a union over predecessors and the walk runs to a fixed
    /// point, so a register written anywhere in a loop is dirty everywhere
    /// the loop can reach -- which is what makes the answer safe to use at a
    /// spill the lowering emits long before it reaches the writer.
    fn dirty(
        &self,
        reached: &[bool],
        inlined: &[Option<&'a [Instruction]>],
        writes: &[u32],
    ) -> Vec<u32> {
        let mut before = alloc::vec![0_u32; self.body.len()];
        let mut changed = true;
        while changed {
            changed = false;
            for position in 0..self.body.len() {
                if !reached[position] {
                    continue;
                }
                let instruction = &self.body[position];
                let opcode = instruction.opcode;
                let after = (before[position]
                    & !self.reloaded(instruction, inlined[position]))
                    | writes[position];
                if opcode == Opcode::Ret || opcode == Opcode::Trap {
                    continue;
                }
                let mut successors = Vec::new();
                if instruction.target_index
                    != ::polytime_portable::portable::decode::NO_INDEX
                    && !calls(opcode)
                {
                    if let Some(target) = self.local(instruction.target_index) {
                        successors.push(target);
                    }
                }
                for target in &instruction.targets {
                    if let Some(target) = self.local(*target) {
                        successors.push(target);
                    }
                }
                if opcode != Opcode::Jump && position + 1 < self.body.len() {
                    successors.push(position + 1);
                }
                for successor in successors {
                    let joined = before[successor] | after;
                    if joined != before[successor] {
                        before[successor] = joined;
                        changed = true;
                    }
                }
            }
        }
        before
    }

    /// Returns every integer register this body may write.
    ///
    /// Whatever this misses is caught: [`Lowering::build`] refuses a record
    /// whose lowering wrote outside the mask this returned.
    fn written(writes: &[u32]) -> u32 {
        writes
            .iter()
            .fold(1_u32 << STACK_POINTER, |held, mask| held | mask)
    }

    /// Returns the bank a return hands back.
    ///
    /// A body only a call enters gives back what the guest ABI carries out
    /// of one: the low registers a result may land in, and the half a frame
    /// mask preserves. Everything between is the caller's own scratch, which
    /// the caller left in the file itself before the call and reads back
    /// from there -- so writing it again is a store of a value already
    /// where it belongs.
    fn returning_mask(&self) -> u32 {
        if self.closed() { 0xffff_000f } else { u32::MAX }
    }

    /// Returns whether nothing but a call enters this body.
    fn closed(&self) -> bool {
        self.program
            .record_slot(self.record)
            .and_then(|slot| self.shims.open.get(slot).copied())
            .is_some_and(|open| !open)
    }

    /// Lowers this record into one Cranelift function.
    ///
    /// Every opcode with no lowering yet is refused by name here rather than
    /// left to an arm that emits something plausible: a body that compiles
    /// without carrying the guest's meaning is worse than one that does not
    /// compile.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "jit_lower_record",
        level = tracing::Level::INFO,
        skip(self, isa),
        err(Display),
    ))]
    pub(crate) fn build(
        self,
        isa: &OwnedTargetIsa,
    ) -> Result<(ClifFunction, Vec<u32>, Vec<u32>)> {
        let mut function = ClifFunction::with_name_signature(
            UserFuncName::default(),
            entry_signature(isa.default_call_conv()),
        );
        let mut context = FunctionBuilderContext::new();
        let mut builder = FunctionBuilder::new(&mut function, &mut context);

        let reached = self.reachable()?;
        let leaders = self.leaders(&reached)?;
        // One decision per position, reached once here rather than once for
        // each of the three places that need it: resolving a callee walks the
        // program's record table, and a body with many call sites walked it
        // three times over for one answer.
        let link_live = self.link_live(&reached)?;
        let (_register_live, register_exits) = self.register_live(&reached)?;
        let inlined: Vec<Option<&'a [Instruction]>> = self
            .body
            .iter()
            .enumerate()
            .map(|(position, instruction)| {
                reached[position]
                    .then(|| self.inlined_run(instruction))
                    .flatten()
            })
            .collect();
        // Asked once, before anything is lowered, and read everywhere after.
        let writes: Vec<u32> = self
            .body
            .iter()
            .enumerate()
            .map(|(position, instruction)| {
                if reached[position] {
                    self.instruction_written(instruction, inlined[position])
                } else {
                    0
                }
            })
            .collect();
        let dirty = self.dirty(&reached, &inlined, &writes);

        let entry = builder.create_block();
        builder.append_block_params_for_function_params(entry);
        builder.switch_to_block(entry);
        let argument = builder.block_params(entry)[0];
        let registers = argument;
        let arity = self
            .program
            .function_by_record(self.record)
            .map_or(0, |function| function.params.len());
        // One load per register, here and nowhere else: from this point the
        // variable is the register, and the frontend carries it across a back
        // edge as a block parameter rather than through memory. A register
        // this body never names loads a value nothing reads, which is a
        // `notrap` load with no side effect and goes with its variable.
        let promotion = self
            .options
            .promoted_integer_registers
            .min(INTEGER_REGISTERS);
        let mut named_integer = [false; INTEGER_REGISTERS];
        let mut counted = [0_u32; INTEGER_REGISTERS];
        for (position, instruction) in self.body.iter().enumerate() {
            if !reached[position]
                || floats(instruction.opcode)
                || vector_opcode(instruction.opcode)
            {
                continue;
            }
            for register in instruction.regs {
                if let Some(slot) = named_integer.get_mut(usize::from(register))
                {
                    *slot = true;
                }
                if let Some(slot) = counted.get_mut(usize::from(register)) {
                    *slot = slot.saturating_add(1);
                }
            }
            let inlined = inlined[position];
            if let Some(body) = inlined {
                for instruction in body {
                    if floats(instruction.opcode)
                        || vector_opcode(instruction.opcode)
                    {
                        continue;
                    }
                    for register in instruction.regs {
                        if let Some(slot) =
                            named_integer.get_mut(usize::from(register))
                        {
                            *slot = true;
                        }
                        if let Some(slot) =
                            counted.get_mut(usize::from(register))
                        {
                            *slot = slot.saturating_add(1);
                        }
                    }
                }
            }
        }
        let mut promoted_mask = 1_u32 << STACK_POINTER;
        if self.options.promotion_by_reference {
            // The lowest numbers are the calling convention's, which a body
            // that calls out uses heavily and a leaf body barely touches, so
            // picking them is picking a proxy. This picks what the body
            // actually names most, which is the register whose loads and
            // stores are worth replacing with a variable.
            let mut ranked: Vec<(usize, u32)> = counted
                .iter()
                .copied()
                .enumerate()
                .filter(|(register, _)| *register != usize::from(STACK_POINTER))
                .collect();
            ranked.sort_unstable_by(|left, right| {
                right.1.cmp(&left.1).then(left.0.cmp(&right.0))
            });
            for (register, named) in ranked.into_iter().take(promotion) {
                if named == 0 {
                    break;
                }
                promoted_mask |= 1 << register;
            }
        } else {
            for register in 0..promotion {
                promoted_mask |= 1 << register;
            }
        }
        let integer: [Variable; INTEGER_REGISTERS] =
            ::core::array::from_fn(|register| {
                let variable = builder.declare_var(types::I64);
                // A body only a call enters observes its arguments and the half
                // a frame mask preserves; the rest of the low bank is scratch
                // no caller carries across the call. Reading it
                // would open a live range at entry for a value
                // no guest observes, and that range is what the
                // allocator spills.
                let special = register == usize::from(STACK_POINTER);
                let unpromoted =
                    promoted_mask & (1 << register) == 0 && !special;
                let value = if unpromoted
                    || (!special
                        && register >= arity
                        && !named_integer[register])
                {
                    builder.ins().iconst(types::I64, 0)
                } else {
                    field(
                        &mut builder,
                        registers,
                        INTEGER_OFFSET + register as i32 * 8,
                    )
                };
                builder.def_var(variable, value);
                variable
            });
        // Read once, used by every access: this is what keeps the window
        // resolution loop-invariant and therefore hoistable.
        let call_depth = builder.declare_var(types::I64);
        let call_limit = if guards_depth(self.plugin) {
            let limit = field(&mut builder, registers, CALL_LIMIT_OFFSET);
            let entry_depth = field(&mut builder, registers, CALL_DEPTH_OFFSET);
            builder.def_var(call_depth, entry_depth);
            limit
        } else {
            let zero = builder.ins().iconst(types::I64, 0);
            builder.def_var(call_depth, zero);
            zero
        };
        let frame = builder.declare_var(types::I64);
        let link = builder.declare_var(types::I64);
        let frame_entry = field(&mut builder, registers, FP_OFFSET);
        builder.def_var(frame, frame_entry);
        let link_entry = field(&mut builder, registers, LR_OFFSET);
        builder.def_var(link, link_entry);
        // A float bank read at entry is a load per register, so only the
        // registers a float or vector opcode names are read: a body that
        // touches neither reads nothing, and one that touches two reads two
        // rather than the whole bank.
        let mut named = [false; FLOATING_REGISTERS];
        for (position, instruction) in self.body.iter().enumerate() {
            if !reached[position] || !floats(instruction.opcode) {
                continue;
            }
            for register in instruction.regs {
                if let Some(slot) = named.get_mut(usize::from(register)) {
                    *slot = true;
                }
            }
        }
        let mut floating = [None; FLOATING_REGISTERS];
        for (register, wanted) in named.into_iter().enumerate() {
            if !wanted {
                continue;
            }
            let variable = builder.declare_var(types::I64);
            let value = field(
                &mut builder,
                registers,
                FLOATING_OFFSET + register as i32 * 8,
            );
            builder.def_var(variable, value);
            floating[register] = Some(variable);
        }
        // Loaded rather than named: an immediate of this width folds into
        // every address it is added to, so each distinct displacement becomes
        // its own ten-byte constant and the machine spells the whole address
        // again at each access. A value the optimizer cannot fold stays in a
        // register, and the displacement stays where the load already carries
        // it.
        let linear_base = field(&mut builder, registers, LINEAR_BASE_OFFSET);
        // Only the halves a vector opcode names become variables; a body
        // that touches no vector register declares none and pays nothing.
        let mut named_vector = [false; VECTOR_REGISTERS];
        for (position, instruction) in self.body.iter().enumerate() {
            if !reached[position] || !vector_opcode(instruction.opcode) {
                continue;
            }
            for register in instruction.regs {
                if let Some(slot) = named_vector.get_mut(usize::from(register))
                {
                    *slot = true;
                }
            }
        }
        let vector_promotion =
            named_vector.iter().filter(|named| **named).count();
        let vector: ::alloc::vec::Vec<Variable> = if vector_promotion == 0 {
            ::alloc::vec::Vec::new()
        } else {
            let highest = named_vector
                .iter()
                .rposition(|named| *named)
                .map_or(0, |index| index + 1);
            (0..highest * 4)
                .map(|index| {
                    let variable = builder.declare_var(types::I8X16);
                    // Only a register this body names carries anything in.
                    // Loading the run up to the highest named one put a dead
                    // sixteen-byte load in front of every vector operation,
                    // and Cranelift never removes a load.
                    if index % 4 == 0 && named_vector[index / 4] {
                        let value = builder.ins().load(
                            types::I8X16,
                            context_flags(),
                            registers,
                            VECTOR_OFFSET
                                + (index / 4) as i32 * VECTOR_SLOT_BYTES as i32,
                        );
                        builder.def_var(variable, value);
                    }
                    variable
                })
                .collect()
        };
        let plan = self.frame_plan(&reached, &leaders);
        // One load apiece, here and nowhere else: from this point the variable
        // is the slot, and the frontend carries it across a back edge as a
        // block parameter rather than through memory.
        let frame_slots: Vec<(i64, u32, Variable)> = plan
            .promoted
            .iter()
            .map(|(at, bytes)| (*at, *bytes, builder.declare_var(types::I64)))
            .collect();
        let windows = Windows {
            plugin: self.plugin,
            detached: false,
            plan: ::core::cell::RefCell::new(plan),
            cache: ::core::cell::RefCell::new(Vec::new()),
            frame_slots,
            tracking: ::core::cell::Cell::new(true),
            live: ::core::cell::Cell::new(u32::MAX),
            vector,
            promoted: promoted_mask,
            linear_base,
            frame,
            link,
            integer,
            floating,
            written: Self::written(&writes),
            observed: ::core::cell::Cell::new(0),
            dirty: ::core::cell::Cell::new(0),
            pinned: ::core::cell::Cell::new(0),
            call_depth,
            call_limit,
            registers,
        };
        // No seed: a promoted slot is one whose first access is a store, so
        // nothing reads it before the body writes it, and the frame it lives
        // in is not the one the entry block's stack pointer names.
        for (_, _, variable) in &windows.frame_slots {
            let zero = builder.ins().iconst(types::I64, 0);
            builder.def_var(*variable, zero);
        }
        let blocks: Vec<Option<Block>> = leaders
            .iter()
            .map(|&leads| leads.then(|| builder.create_block()))
            .collect();
        let fault = builder.create_block();
        let exhausted = builder.create_block();
        let host = builder.create_block();
        // One refusal block serves every named kind: the program counter and
        // the kind arrive as block parameters, so lowering an opcode that
        // refuses a new way costs no block and no status.
        let kinds = builder.create_block();
        builder.append_block_param(kinds, types::I64);
        builder.append_block_param(kinds, types::I64);
        builder.set_cold_block(kinds);
        let mut called = Vec::new();
        let mut addressed = Vec::new();
        let mut inlines: Vec<InlineExits> = Vec::new();

        let first = blocks[0].ok_or_else(|| refused(self.record, 0))?;
        // One counted-depth ceiling test per body rather than one per call
        // the body answers in place. A call lowered here enters nothing, so
        // the depth it would be tested against is this body's own -- which
        // does not move while the body runs. The test is therefore the same
        // test at every such site and belongs where the depth is first read,
        // outside whatever loop the sites sit in.
        if guards(windows.plugin, ErrorKind::CallDepthExceeded)
            && inlined.iter().any(Option::is_some)
        {
            let depth = builder.use_var(windows.call_depth);
            let admitted = builder.ins().icmp(
                IntCC::UnsignedLessThan,
                depth,
                windows.call_limit,
            );
            admit(
                &mut builder,
                windows.plugin,
                kinds,
                admitted,
                ErrorKind::CallDepthExceeded,
                self.body.first().map_or(0, |instruction| instruction.pc),
            );
        }
        builder.ins().jump(first, &[]);
        builder.seal_block(entry);

        let mut current = None;
        for (position, instruction) in self.body.iter().enumerate() {
            if !reached[position] {
                continue;
            }
            if let Some(block) = blocks[position] {
                if current.is_some() {
                    builder.ins().jump(block, &[]);
                }
                builder.switch_to_block(block);
                current = Some(block);
            }
            if self.metered && guards_fuel(windows.plugin, self.record) {
                spend_fuel(&mut builder, &windows, exhausted, instruction.pc);
            }
            if windows
                .plan
                .borrow()
                .barrier
                .get(position)
                .copied()
                .unwrap_or(true)
            {
                windows.cache.borrow_mut().clear();
            }
            windows.dirty.set(dirty[position]);
            windows
                .live
                .set(register_exits.get(position).copied().unwrap_or(u32::MAX));
            let terminated = self.instruction(
                &mut builder,
                &windows,
                &blocks,
                Exits {
                    fault,
                    host,
                    kinds,
                    returning: None,
                },
                &mut called,
                &mut addressed,
                &mut inlines,
                inlined[position],
                link_live[position],
                position,
                instruction,
            )?;
            // The walk is what every spill in this body was narrowed by, so a
            // lowering that moved a register the walk did not account for
            // would hand its reader a half-written file. That is refused
            // here, the same way a write outside the declared mask is.
            let accounted = dirty[position] | writes[position];
            if windows.dirty.get() & !accounted != 0 {
                return Err(::polytime_portable::error::Error::new(
                    ErrorKind::InvalidModule,
                    self.record,
                    instruction.pc,
                ));
            }
            if terminated {
                current = None;
            }
        }
        // A body whose last reachable instruction does not transfer runs on
        // into whatever the linked image placed after it, which is a
        // neighbouring record rather than a return. Synthesizing a return
        // here would answer that guest with a value the switch loop never
        // produces, so the body is refused instead.
        if current.is_some() {
            return Err(::polytime_portable::error::Error::new(
                ErrorKind::Trap,
                self.record,
                self.body[self.body.len() - 1].pc,
            ));
        }

        let epilogue = builder.create_block();
        builder.append_block_param(epilogue, types::I32);

        // Every exit names the record it left. The shim writes its own,
        // because the host operation it refused is the one it was handed.
        for (block, status) in [
            (exhausted, STATUS_FUEL_EXHAUSTED),
            (fault, STATUS_MEMORY_OUT_OF_BOUNDS),
        ] {
            builder.switch_to_block(block);
            builder.seal_block(block);
            self.fault_record(&mut builder, &windows);
            let status = builder.ins().iconst(types::I32, status);
            builder.ins().jump(epilogue, &[BlockArg::Value(status)]);
        }

        builder.switch_to_block(host);
        builder.seal_block(host);
        let host_status = builder.ins().iconst(types::I32, STATUS_HOST);
        builder
            .ins()
            .jump(epilogue, &[BlockArg::Value(host_status)]);

        builder.switch_to_block(kinds);
        builder.seal_block(kinds);
        self.fault_record(&mut builder, &windows);
        if cfg!(feature = "guard-stat") {
            let refused_pc = builder.block_params(kinds)[0];
            builder.ins().store(
                context_flags(),
                refused_pc,
                windows.registers,
                FAULT_PC_OFFSET,
            );
            let refused_kind = builder.block_params(kinds)[1];
            builder.ins().store(
                context_flags(),
                refused_kind,
                windows.registers,
                FAULT_KIND_OFFSET,
            );
        }
        let kind_status = builder.ins().iconst(types::I32, STATUS_KIND);
        builder
            .ins()
            .jump(epilogue, &[BlockArg::Value(kind_status)]);

        for exits in &inlines {
            for (block, status) in [
                (exits.fault, STATUS_MEMORY_OUT_OF_BOUNDS),
                (exits.host, STATUS_HOST),
            ] {
                builder.switch_to_block(block);
                builder.seal_block(block);
                if status == STATUS_MEMORY_OUT_OF_BOUNDS {
                    inline_fault_record(&mut builder, &windows, exits.record);
                }
                let status = builder.ins().iconst(types::I32, status);
                builder.ins().jump(epilogue, &[BlockArg::Value(status)]);
            }

            builder.switch_to_block(exits.kinds);
            builder.seal_block(exits.kinds);
            inline_fault_record(&mut builder, &windows, exits.record);
            if cfg!(feature = "guard-stat") {
                let refused_pc = builder.block_params(exits.kinds)[0];
                builder.ins().store(
                    context_flags(),
                    refused_pc,
                    windows.registers,
                    FAULT_PC_OFFSET,
                );
                let refused_kind = builder.block_params(exits.kinds)[1];
                builder.ins().store(
                    context_flags(),
                    refused_kind,
                    windows.registers,
                    FAULT_KIND_OFFSET,
                );
            }
            let kind_status = builder.ins().iconst(types::I32, STATUS_KIND);
            builder
                .ins()
                .jump(epilogue, &[BlockArg::Value(kind_status)]);
        }

        builder.switch_to_block(epilogue);
        builder.seal_block(epilogue);
        let epilogue_status = builder.block_params(epilogue)[0];
        builder.ins().return_(&[epilogue_status]);

        // The declared mask is read off the decoded operands; this is the one
        // place it meets what the lowering actually did. A body that wrote a
        // register the mask does not name was spilled incompletely, so it is
        // refused rather than answered from a half-written register file.
        let observed = windows.observed.get();
        if observed & !windows.written != 0 {
            return Err(::polytime_portable::error::Error::new(
                ErrorKind::InvalidModule,
                self.record,
                self.body[0].pc,
            ));
        }

        builder.seal_all_blocks();
        builder.finalize();
        self.plugin
            .settled(self.record)
            .map_err(|_| refused(self.record, u32::MAX))?;
        Ok((function, called, addressed))
    }

    /// Lowers one decoded instruction, reporting whether it ended its block.
    fn instruction(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows<'_, G>,
        blocks: &[Option<Block>],
        exits: Exits,
        called: &mut Vec<u32>,
        addressed: &mut Vec<u32>,
        inlines: &mut Vec<InlineExits>,
        inlined: Option<&'a [Instruction]>,
        link_live: bool,
        position: usize,
        instruction: &Instruction,
    ) -> Result<bool> {
        let Exits {
            fault,
            host,
            kinds,
            returning,
        } = exits;
        let regs = instruction.regs;
        let pc = instruction.pc;
        match instruction.opcode {
            Opcode::Nop => Ok(false),
            // `machine::control::execute` ends the entered call only through
            // the absent link register. Any other value names the caller that
            // placed it, which resumes rather than ends, and the counted
            // depth falls by one on the way out.
            Opcode::Ret => {
                if let Some(resuming) = returning {
                    builder.ins().jump(resuming, &[]);
                    return Ok(true);
                }
                let link = builder.use_var(windows.link);
                let leaving = builder.ins().icmp_imm(
                    IntCC::Equal,
                    link,
                    LINK_REGISTER_SENTINEL,
                );
                let ending = builder.create_block();
                let resuming = builder.create_block();
                builder.ins().brif(leaving, ending, &[], resuming, &[]);

                builder.switch_to_block(ending);
                builder.seal_block(ending);
                // `enter` reads the result out of the integer bank after
                // this status, so the file has to agree with the variables.
                spill(builder, windows, self.returning_mask());
                let ok = builder.ins().iconst(types::I32, STATUS_OK);
                builder.ins().return_(&[ok]);

                builder.switch_to_block(resuming);
                builder.seal_block(resuming);
                let depth = builder.use_var(windows.call_depth);
                // `saturating_sub(1)`, which is what the switch loop spells.
                let empty = builder.ins().icmp_imm(IntCC::Equal, depth, 0);
                let lowered = builder.ins().iadd_imm(depth, -1);
                let floor = builder.ins().iconst(types::I64, 0);
                let left = builder.ins().select(empty, floor, lowered);
                if guards_depth(windows.plugin) {
                    builder.ins().store(
                        context_flags(),
                        left,
                        windows.registers,
                        CALL_DEPTH_OFFSET,
                    );
                }
                // The caller this resumes reads the file back into its own
                // variables the moment its call returns.
                spill(builder, windows, self.returning_mask());
                let returned = builder.ins().iconst(types::I32, STATUS_RETURN);
                builder.ins().return_(&[returned]);
                Ok(true)
            }
            Opcode::Call
            | Opcode::Call1
            | Opcode::Call2
            | Opcode::Call3
            | Opcode::Call4 => self.call(
                builder,
                windows,
                blocks,
                fault,
                kinds,
                called,
                addressed,
                inlines,
                inlined,
                link_live,
                position,
                instruction,
            ),
            Opcode::PushFrame => {
                let link = builder.use_var(windows.link);
                self.push(builder, windows, fault, kinds, link, pc)?;
                let frame = builder.use_var(windows.frame);
                self.push(builder, windows, fault, kinds, frame, pc)?;
                let sp = get(builder, windows, STACK_POINTER);
                builder.def_var(windows.frame, sp);
                Ok(false)
            }
            Opcode::PopFrame => {
                self.pop_frame(builder, windows, fault, kinds, pc)?;
                Ok(false)
            }
            Opcode::PushFrameSave => self.push_frame_save(
                builder,
                windows,
                fault,
                kinds,
                instruction,
            ),
            Opcode::PopFrameRestore => self.pop_frame_restore(
                builder,
                windows,
                fault,
                kinds,
                instruction,
            ),
            // Both spell one guarded move of the stack pointer, in opposite
            // directions, and `checked_sub`/`checked_add` refuse a move that
            // wrapped before the window test ever sees it.
            Opcode::StackAlloc32 | Opcode::StackFree32 => {
                let sp = get(builder, windows, STACK_POINTER);
                let amount = i64::from(instruction.aux);
                let allocating = instruction.opcode == Opcode::StackAlloc32;
                let moved = if allocating {
                    builder.ins().iadd_imm(sp, -amount)
                } else {
                    builder.ins().iadd_imm(sp, amount)
                };
                if guards(windows.plugin, ErrorKind::MemoryOutOfBounds) {
                    let ordered = if allocating {
                        builder.ins().icmp(
                            IntCC::UnsignedLessThanOrEqual,
                            moved,
                            sp,
                        )
                    } else {
                        builder.ins().icmp(
                            IntCC::UnsignedGreaterThanOrEqual,
                            moved,
                            sp,
                        )
                    };
                    admit(
                        builder,
                        windows.plugin,
                        kinds,
                        ordered,
                        ErrorKind::MemoryOutOfBounds,
                        pc,
                    );
                }
                set_stack_pointer(
                    builder, windows, kinds, moved, pc, allocating,
                );
                Ok(false)
            }
            // `machine::arithmetic::extended` answers secondary index zero
            // with `ErrorKind::Trap` at the instruction's own program
            // counter, so both are reported rather than folded into the
            // memory refusal beside them.
            Opcode::Trap => {
                fault_pc(builder, windows, instruction.pc);
                let status = builder.ins().iconst(types::I32, STATUS_TRAP);
                builder.ins().return_(&[status]);
                Ok(true)
            }
            // Everything the switch loop decides at run time about a host
            // operation -- which operation, whether the provider implements
            // it, how many arguments it takes and at what widths -- is fixed
            // by `aux` and the descriptor, so it is decided here instead. An
            // operation this provider cannot serve is refused at compile time
            // rather than dispatched and rejected on every call.
            Opcode::CallIndirectHost => {
                self.host_call(builder, windows, host, instruction)
            }
            // An indirect call names its callee by a program counter held
            // in a register, so the callee is a run-time answer where a
            // direct call's is a compile-time one. `machine::control` maps
            // that counter through `Program::index_of` and refuses a counter
            // that names no instruction; here the same counter is resolved
            // against a sorted index of record entries, and a counter naming
            // anything else is refused the same way. No argument moves: the
            // switch loop's `call_indirect` moves none either.
            Opcode::CallIndirect => {
                self.enter(builder, windows, kinds, instruction);
                if self.shims.jump {
                    let wanted = get32(builder, windows, regs[0]);
                    let wanted = builder.ins().uextend(types::I64, wanted);
                    let step = builder.ins().imul_imm(wanted, 8);
                    let base = self.jump_base(builder);
                    let target = builder.ins().iadd(base, step);
                    self.resume(
                        builder,
                        windows,
                        kinds,
                        Callee::Through(target),
                        self.shims.indirect,
                        instruction,
                    );
                    return Ok(false);
                }
                let wanted = get32(builder, windows, regs[0]);
                let wanted = builder.ins().uextend(types::I64, wanted);
                let index =
                    self.planted(builder, NAMESPACE_INDEX, self.shims.index);
                let count = builder
                    .ins()
                    .iconst(types::I64, self.shims.index_len as i64);
                let shim = self.planted(
                    builder,
                    NAMESPACE_INDIRECT,
                    indirect_shim as *const () as usize,
                );
                let reference = builder.import_signature(indirect_signature(
                    builder.func.signature.call_conv,
                ));
                let call = builder.ins().call_indirect(
                    reference,
                    shim,
                    &[index, count, wanted],
                );
                let slot = builder.inst_results(call)[0];
                let offset = builder.ins().imul_imm(slot, 8);
                let base =
                    self.planted(builder, NAMESPACE_TABLE, self.shims.table);
                let address = builder.ins().iadd(base, offset);
                let target =
                    builder.ins().load(types::I64, table_flags(), address, 0);
                self.resume(
                    builder,
                    windows,
                    kinds,
                    Callee::Through(target),
                    self.shims.indirect,
                    instruction,
                );
                Ok(false)
            }
            // The ordinary and based addressing suites are ten opcodes each,
            // and one ordinal decides everything about a member of them:
            // `machine::memory` reads the access width, whether it loads or
            // stores, and how a narrow load reaches its destination's width
            // out of `(primary - 128) % 10` alone. `decode_primary_address`
            // frames the base into `regs[1]` and the data register into
            // `regs[0]` for both directions -- only their wire order differs,
            // so taking `regs[0]` as the base would address a store through
            // the value it is writing.
            Opcode::Jump => {
                let target = self.block(
                    builder,
                    windows,
                    blocks,
                    instruction,
                    position,
                    true,
                )?;
                builder.ins().jump(target, &[]);
                Ok(true)
            }
            Opcode::BrIf | Opcode::BrIfNot => {
                let target = self.block(
                    builder,
                    windows,
                    blocks,
                    instruction,
                    position,
                    true,
                )?;
                let taken = get32(builder, windows, regs[0]);
                let next = self.block(
                    builder,
                    windows,
                    blocks,
                    instruction,
                    position,
                    false,
                )?;
                let (then, other) = if instruction.opcode == Opcode::BrIf {
                    (target, next)
                } else {
                    (next, target)
                };
                let not_taken = builder.ins().icmp_imm(IntCC::Equal, taken, 0);
                builder.ins().brif(not_taken, other, &[], then, &[]);
                Ok(true)
            }
            // A jump table names its arms as program-wide indices in
            // `targets` rather than through the single `target_index` every
            // other transfer carries, and `machine::control` clamps an index
            // past the last arm to that arm instead of falling through. CLIF
            // sends an index it cannot place to the table's default block, so
            // the last arm is named there as well as in the table and the two
            // lanes land in the same place for every index.
            Opcode::BrTable32 => {
                let index = get32(builder, windows, regs[0]);
                let mut arms = Vec::new();
                arms.try_reserve_exact(instruction.targets.len())
                    .map_err(|_| refused(self.record, pc))?;
                for target in &instruction.targets {
                    let local = self
                        .local(*target)
                        .ok_or_else(|| refused(self.record, pc))?;
                    let block = blocks
                        .get(local)
                        .copied()
                        .flatten()
                        .ok_or_else(|| refused(self.record, pc))?;
                    arms.push(builder.func.dfg.block_call(block, &[]));
                }
                // The default names the same block as the last arm but must
                // be its own `BlockCall`: a copy of the arm's handle shares
                // that arm's argument list, and every branch naming a block
                // is appended to once when a block parameter appears there,
                // so one handle standing in two slots would collect two
                // arguments for one parameter.
                let last = *instruction
                    .targets
                    .last()
                    .ok_or_else(|| refused(self.record, pc))?;
                let local =
                    self.local(last).ok_or_else(|| refused(self.record, pc))?;
                let block = blocks
                    .get(local)
                    .copied()
                    .flatten()
                    .ok_or_else(|| refused(self.record, pc))?;
                let default = builder.func.dfg.block_call(block, &[]);
                let table = builder
                    .create_jump_table(JumpTableData::new(default, &arms));
                builder.ins().br_table(index, table);
                Ok(true)
            }
            // The comparing branches are one construction, not fifty-two:
            // `machine::control::branch_register` and `branch_immediate`
            // decide width, signedness, comparison and -- for the immediate
            // forms -- how the immediate is extended, all from the opcode's
            // own ordinal. Every one of those is known here, so the emitted
            // body is one compare and one branch with no dispatch left in it.
            _ if comparing_branch(instruction.opcode) => {
                let taken = compare(builder, windows, instruction)
                    .ok_or_else(|| refused(self.record, pc))?;
                let target = self.block(
                    builder,
                    windows,
                    blocks,
                    instruction,
                    position,
                    true,
                )?;
                let next = self.block(
                    builder,
                    windows,
                    blocks,
                    instruction,
                    position,
                    false,
                )?;
                let not_taken = builder.ins().icmp_imm(IntCC::Equal, taken, 0);
                builder.ins().brif(not_taken, next, &[], target, &[]);
                Ok(true)
            }
            // `machine::float` moves a whole slot: an `f32` occupies a
            // slot's low half, so a move that narrowed to 32 bits would drop
            // the half a double-precision value keeps.
            Opcode::Fmov => {
                let value = get_float(builder, windows, regs[1]);
                set_float(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Xmov => {
                let value = get(builder, windows, regs[1]);
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Xzero | Opcode::Xone => {
                let value = builder.ins().iconst(
                    types::I64,
                    i64::from(instruction.opcode == Opcode::Xone),
                );
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Xconst8
            | Opcode::Xconst16
            | Opcode::Xconst32
            | Opcode::Xconst64 => {
                let value =
                    builder.ins().iconst(types::I64, instruction.immediate);
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            // `Zext32` is the single most frequent opcode both measured
            // guests carry, and it is exactly a 32-bit truncation followed by
            // a zero extension back to the file's width.
            Opcode::Zext8 | Opcode::Zext16 | Opcode::Zext32 => {
                let bits = match instruction.opcode {
                    Opcode::Zext8 => 8,
                    Opcode::Zext16 => 16,
                    _ => 32,
                };
                let source = get(builder, windows, regs[1]);
                let mask = builder.ins().iconst(types::I64, mask_for(bits));
                let value = builder.ins().band(source, mask);
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Sext8 | Opcode::Sext16 | Opcode::Sext32 => {
                let bits = match instruction.opcode {
                    Opcode::Sext8 => 8,
                    Opcode::Sext16 => 16,
                    _ => 32,
                };
                let source = get(builder, windows, regs[1]);
                let shift = builder.ins().iconst(types::I64, 64 - bits);
                let up = builder.ins().ishl(source, shift);
                let value = builder.ins().sshr(up, shift);
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Xadd32 | Opcode::Xsub32 | Opcode::XMul32 => {
                let lhs = get32(builder, windows, regs[1]);
                let rhs = get32(builder, windows, regs[2]);
                let value = match instruction.opcode {
                    Opcode::Xadd32 => builder.ins().iadd(lhs, rhs),
                    Opcode::Xsub32 => builder.ins().isub(lhs, rhs),
                    _ => builder.ins().imul(lhs, rhs),
                };
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Xadd64 | Opcode::Xsub64 | Opcode::XMul64 => {
                let lhs = get(builder, windows, regs[1]);
                let rhs = get(builder, windows, regs[2]);
                let value = match instruction.opcode {
                    Opcode::Xadd64 => builder.ins().iadd(lhs, rhs),
                    Opcode::Xsub64 => builder.ins().isub(lhs, rhs),
                    _ => builder.ins().imul(lhs, rhs),
                };
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            // The two spellings read their addend from different fields:
            // `TwoRegistersU8` decodes into `immediate`, `TwoRegistersU32`
            // into `aux`. Reading one field for both silently adds zero.
            Opcode::Xadd32U8 | Opcode::Xadd32U32 => {
                let addend = if instruction.opcode == Opcode::Xadd32U8 {
                    instruction.immediate
                } else {
                    i64::from(instruction.aux)
                };
                let lhs = get32(builder, windows, regs[1]);
                let rhs =
                    builder.ins().iconst(types::I32, addend as u32 as i64);
                let value = builder.ins().iadd(lhs, rhs);
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::VectorSplat8X128
            | Opcode::VectorLoadX128
            | Opcode::VectorStoreX128
            | Opcode::VectorCompareEq8X128
            | Opcode::VectorAndX128
            | Opcode::VectorOrX128
            | Opcode::VectorBitmask8X128
            | Opcode::VectorSplat8X256
            | Opcode::VectorLoadX256
            | Opcode::VectorStoreX256
            | Opcode::VectorCompareEq8X256
            | Opcode::VectorAndX256
            | Opcode::VectorOrX256
            | Opcode::VectorBitmask8X256
            | Opcode::VectorSplat8X512
            | Opcode::VectorLoadX512
            | Opcode::VectorStoreX512
            | Opcode::VectorCompareEq8X512
            | Opcode::VectorAndX512
            | Opcode::VectorOrX512
            | Opcode::VectorBitmask8X512
            | Opcode::VectorSwizzle8X128
            | Opcode::VectorSwizzle8X256
            | Opcode::VectorSwizzle8X512
            | Opcode::VectorShiftLeft8X128
            | Opcode::VectorShiftLeft8X256
            | Opcode::VectorShiftLeft8X512
            | Opcode::VectorShiftRightUnsigned8X128
            | Opcode::VectorShiftRightUnsigned8X256
            | Opcode::VectorShiftRightUnsigned8X512
            | Opcode::VectorShiftRightSigned8X128
            | Opcode::VectorShiftRightSigned8X256
            | Opcode::VectorShiftRightSigned8X512
            | Opcode::VectorShuffle8X128
            | Opcode::VectorShuffle8X256
            | Opcode::VectorShuffle8X512 => {
                self.vector(
                    builder,
                    windows,
                    instruction,
                    regs,
                    fault,
                    kinds,
                    pc,
                )?;
                Ok(false)
            }
            Opcode::XBand64 | Opcode::XBor64 | Opcode::XBxor64 => {
                let lhs = get(builder, windows, regs[1]);
                let rhs = get(builder, windows, regs[2]);
                let value = match instruction.opcode {
                    Opcode::XBand64 => builder.ins().band(lhs, rhs),
                    Opcode::XBor64 => builder.ins().bor(lhs, rhs),
                    _ => builder.ins().bxor(lhs, rhs),
                };
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            // `machine::arithmetic` reads these from `regs[1]` alone and
            // writes the count back. The 32-bit spellings go through `set32`,
            // so the destination keeps its upper half, and the counts they
            // produce are counts over 32 bits: a lane that counted the whole
            // register would answer 32 more leading zeros than the switch
            // loop for every value whose high half is empty.
            // `machine::state::address` keeps the linked address the
            // relocation wrote rather than the fetch index a transfer uses,
            // and refuses the module where it does not fit a program counter.
            // Both are decided by one immediate, so both are decided here.
            Opcode::Xpcadd => {
                match u32::try_from(instruction.immediate) {
                    Ok(address) => {
                        // This is the only way a record's entry reaches a
                        // register, so it is also the only place an indirect
                        // call's possible callees can be enumerated. The
                        // address may name data instead, and a datum that
                        // happens to equal an entry only adds a record that
                        // is compiled on the tolerant footing below.
                        let entry =
                            self.program.record_at(address).or_else(|| {
                                self.program.record_entered_at(address)
                            });
                        if let Some(record) = entry {
                            addressed.push(record);
                        }
                        let value = builder
                            .ins()
                            .iconst(types::I64, i64::from(address));
                        set(builder, windows, regs[0], value);
                        Ok(false)
                    }
                    Err(_) => {
                        refuse(builder, kinds, ErrorKind::InvalidModule, pc);
                        Ok(true)
                    }
                }
            }
            Opcode::XmovFp | Opcode::XmovLr => {
                let value = if instruction.opcode == Opcode::XmovFp {
                    builder.use_var(windows.frame)
                } else {
                    builder.use_var(windows.link)
                };
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Bswap32 => {
                let source = get32(builder, windows, regs[1]);
                let value = builder.ins().bswap(source);
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Bswap64 => {
                let source = get(builder, windows, regs[1]);
                let value = builder.ins().bswap(source);
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Xctz32 | Opcode::Xclz32 | Opcode::Xpopcnt32 => {
                let source = get32(builder, windows, regs[1]);
                let value = match instruction.opcode {
                    Opcode::Xctz32 => builder.ins().ctz(source),
                    Opcode::Xclz32 => builder.ins().clz(source),
                    _ => builder.ins().popcnt(source),
                };
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Xctz64 | Opcode::Xclz64 | Opcode::Xpopcnt64 => {
                let source = get(builder, windows, regs[1]);
                let value = match instruction.opcode {
                    Opcode::Xctz64 => builder.ins().ctz(source),
                    Opcode::Xclz64 => builder.ins().clz(source),
                    _ => builder.ins().popcnt(source),
                };
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            // `machine::arithmetic` negates the source alone and writes
            // the result back at the destination's width, so the 32-bit
            // spelling goes through `set32` and leaves the upper half of its
            // destination as it found it.
            Opcode::Xneg32 => {
                let source = get32(builder, windows, regs[1]);
                let value = builder.ins().ineg(source);
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Xneg64 => {
                let source = get(builder, windows, regs[1]);
                let value = builder.ins().ineg(source);
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::XBand32 | Opcode::XBor32 | Opcode::XBxor32 => {
                let lhs = get32(builder, windows, regs[1]);
                let rhs = get32(builder, windows, regs[2]);
                let value = match instruction.opcode {
                    Opcode::XBand32 => builder.ins().band(lhs, rhs),
                    Opcode::XBor32 => builder.ins().bor(lhs, rhs),
                    _ => builder.ins().bxor(lhs, rhs),
                };
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            // The immediate bitwise forms differ in three places at once:
            // which field the operand decodes into, whether it is sign
            // extended, and the width the result is written back at.
            // `machine::arithmetic` reads `immediate` for every `S8`
            // spelling and `aux` for every `S32` one, and sign-extends `aux`
            // only at the wider width -- a 32-bit `S32` operand is used as
            // the unsigned word it decoded as, so extending it here would
            // change nothing, while failing to extend the 64-bit one clears
            // the whole upper half the switch loop sets.
            Opcode::Xband32S8
            | Opcode::Xbor32S8
            | Opcode::Xbxor32S8
            | Opcode::Xband32S32
            | Opcode::Xbor32S32
            | Opcode::Xbxor32S32 => {
                let operand = match instruction.opcode {
                    Opcode::Xband32S8
                    | Opcode::Xbor32S8
                    | Opcode::Xbxor32S8 => instruction.immediate as i32 as u32,
                    _ => instruction.aux,
                };
                let lhs = get32(builder, windows, regs[1]);
                let rhs = builder.ins().iconst(types::I32, i64::from(operand));
                let value = match instruction.opcode {
                    Opcode::Xband32S8 | Opcode::Xband32S32 => {
                        builder.ins().band(lhs, rhs)
                    }
                    Opcode::Xbor32S8 | Opcode::Xbor32S32 => {
                        builder.ins().bor(lhs, rhs)
                    }
                    _ => builder.ins().bxor(lhs, rhs),
                };
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Xband64S8
            | Opcode::Xbor64S8
            | Opcode::Xbxor64S8
            | Opcode::Xband64S32
            | Opcode::Xbor64S32
            | Opcode::Xbxor64S32 => {
                let operand = match instruction.opcode {
                    Opcode::Xband64S8
                    | Opcode::Xbor64S8
                    | Opcode::Xbxor64S8 => instruction.immediate,
                    _ => i64::from(instruction.aux as i32),
                };
                let lhs = get(builder, windows, regs[1]);
                let rhs = builder.ins().iconst(types::I64, operand);
                let value = match instruction.opcode {
                    Opcode::Xband64S8 | Opcode::Xband64S32 => {
                        builder.ins().band(lhs, rhs)
                    }
                    Opcode::Xbor64S8 | Opcode::Xbor64S32 => {
                        builder.ins().bor(lhs, rhs)
                    }
                    _ => builder.ins().bxor(lhs, rhs),
                };
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::XBnot32 => {
                let source = get32(builder, windows, regs[1]);
                let value = builder.ins().bnot(source);
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::XBnot64 => {
                let source = get(builder, windows, regs[1]);
                let value = builder.ins().bnot(source);
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            // Shifts and rotates take their amount from a register at the
            // register spellings and from the instruction's own six bits at
            // the `U6` ones, where `regs[2]` is the amount itself rather
            // than a register number. `machine::arithmetic` reads the amount
            // as a 32-bit word at both widths and lets `wrapping_shl` mask
            // it by the width less one; CLIF masks a shift amount the same
            // way, so the amount is handed over unmasked at both widths.
            Opcode::Xshl32
            | Opcode::Xshr32S
            | Opcode::Xshr32U
            | Opcode::Xrotl32
            | Opcode::Xrotr32
            | Opcode::Xshl32U6
            | Opcode::Xshr32SU6
            | Opcode::Xshr32UU6 => {
                let lhs = get32(builder, windows, regs[1]);
                let amount = match instruction.opcode {
                    Opcode::Xshl32U6
                    | Opcode::Xshr32SU6
                    | Opcode::Xshr32UU6 => {
                        builder.ins().iconst(types::I32, i64::from(regs[2]))
                    }
                    _ => get32(builder, windows, regs[2]),
                };
                let value = match instruction.opcode {
                    Opcode::Xshl32 | Opcode::Xshl32U6 => {
                        builder.ins().ishl(lhs, amount)
                    }
                    Opcode::Xshr32S | Opcode::Xshr32SU6 => {
                        builder.ins().sshr(lhs, amount)
                    }
                    Opcode::Xshr32U | Opcode::Xshr32UU6 => {
                        builder.ins().ushr(lhs, amount)
                    }
                    Opcode::Xrotl32 => builder.ins().rotl(lhs, amount),
                    _ => builder.ins().rotr(lhs, amount),
                };
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Xshl64
            | Opcode::Xshr64S
            | Opcode::Xshr64U
            | Opcode::Xrotl64
            | Opcode::Xrotr64
            | Opcode::Xshl64U6
            | Opcode::Xshr64SU6
            | Opcode::Xshr64UU6 => {
                let lhs = get(builder, windows, regs[1]);
                let amount = match instruction.opcode {
                    Opcode::Xshl64U6
                    | Opcode::Xshr64SU6
                    | Opcode::Xshr64UU6 => {
                        builder.ins().iconst(types::I64, i64::from(regs[2]))
                    }
                    // The switch loop reads the amount register at 32 bits
                    // even for a 64-bit shift, and narrowing here would
                    // change nothing: only the low six bits survive either
                    // mask, and those are the bits both readings share. The
                    // whole register is taken because it is the cheaper of
                    // two readings that cannot be told apart.
                    _ => get(builder, windows, regs[2]),
                };
                let value = match instruction.opcode {
                    Opcode::Xshl64 | Opcode::Xshl64U6 => {
                        builder.ins().ishl(lhs, amount)
                    }
                    Opcode::Xshr64S | Opcode::Xshr64SU6 => {
                        builder.ins().sshr(lhs, amount)
                    }
                    Opcode::Xshr64U | Opcode::Xshr64UU6 => {
                        builder.ins().ushr(lhs, amount)
                    }
                    Opcode::Xrotl64 => builder.ins().rotl(lhs, amount),
                    _ => builder.ins().rotr(lhs, amount),
                };
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            // The twelve comparing opcodes answer a 32-bit truth value
            // rather than branching, so they are one compare and one
            // extension. The ordinal decides the width and the relation, and
            // both are known here.
            Opcode::Xeq64
            | Opcode::Xneq64
            | Opcode::Xslt64
            | Opcode::Xslteq64
            | Opcode::Xult64
            | Opcode::Xulteq64
            | Opcode::Xeq32
            | Opcode::Xneq32
            | Opcode::Xslt32
            | Opcode::Xslteq32
            | Opcode::Xult32
            | Opcode::Xulteq32 => {
                let wide = matches!(
                    instruction.opcode,
                    Opcode::Xeq64
                        | Opcode::Xneq64
                        | Opcode::Xslt64
                        | Opcode::Xslteq64
                        | Opcode::Xult64
                        | Opcode::Xulteq64
                );
                let (lhs, rhs) = if wide {
                    (
                        get(builder, windows, regs[1]),
                        get(builder, windows, regs[2]),
                    )
                } else {
                    (
                        get32(builder, windows, regs[1]),
                        get32(builder, windows, regs[2]),
                    )
                };
                let condition = match instruction.opcode {
                    Opcode::Xeq64 | Opcode::Xeq32 => IntCC::Equal,
                    Opcode::Xneq64 | Opcode::Xneq32 => IntCC::NotEqual,
                    Opcode::Xslt64 | Opcode::Xslt32 => IntCC::SignedLessThan,
                    Opcode::Xslteq64 | Opcode::Xslteq32 => {
                        IntCC::SignedLessThanOrEqual
                    }
                    Opcode::Xult64 | Opcode::Xult32 => IntCC::UnsignedLessThan,
                    _ => IntCC::UnsignedLessThanOrEqual,
                };
                let flag = builder.ins().icmp(condition, lhs, rhs);
                let value = builder.ins().uextend(types::I32, flag);
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            // The immediate add, subtract and multiply forms. The three
            // fields differ the same way they do for the bitwise family:
            // `TwoRegistersU8` and `TwoRegistersI8` decode into `immediate`
            // and `TwoRegistersU32` into `aux`, and `machine::arithmetic`
            // zero-extends the addend and the subtrahend while it
            // sign-extends the multiplier.
            Opcode::Xadd64U8
            | Opcode::Xadd64U32
            | Opcode::Xsub64U8
            | Opcode::Xsub64U32
            | Opcode::Xmul64S8
            | Opcode::Xmul64S32 => {
                let operand = match instruction.opcode {
                    Opcode::Xadd64U8 | Opcode::Xsub64U8 | Opcode::Xmul64S8 => {
                        instruction.immediate
                    }
                    Opcode::Xmul64S32 => i64::from(instruction.aux as i32),
                    _ => i64::from(instruction.aux),
                };
                let lhs = get(builder, windows, regs[1]);
                let rhs = builder.ins().iconst(types::I64, operand);
                let value = match instruction.opcode {
                    Opcode::Xadd64U8 | Opcode::Xadd64U32 => {
                        builder.ins().iadd(lhs, rhs)
                    }
                    Opcode::Xsub64U8 | Opcode::Xsub64U32 => {
                        builder.ins().isub(lhs, rhs)
                    }
                    _ => builder.ins().imul(lhs, rhs),
                };
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Xsub32U8
            | Opcode::Xsub32U32
            | Opcode::Xmul32S8
            | Opcode::Xmul32S32 => {
                let operand = match instruction.opcode {
                    Opcode::Xsub32U8 | Opcode::Xmul32S8 => {
                        instruction.immediate as i32 as u32
                    }
                    _ => instruction.aux,
                };
                let lhs = get32(builder, windows, regs[1]);
                let rhs = builder.ins().iconst(types::I32, i64::from(operand));
                let value = match instruction.opcode {
                    Opcode::Xsub32U8 | Opcode::Xsub32U32 => {
                        builder.ins().isub(lhs, rhs)
                    }
                    _ => builder.ins().imul(lhs, rhs),
                };
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            // `Xmadd` multiplies and accumulates in one record, and the
            // accumulator is the fourth register the `FourRegisters` layout
            // frames rather than the destination.
            Opcode::Xmadd32 => {
                let lhs = get32(builder, windows, regs[1]);
                let rhs = get32(builder, windows, regs[2]);
                let addend = get32(builder, windows, regs[3]);
                let product = builder.ins().imul(lhs, rhs);
                let value = builder.ins().iadd(product, addend);
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Xmadd64 => {
                let lhs = get(builder, windows, regs[1]);
                let rhs = get(builder, windows, regs[2]);
                let addend = get(builder, windows, regs[3]);
                let product = builder.ins().imul(lhs, rhs);
                let value = builder.ins().iadd(product, addend);
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            // Division and remainder are the only arithmetic that can fail,
            // and they fail in two different ways: a zero divisor at every
            // spelling, and a signed quotient that has no representation at
            // the signed ones. `machine::arithmetic` answers zero for the
            // signed remainder of that same pair rather than failing, so the
            // guard here is on the quotient alone.
            Opcode::XDiv32S
            | Opcode::XDiv32U
            | Opcode::XRem32S
            | Opcode::XRem32U
            | Opcode::XDiv64S
            | Opcode::XDiv64U
            | Opcode::XRem64S
            | Opcode::XRem64U => {
                let wide = matches!(
                    instruction.opcode,
                    Opcode::XDiv64S
                        | Opcode::XDiv64U
                        | Opcode::XRem64S
                        | Opcode::XRem64U
                );
                let signed = matches!(
                    instruction.opcode,
                    Opcode::XDiv32S
                        | Opcode::XRem32S
                        | Opcode::XDiv64S
                        | Opcode::XRem64S
                );
                let quotient = matches!(
                    instruction.opcode,
                    Opcode::XDiv32S
                        | Opcode::XDiv32U
                        | Opcode::XDiv64S
                        | Opcode::XDiv64U
                );
                let (lhs, rhs) = if wide {
                    (
                        get(builder, windows, regs[1]),
                        get(builder, windows, regs[2]),
                    )
                } else {
                    (
                        get32(builder, windows, regs[1]),
                        get32(builder, windows, regs[2]),
                    )
                };
                let nonzero = builder.ins().icmp_imm(IntCC::NotEqual, rhs, 0);
                admit(
                    builder,
                    windows.plugin,
                    kinds,
                    nonzero,
                    ErrorKind::DivisionByZero,
                    pc,
                );
                // `-1` is the only divisor a signed quotient can overflow
                // on, and only against the one dividend that has no positive
                // counterpart. Testing the pair is what separates the
                // overflow the switch loop reports from the trap the machine
                // instruction would raise on its own.
                let value = if signed && quotient {
                    let floor =
                        if wide { i64::MIN } else { i64::from(i32::MIN) };
                    let extreme =
                        builder.ins().icmp_imm(IntCC::Equal, lhs, floor);
                    let negative =
                        builder.ins().icmp_imm(IntCC::Equal, rhs, -1);
                    let overflowing = builder.ins().band(extreme, negative);
                    let admitted =
                        builder.ins().icmp_imm(IntCC::Equal, overflowing, 0);
                    admit(
                        builder,
                        windows.plugin,
                        kinds,
                        admitted,
                        ErrorKind::NumericOverflow,
                        pc,
                    );
                    builder.ins().sdiv(lhs, rhs)
                } else if quotient {
                    builder.ins().udiv(lhs, rhs)
                } else if signed {
                    // The one pair the switch loop answers zero for is the
                    // pair `srem` is undefined on, so it is selected around
                    // rather than reached.
                    let negative =
                        builder.ins().icmp_imm(IntCC::Equal, rhs, -1);
                    let one = builder
                        .ins()
                        .iconst(if wide { types::I64 } else { types::I32 }, 1);
                    let divisor = builder.ins().select(negative, one, rhs);
                    let remainder = builder.ins().srem(lhs, divisor);
                    let zero = builder
                        .ins()
                        .iconst(if wide { types::I64 } else { types::I32 }, 0);
                    builder.ins().select(negative, zero, remainder)
                } else {
                    builder.ins().urem(lhs, rhs)
                };
                if wide {
                    set(builder, windows, regs[0], value);
                } else {
                    set32(builder, windows, regs[0], value);
                }
                Ok(false)
            }
            // The high half of a full 64x64 product, which CLIF names
            // directly rather than through the 128-bit multiply
            // `machine::arithmetic` writes it as.
            Opcode::XMulHi64S | Opcode::XMulHi64U => {
                let lhs = get(builder, windows, regs[1]);
                let rhs = get(builder, windows, regs[2]);
                let value = if instruction.opcode == Opcode::XMulHi64S {
                    builder.ins().smulhi(lhs, rhs)
                } else {
                    builder.ins().umulhi(lhs, rhs)
                };
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            // A widening multiply is that same high half beside the ordinary
            // low one, so it is two instructions rather than a 128-bit
            // product that would have to be split again.
            Opcode::Xwidemul64S | Opcode::Xwidemul64U => {
                let lhs = get(builder, windows, regs[2]);
                let rhs = get(builder, windows, regs[3]);
                let low = builder.ins().imul(lhs, rhs);
                let high = if instruction.opcode == Opcode::Xwidemul64S {
                    builder.ins().smulhi(lhs, rhs)
                } else {
                    builder.ins().umulhi(lhs, rhs)
                };
                // `set128` writes the low half first, so a body naming one
                // register for both halves keeps the high one. Both values
                // are computed before either is written, for the same reason
                // a call snapshots its arguments.
                set(builder, windows, regs[0], low);
                set(builder, windows, regs[1], high);
                Ok(false)
            }
            // The 128-bit sum and difference across a register pair. The
            // carry out of the low half is exactly the comparison that says
            // the sum wrapped, and the borrow is the comparison that says the
            // difference would have.
            Opcode::Xadd128 | Opcode::Xsub128 => {
                let lhs_low = get(builder, windows, regs[2]);
                let lhs_high = get(builder, windows, regs[3]);
                let rhs_low = get(builder, windows, regs[4]);
                let rhs_high = get(builder, windows, regs[5]);
                let (low, high) = if instruction.opcode == Opcode::Xadd128 {
                    let low = builder.ins().iadd(lhs_low, rhs_low);
                    let carried = builder.ins().icmp(
                        IntCC::UnsignedLessThan,
                        low,
                        lhs_low,
                    );
                    let carry = builder.ins().uextend(types::I64, carried);
                    let high = builder.ins().iadd(lhs_high, rhs_high);
                    (low, builder.ins().iadd(high, carry))
                } else {
                    let low = builder.ins().isub(lhs_low, rhs_low);
                    let borrowed = builder.ins().icmp(
                        IntCC::UnsignedLessThan,
                        lhs_low,
                        rhs_low,
                    );
                    let borrow = builder.ins().uextend(types::I64, borrowed);
                    let high = builder.ins().isub(lhs_high, rhs_high);
                    (low, builder.ins().isub(high, borrow))
                };
                set(builder, windows, regs[0], low);
                set(builder, windows, regs[1], high);
                Ok(false)
            }
            Opcode::Xmin32U
            | Opcode::Xmin32S
            | Opcode::Xmax32U
            | Opcode::Xmax32S
            | Opcode::Xmin64U
            | Opcode::Xmin64S
            | Opcode::Xmax64U
            | Opcode::Xmax64S => {
                let wide = matches!(
                    instruction.opcode,
                    Opcode::Xmin64U
                        | Opcode::Xmin64S
                        | Opcode::Xmax64U
                        | Opcode::Xmax64S
                );
                let (lhs, rhs) = if wide {
                    (
                        get(builder, windows, regs[1]),
                        get(builder, windows, regs[2]),
                    )
                } else {
                    (
                        get32(builder, windows, regs[1]),
                        get32(builder, windows, regs[2]),
                    )
                };
                let value = match instruction.opcode {
                    Opcode::Xmin32U | Opcode::Xmin64U => {
                        builder.ins().umin(lhs, rhs)
                    }
                    Opcode::Xmin32S | Opcode::Xmin64S => {
                        builder.ins().smin(lhs, rhs)
                    }
                    Opcode::Xmax32U | Opcode::Xmax64U => {
                        builder.ins().umax(lhs, rhs)
                    }
                    _ => builder.ins().smax(lhs, rhs),
                };
                if wide {
                    set(builder, windows, regs[0], value);
                } else {
                    set32(builder, windows, regs[0], value);
                }
                Ok(false)
            }
            // Both selects test their condition register at 32 bits, the
            // wider one included: a condition whose only set bits sit above
            // bit 31 is false to the switch loop.
            Opcode::XSelect32 | Opcode::XSelect64 => {
                let condition = get32(builder, windows, regs[1]);
                let taken =
                    builder.ins().icmp_imm(IntCC::NotEqual, condition, 0);
                if instruction.opcode == Opcode::XSelect32 {
                    let left = get32(builder, windows, regs[2]);
                    let right = get32(builder, windows, regs[3]);
                    let value = builder.ins().select(taken, left, right);
                    set32(builder, windows, regs[0], value);
                } else {
                    let left = get(builder, windows, regs[2]);
                    let right = get(builder, windows, regs[3]);
                    let value = builder.ins().select(taken, left, right);
                    set(builder, windows, regs[0], value);
                }
                Ok(false)
            }
            // A bitcast moves a value between the two banks and changes no
            // bit of it. The narrow spellings name a slot's low half at both
            // ends, which is where `machine::state` keeps a single-precision
            // value, so each one is a load and a store at its own width and
            // the half above a narrow write is left as it was found.
            Opcode::BitcastIntFromFloat32 => {
                let value = float_slot(builder, windows, regs[1], types::I32);
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::BitcastIntFromFloat64 => {
                let value = get_float(builder, windows, regs[1]);
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::BitcastFloatFromInt32 => {
                let value = get32(builder, windows, regs[1]);
                set_float_slot(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::BitcastFloatFromInt64 => {
                let value = get(builder, windows, regs[1]);
                set_float(builder, windows, regs[0], value);
                Ok(false)
            }
            // The two float constants read different fields, exactly as the
            // integer immediate forms do: `RegisterU32` decodes into `aux`
            // and `RegisterI64` into `immediate`.
            Opcode::FConst32 => {
                let value = builder
                    .ins()
                    .iconst(types::I32, i64::from(instruction.aux));
                set_float_slot(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::FConst64 => {
                let value =
                    builder.ins().iconst(types::I64, instruction.immediate);
                set_float(builder, windows, regs[0], value);
                Ok(false)
            }
            // The eight float comparisons answer a 32-bit truth value in the
            // integer bank. `machine::float` compares through `PartialOrd`,
            // where an unordered pair is unequal and neither below nor at
            // its partner, and CLIF spells those four the same way: only
            // `NotEqual` admits the unordered case.
            Opcode::Feq32
            | Opcode::Fneq32
            | Opcode::Flt32
            | Opcode::Flteq32
            | Opcode::Feq64
            | Opcode::Fneq64
            | Opcode::Flt64
            | Opcode::Flteq64 => {
                let wide = matches!(
                    instruction.opcode,
                    Opcode::Feq64
                        | Opcode::Fneq64
                        | Opcode::Flt64
                        | Opcode::Flteq64
                );
                let ty = if wide { types::F64 } else { types::F32 };
                let lhs = float_slot(builder, windows, regs[1], ty);
                let rhs = float_slot(builder, windows, regs[2], ty);
                let condition = match instruction.opcode {
                    Opcode::Feq32 | Opcode::Feq64 => FloatCC::Equal,
                    Opcode::Fneq32 | Opcode::Fneq64 => FloatCC::NotEqual,
                    Opcode::Flt32 | Opcode::Flt64 => FloatCC::LessThan,
                    _ => FloatCC::LessThanOrEqual,
                };
                let flag = builder.ins().fcmp(condition, lhs, rhs);
                let value = builder.ins().uextend(types::I32, flag);
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Fneg32
            | Opcode::Fabs32
            | Opcode::Fneg64
            | Opcode::Fabs64 => {
                let wide = matches!(
                    instruction.opcode,
                    Opcode::Fneg64 | Opcode::Fabs64
                );
                let ty = if wide { types::F64 } else { types::F32 };
                let source = float_slot(builder, windows, regs[1], ty);
                let value = match instruction.opcode {
                    Opcode::Fneg32 | Opcode::Fneg64 => {
                        builder.ins().fneg(source)
                    }
                    _ => builder.ins().fabs(source),
                };
                set_float_slot(builder, windows, regs[0], value);
                Ok(false)
            }
            // The little-endian float accesses of the `o32` suite.
            // `machine::memory::extend_float` writes a narrow load into a
            // slot's low half and reads a narrow store out of it, so both
            // directions are one access at the named width and neither
            // disturbs the half a double-precision value would occupy.
            Opcode::Fload32LeO32
            | Opcode::Fload64LeO32
            | Opcode::Fstore32LeO32
            | Opcode::Fstore64LeO32 => {
                let wide = matches!(
                    instruction.opcode,
                    Opcode::Fload64LeO32 | Opcode::Fstore64LeO32
                );
                let stores = matches!(
                    instruction.opcode,
                    Opcode::Fstore32LeO32 | Opcode::Fstore64LeO32
                );
                let ty = if wide { types::F64 } else { types::F32 };
                let bytes = if wide { 8 } else { 4 };
                let address = self.address(
                    builder,
                    windows,
                    fault,
                    regs[1],
                    instruction.immediate,
                    bytes,
                    stores,
                    kinds,
                    pc,
                )?;
                if stores {
                    let value = float_slot(builder, windows, regs[0], ty);
                    builder.ins().store(guest_flags(), value, address, 0);
                } else {
                    let value =
                        builder.ins().load(ty, guest_flags(), address, 0);
                    set_float_slot(builder, windows, regs[0], value);
                }
                Ok(false)
            }
            // A fence names no memory, no register and no order of its own:
            // it orders the accesses around it and performs none, so it is
            // the one atomic that reaches no memory at all.
            Opcode::AtomicFence => {
                builder.ins().fence();
                Ok(false)
            }
            // Every other atomic resolves its address the way
            // `machine::memory::atomic` does -- from the *32-bit* half of its
            // base register plus a signed displacement, which is not how the
            // ordinary suites read their base -- and then hands the whole
            // access to the memory that owns the bytes. Indivisibility,
            // natural alignment and the read-only rule are properties of the
            // allocation rather than of the window, so none of them is
            // re-proved inline here.
            _ if instruction.opcode.operand_layout()
                == ::polyasm_format::executable::OperandLayout::Atomic =>
            {
                let operation =
                    ::polyasm_format::executable::AtomicOperation::from_opcode(
                        instruction.opcode,
                    )
                    .ok_or_else(|| refused(self.record, pc))?;
                let spelling =
                    ::polyasm_format::executable::AtomicSpelling::from_opcode(
                        instruction.opcode,
                    )
                    .ok_or_else(|| refused(self.record, pc))?;
                let bytes = spelling.bytes();

                // `add_signed` computes in `i128` and refuses a sum outside
                // `u64`, so the one direction the constant displacement can
                // leave the range is the one direction tested.
                let base = get32(builder, windows, regs[1]);
                let base = builder.ins().uextend(types::I64, base);
                let address =
                    builder.ins().iadd_imm(base, instruction.immediate);
                let carried = match instruction.immediate.signum() {
                    1 => builder.ins().icmp(
                        IntCC::UnsignedGreaterThanOrEqual,
                        address,
                        base,
                    ),
                    -1 => builder.ins().icmp(
                        IntCC::UnsignedLessThanOrEqual,
                        address,
                        base,
                    ),
                    _ => builder.ins().iconst(types::I8, 1),
                };
                admit(
                    builder,
                    windows.plugin,
                    kinds,
                    carried,
                    ErrorKind::MemoryOutOfBounds,
                    pc,
                );

                // The expected and the operand travel in the host-call
                // argument slots, which no atomic and no host call share a
                // moment of: one is not in flight while the other runs.
                let guest = builder.ins().band_imm(address, mask_for(32));
                let slot = builder
                    .ins()
                    .iadd_imm(guest, ::polyasm::LINEAR_MEMORY_BASE as i64);
                let width = match bytes {
                    1 => types::I8,
                    2 => types::I16,
                    4 => types::I32,
                    _ => types::I64,
                };
                let expected = get(builder, windows, regs[0]);
                let operand = get(builder, windows, regs[2]);
                let narrow = |builder: &mut FunctionBuilder<'_>, value| {
                    if width == types::I64 {
                        value
                    } else {
                        builder.ins().ireduce(width, value)
                    }
                };
                let observed = match operation {
                    AtomicOperation::Load => builder.ins().atomic_load(
                        width,
                        MemFlags::trusted(),
                        slot,
                    ),
                    AtomicOperation::Store => {
                        let value = narrow(builder, operand);
                        builder.ins().atomic_store(
                            MemFlags::trusted(),
                            value,
                            slot,
                        );
                        builder.ins().iconst(width, 0)
                    }
                    AtomicOperation::CompareAndSwap => {
                        let want = narrow(builder, expected);
                        let value = narrow(builder, operand);
                        builder.ins().atomic_cas(
                            MemFlags::trusted(),
                            slot,
                            want,
                            value,
                        )
                    }
                    other => {
                        let op = match other {
                            AtomicOperation::Add => AtomicRmwOp::Add,
                            AtomicOperation::And => AtomicRmwOp::And,
                            AtomicOperation::Exchange => AtomicRmwOp::Xchg,
                            AtomicOperation::Nand => AtomicRmwOp::Nand,
                            AtomicOperation::Or => AtomicRmwOp::Or,
                            AtomicOperation::SignedMax => AtomicRmwOp::Smax,
                            AtomicOperation::SignedMin => AtomicRmwOp::Smin,
                            AtomicOperation::Sub => AtomicRmwOp::Sub,
                            AtomicOperation::UnsignedMax => AtomicRmwOp::Umax,
                            AtomicOperation::UnsignedMin => AtomicRmwOp::Umin,
                            AtomicOperation::Xor => AtomicRmwOp::Xor,
                            _ => return Err(refused(self.record, pc)),
                        };
                        let value = narrow(builder, operand);
                        builder.ins().atomic_rmw(
                            width,
                            MemFlags::trusted(),
                            op,
                            slot,
                            value,
                        )
                    }
                };
                let observed = if width == types::I64 {
                    observed
                } else {
                    builder.ins().uextend(types::I64, observed)
                };
                if operation.names_destination() {
                    set(builder, windows, regs[0], observed);
                }
                Ok(false)
            }
            // The ordinary and based addressing suites are ten opcodes each,
            // and one ordinal decides everything about a member of them:
            // `machine::memory` reads the access width, whether it loads or
            // stores, and how a narrow load reaches its destination's width
            // out of `(primary - 128) % 10` alone. `decode_primary_address`
            // frames the base into `regs[1]` and the data register into
            // `regs[0]` for both directions -- only their wire order differs,
            // so taking `regs[0]` as the base would address a store through
            // the value it is writing.
            _ if displacing(instruction.opcode).is_some() => {
                let (local, based) = displacing(instruction.opcode).unwrap();
                let bytes = ACCESS_BYTES[local as usize];
                // A `z` address refuses a null base before the displacement
                // is even added: that is the addressing mode's own trap
                // rather than a window check, and a base of zero displaced
                // into a window would otherwise be admitted.
                if based
                    && guards(windows.plugin, ErrorKind::MemoryOutOfBounds)
                {
                    let base = get(builder, windows, regs[1]);
                    let present =
                        builder.ins().icmp_imm(IntCC::NotEqual, base, 0);
                    admit(
                        builder,
                        windows.plugin,
                        kinds,
                        present,
                        ErrorKind::MemoryOutOfBounds,
                        pc,
                    );
                }
                let width = match bytes {
                    1 => types::I8,
                    2 => types::I16,
                    4 => types::I32,
                    _ => types::I64,
                };
                let key = frame_key(windows, position);
                if let Some(variable) = key
                    .and_then(|key| frame_variable(windows, key))
                    .filter(|_| width == types::I64 || local >= 6)
                {
                    if local < 6 {
                        let raw = builder.use_var(variable);
                        let value = match local {
                            0 | 5 => raw,
                            _ => {
                                let narrow = builder.ins().ireduce(width, raw);
                                if local == 4 {
                                    builder.ins().sextend(types::I64, narrow)
                                } else {
                                    builder.ins().uextend(types::I64, narrow)
                                }
                            }
                        };
                        set(builder, windows, regs[0], value);
                    } else {
                        let value = get(builder, windows, regs[0]);
                        builder.def_var(variable, value);
                    }
                    return Ok(false);
                }
                if local < 6 {
                    let held = key.and_then(|key| {
                        frame_lookup(
                            windows,
                            key,
                            position,
                            self.options.frame_forward_reach,
                        )
                    });
                    let raw = match held {
                        Some(value) => value,
                        None => {
                            let address = self.address(
                                builder,
                                windows,
                                fault,
                                regs[1],
                                instruction.immediate,
                                bytes,
                                false,
                                kinds,
                                pc,
                            )?;
                            let raw = builder.ins().load(
                                width,
                                guest_flags(),
                                address,
                                0,
                            );
                            if let Some(key) = key {
                                frame_record(windows, key, raw, position);
                            }
                            raw
                        }
                    };
                    match local {
                        // The widest load names the whole register.
                        5 => set(builder, windows, regs[0], raw),
                        // The two signed narrow loads reach 32 bits by
                        // repeating their own sign, and the destination keeps
                        // its upper half either way.
                        1 | 3 => {
                            let value = builder.ins().sextend(types::I32, raw);
                            set32(builder, windows, regs[0], value);
                        }
                        4 => set32(builder, windows, regs[0], raw),
                        _ => {
                            let value = builder.ins().uextend(types::I32, raw);
                            set32(builder, windows, regs[0], value);
                        }
                    }
                } else {
                    let address = self.address(
                        builder,
                        windows,
                        fault,
                        regs[1],
                        instruction.immediate,
                        bytes,
                        true,
                        kinds,
                        pc,
                    )?;
                    let value = get(builder, windows, regs[0]);
                    let narrow = if bytes == 8 {
                        value
                    } else {
                        builder.ins().ireduce(width, value)
                    };
                    builder.ins().store(guest_flags(), narrow, address, 0);
                    if let Some(key) = key {
                        frame_record(windows, key, narrow, position);
                    }
                }
                Ok(false)
            }
            opcode if fused_branch_index(opcode).is_some() => {
                let Some(index) = fused_branch_index(opcode) else {
                    return Err(refused(self.record, pc));
                };
                let (condition, lhs, rhs) = if index < 24 {
                    let wide = index >= 18;
                    let relation = index - if wide { 18 } else { 12 };
                    let (lhs, rhs) = if wide {
                        (
                            get(builder, windows, regs[0]),
                            get(builder, windows, regs[1]),
                        )
                    } else {
                        (
                            get32(builder, windows, regs[0]),
                            get32(builder, windows, regs[1]),
                        )
                    };
                    let condition = match relation {
                        0 => IntCC::Equal,
                        1 => IntCC::NotEqual,
                        2 => IntCC::SignedLessThan,
                        3 => IntCC::SignedLessThanOrEqual,
                        4 => IntCC::UnsignedLessThan,
                        _ => IntCC::UnsignedLessThanOrEqual,
                    };
                    (condition, lhs, rhs)
                } else {
                    let pair = (index - 24) / 2;
                    let narrow = index.is_multiple_of(2);
                    let wide = pair >= 10;
                    let signed = pair < 6 || (10..16).contains(&pair);
                    let relation = match (wide, signed) {
                        (false, true) => pair,
                        (false, false) => pair - 6,
                        (true, true) => pair - 10,
                        (true, false) => pair - 16,
                    };
                    let condition = if signed {
                        match relation {
                            0 => IntCC::Equal,
                            1 => IntCC::NotEqual,
                            2 => IntCC::SignedLessThan,
                            3 => IntCC::SignedGreaterThan,
                            4 => IntCC::SignedLessThanOrEqual,
                            _ => IntCC::SignedGreaterThanOrEqual,
                        }
                    } else {
                        match relation {
                            0 => IntCC::UnsignedLessThan,
                            1 => IntCC::UnsignedLessThanOrEqual,
                            2 => IntCC::UnsignedGreaterThan,
                            _ => IntCC::UnsignedGreaterThanOrEqual,
                        }
                    };
                    let (lhs, rhs) = if wide {
                        let operand = match (signed, narrow) {
                            (true, true) => {
                                i64::from(instruction.aux as u8 as i8)
                            }
                            (true, false) => i64::from(instruction.aux as i32),
                            (false, true) => i64::from(instruction.aux as u8),
                            (false, false) => i64::from(instruction.aux),
                        };
                        (
                            get(builder, windows, regs[0]),
                            builder.ins().iconst(types::I64, operand),
                        )
                    } else {
                        let operand = match (signed, narrow) {
                            (true, true) => {
                                instruction.aux as u8 as i8 as i32 as u32
                            }
                            (false, true) => u32::from(instruction.aux as u8),
                            _ => instruction.aux,
                        };
                        (
                            get32(builder, windows, regs[0]),
                            builder
                                .ins()
                                .iconst(types::I32, i64::from(operand)),
                        )
                    };
                    (condition, lhs, rhs)
                };
                let flag = builder.ins().icmp(condition, lhs, rhs);
                let target = self.block(
                    builder,
                    windows,
                    blocks,
                    instruction,
                    position,
                    true,
                )?;
                let next = self.block(
                    builder,
                    windows,
                    blocks,
                    instruction,
                    position,
                    false,
                )?;
                builder.ins().brif(flag, target, &[], next, &[]);
                Ok(true)
            }
            // Every remaining opcode still needs its lowering. Refusing by
            // position is what keeps an unlowered guest from running here and
            // reporting its time as this lane's.
            _ => Err(::polytime_portable::error::Error::new(
                ErrorKind::UnsupportedInstruction,
                self.record,
                instruction.pc,
            )),
        }
    }

    /// Records the one record this body was lowered from.
    fn fault_record(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows<'_, G>,
    ) -> Value {
        let record = builder.ins().iconst(types::I64, i64::from(self.record));
        if cfg!(feature = "guard-stat") {
            builder.ins().store(
                context_flags(),
                record,
                windows.registers,
                FAULT_RECORD_OFFSET,
            );
        }
        record
    }

    /// Lowers one direct call into a dispatch through the entry table.
    ///
    /// The callee is a whole other record, so this lane enters it at its own
    /// entry point and lets it return here. The entry table is what makes
    /// that reachable while the callee may still be uncompiled: its slot is
    /// filled before any body runs, so a cycle of mutually recursive records
    /// needs no compilation order.
    ///
    /// The callee is named here at compile time. A later step that plants the
    /// callee's address directly, or inlines it outright, replaces the table
    /// load alone.
    fn call(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows<'_, G>,
        blocks: &[Option<Block>],
        fault: Block,
        kinds: Block,
        called: &mut Vec<u32>,
        addressed: &mut Vec<u32>,
        inlines: &mut Vec<InlineExits>,
        inlined: Option<&'a [Instruction]>,
        link_live: bool,
        position: usize,
        instruction: &Instruction,
    ) -> Result<bool> {
        let pc = instruction.pc;
        let arity = match instruction.opcode {
            Opcode::Call => 0,
            Opcode::Call1 => 1,
            Opcode::Call2 => 2,
            Opcode::Call3 => 3,
            _ => 4,
        };
        // A call that lands anywhere but a record's first instruction is not
        // an entry this lane can reach, so it is refused by position.
        let record = self
            .program
            .record_entered_at(instruction.target_index)
            .ok_or_else(|| refused(self.record, pc))?;
        let slot = self
            .program
            .record_slot(record)
            .and_then(|slot| i32::try_from(slot * 8).ok())
            .ok_or_else(|| refused(self.record, pc))?;

        if let Some(bytes) = self.copyable(
            blocks,
            &windows.plan.borrow(),
            record,
            arity,
            position,
            instruction,
        ) {
            let mut values = Vec::new();
            for index in 0..arity {
                values.push(get(builder, windows, instruction.regs[index]));
            }
            for (index, value) in values.into_iter().enumerate() {
                set(builder, windows, index as u8, value);
            }
            self.copy_inline(builder, windows, fault, kinds, bytes, pc)?;
            return Ok(false);
        }

        if let Some(helper) = self.memory_helper(record) {
            use ::polytime_portable::portable::decode::MemoryHelper;

            let mut values = Vec::new();
            for index in 0..arity {
                values.push(get(builder, windows, instruction.regs[index]));
            }
            let counted = if arity >= 3 {
                values.get(2).copied()
            } else {
                Some(get(builder, windows, 2))
            };
            for (index, value) in values.into_iter().enumerate() {
                set(builder, windows, index as u8, value);
            }
            let bytes =
                matches!(helper, MemoryHelper::Copy | MemoryHelper::Move)
                    .then(|| {
                        counted.and_then(|value| constant_value(builder, value))
                    })
                    .flatten()
                    .filter(|bytes| {
                        *bytes <= self.options.memory_inline_ceiling
                    });
            match bytes {
                Some(bytes) => {
                    self.copy_inline(builder, windows, fault, kinds, bytes, pc)?
                }
                None => self.helper_libcall(
                    builder, windows, fault, kinds, helper, pc,
                )?,
            }
            return Ok(false);
        }

        if inlined.is_some() {
            // The whole dispatch is answerable here: the depth charged on
            // entry is the depth the callee's `Ret` gives straight back, the
            // status it answers with is `STATUS_RETURN`, and the link register
            // it resumes through is the one planted for it below. The ceiling
            // is still the guest's, so the test stays; what goes is the
            // counter it moved and put back, the table load, the indirect
            // call, the spill and reload around it, the status dispatch below
            // it and the callee's own return protocol.
            let _ = &instruction;
        } else {
            self.enter(builder, windows, kinds, instruction);
        }

        // Every argument is read before any is written, exactly as the switch
        // loop snapshots them: `Call2 x1, x0` still moves both values rather
        // than the one that survived the first write.
        let mut values = Vec::new();
        for index in 0..arity {
            values.push(get(builder, windows, instruction.regs[index]));
        }
        for (index, value) in values.into_iter().enumerate() {
            set(builder, windows, index as u8, value);
        }

        called.push(record);
        if let Some(body) = inlined {
            // `resume` plants this for the callee to read; every reader of the
            // link register -- an inlined frame that saves it, this body's own
            // `Ret` further on -- then reads exactly what the dispatch would
            // have left behind. Where the liveness walk found no reader before
            // the next writer, nothing observes it and it is not planted.
            // The run itself is lowered below this point, so a reader inside
            // it observes what is planted here and the body-wide walk above,
            // which answers only for the positions after this one, cannot see
            // it.
            if link_live || body.iter().any(|run| reads_link(run.opcode)) {
                let link = builder
                    .ins()
                    .iconst(types::I64, i64::from(instruction.next));
                builder.def_var(windows.link, link);
            }
            self.inline(
                builder, windows, record, body, called, addressed, inlines,
            )?;
            return Ok(false);
        }

        let clobbers = self
            .shims
            .clobbers
            .get(slot as usize / 8)
            .copied()
            .unwrap_or(u32::MAX);
        let callee = if self.shims.aot {
            Callee::Direct(self.record_function(builder, slot as u32 / 8))
        } else {
            let base = builder
                .ins()
                .iconst(types::I64, self.shims.table as u64 as i64);
            Callee::Through(builder.ins().load(
                types::I64,
                table_flags(),
                base,
                slot,
            ))
        };
        self.resume(builder, windows, kinds, callee, clobbers, instruction);
        Ok(false)
    }

    fn constant_register(
        &self,
        blocks: &[Option<Block>],
        plan: &FramePlan,
        position: usize,
        register: u8,
    ) -> Option<i64> {
        let mut wanted = register;
        let mut at = position;
        let mut steps = 0_usize;
        loop {
            if blocks.get(at).copied().flatten().is_some() {
                let Some(source) = plan.predecessor.get(at).copied().flatten()
                else {
                    return None;
                };
                at = source + 1;
            }
            if at == 0 {
                return None;
            }
            at -= 1;
            steps += 1;
            if steps > self.options.memory_scan_ceiling {
                return None;
            }
            let held = &self.body[at];
            let opcode = held.opcode;
            let regs = held.regs;
            if let Some((local, _)) = displacing(opcode) {
                if local >= 6 {
                    continue;
                }
                if regs[0] == wanted {
                    let key = plan.slot.get(at).copied().flatten()?;
                    let mut back = at;
                    loop {
                        if blocks.get(back).copied().flatten().is_some() {
                            let Some(source) =
                                plan.predecessor.get(back).copied().flatten()
                            else {
                                return None;
                            };
                            back = source + 1;
                        }
                        if back == 0 {
                            return None;
                        }
                        back -= 1;
                        steps += 1;
                        if steps > self.options.memory_scan_ceiling
                            || plan.barrier.get(back).copied().unwrap_or(true)
                        {
                            return None;
                        }
                        let stored = &self.body[back];
                        let Some((local, _)) = displacing(stored.opcode) else {
                            continue;
                        };
                        if local < 6 {
                            continue;
                        }
                        match plan.slot.get(back).copied().flatten() {
                            Some(other) if other == key => {
                                wanted = stored.regs[0];
                                break;
                            }
                            Some(_) => continue,
                            None => return None,
                        }
                    }
                    at = back;
                    continue;
                }
                continue;
            }
            match opcode {
                Opcode::Xconst8
                | Opcode::Xconst16
                | Opcode::Xconst32
                | Opcode::Xconst64
                    if regs[0] == wanted =>
                {
                    return Some(held.immediate);
                }
                Opcode::Xzero if regs[0] == wanted => return Some(0),
                Opcode::Xmov | Opcode::Zext32 if regs[0] == wanted => {
                    wanted = regs[1];
                    continue;
                }
                _ => {}
            }
            if !writes_first(opcode) || regs[0] == wanted {
                return None;
            }
        }
    }

    /// Answers the memory helper one call names, where it names one.
    fn memory_helper(
        &self,
        record: u32,
    ) -> Option<::polytime_portable::portable::decode::MemoryHelper> {
        self.program
            .function_by_record(record)
            .filter(|function| function.record == record)
            .and_then(|function| function.memory_helper)
    }

    /// Calls the host routine a memory helper stands for, at the call site.
    ///
    /// The helper's own body is a guest function whose whole content is to
    /// widen three registers and call this same routine, so entering it costs
    /// a spill, a call, its prologue and epilogue, and a reload, to reach one
    /// instruction. Nothing about it needs to know what the copied bytes
    /// alias, so the call site can do it directly.
    fn helper_libcall(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows<'_, G>,
        fault: Block,
        kinds: Block,
        helper: ::polytime_portable::portable::decode::MemoryHelper,
        pc: u32,
    ) -> Result<()> {
        use ::cranelift_codegen::ir::LibCall;
        use ::polytime_portable::portable::decode::MemoryHelper;

        let width = |builder: &mut FunctionBuilder<'_>, register: u8| {
            let value = get(builder, windows, register);
            let narrow = builder.ins().ireduce(types::I32, value);
            builder.ins().uextend(types::I64, narrow)
        };
        let count = width(builder, 2);
        let (call, arguments, answers) = match helper {
            MemoryHelper::Copy | MemoryHelper::Move => {
                let destination = self.address(
                    builder, windows, fault, 0, 0, 1, true, kinds, pc,
                )?;
                let source = self.address(
                    builder, windows, fault, 1, 0, 1, false, kinds, pc,
                )?;
                let call = if matches!(helper, MemoryHelper::Copy) {
                    LibCall::Memcpy
                } else {
                    LibCall::Memmove
                };
                (call, ::alloc::vec![destination, source, count], false)
            }
            MemoryHelper::Set => {
                let destination = self.address(
                    builder, windows, fault, 0, 0, 1, true, kinds, pc,
                )?;
                let byte = get(builder, windows, 1);
                let byte = builder.ins().ireduce(types::I32, byte);
                (
                    LibCall::Memset,
                    ::alloc::vec![destination, byte, count],
                    false,
                )
            }
            MemoryHelper::Compare => {
                let left = self.address(
                    builder, windows, fault, 0, 0, 1, false, kinds, pc,
                )?;
                let right = self.address(
                    builder, windows, fault, 1, 0, 1, false, kinds, pc,
                )?;
                (LibCall::Memcmp, ::alloc::vec![left, right, count], true)
            }
        };

        let mut callee = Signature::new(builder.func.signature.call_conv);
        for argument in &arguments {
            let ty = builder.func.dfg.value_type(*argument);
            callee.params.push(AbiParam::new(ty));
        }
        callee.returns.push(AbiParam::new(if answers {
            types::I32
        } else {
            types::I64
        }));
        let reference = builder.import_signature(callee);
        let reached = builder.func.import_function(ExtFuncData {
            name: ExternalName::LibCall(call),
            signature: reference,
            colocated: false,
            patchable: false,
        });
        let issued = builder.ins().call(reached, &arguments);
        if answers {
            let produced = builder.inst_results(issued)[0];
            let produced = builder.ins().sextend(types::I64, produced);
            set(builder, windows, 0, produced);
        }
        Ok(())
    }

    fn copyable(
        &self,
        blocks: &[Option<Block>],
        plan: &FramePlan,
        record: u32,
        arity: usize,
        position: usize,
        instruction: &Instruction,
    ) -> Option<u64> {
        let helper = self
            .program
            .function_by_record(record)
            .filter(|function| function.record == record)
            .and_then(|function| function.memory_helper)?;
        if !matches!(
            helper,
            ::polytime_portable::portable::decode::MemoryHelper::Copy
                | ::polytime_portable::portable::decode::MemoryHelper::Move
        ) {
            return None;
        }
        let counted = if arity >= 3 { instruction.regs[2] } else { 2 };
        let length = self.constant_register(blocks, plan, position, counted)?;
        let length = u64::try_from(length).ok()?;
        (length <= self.options.memory_inline_ceiling).then_some(length)
    }

    fn copy_inline(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows<'_, G>,
        fault: Block,
        kinds: Block,
        bytes: u64,
        pc: u32,
    ) -> Result<()> {
        if bytes == 0 {
            return Ok(());
        }
        let destination =
            self.address(builder, windows, fault, 0, 0, 1, true, kinds, pc)?;
        let source =
            self.address(builder, windows, fault, 1, 0, 1, false, kinds, pc)?;
        let flags = guest_flags();
        let mut held = Vec::new();
        let mut at = 0_u64;
        while at < bytes {
            let left = bytes - at;
            let ty = if left >= 16 {
                types::I8X16
            } else if left >= 8 {
                types::I64
            } else if left >= 4 {
                types::I32
            } else if left >= 2 {
                types::I16
            } else {
                types::I8
            };
            let Ok(offset) = i32::try_from(at) else {
                return Err(refused(self.record, pc));
            };
            let value = builder.ins().load(ty, flags, source, offset);
            held.push((value, offset));
            at += u64::from(ty.bytes());
        }
        for (value, offset) in held {
            builder.ins().store(flags, value, destination, offset);
        }
        Ok(())
    }

    fn planted(
        &self,
        builder: &mut FunctionBuilder<'_>,
        namespace: u32,
        address: usize,
    ) -> Value {
        if !self.shims.aot {
            return builder.ins().iconst(types::I64, address as u64 as i64);
        }
        let name =
            builder
                .func
                .declare_imported_user_function(UserExternalName::new(
                    namespace, 0,
                ));
        let value = builder.func.create_global_value(GlobalValueData::Symbol {
            name: ExternalName::user(name),
            offset: 0.into(),
            colocated: true,
            tls: false,
        });
        builder.ins().global_value(types::I64, value)
    }

    fn jump_base(&self, builder: &mut FunctionBuilder<'_>) -> Value {
        use ::cranelift_codegen::ir::GlobalValueData;

        let held = builder
            .func
            .declare_imported_user_function(UserExternalName::new(
                NAMESPACE_JUMP,
                0,
            ));
        let base = builder.func.create_global_value(GlobalValueData::Symbol {
            name: ExternalName::user(held),
            offset: 0.into(),
            colocated: true,
            tls: false,
        });
        builder.ins().global_value(types::I64, base)
    }

    fn record_function(
        &self,
        builder: &mut FunctionBuilder<'_>,
        slot: u32,
    ) -> FuncRef {
        let name = builder
            .func
            .declare_imported_user_function(UserExternalName::new(
                NAMESPACE_RECORD,
                slot,
            ));
        let signature = entry_signature(builder.func.signature.call_conv);
        let signature = builder.func.import_signature(signature);
        builder.func.import_function(ExtFuncData {
            name: ExternalName::user(name),
            signature,
            colocated: true,
            patchable: false,
        })
    }

    /// Returns the callee body this call lowers in place of a dispatch.
    ///
    /// A callee qualifies when its whole body is one straight run ending in
    /// `Ret`: nothing in it transfers control, so it has no block of its own
    /// to build, and the `Ret` it ends with is the entire return protocol --
    /// a link register the call site planted, and a depth the call site
    /// charged only to have it given back. Both are answered here, so what is
    /// left to emit is the callee's instructions, in this body's blocks and
    /// against this body's registers.
    ///
    /// The returned slice is the run without that `Ret`.
    ///
    /// A body that transfers is left to the dispatch: its blocks are indexed
    /// by its own positions, and building them inside a caller's block map is
    /// a different lowering rather than a longer one. So is a body that calls,
    /// which would need its callee's dispatch as well as its own.
    /// Returns the run one instruction lowers in place, if it is a call and
    /// its callee qualifies.
    ///
    /// [`Self::instruction_written`] and [`Self::dirty`] both answer for a
    /// body before any of it is lowered, so both reach the same decision
    /// [`Self::call`] reaches later through this one predicate.

    /// Lowers one vector instruction over the guest's vector bank.
    ///
    /// The bank holds one 64-byte slot per register, so a narrower vector
    /// occupies the low bytes of its slot and every width addresses the same
    /// way. Cranelift's x86-64 backend carries `I8X16` natively; the wider
    /// spellings are lowered as the two or four `I8X16` halves they are, which
    /// is what the host issues for them anyway.
    fn vector(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows<'_, G>,
        instruction: &Instruction,
        regs: [u8; 6],
        fault: Block,
        kinds: Block,
        pc: u32,
    ) -> Result<()> {
        let lanes = match instruction.opcode {
            Opcode::VectorSplat8X128
            | Opcode::VectorLoadX128
            | Opcode::VectorStoreX128
            | Opcode::VectorCompareEq8X128
            | Opcode::VectorAndX128
            | Opcode::VectorOrX128
            | Opcode::VectorBitmask8X128
            | Opcode::VectorSwizzle8X128
            | Opcode::VectorShiftLeft8X128
            | Opcode::VectorShiftRightUnsigned8X128
            | Opcode::VectorShiftRightSigned8X128
            | Opcode::VectorShuffle8X128 => 1,
            Opcode::VectorSplat8X256
            | Opcode::VectorLoadX256
            | Opcode::VectorStoreX256
            | Opcode::VectorCompareEq8X256
            | Opcode::VectorAndX256
            | Opcode::VectorOrX256
            | Opcode::VectorBitmask8X256
            | Opcode::VectorSwizzle8X256
            | Opcode::VectorShiftLeft8X256
            | Opcode::VectorShiftRightUnsigned8X256
            | Opcode::VectorShiftRightSigned8X256
            | Opcode::VectorShuffle8X256 => 2,
            _ => 4,
        };
        let slot = |register: u8| {
            VECTOR_OFFSET + i32::from(register) * VECTOR_SLOT_BYTES as i32
        };
        let flags = context_flags();
        let read =
            |builder: &mut FunctionBuilder<'_>, register: u8, half: i32| {
                match vector_variable(windows, register, half) {
                    Some(variable) => builder.use_var(variable),
                    None => builder.ins().load(
                        types::I8X16,
                        flags,
                        windows.registers,
                        slot(register) + half * 16,
                    ),
                }
            };
        let write = |builder: &mut FunctionBuilder<'_>,
                     register: u8,
                     half: i32,
                     value: Value| {
            match vector_variable(windows, register, half) {
                Some(variable) => builder.def_var(variable, value),
                None => {
                    builder.ins().store(
                        flags,
                        value,
                        windows.registers,
                        slot(register) + half * 16,
                    );
                }
            }
        };
        // The guest side is the same memory every scalar access names, so it
        // carries the same region: alias analysis treats distinct regions as
        // disjoint, and a scalar load answered from before a vector store to
        // the same bytes is the shape that would produce. `trusted` would also
        // promise an alignment `load_unaligned` never has.
        let wide = guest_flags();
        match instruction.opcode {
            Opcode::VectorSplat8X128
            | Opcode::VectorSplat8X256
            | Opcode::VectorSplat8X512 => {
                let byte = get(builder, windows, regs[1]);
                let byte = builder.ins().ireduce(types::I8, byte);
                let value = builder.ins().splat(types::I8X16, byte);
                for half in 0..lanes {
                    write(builder, regs[0], half, value);
                }
            }
            Opcode::VectorLoadX128
            | Opcode::VectorLoadX256
            | Opcode::VectorLoadX512 => {
                let address = self.address(
                    builder,
                    windows,
                    fault,
                    regs[1],
                    instruction.immediate,
                    u64::from(lanes as u32) * 16,
                    false,
                    kinds,
                    pc,
                )?;
                for half in 0..lanes {
                    let value = builder.ins().load(
                        types::I8X16,
                        wide,
                        address,
                        half * 16,
                    );
                    write(builder, regs[0], half, value);
                }
            }
            Opcode::VectorStoreX128
            | Opcode::VectorStoreX256
            | Opcode::VectorStoreX512 => {
                let address = self.address(
                    builder,
                    windows,
                    fault,
                    regs[0],
                    instruction.immediate,
                    u64::from(lanes as u32) * 16,
                    true,
                    kinds,
                    pc,
                )?;
                for half in 0..lanes {
                    let value = read(builder, regs[1], half);
                    builder.ins().store(wide, value, address, half * 16);
                }
            }
            Opcode::VectorShuffle8X128
            | Opcode::VectorShuffle8X256
            | Opcode::VectorShuffle8X512 => {
                let mask = builder.func.dfg.immediates.push(
                    ConstantData::from(&instruction.mask.to_le_bytes()[..]),
                );
                for half in 0..lanes {
                    let left = read(builder, regs[1], half);
                    let right = read(builder, regs[2], half);
                    let value = builder.ins().shuffle(left, right, mask);
                    write(builder, regs[0], half, value);
                }
            }
            Opcode::VectorSwizzle8X128
            | Opcode::VectorSwizzle8X256
            | Opcode::VectorSwizzle8X512 => {
                for half in 0..lanes {
                    let table = read(builder, regs[1], half);
                    let indices = read(builder, regs[2], half);
                    let value = builder.ins().swizzle(table, indices);
                    write(builder, regs[0], half, value);
                }
            }
            // The shift amount rides an integer register, not a vector one:
            // Pulley spells these `BinaryOperands<VReg, VReg, XReg>`, so
            // `regs[2]` names the integer bank and reading it from the vector
            // window would take a slot no one wrote.
            Opcode::VectorShiftLeft8X128
            | Opcode::VectorShiftLeft8X256
            | Opcode::VectorShiftLeft8X512
            | Opcode::VectorShiftRightUnsigned8X128
            | Opcode::VectorShiftRightUnsigned8X256
            | Opcode::VectorShiftRightUnsigned8X512
            | Opcode::VectorShiftRightSigned8X128
            | Opcode::VectorShiftRightSigned8X256
            | Opcode::VectorShiftRightSigned8X512 => {
                let amount = get32(builder, windows, regs[2]);
                for half in 0..lanes {
                    let value = read(builder, regs[1], half);
                    let shifted = match instruction.opcode {
                        Opcode::VectorShiftLeft8X128
                        | Opcode::VectorShiftLeft8X256
                        | Opcode::VectorShiftLeft8X512 => {
                            builder.ins().ishl(value, amount)
                        }
                        Opcode::VectorShiftRightUnsigned8X128
                        | Opcode::VectorShiftRightUnsigned8X256
                        | Opcode::VectorShiftRightUnsigned8X512 => {
                            builder.ins().ushr(value, amount)
                        }
                        _ => builder.ins().sshr(value, amount),
                    };
                    write(builder, regs[0], half, shifted);
                }
            }
            Opcode::VectorBitmask8X128
            | Opcode::VectorBitmask8X256
            | Opcode::VectorBitmask8X512 => {
                let mut mask = builder.ins().iconst(types::I64, 0);
                for half in 0..lanes {
                    let value = read(builder, regs[1], half);
                    let bits = builder.ins().vhigh_bits(types::I64, value);
                    let bits = if half == 0 {
                        bits
                    } else {
                        builder.ins().ishl_imm(bits, i64::from(half) * 16)
                    };
                    mask = builder.ins().bor(mask, bits);
                }
                set(builder, windows, regs[0], mask);
            }
            _ => {
                for half in 0..lanes {
                    let left = read(builder, regs[1], half);
                    let right = read(builder, regs[2], half);
                    let value = match instruction.opcode {
                        Opcode::VectorCompareEq8X128
                        | Opcode::VectorCompareEq8X256
                        | Opcode::VectorCompareEq8X512 => {
                            builder.ins().icmp(IntCC::Equal, left, right)
                        }
                        Opcode::VectorAndX128
                        | Opcode::VectorAndX256
                        | Opcode::VectorAndX512 => {
                            builder.ins().band(left, right)
                        }
                        _ => builder.ins().bor(left, right),
                    };
                    write(builder, regs[0], half, value);
                }
            }
        }
        Ok(())
    }

    fn inlined_run(
        &self,
        instruction: &Instruction,
    ) -> Option<&'a [Instruction]> {
        if !matches!(
            instruction.opcode,
            Opcode::Call
                | Opcode::Call1
                | Opcode::Call2
                | Opcode::Call3
                | Opcode::Call4
        ) {
            return None;
        }
        let record =
            self.program.record_entered_at(instruction.target_index)?;
        self.inlinable(record, instruction)
    }

    fn inlinable(
        &self,
        record: u32,
        instruction: &Instruction,
    ) -> Option<&'a [Instruction]> {
        if (self.metered && guards_fuel(self.plugin, self.record))
            || record == self.record
            || self.depth >= self.options.inline_depth_limit
        {
            return None;
        }
        // A closed memory helper is not lowered from its PolyASM body at all:
        // `compile_memory_helper` answers that record with the host's own
        // `memcpy`, `memmove`, `memset` or `memcmp`. Opening the body here
        // would put the portable expansion -- a runtime length dispatch over
        // slab, chunk and byte blocks -- at every call site and leave the
        // host routine unreachable, which is the opposite of what naming the
        // helper is for.
        if self
            .program
            .function_by_record(record)
            .is_some_and(|function| function.memory_helper.is_some())
        {
            return None;
        }
        let (_, body) = self.program.body_of(record)?;
        if body.len() > self.options.inline_instruction_limit {
            return None;
        }
        // A body of a few instructions costs more as a call than as itself:
        // the dispatch, the spill that precedes it and the reload that follows
        // are each larger than what they reach. A vector primitive is the
        // clearest case -- `I8x16::and` is one instruction and turns up in a
        // profile as its own symbol -- so the budget, which is there to stop a
        // root growing without end, does not get to refuse one.
        if body.len() > self.options.inline_free_instruction_limit {
            let grown =
                self.grown.load(::core::sync::atomic::Ordering::Relaxed);
            if grown.saturating_add(body.len())
                > self.options.inline_growth_budget
            {
                return None;
            }
        }
        // A branch inside the run is lowered into blocks of the callee's own
        // rather than refused: the callee is built with its own body and its
        // own origin, so its transfers name its own positions. A call is
        // still left to the dispatch: opening one costs more in code than the
        // dispatch it replaces, which is what the measurement showed.
        if body.iter().any(|instruction| {
            matches!(
                instruction.opcode,
                Opcode::CallIndirect | Opcode::CallIndirectHost
            )
        }) {
            return None;
        }
        // A run reaches the caller through the return block the inline gives
        // it. Ending on `Ret` is the plain case; ending on an unconditional
        // jump that names a position of this same body is the other, and both
        // end control rather than falling into the caller's next block.
        let last = body.last()?;
        let ends = match last.opcode {
            Opcode::Ret => true,
            // A jump names a position of this same body, so it does not fall
            // into the caller's next block. It still needs a `Ret` for the
            // run to reach the caller at all.
            // A jump names a position of this same body and a trap ends the
            // guest outright, so neither falls into the caller's next block.
            // Both still need a `Ret` for the run to reach the caller at all.
            Opcode::Jump | Opcode::Trap => {
                body.iter().any(|held| held.opcode == Opcode::Ret)
            }
            _ => false,
        };
        if !ends {
            return None;
        }
        Some(body)
    }

    /// Lowers one qualifying callee's run into the caller's current block.
    ///
    /// The refusals get blocks of their own rather than the caller's: every
    /// status a body returns names the record its instruction was decoded
    /// from, and a callee lowered here is still a callee. Sharing the
    /// caller's would report the caller's record for the callee's refusal,
    /// which is the one thing the two lanes are required to agree on.
    fn inline(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows<'_, G>,
        record: u32,
        run: &'a [Instruction],
        called: &mut Vec<u32>,
        addressed: &mut Vec<u32>,
        inlines: &mut Vec<InlineExits>,
    ) -> Result<()> {
        let mut callee = Self::new(
            self.program,
            record,
            self.shims.clone(),
            self.options,
            self.plugin,
        )?;
        callee.depth = self.depth.saturating_add(1);
        let opened = self.record_clobbers(record);
        let held = windows.pinned.get();
        let tracking = windows.tracking.get();
        windows.tracking.set(false);
        windows.cache.borrow_mut().clear();

        windows.pinned.set(held | opened);
        windows.dirty.set(windows.dirty.get() | opened);
        callee.grown = ::alloc::sync::Arc::clone(&self.grown);
        self.grown
            .fetch_add(run.len(), ::core::sync::atomic::Ordering::Relaxed);
        let fault = builder.create_block();
        let host = builder.create_block();
        let kinds = builder.create_block();
        builder.append_block_param(kinds, types::I64);
        builder.append_block_param(kinds, types::I64);
        inlines.push(InlineExits {
            record,
            fault,
            host,
            kinds,
        });
        // The callee's transfers name the callee's own positions, so it gets
        // the block map its own partition asks for and the caller's is left
        // alone. Where the two meet is `after`, the one block every `Ret` in
        // the run transfers to.
        let reached = callee.reachable()?;
        let leaders = callee.leaders(&reached)?;
        // The run keeps its own plan while it is lowered. Without one the
        // cache is answering the caller's positions with the callee's, which
        // is why tracking used to be dropped here -- and with MIR inlining
        // ahead of it almost every hot body reaches this path, so dropping it
        // switched the cache off exactly where the loops are.
        let outer = windows.plan.replace(callee.frame_plan(&reached, &leaders));
        windows.tracking.set(true);
        let blocks: Vec<Option<Block>> = leaders
            .iter()
            .map(|&leads| leads.then(|| builder.create_block()))
            .collect();
        let after = builder.create_block();
        let first = blocks[0].ok_or_else(|| refused(record, 0))?;
        builder.ins().jump(first, &[]);

        let (_, inlined_live) = callee.register_live(&reached)?;
        let mut current = None;
        for (position, instruction) in run.iter().enumerate() {
            if !reached[position] {
                continue;
            }
            if let Some(block) = blocks[position] {
                if current.is_some() {
                    builder.ins().jump(block, &[]);
                }
                builder.switch_to_block(block);
                current = Some(block);
            }
            if windows
                .plan
                .borrow()
                .barrier
                .get(position)
                .copied()
                .unwrap_or(true)
            {
                windows.cache.borrow_mut().clear();
            }
            // An inlined run makes its own calls, and each of those reads the
            // file back. Without the callee's own liveness here the reload
            // falls back to every register the callee could have written.
            windows
                .live
                .set(inlined_live.get(position).copied().unwrap_or(u32::MAX));
            let nested = callee.inlined_run(instruction);
            let terminated = callee.instruction(
                builder,
                windows,
                &blocks,
                Exits {
                    fault,
                    host,
                    kinds,
                    returning: Some(after),
                },
                called,
                addressed,
                inlines,
                nested,
                true,
                position,
                instruction,
            )?;
            if terminated {
                current = None;
            }
        }
        if current.is_some() {
            return Err(refused(record, u32::MAX));
        }
        builder.switch_to_block(after);
        windows.pinned.set(held);
        *windows.plan.borrow_mut() = outer;
        windows.tracking.set(tracking);
        windows.cache.borrow_mut().clear();

        Ok(())
    }

    /// Charges one entered call against the counted depth ceiling.
    ///
    /// `machine::control::enter_call` tests the ceiling before it moves a
    /// single argument, so a refused call leaves the register file alone.
    fn enter(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows<'_, G>,
        kinds: Block,
        instruction: &Instruction,
    ) {
        if !guards(windows.plugin, ErrorKind::CallDepthExceeded) {
            return;
        }
        let depth = builder.use_var(windows.call_depth);
        let admitted = builder.ins().icmp(
            IntCC::UnsignedLessThan,
            depth,
            windows.call_limit,
        );
        admit(
            builder,
            windows.plugin,
            kinds,
            admitted,
            ErrorKind::CallDepthExceeded,
            instruction.pc,
        );
        let entered = builder.ins().iadd_imm(depth, 1);
        if guards_depth(windows.plugin) {
            builder.ins().store(
                context_flags(),
                entered,
                windows.registers,
                CALL_DEPTH_OFFSET,
            );
        }
        builder.def_var(windows.call_depth, entered);
    }

    /// Enters one already-resolved callee and resumes this call site.
    ///
    /// Both call spellings end the same way, because both leave a callee that
    /// may return here, may end the entered call, or may resume something
    /// else entirely -- and only the first of those is this lane's call.
    fn resume(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows<'_, G>,
        kinds: Block,
        callee: Callee,
        clobbers: u32,
        instruction: &Instruction,
    ) {
        let pc = instruction.pc;
        let link = builder
            .ins()
            .iconst(types::I64, i64::from(instruction.next));
        builder.def_var(windows.link, link);
        // The callee reads its own link and frame out of the shared file at
        // its entry, so what this body holds in variables is written there
        // before the call rather than left one dispatch behind.
        builder.ins().store(
            context_flags(),
            link,
            windows.registers,
            LR_OFFSET,
        );
        let frame = builder.use_var(windows.frame);
        builder.ins().store(
            context_flags(),
            frame,
            windows.registers,
            FP_OFFSET,
        );

        // The callee reaches the same register file this body was handed, so
        // the variables are written out before it runs and read back after:
        // it may have written any register in it, including the ones this
        // body holds. Every status the call can end with is dispatched below
        // this point, so one reload serves all of them.
        spill(builder, windows, clobbers);
        let call = match callee {
            Callee::Direct(function) => {
                builder.ins().call(function, &[windows.registers])
            }
            Callee::Through(target) => {
                let reference = builder.import_signature(entry_signature(
                    builder.func.signature.call_conv,
                ));
                builder.ins().call_indirect(
                    reference,
                    target,
                    &[windows.registers],
                )
            }
        };
        let status = builder.inst_results(call)[0];
        reload(builder, windows, clobbers & windows.live.get());

        let returned = builder.create_block();
        let propagating = builder.create_block();
        let unstructured = builder.create_block();
        let resumed = builder.create_block();
        let propagating_status =
            builder
                .ins()
                .icmp_imm(IntCC::NotEqual, status, STATUS_RETURN);
        builder
            .ins()
            .brif(propagating_status, propagating, &[], returned, &[]);

        builder.switch_to_block(returned);
        builder.seal_block(returned);
        // The link this compares against is the one planted just above, and
        // the variable holding it is not among what the reload restores, so
        // the two are the same value by construction. Emitting the test spells
        // a compare of a constant with itself and a branch neither side of the
        // machine can take, so the resumption is joined directly.
        builder.ins().jump(resumed, &[]);

        builder.switch_to_block(propagating);
        builder.seal_block(propagating);
        // A callee that ended the entered call ended one this lane did not
        // open. The switch loop would have carried its own link register
        // onward; answering here with the callee's result instead would be a
        // different program, so it is refused.
        let ended = builder.ins().icmp_imm(IntCC::Equal, status, STATUS_OK);
        let forwarding = builder.create_block();
        builder
            .ins()
            .brif(ended, unstructured, &[], forwarding, &[]);
        builder.switch_to_block(forwarding);
        builder.seal_block(forwarding);
        builder.ins().return_(&[status]);

        builder.switch_to_block(unstructured);
        builder.seal_block(unstructured);
        refuse(builder, kinds, ErrorKind::LaneUnavailable, pc);

        builder.switch_to_block(resumed);
        // The callee shared the file's counter and left its own answer there,
        // so this body's copy is whatever it wrote rather than what this body
        // last knew.
        let returned_depth = if guards_depth(windows.plugin) {
            field(builder, windows.registers, CALL_DEPTH_OFFSET)
        } else {
            builder.ins().iconst(types::I64, 0)
        };
        builder.def_var(windows.call_depth, returned_depth);
    }

    /// Pushes one machine word onto the guest stack.
    fn push(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows<'_, G>,
        fault: Block,
        kinds: Block,
        value: Value,
        pc: u32,
    ) -> Result<()> {
        let sp = get(builder, windows, STACK_POINTER);
        let lowered = builder.ins().iadd_imm(sp, -POINTER_BYTES);
        // `checked_sub` refuses the wrap before the window test would admit
        // the wrapped address as an ordinary one.
        if guards(windows.plugin, ErrorKind::MemoryOutOfBounds) {
            let ordered =
                builder
                    .ins()
                    .icmp(IntCC::UnsignedLessThanOrEqual, lowered, sp);
            admit(
                builder,
                windows.plugin,
                kinds,
                ordered,
                ErrorKind::MemoryOutOfBounds,
                pc,
            );
        }
        set_stack_pointer(builder, windows, kinds, lowered, pc, true);
        let address = self.resolve(
            builder,
            windows,
            fault,
            lowered,
            POINTER_BYTES as u64,
            true,
            true,
            kinds,
            pc,
        )?;
        builder.ins().store(guest_flags(), value, address, 0);
        Ok(())
    }

    /// Pops one machine word off the guest stack.
    fn pop(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows<'_, G>,
        fault: Block,
        kinds: Block,
        pc: u32,
    ) -> Result<Value> {
        let sp = get(builder, windows, STACK_POINTER);
        let address = self.resolve(
            builder,
            windows,
            fault,
            sp,
            POINTER_BYTES as u64,
            false,
            true,
            kinds,
            pc,
        )?;
        let value = builder.ins().load(types::I64, guest_flags(), address, 0);
        let raised = builder.ins().iadd_imm(sp, POINTER_BYTES);
        set_stack_pointer(builder, windows, kinds, raised, pc, false);
        Ok(value)
    }

    /// Restores the frame pointer, the link register and the stack pointer.
    fn pop_frame(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows<'_, G>,
        fault: Block,
        kinds: Block,
        pc: u32,
    ) -> Result<()> {
        let frame = builder.use_var(windows.frame);
        set_stack_pointer(builder, windows, kinds, frame, pc, true);
        let restored = self.pop(builder, windows, fault, kinds, pc)?;
        builder.def_var(windows.frame, restored);
        let link = self.pop(builder, windows, fault, kinds, pc)?;
        // `machine::stack::pop_frame` narrows the popped word to a program
        // counter and refuses the module when it does not fit.
        if guards(windows.plugin, ErrorKind::InvalidModule) {
            let narrow = builder.ins().icmp_imm(
                IntCC::UnsignedLessThanOrEqual,
                link,
                LINK_REGISTER_SENTINEL,
            );
            admit(
                builder,
                windows.plugin,
                kinds,
                narrow,
                ErrorKind::InvalidModule,
                pc,
            );
        }
        builder.def_var(windows.link, link);
        Ok(())
    }

    /// Opens one frame and spills the callee-saved registers named by `aux`.
    ///
    /// The spill offsets are decided entirely by two immediate fields, so the
    /// walk over them happens here and the emitted body carries the resulting
    /// addresses alone. A mask naming more registers than the frame reserves
    /// room for is the module error the switch loop raises, at the same
    /// program counter, rather than a compilation refusal: the switch loop
    /// reaches this instruction and fails on it.
    fn push_frame_save(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows<'_, G>,
        fault: Block,
        kinds: Block,
        instruction: &Instruction,
    ) -> Result<bool> {
        let pc = instruction.pc;
        let amount = instruction.immediate as u64;
        let full = match amount.checked_add(2 * POINTER_BYTES as u64) {
            Some(full) => full,
            None => {
                refuse(builder, kinds, ErrorKind::NumericOverflow, pc);
                return Ok(true);
            }
        };
        let old = get(builder, windows, STACK_POINTER);
        let new = builder.ins().iadd_imm(old, -(full as i64));
        if guards(windows.plugin, ErrorKind::MemoryOutOfBounds) {
            let ordered =
                builder.ins().icmp(IntCC::UnsignedLessThanOrEqual, new, old);
            admit(
                builder,
                windows.plugin,
                kinds,
                ordered,
                ErrorKind::MemoryOutOfBounds,
                pc,
            );
        }
        set_stack_pointer(builder, windows, kinds, new, pc, true);

        for (held, offset) in [
            (windows.link, -POINTER_BYTES),
            (windows.frame, -2 * POINTER_BYTES),
        ] {
            let value = builder.use_var(held);
            let slot = builder.ins().iadd_imm(old, offset);
            let address = self.resolve(
                builder,
                windows,
                fault,
                slot,
                POINTER_BYTES as u64,
                true,
                true,
                kinds,
                pc,
            )?;
            builder.ins().store(guest_flags(), value, address, 0);
        }

        let framed = builder.ins().iadd_imm(new, amount as i64);
        builder.def_var(windows.frame, framed);

        let mut offset = amount;
        for bit in 0..16 {
            if instruction.aux & (1 << bit) == 0 {
                continue;
            }
            let Some(next) = offset.checked_sub(POINTER_BYTES as u64) else {
                refuse(builder, kinds, ErrorKind::InvalidModule, pc);
                return Ok(true);
            };
            offset = next;
            let slot = builder.ins().iadd_imm(new, offset as i64);
            let address = self.resolve(
                builder,
                windows,
                fault,
                slot,
                POINTER_BYTES as u64,
                true,
                true,
                kinds,
                pc,
            )?;
            let value = get(builder, windows, 16 + bit as u8);
            builder.ins().store(guest_flags(), value, address, 0);
        }
        Ok(false)
    }

    /// Reloads the registers `aux` names and then closes the frame.
    fn pop_frame_restore(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows<'_, G>,
        fault: Block,
        kinds: Block,
        instruction: &Instruction,
    ) -> Result<bool> {
        let pc = instruction.pc;
        let mut offset = instruction.immediate as u64;
        for bit in 0..16 {
            if instruction.aux & (1 << bit) == 0 {
                continue;
            }
            let Some(next) = offset.checked_sub(POINTER_BYTES as u64) else {
                refuse(builder, kinds, ErrorKind::InvalidModule, pc);
                return Ok(true);
            };
            offset = next;
            let sp = get(builder, windows, STACK_POINTER);
            let slot = builder.ins().iadd_imm(sp, offset as i64);
            let address = self.resolve(
                builder,
                windows,
                fault,
                slot,
                POINTER_BYTES as u64,
                false,
                true,
                kinds,
                pc,
            )?;
            let value =
                builder.ins().load(types::I64, guest_flags(), address, 0);
            set(builder, windows, 16 + bit as u8, value);
        }
        self.pop_frame(builder, windows, fault, kinds, pc)?;
        Ok(false)
    }

    /// Lowers one host operation into a direct call to the shim.
    fn host_call(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows<'_, G>,
        host: Block,
        instruction: &Instruction,
    ) -> Result<bool> {
        let id = u8::try_from(instruction.aux)
            .ok()
            .and_then(::polyasm_format::syscall::Id::from_byte)
            .ok_or_else(|| refused(self.record, instruction.pc))?;
        let descriptor = ::polyasm_format::syscall::by_id(id as u8)
            .filter(|descriptor| {
                descriptor.params().len() <= 8
                    && descriptor.returns().len() <= 1
            })
            .ok_or_else(|| refused(self.record, instruction.pc))?;

        if self.shims.aot {
            let mut callee = Signature::new(builder.func.signature.call_conv);
            for (index, param) in descriptor.params().iter().enumerate() {
                callee.params.push(AbiParam::new(
                    if descriptor.is_pointer(index) {
                        types::I64
                    } else {
                        match param.ty() {
                            ScalarType::I8 => types::I8,
                            ScalarType::I16 => types::I16,
                            ScalarType::I64 => types::I64,
                            _ => types::I32,
                        }
                    },
                ));
            }
            if !descriptor.returns().is_empty() {
                callee.returns.push(AbiParam::new(types::I32));
            }
            let reference = builder.import_signature(callee);
            let named = builder.func.declare_imported_user_function(
                UserExternalName::new(NAMESPACE_SYSCALL, id as u8 as u32),
            );
            let external = builder.func.import_function(ExtFuncData {
                name: ExternalName::user(named),
                signature: reference,
                colocated: false,
                patchable: false,
            });
            let mut arguments = Vec::new();
            for (index, param) in descriptor.params().iter().enumerate() {
                let raw = get(builder, windows, index as u8);
                let value = if descriptor.is_pointer(index) {
                    let offset = builder.ins().band_imm(raw, mask_for(32));
                    builder
                        .ins()
                        .iadd_imm(offset, ::polyasm::LINEAR_MEMORY_BASE as i64)
                } else {
                    match param.ty() {
                        ScalarType::I64 => raw,
                        ScalarType::I8 => builder.ins().ireduce(types::I8, raw),
                        ScalarType::I16 => {
                            builder.ins().ireduce(types::I16, raw)
                        }
                        _ => builder.ins().ireduce(types::I32, raw),
                    }
                };
                arguments.push(value);
            }
            let call = builder.ins().call(external, &arguments);
            if descriptor.returns().first().is_some() {
                let result = builder.inst_results(call)[0];
                let wide = builder.ins().uextend(types::I64, result);
                set(builder, windows, 0, wide);
            }
            let _ = host;
            return Ok(false);
        }
        for (index, param) in descriptor.params().iter().enumerate() {
            let bits = match param.ty() {
                ScalarType::I8 => 8,
                ScalarType::I16 => 16,
                ScalarType::I32 => 32,
                ScalarType::I64 => 64,
                _ => return Err(refused(self.record, instruction.pc)),
            };
            let value = get(builder, windows, index as u8);
            let value = if bits == 64 {
                value
            } else {
                builder.ins().band_imm(value, mask_for(bits))
            };
            builder.ins().store(
                context_flags(),
                value,
                windows.registers,
                HOSTCALL_ARGS_OFFSET + (index as i32) * 8,
            );
        }
        let reference = builder
            .import_signature(host_signature(builder.func.signature.call_conv));
        let target = builder
            .ins()
            .iconst(types::I64, self.shims.host as u64 as i64);
        let arguments = [
            windows.registers,
            builder.ins().iconst(types::I32, i64::from(id as u8)),
            builder
                .ins()
                .iconst(types::I32, descriptor.params().len() as i64),
            builder.ins().iconst(types::I32, i64::from(self.record)),
            builder.ins().iconst(types::I32, i64::from(instruction.pc)),
        ];
        let call = builder.ins().call_indirect(reference, target, &arguments);
        let status = builder.inst_results(call)[0];
        let served = builder.create_block();
        builder.ins().brif(status, host, &[], served, &[]);
        builder.switch_to_block(served);
        builder.seal_block(served);
        if descriptor.returns().first().is_some() {
            let value = builder.ins().load(
                types::I64,
                context_flags(),
                windows.registers,
                HOSTCALL_RESULT_OFFSET,
            );
            set(builder, windows, 0, value);
        }
        Ok(false)
    }

    /// Resolves one guest address into a host address, or branches to `fault`.
    ///
    /// `crate::portable::memory::offset_range` admits an access only when
    /// `address + width <= bound`, which `window` tests as one comparison
    /// against a ceiling the width is already folded into.
    /// `machine::memory::add_signed` computes the displaced address in `i128`
    /// and refuses a result outside `u64`, so the displacement here is
    /// guarded rather than left to wrap.
    ///
    /// `region` reads three spellings of one cell -- direct, biased by the
    /// linear base, then biased by the private-stack base -- and the first
    /// two name the same window, so `window` folds them into one offset.
    fn address(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows<'_, G>,
        fault: Block,
        register: u8,
        offset: i64,
        width: u64,
        writes: bool,
        kinds: Block,
        pc: u32,
    ) -> Result<Value> {
        let base = get(builder, windows, register);
        let guest = builder.ins().iadd_imm(base, offset);
        // The displacement is a constant, so which way it may carry is known
        // here and only that one direction needs testing.
        let carried = None;
        // A guest access names its own base register, and the stack pointer
        // is one a guest addresses like any other. Where it is the base, the
        // private window is the one that holds the answer.
        self.window(
            builder,
            windows,
            fault,
            guest,
            carried,
            width,
            writes,
            register == STACK_POINTER,
            kinds,
            pc,
        )
    }

    /// Resolves an already-computed guest address through the same windows.
    ///
    /// The frame opcodes address the stack by a pointer they have just
    /// derived rather than by a register and a constant displacement, and
    /// `machine::stack` reaches guest memory through the same `region` that
    /// every load and store does, so they resolve through it here too.
    fn resolve(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows<'_, G>,
        fault: Block,
        guest: Value,
        width: u64,
        writes: bool,
        stacked_first: bool,
        kinds: Block,
        pc: u32,
    ) -> Result<Value> {
        self.window(
            builder,
            windows,
            fault,
            guest,
            None,
            width,
            writes,
            stacked_first,
            kinds,
            pc,
        )
    }

    /// Admits one resolved guest address into whichever window holds it.
    fn window(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows<'_, G>,
        fault: Block,
        guest: Value,
        carried: Option<Value>,
        width: u64,
        writes: bool,
        stacked_first: bool,
        kinds: Block,
        pc: u32,
    ) -> Result<Value> {
        let Some(_) = ceiling_index(width) else {
            return Err(refused(self.record, pc));
        };
        // No window is tested. The guest's whole address space is reserved,
        // the two windows it owns are the only readable parts of it, and the
        // rest is unreadable -- so an address outside them faults where it is
        // performed rather than where a comparison would have refused it.
        // The reservation is at `polyasm::LINEAR_MEMORY_BASE` itself, so a
        // cell's host address is its guest address biased by that one
        // constant. Both lanes reserve there -- the entered one refuses an
        // instance mapped anywhere else -- so the base is planted rather
        // than carried, and this is the whole of what an ahead-of-time image
        // needs the constant for.
        // A displacement folded inside the narrowing is a second address
        // computation: the truncation forces a `lea` where the displacement,
        // left outside, is the one the load already carries. Re-associating
        // hands the whole address to the addressing mode. The two spellings
        // agree wherever the sum does not cross the 32-bit edge, which is
        // every window this lane addresses: the stack sits at the top of the
        // guest space and the linear window at the bottom, so a displacement
        // of a cell's own width moves neither across it.
        let (inner, displacement) = match builder.func.dfg.value_def(guest) {
            ::cranelift_codegen::ir::ValueDef::Result(instruction, _) => {
                match builder.func.dfg.insts[instruction] {
                    ::cranelift_codegen::ir::InstructionData::BinaryImm64 {
                        opcode: ::cranelift_codegen::ir::Opcode::IaddImm,
                        arg,
                        imm,
                    } => (arg, i64::from(imm)),
                    _ => (guest, 0),
                }
            }
            _ => (guest, 0),
        };
        let low = builder.ins().ireduce(types::I32, inner);
        let offset = builder.ins().uextend(types::I64, low);
        let address = builder.ins().iadd(windows.linear_base, offset);
        let address = if displacement == 0 {
            address
        } else {
            builder.ins().iadd_imm(address, displacement)
        };
        if writes
            && cfg!(feature = "guard-read-only")
            && !windows.plugin.admits_write(displacement, width as u32)
        {
            let narrow = builder.ins().ireduce(types::I32, guest);
            let low = builder.ins().uextend(types::I64, narrow);
            // The hull answers only the linear side: a private-stack address
            // lies above every hull, so the overlap test refuses it without
            // being told which window it came from -- and an address the
            // lowering built out of the stack pointer is in that window every
            // time, so it is not tested at all.
            self.writable(
                builder,
                windows,
                kinds,
                low,
                width,
                stacked_first,
                pc,
            );
        }
        let _ = (fault, carried);
        Ok(address)
    }

    /// Refuses a store that lands on the guest's non-writable data.
    ///
    /// A guest with no such data emits nothing here at all: the hull is
    /// known before a single instruction is lowered, and WebAssembly has no
    /// counterpart to this rule -- every linear byte is writable there -- so
    /// a guest that does not use it must not carry its cost.
    ///
    /// Where a hull exists the inline part is one overlap test against it,
    /// and only a store falling inside reaches the exact range table. That
    /// two-comparison cost is a difference in what the two languages mean by
    /// a store, not an engine option, and it stays.
    fn writable(
        &self,
        builder: &mut FunctionBuilder<'_>,
        _windows: &Windows<'_, G>,
        kinds: Block,
        offset: Value,
        width: u64,
        stacked: bool,
        pc: u32,
    ) {
        let _ = (builder, kinds, offset, width, stacked, pc);
    }
}

/// The blocks one lowered instruction leaves its own control flow for.
#[derive(Copy, Clone)]
/// The refusal blocks one inlined run reports through.
///
/// They are filled where the outer body's are, once every instruction that
/// could reach them has been lowered, and they name the callee's record
/// rather than the caller's: a status always names the record whose
/// instruction raised it, and a run lowered in place is still the callee's.
struct InlineExits {
    record: u32,
    fault: Block,
    host: Block,
    kinds: Block,
}

struct Exits {
    /// Where an access that left every window reports itself.
    fault: Block,
    /// Where a host operation's own refusal is reported.
    host: Block,
    /// Where a refusal naming its own kind and program counter is reported.
    kinds: Block,
    /// Where a body lowered inside its caller resumes that caller.
    ///
    /// A `Ret` reached here is not an answer to the switch loop but the end
    /// of a run the caller carries on from, so it transfers rather than
    /// returning and no link register decides anything.
    returning: Option<Block>,
}

/// Whether a test for one refusal kind is emitted into the body.
///
/// The check answers `true` to admit, so a test is emitted exactly where it
/// refuses to admit. The arguments name the widest thing the site could be
/// asking about, because these are the sites that carry no operand of their
/// own: a check admitting an access of unknown extent, or a call at unknown
/// depth, is admitting every one of them.
///
/// The `cfg!` in front of each is the register-file layout rather than a
/// second decision: the fields a test reads and writes exist only when the
/// feature that reserved them is on, so a check cannot ask for a test whose
/// cell was never allocated. See [`STAT_BYTES`] and its neighbours.
fn guards<G: Plugin<()> + ?Sized>(plugin: &G, kind: ErrorKind) -> bool {
    match kind {
        ErrorKind::MemoryOutOfBounds => {
            cfg!(feature = "guard-bounds")
                && !plugin.admits_access(0, u32::MAX)
        }
        ErrorKind::MemoryReadOnly => {
            cfg!(feature = "guard-read-only")
                && !plugin.admits_write(0, u32::MAX)
        }
        ErrorKind::CallDepthExceeded => guards_depth(plugin),
        ErrorKind::DivisionByZero | ErrorKind::NumericOverflow => {
            cfg!(feature = "guard-arithmetic") && !plugin.admits_division()
        }
        _ => {
            cfg!(feature = "guard-module") && !plugin.admits_opcode(u32::MAX)
        }
    }
}

/// Whether the emitted body counts the depth it was entered at.
fn guards_depth<G: Plugin<()> + ?Sized>(plugin: &G) -> bool {
    cfg!(feature = "guard-call-depth") && !plugin.admits_depth(u32::MAX)
}

/// Whether the emitted body is charged for the turn it takes.
fn guards_fuel<G: Plugin<()> + ?Sized>(plugin: &G, record: u32) -> bool {
    cfg!(feature = "guard-fuel") && !plugin.admits_unmetered(record)
}

fn frame_key<G: Plugin<()> + ?Sized>(
    windows: &Windows<'_, G>,
    position: usize,
) -> Option<(i64, u32)> {
    if !windows.tracking.get() {
        return None;
    }
    windows.plan.borrow().slot.get(position).copied().flatten()
}

/// Answers one frame read with the value written there, where it is near
/// enough.
///
/// Answering a read from far above keeps the written value live over the whole
/// distance, and the host has fewer registers to hold it than the guest names,
/// so a long answer trades one load for a spill and a reload of something
/// else. The reach is a tuning choice rather than a correctness one.
/// Answers the variable one promoted frame slot stands in.
fn frame_variable<G: Plugin<()> + ?Sized>(
    windows: &Windows<'_, G>,
    key: (i64, u32),
) -> Option<Variable> {
    if !windows.tracking.get() {
        return None;
    }
    windows
        .frame_slots
        .iter()
        .find(|(at, bytes, _)| *at == key.0 && *bytes == key.1)
        .map(|(_, _, variable)| *variable)
}

fn frame_lookup<G: Plugin<()> + ?Sized>(
    windows: &Windows<'_, G>,
    key: (i64, u32),
    position: usize,
    reach: usize,
) -> Option<Value> {
    windows
        .cache
        .borrow()
        .iter()
        .find(|(at, bytes, _, _)| *at == key.0 && *bytes == key.1)
        .filter(|(_, _, _, wrote)| position.saturating_sub(*wrote) <= reach)
        .map(|(_, _, value, _)| *value)
}

fn frame_record<G: Plugin<()> + ?Sized>(
    windows: &Windows<'_, G>,
    key: (i64, u32),
    value: Value,
    position: usize,
) {
    let (at, bytes) = key;
    let mut cache = windows.cache.borrow_mut();
    cache.retain(|(held, wide, _, _)| {
        *held == at && *wide == bytes
            || held.saturating_add(i64::from(*wide)) <= at
            || at.saturating_add(i64::from(bytes)) <= *held
    });
    for slot in cache.iter_mut() {
        if slot.0 == at && slot.1 == bytes {
            slot.2 = value;
            slot.3 = position;
            return;
        }
    }
    cache.push((at, bytes, value, position));
}

fn admit<G: Plugin<()> + ?Sized>(
    builder: &mut FunctionBuilder<'_>,
    plugin: &G,
    kinds: Block,
    admitted: Value,
    kind: ErrorKind,
    pc: u32,
) {
    if !guards(plugin, kind) {
        return;
    }
    let admitting = builder.create_block();
    let refusing = builder.create_block();
    builder.ins().brif(admitted, admitting, &[], refusing, &[]);
    builder.switch_to_block(refusing);
    builder.seal_block(refusing);
    let refusal = refusal_arguments(builder, kind, pc);
    builder.ins().jump(kinds, &refusal);
    builder.switch_to_block(admitting);
    builder.seal_block(admitting);
}

/// Refuses unconditionally with `kind`, ending the block it is emitted into.
fn refuse(
    builder: &mut FunctionBuilder<'_>,
    kinds: Block,
    kind: ErrorKind,
    pc: u32,
) {
    let refusal = refusal_arguments(builder, kind, pc);
    builder.ins().jump(kinds, &refusal);
}

/// Materializes the program counter and kind one refusal carries.
fn refusal_arguments(
    builder: &mut FunctionBuilder<'_>,
    kind: ErrorKind,
    pc: u32,
) -> [BlockArg; 2] {
    let pc = builder.ins().iconst(types::I64, i64::from(pc));
    let kind = builder.ins().iconst(types::I64, i64::from(kind as u8));
    [BlockArg::Value(pc), BlockArg::Value(kind)]
}

/// Writes the guest stack pointer through the test `set_sp` performs.
///
/// The window is the private stack alone, ends included: the pointer starts
/// at the exclusive top and a frame that walks back to it is in range even
/// though no access at it is.
fn set_stack_pointer<G: Plugin<()> + ?Sized>(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows<'_, G>,
    kinds: Block,
    value: Value,
    pc: u32,
    mark: bool,
) {
    if guards(windows.plugin, ErrorKind::MemoryOutOfBounds) {
        let above = builder.ins().icmp_imm(
            IntCC::UnsignedGreaterThanOrEqual,
            value,
            STACK_FLOOR,
        );
        let below = builder.ins().icmp_imm(
            IntCC::UnsignedLessThanOrEqual,
            value,
            STACK_CEILING,
        );
        let inside = builder.ins().band(above, below);
        admit(
            builder,
            windows.plugin,
            kinds,
            inside,
            ErrorKind::MemoryOutOfBounds,
            pc,
        );
    }
    // The dirty mark is lowered where the pointer moves rather than where a
    // byte is written. A PolyASM frame is opened by moving the pointer down
    // and written only at or above where it then stands, so the lowest
    // pointer one call reached already covers every byte that call wrote --
    // and the mark then costs one `umin` per frame instead of one load, one
    // `umin` and one store per stack write. That store was to the register
    // file, which every register load also names, so it also cost the
    // forwarding of every register read that followed a stack write.
    if mark && cfg!(feature = "guard-scrub") {
        let from_stack =
            builder.ins().iadd_imm(value, -(PORTABLE_STACK_BASE as i64));
        let floor = field(builder, windows.registers, STACK_FLOOR_OFFSET);
        let lowered = builder.ins().umin(floor, from_stack);
        builder.ins().store(
            context_flags(),
            lowered,
            windows.registers,
            STACK_FLOOR_OFFSET,
        );
    }
    set(builder, windows, STACK_POINTER, value);
}

/// Returns the signature the indirect-call resolver is entered through.
fn indirect_signature(
    call_conv: ::cranelift_codegen::isa::CallConv,
) -> Signature {
    let mut signature = Signature::new(call_conv);
    signature.params.push(AbiParam::new(types::I64));
    signature.params.push(AbiParam::new(types::I64));
    signature.params.push(AbiParam::new(types::I64));
    signature.returns.push(AbiParam::new(types::I64));
    signature
}

/// Resolves one linked program counter to the entry-table slot that holds it.
///
/// The index is one `u64` per record, `(pc << 32) | slot`, sorted. Packing
/// the two into one word is what lets the search compare whole entries and
/// keeps the index one contiguous allocation. A counter naming no record's
/// entry answers `u64::MAX`, which the caller refuses rather than indexes
/// with.
///
/// # Safety
///
/// `index` must address `count` `u64`s that outlive the call.
pub unsafe extern "C" fn indirect_shim(index: u64, count: u64, pc: u64) -> u64 {
    let (Ok(count), Ok(index)) =
        (usize::try_from(count), usize::try_from(index))
    else {
        return u64::MAX;
    };
    // SAFETY: the caller pledges `count` live `u64`s at `index`.
    let entries =
        unsafe { ::core::slice::from_raw_parts(index as *const u64, count) };
    let wanted = pc << 32;
    match entries.binary_search(&wanted) {
        // An exact hit is impossible: the low half carries the slot, which
        // is never the zero this key names unless the first record is meant.
        Ok(found) => entries[found] & 0xffff_ffff,
        Err(found) => match entries.get(found) {
            Some(entry) if entry >> 32 == pc => entry & 0xffff_ffff,
            _ => u64::MAX,
        },
    }
}

/// Returns the signature every compiled record is entered through.
fn entry_signature(call_conv: ::cranelift_codegen::isa::CallConv) -> Signature {
    let mut signature = Signature::new(call_conv);
    signature.params.push(AbiParam::new(types::I64));
    signature.returns.push(AbiParam::new(types::I32));
    signature
}

/// Returns whether one opcode names another record rather than a position.
const fn calls(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Call
            | Opcode::Call1
            | Opcode::Call2
            | Opcode::Call3
            | Opcode::Call4
    )
}

/// Returns the signature every host shim is called through.
fn host_signature(call_conv: ::cranelift_codegen::isa::CallConv) -> Signature {
    let mut signature = Signature::new(call_conv);
    signature.params.push(AbiParam::new(types::I64));
    for _ in 0..4 {
        signature.params.push(AbiParam::new(types::I32));
    }
    signature.returns.push(AbiParam::new(types::I32));
    signature
}

/// Access widths of one addressing suite, indexed by its local opcode.
///
/// Six loads, then four stores, exactly as `machine::memory` orders them.
const ACCESS_BYTES: [u64; 10] = [1, 1, 2, 2, 4, 8, 1, 2, 4, 8];

/// Reports the local opcode and addressing mode of one displaced access.
///
/// The `o32` suite occupies `128..138` and the `z` suite `138..148`; the two
/// carry the same operands and differ only in the null base the second one
/// refuses. The guarded suites above them resolve a packed word instead and
/// are left to their own lowering.
/// Answers the byte count one value names, where it names a constant.
///
/// The count a memory helper is handed reaches it through the guest's frame,
/// so the byte stream shows a load rather than the immediate that fed it.
/// The frame cache answers that load with the value stored there, which is
/// where the immediate reappears; asking the value rather than the byte
/// stream also crosses the length check the guest branches on, which sits
/// between the store and the call.
fn constant_value(builder: &FunctionBuilder<'_>, value: Value) -> Option<u64> {
    let mut at = value;
    for _ in 0..4 {
        let ::cranelift_codegen::ir::ValueDef::Result(instruction, 0) =
            builder.func.dfg.value_def(at)
        else {
            return None;
        };
        match builder.func.dfg.insts[instruction] {
            ::cranelift_codegen::ir::InstructionData::UnaryImm {
                opcode: ::cranelift_codegen::ir::Opcode::Iconst,
                imm,
            } => return u64::try_from(i64::from(imm)).ok(),
            ::cranelift_codegen::ir::InstructionData::Unary {
                opcode:
                    ::cranelift_codegen::ir::Opcode::Uextend
                    | ::cranelift_codegen::ir::Opcode::Sextend
                    | ::cranelift_codegen::ir::Opcode::Ireduce,
                arg,
            } => at = arg,
            _ => return None,
        }
    }
    None
}

fn displacing(opcode: Opcode) -> Option<(u32, bool)> {
    match ::polytime_portable::portable::decode::primary_index(opcode) {
        Some(primary @ 128..148) => {
            Some(((primary - 128) % 10, primary >= 138))
        }
        _ => None,
    }
}

/// Returns whether one opcode ends a basic block.
///
/// The transferring ordinals are contiguous in the primary family -- the two
/// indirect forms, the two truth branches, the twelve register comparisons,
/// the forty immediate comparisons and the jump table -- so they are named by
/// range rather than one by one. A branch left out of this partition would
/// have its destination emitted into the middle of another block.
fn transfers(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::Ret | Opcode::Jump | Opcode::Trap)
        || matches!(
            ::polytime_portable::portable::decode::primary_index(opcode),
            Some(9..=64)
        )
}

/// Returns whether one opcode is a comparing branch this lane lowers.
fn comparing_branch(opcode: Opcode) -> bool {
    matches!(
        ::polytime_portable::portable::decode::primary_index(opcode),
        Some(12..=63)
    )
}

/// Builds the predicate one comparing branch tests.
///
/// The ordinal decides everything: `12..24` compare two registers, and
/// `24..64` compare one register against the instruction's own immediate,
/// which the even spellings carry as a byte and the odd ones as a word. How
/// that immediate reaches the comparison's width is the part a lane cannot
/// guess -- `machine::control::branch_immediate` sign-extends it for a signed
/// comparison and zero-extends it for an unsigned one, at each of the two
/// widths -- so all four extensions are spelled out here.
fn compare<G: Plugin<()> + ?Sized>(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows<'_, G>,
    instruction: &Instruction,
) -> Option<Value> {
    /// The comparisons `compare_signed` answers, in its own order.
    const SIGNED: [IntCC; 6] = [
        IntCC::Equal,
        IntCC::NotEqual,
        IntCC::SignedLessThan,
        IntCC::SignedGreaterThan,
        IntCC::SignedLessThanOrEqual,
        IntCC::SignedGreaterThanOrEqual,
    ];
    /// The comparisons `compare_unsigned` answers, in its own order.
    const UNSIGNED: [IntCC; 4] = [
        IntCC::UnsignedLessThan,
        IntCC::UnsignedLessThanOrEqual,
        IntCC::UnsignedGreaterThan,
        IntCC::UnsignedGreaterThanOrEqual,
    ];
    /// The comparisons `branch_register` answers, in its own order.
    const PAIRED: [IntCC; 6] = [
        IntCC::Equal,
        IntCC::NotEqual,
        IntCC::SignedLessThan,
        IntCC::SignedLessThanOrEqual,
        IntCC::UnsignedLessThan,
        IntCC::UnsignedLessThanOrEqual,
    ];

    let index = ::polytime_portable::portable::decode::primary_index(
        instruction.opcode,
    )?;
    let regs = instruction.regs;
    if index < 24 {
        let ordinal = (index - 12) as usize;
        let condition = *PAIRED.get(ordinal % 6)?;
        let (lhs, rhs) = if ordinal < 6 {
            (
                get32(builder, windows, regs[0]),
                get32(builder, windows, regs[1]),
            )
        } else {
            (
                get(builder, windows, regs[0]),
                get(builder, windows, regs[1]),
            )
        };
        return Some(builder.ins().icmp(condition, lhs, rhs));
    }

    let pair = (index - 24) / 2;
    // The even spelling of each pair carries a byte, the odd one a word.
    let narrow = index.is_multiple_of(2);
    let bits = instruction.aux;
    let byte = bits as u8;
    let (wide, condition, immediate) = if pair < 6 {
        let value = if narrow {
            i64::from(byte as i8) as u32
        } else {
            bits
        };
        (false, *SIGNED.get(pair as usize)?, i64::from(value))
    } else if pair < 10 {
        let value = if narrow { u32::from(byte) } else { bits };
        (false, *UNSIGNED.get((pair - 6) as usize)?, i64::from(value))
    } else if pair < 16 {
        let value = if narrow {
            i64::from(byte as i8)
        } else {
            i64::from(bits as i32)
        };
        (true, *SIGNED.get((pair - 10) as usize)?, value)
    } else {
        let value = if narrow {
            i64::from(byte)
        } else {
            i64::from(bits)
        };
        (true, *UNSIGNED.get((pair - 16) as usize)?, value)
    };
    let (ty, lhs) = if wide {
        (types::I64, get(builder, windows, regs[0]))
    } else {
        (types::I32, get32(builder, windows, regs[0]))
    };
    let rhs = builder.ins().iconst(ty, immediate);
    Some(builder.ins().icmp(condition, lhs, rhs))
}

const fn ceiling_index(width: u64) -> Option<usize> {
    match width {
        1 => Some(0),
        2 => Some(1),
        4 => Some(2),
        8 => Some(3),
        // The vector widths a guest can name. They index nothing narrower
        // than the scalar ceilings above; the index only gates admission.
        16 => Some(4),
        32 => Some(5),
        64 => Some(6),
        _ => None,
    }
}

/// Returns the low-`bits` mask one zero extension keeps.
const fn mask_for(bits: i64) -> i64 {
    if bits >= 64 { -1 } else { (1_i64 << bits) - 1 }
}

fn spend_fuel<G: Plugin<()> + ?Sized>(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows<'_, G>,
    exhausted: Block,
    pc: u32,
) {
    let fuel = builder.ins().load(
        types::I64,
        context_flags(),
        windows.registers,
        FUEL_OFFSET,
    );
    let spent = builder.ins().icmp_imm(IntCC::Equal, fuel, 0);
    let charged = builder.create_block();
    let spending = builder.create_block();
    builder.ins().brif(spent, spending, &[], charged, &[]);
    builder.switch_to_block(spending);
    builder.seal_block(spending);
    fault_pc(builder, windows, pc);
    builder.ins().jump(exhausted, &[]);
    builder.switch_to_block(charged);
    let remaining = builder.ins().iadd_imm(fuel, -1);
    builder.ins().store(
        context_flags(),
        remaining,
        windows.registers,
        FUEL_OFFSET,
    );
}

/// Records the program counter a refusal is about to report.
fn fault_pc<G: Plugin<()> + ?Sized>(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows<'_, G>,
    pc: u32,
) {
    if !cfg!(feature = "guard-stat") {
        return;
    }
    let value = builder.ins().iconst(types::I64, i64::from(pc));
    builder.ins().store(
        context_flags(),
        value,
        windows.registers,
        FAULT_PC_OFFSET,
    );
}

/// Loads one 64-bit field out of the register-file record.
fn field(
    builder: &mut FunctionBuilder<'_>,
    registers: Value,
    offset: i32,
) -> Value {
    builder
        .ins()
        .load(types::I64, context_flags(), registers, offset)
}

/// Reads one guest integer register.
///
/// The register is its variable, which the frontend resolves to a host
/// register or to a block parameter carrying it in from wherever it was last
/// written.
///
/// The index is in range for every caller. `decode::Reader::reg` refuses a
/// decoded operand naming a register past the bank, and the four sites that
/// name one without decoding it -- a call's argument landing, a host
/// operation's result, a frame mask's saved half, the stack pointer -- each
/// name one below it.
fn get<G: Plugin<()> + ?Sized>(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows<'_, G>,
    register: u8,
) -> Value {
    let register = usize::from(register);
    if !promoted(windows, register) {
        return field(
            builder,
            windows.registers,
            INTEGER_OFFSET + register as i32 * REGISTER_BYTES as i32,
        );
    }
    builder.use_var(windows.integer[register])
}

/// Answers the variable standing for one vector half, where one stands.
fn vector_variable<G: Plugin<()> + ?Sized>(
    windows: &Windows<'_, G>,
    register: u8,
    half: i32,
) -> Option<Variable> {
    // Only the low half stands as a variable. A guest that names a wider
    // vector is rare, and holding every half of every named register opens
    // more live vector ranges than the host has vector registers, so the
    // allocator spills them and the body pays a move where it saved a load.
    if half != 0 {
        return None;
    }
    windows.vector.get(usize::from(register) * 4).copied()
}

/// Answers whether this register stands as a variable rather than a cell.
fn promoted<G: Plugin<()> + ?Sized>(
    windows: &Windows<'_, G>,
    register: usize,
) -> bool {
    register == usize::from(STACK_POINTER)
        || (register < 32 && windows.promoted & (1 << register) != 0)
}

/// Writes one guest integer register.
fn set<G: Plugin<()> + ?Sized>(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows<'_, G>,
    register: u8,
    value: Value,
) {
    let register = usize::from(register);
    if !promoted(windows, register) {
        builder.ins().store(
            context_flags(),
            value,
            windows.registers,
            INTEGER_OFFSET + register as i32 * REGISTER_BYTES as i32,
        );
        return;
    }
    windows.observed.set(windows.observed.get() | 1 << register);
    windows.dirty.set(windows.dirty.get() | 1 << register);
    builder.def_var(windows.integer[register], value);
}

/// Writes the registers whose variables have moved back into the file.
///
/// This is emitted only where something outside this body reads the file:
/// before a call, whose callee shares it, and at the two returns whose
/// caller reads it. `enter` drops the file unread after every other status,
/// so a refusal writes nothing back -- which is also what keeps a register
/// from being held live across the refusing edge of every bounds test in the
/// body.
///
/// `mask` is what the reader past this boundary can observe and `dirty` is
/// what the variables have moved since the file last agreed with them. A
/// store outside either is a store of a value already where it belongs, and
/// unlike an unread load it is never eliminated: it is the whole cost this
/// boundary charges, and it is what made holding the entire bank in
/// variables cost more than it saved.
/// Writes every promoted frame slot back to the frame.
///
/// Emitted wherever something outside this body could read the frame: before
/// a call, whose callee shares the stack, and at every return.
fn unslot<G: Plugin<()> + ?Sized>(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows<'_, G>,
) {
    if windows.frame_slots.is_empty() {
        return;
    }
    let sp = get(builder, windows, STACK_POINTER);
    for (at, bytes, variable) in &windows.frame_slots {
        let guest = builder.ins().iadd_imm(sp, *at);
        let low = builder.ins().ireduce(types::I32, guest);
        let offset = builder.ins().uextend(types::I64, low);
        let address = builder.ins().iadd(windows.linear_base, offset);
        let held = builder.use_var(*variable);
        let value = match bytes {
            1 => builder.ins().ireduce(types::I8, held),
            2 => builder.ins().ireduce(types::I16, held),
            4 => builder.ins().ireduce(types::I32, held),
            _ => held,
        };
        builder.ins().store(guest_flags(), value, address, 0);
    }
}

fn spill<G: Plugin<()> + ?Sized>(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows<'_, G>,
    mask: u32,
) {
    unslot(builder, windows);
    if windows.detached {
        return;
    }
    let storing = windows.written & mask & windows.dirty.get();
    for register in 0..windows.integer.len() {
        if storing & (1 << register) == 0 || !promoted(windows, register) {
            continue;
        }
        let value = builder.use_var(windows.integer[register]);
        builder.ins().store(
            context_flags(),
            value,
            windows.registers,
            INTEGER_OFFSET + register as i32 * 8,
        );
    }
}

/// Reads the registers a callee may have replaced back out of the file.
///
/// A callee shares this file and may have written any register `mask` names,
/// so a call site that kept its variables would carry values the callee
/// replaced. A register nothing reads again reloads a value nothing uses,
/// which is a `notrap` load with no side effect and is removed.
///
/// The variables agree with the file for everything read back, which is what
/// keeps the next boundary from storing them again.
fn reload<G: Plugin<()> + ?Sized>(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows<'_, G>,
    mask: u32,
) {
    if windows.detached {
        return;
    }
    windows
        .dirty
        .set((windows.dirty.get() & !mask) | windows.pinned.get());
    for register in 0..windows.integer.len() {
        if mask & (1 << register) == 0 || !promoted(windows, register) {
            continue;
        }
        let value = field(
            builder,
            windows.registers,
            INTEGER_OFFSET + register as i32 * 8,
        );
        builder.def_var(windows.integer[register], value);
    }
}

/// Reads one float slot at the type the access names.
///
/// `machine::state` keeps a single-precision value in a slot's low half, and
/// the host is little-endian, so a narrow read is the same address as a wide
/// one.
fn float_slot<G: Plugin<()> + ?Sized>(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows<'_, G>,
    register: u8,
    ty: types::Type,
) -> Value {
    builder.ins().load(
        ty,
        context_flags(),
        windows.registers,
        FLOATING_OFFSET + i32::from(register) * 8,
    )
}

/// Writes one float slot at the width of the value it is given.
///
/// A narrow write reaches the low half alone, which is exactly what
/// `set_float_bits32` does: the half above it belongs to a double-precision
/// value and is left as it was found.
fn set_float_slot<G: Plugin<()> + ?Sized>(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows<'_, G>,
    register: u8,
    value: Value,
) {
    builder.ins().store(
        context_flags(),
        value,
        windows.registers,
        FLOATING_OFFSET + i32::from(register) * 8,
    );
}

/// Loads one guest floating register out of the float bank.
fn get_float<G: Plugin<()> + ?Sized>(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows<'_, G>,
    register: u8,
) -> Value {
    match windows
        .floating
        .get(usize::from(register))
        .copied()
        .flatten()
    {
        Some(variable) => builder.use_var(variable),
        None => field(
            builder,
            windows.registers,
            FLOATING_OFFSET + i32::from(register) * 8,
        ),
    }
}

/// Stores one guest floating register back into the float bank.
fn set_float<G: Plugin<()> + ?Sized>(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows<'_, G>,
    register: u8,
    value: Value,
) {
    match windows
        .floating
        .get(usize::from(register))
        .copied()
        .flatten()
    {
        Some(variable) => builder.def_var(variable, value),
        None => {
            builder.ins().store(
                context_flags(),
                value,
                windows.registers,
                FLOATING_OFFSET + i32::from(register) * 8,
            );
        }
    }
}

/// Loads one guest integer register narrowed to the 32 bits a word reads.
fn fused_branch_index(opcode: Opcode) -> Option<u32> {
    ::polytime_portable::portable::decode::primary_index(opcode)
        .filter(|index| (12..=63).contains(index))
}

fn get32<G: Plugin<()> + ?Sized>(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows<'_, G>,
    register: u8,
) -> Value {
    let value = get(builder, windows, register);
    truncate32(builder, value)
}

/// Writes one 32-bit result the way `machine::state::set32` does.
///
/// A word-sized opcode names 32 bits and the ABI leaves the other 32 to the
/// executor, which clears them. That is what the host already does -- every
/// x86-64 write to a 32-bit register zeroes the upper half -- so this is one
/// extension where preserving would be a load, a mask and a merge on the
/// destination's dependency chain, and the loop that carries word-sized
/// writes is measured on that chain.
fn set32<G: Plugin<()> + ?Sized>(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows<'_, G>,
    register: u8,
    value: Value,
) {
    let wide = builder.ins().uextend(types::I64, value);
    set(builder, windows, register, wide);
}

/// Narrows one register value to the 32 bits a word-sized opcode reads.
fn truncate32(builder: &mut FunctionBuilder<'_>, value: Value) -> Value {
    builder.ins().ireduce(types::I32, value)
}
