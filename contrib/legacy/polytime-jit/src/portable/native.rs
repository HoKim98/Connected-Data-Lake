//! A Cranelift lane for the PolyASM executable ISA.
//!
//! The switch loop in [`crate::portable::machine`] retires one decoded
//! instruction per iteration, which costs about twenty host cycles for work a
//! compiled instruction does in one. This module compiles the same decoded
//! program to host code instead, so an `interpreter`-free build has a lane to
//! run on.
//!
//! # Refusal, never substitution
//!
//! An opcode this lane cannot yet lower is a compilation failure, reported as
//! [`ErrorKind::LaneUnavailable`] naming the record and program counter that
//! carried it. Nothing here reaches for the interpreter: a build without the
//! `interpreter` feature has no switch loop to reach for, and a build with one
//! must still not answer a Cranelift-lane request with interpreted time. That
//! is what makes a measurement taken on this lane a measurement of this lane.

extern crate alloc;

pub(crate) mod lower;

use alloc::vec::Vec;

use ::polyasm_format::executable::ScalarType as AbiType;
use ::polytime_core::plugin::Guard;
use ::polytime_portable::{
    error::{Error, ErrorKind, Result},
    fixed::FixedMemory,
    limits::Limits,
    portable::{
        abi::{
            LINK_REGISTER_SENTINEL, ResultRegister, STACK_POINTER,
            initialize_arguments, normal_scalar,
        },
        decode::Program,
        hostcall::PortableHost,
        memory::{Memory, PORTABLE_STACK_BASE, PortableGuestMemory},
    },
    virtual_memory::{ExecutableMemory, VirtualMemory},
};
use cranelift_codegen::{
    Context as ClifContext,
    control::ControlPlane,
    isa::{self, OwnedTargetIsa},
    settings::{self, Configurable},
};
use wasm_direct_core::buf::{Buf, BufMut};

pub use self::lower::LoweringOptions;
use self::lower::{Lowering, Shims};
use crate::consts::{
    CPUID_EXTENDED_FEATURES_LEAF, CPUID_EXTENDED_LEAF, HOST_ISA,
    XCR0_YMM_STATE, XCR0_ZMM_STATE,
};

/// The register file and memory windows one compiled body reads through.
///
/// The PolyASM machine shares one register file across every function of a
/// program -- `lr` included -- so a compiled body cannot keep the file in host
/// registers across a call without first proving what the callee clobbers.
/// This version keeps the file addressable instead and leaves that promotion
/// to the liveness pass that follows it.
///
/// `lower` addresses every field by byte offset, so the offsets it names and
/// this layout are one declaration in two places: moving a field without
/// moving the offset silently mis-addresses the guest.
#[repr(C)]
pub struct Registers<
    const INTEGER: usize,
    const FLOAT: usize,
    const VECTOR: usize,
> {
    pub(crate) integer: [u64; INTEGER],
    pub(crate) floating: [u64; FLOAT],
    pub(crate) linear_base: *mut u8,
    pub(crate) linear_len: u64,
    pub(crate) stack_base: *mut u8,
    pub(crate) stack_len: u64,
    pub(crate) host: *mut (),
    pub(crate) memory: *mut (),
    pub(crate) hostcall_result: u64,
    pub(crate) hostcall_args: [u64; 8],
    pub(crate) fp: u64,
    pub(crate) lr: u64,
    #[cfg(feature = "guard-stat")]
    pub(crate) fault_pc: u64,
    #[cfg(feature = "guard-stat")]
    pub(crate) fault_record: u64,
    #[cfg(feature = "guard-stat")]
    pub(crate) fault_kind: u64,
    #[cfg(feature = "guard-fuel")]
    pub(crate) fuel: u64,
    #[cfg(feature = "guard-call-depth")]
    pub(crate) call_depth: u64,
    #[cfg(feature = "guard-call-depth")]
    pub(crate) call_limit: u64,
    #[cfg(feature = "guard-scrub")]
    pub(crate) stack_floor: u64,
    pub(crate) vector: [[u8; lower::VECTOR_SLOT_BYTES]; VECTOR],
}

/// Compiles one record of a decoded program into executable memory.
///
/// Only records a call can actually arrive at are compiled. Lowering coverage
/// is partial, so compiling every record would let one unlowered body
/// somewhere in the image refuse a call that never reaches it.
///
/// The records this one calls are reported back so the caller can compile
/// them too. They are not compiled here: a cycle of mutually recursive
/// records has no order in which a callee is already compiled, so the whole
/// closure is compiled first and the entry table is filled afterwards.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "jit_compile_record",
    level = tracing::Level::INFO,
    skip(program, isa, shims, options, plugin),
    err(Display),
))]
pub(crate) fn compile_record<G: Guard + ?Sized>(
    program: &Program,
    record: u32,
    isa: &OwnedTargetIsa,
    shims: Shims,
    options: LoweringOptions,
    plugin: &G,
) -> Result<(::alloc::vec::Vec<u8>, Vec<u32>, Vec<u32>)> {
    let (body, called, addressed) =
        Lowering::new(program, record, shims, options, plugin)?.build(isa)?;
    let mut context = ClifContext::for_function(body);
    let mut control = ControlPlane::default();
    let emitted = context
        .compile(&**isa, &mut control)
        .map_err(|_| refused(record, u32::MAX))?;
    if !emitted.buffer.relocs().is_empty() {
        return Err(refused(record, u32::MAX));
    }
    Ok((emitted.code_buffer().to_vec(), called, addressed))
}

/// Returns the Cranelift ISA for the machine this process runs on.
///
/// The shared flags are exactly the three the engine this lane is measured
/// against sets, and the ISA flags are the host's own extensions, which that
/// engine infers with `cranelift_native::infer_native_flags` in
/// `crates/cranelift/src/isa_builder.rs`. Leaving those unset compiles the
/// baseline instruction set for the architecture name alone.
fn host_isa() -> Result<OwnedTargetIsa> {
    let mut flags = settings::builder();
    for (name, value) in ::polyasm_format::CLIF_SHARED_SETTINGS {
        flags
            .set(name, value)
            .map_err(|_| refused(u32::MAX, u32::MAX))?;
    }
    let mut isa = isa::lookup_by_name(HOST_ISA)
        .map_err(|_| refused(u32::MAX, u32::MAX))?;
    for name in host_isa_extensions() {
        isa.enable(name).map_err(|_| refused(u32::MAX, u32::MAX))?;
    }
    isa.finish(settings::Flags::new(flags))
        .map_err(|_| refused(u32::MAX, u32::MAX))
}

/// Returns the Cranelift ISA-flag names this processor actually implements.
#[cfg(target_arch = "x86_64")]
pub(crate) fn host_isa_extensions() -> Vec<&'static str> {
    use core::arch::x86_64::{__cpuid, __cpuid_count, _xgetbv};

    let mut names = Vec::new();
    let highest = __cpuid(0).eax;
    if highest < 1 {
        return names;
    }
    let leaf1 = __cpuid(1);
    let mut push = |bit: bool, name: &'static str| {
        if bit {
            names.push(name);
        }
    };
    push(leaf1.ecx & (1 << 0) != 0, "has_sse3");
    push(leaf1.ecx & (1 << 9) != 0, "has_ssse3");
    push(leaf1.ecx & (1 << 13) != 0, "has_cmpxchg16b");
    push(leaf1.ecx & (1 << 19) != 0, "has_sse41");
    push(leaf1.ecx & (1 << 20) != 0, "has_sse42");
    push(leaf1.ecx & (1 << 23) != 0, "has_popcnt");

    let osxsave = leaf1.ecx & (1 << 27) != 0;
    let xcr0 = if osxsave { unsafe { _xgetbv(0) } } else { 0 };
    let ymm = osxsave && xcr0 & XCR0_YMM_STATE == XCR0_YMM_STATE;
    let zmm = ymm && xcr0 & XCR0_ZMM_STATE == XCR0_ZMM_STATE;

    let avx = ymm && leaf1.ecx & (1 << 28) != 0;
    push(avx, "has_avx");
    push(avx && leaf1.ecx & (1 << 12) != 0, "has_fma");

    if __cpuid(CPUID_EXTENDED_LEAF).eax >= CPUID_EXTENDED_FEATURES_LEAF {
        let extended = __cpuid(CPUID_EXTENDED_FEATURES_LEAF);
        push(extended.ecx & (1 << 5) != 0, "has_lzcnt");
    }
    if highest < 7 {
        return names;
    }
    let leaf7 = __cpuid_count(7, 0);
    push(leaf7.ebx & (1 << 3) != 0, "has_bmi1");
    push(leaf7.ebx & (1 << 8) != 0, "has_bmi2");
    push(avx && leaf7.ebx & (1 << 5) != 0, "has_avx2");
    let avx512f = zmm && leaf7.ebx & (1 << 16) != 0;
    push(avx512f, "has_avx512f");
    push(avx512f && leaf7.ebx & (1 << 17) != 0, "has_avx512dq");
    push(avx512f && leaf7.ebx & (1 << 31) != 0, "has_avx512vl");
    push(avx512f && leaf7.ecx & (1 << 1) != 0, "has_avx512vbmi");
    push(avx512f && leaf7.ecx & (1 << 12) != 0, "has_avx512bitalg");
    names
}

/// Returns the Cranelift ISA-flag names this processor actually implements.
#[cfg(not(target_arch = "x86_64"))]
pub(crate) fn host_isa_extensions() -> Vec<&'static str> {
    Vec::new()
}

/// Serves one host operation for compiled code, re-typing the erased pair.
///
/// One of these exists per `<M, H>` the lane is instantiated for, so its
/// address is a constant the lowering plants directly and the call it emits is
/// an ordinary direct call: no provider table is consulted, nothing is boxed,
/// and no trait object is dispatched through. The identity check the switch
/// loop performs after every host operation is performed here too -- a
/// provider may have moved the guest allocation, and compiled code holds the
/// old base in registers it read at entry.
///
/// # Safety
///
/// `registers` must address a live [`Registers`] whose `host` and `memory`
/// were set from a `&mut H` and a `&mut Memory<M>` that both outlive the call.
pub unsafe extern "C" fn host_shim<
    M,
    H,
    const INTEGER: usize,
    const FLOAT: usize,
    const VECTOR: usize,
>(
    registers: *mut Registers<INTEGER, FLOAT, VECTOR>,
    id: u32,
    count: u32,
    record: u32,
    pc: u32,
) -> u32
where
    M: FixedMemory,
    H: PortableHost,
{
    // SAFETY: the caller pledges a live `Registers` whose erased pair was
    // written from borrows of exactly these two types.
    let (registers, host, memory) = unsafe {
        let registers = &mut *registers;
        let host = &mut *(registers.host as *mut H);
        let memory = &mut *(registers.memory as *mut Memory<M>);
        (registers, host, memory)
    };
    let id = unsafe {
        ::core::mem::transmute::<u8, ::polyasm_format::syscall::Id>(id as u8)
    };
    let outcome = unsafe {
        host.call_admitted(
            id,
            registers.hostcall_args.get_unchecked(..count as usize),
            memory,
            record,
            pc,
        )
    };
    match outcome {
        Ok(value) => {
            registers.hostcall_result = value;
            lower::STATUS_OK as u32
        }
        Err(error) => {
            registers.hostcall_result = error.kind() as u64;
            #[cfg(feature = "guard-stat")]
            {
                registers.fault_pc = u64::from(pc);
                registers.fault_record = u64::from(record);
            }
            lower::STATUS_HOST as u32
        }
    }
}

pub unsafe extern "C" fn transfer_shim<
    M,
    H,
    const ID: u8,
    const INTEGER: usize,
    const FLOAT: usize,
    const VECTOR: usize,
>(
    registers: *mut Registers<INTEGER, FLOAT, VECTOR>,
    _id: u32,
    _count: u32,
    record: u32,
    pc: u32,
) -> u32
where
    M: FixedMemory,
    H: PortableHost,
{
    let registers = unsafe { &mut *registers };
    let arguments = &registers.hostcall_args;
    let (endpoint, remote_offset, offset, len) = if ID < 2 {
        (arguments[0], arguments[1], arguments[2], arguments[3])
    } else {
        (arguments[0], 0, arguments[1], arguments[2])
    };
    let start = offset as usize;
    let end = (offset + len) as usize;
    let memory = unsafe { &mut *(registers.memory as *mut Memory<M>) };
    let bytes = unsafe { registers.linear_base.add(start) };
    let host = unsafe { &mut *(registers.host as *mut H) };
    match host.transfer_admitted::<ID>(
        endpoint,
        remote_offset,
        start,
        bytes,
        end - start,
        memory,
        record,
        pc,
    ) {
        Ok(value) => {
            registers.hostcall_result = value;
            lower::STATUS_OK as u32
        }
        Err(error) => {
            registers.hostcall_result = error.kind() as u64;
            #[cfg(feature = "guard-stat")]
            {
                registers.fault_pc = u64::from(pc);
                registers.fault_record = u64::from(record);
            }
            lower::STATUS_HOST as u32
        }
    }
}

/// Performs one PolyASM atomic through the memory that owns the bytes.
///
/// Every atomic reaches `Memory` rather than the guest window directly,
/// because indivisibility is a property of the allocation: `atomic_slot`
/// proves the address is owned, in bounds, naturally aligned for its width
/// and -- for a write -- not read-only, and no inline sequence this lane
/// could emit would prove those four again. So the whole access is one call,
/// exactly as the exact read-only test is, and every atomic in the engine
/// keeps the one discipline `Memory` implements.
///
/// The refusal path is the host call's: the kind lands in `hostcall_result`
/// beside the faulting record and counter, and the caller returns
/// [`lower::STATUS_HOST`]. A successful access leaves the value it observed
/// in the same field, which a load or a read-modify-write then reads back.
///
/// # Safety
///
/// `registers` must address a live [`Registers`] whose `memory` was set from
/// a `&mut Memory<M>` that outlives the call.
pub unsafe extern "C" fn atomic_shim<
    M,
    const INTEGER: usize,
    const FLOAT: usize,
    const VECTOR: usize,
>(
    registers: *mut Registers<INTEGER, FLOAT, VECTOR>,
    descriptor: u32,
    address: u64,
    record: u32,
    pc: u32,
) -> u32
where
    M: FixedMemory,
{
    // SAFETY: the caller pledges a live `Registers` whose erased memory was
    // written from a borrow of exactly this type.
    let (registers, memory) = unsafe {
        let registers = &mut *registers;
        let memory = &mut *(registers.memory as *mut Memory<M>);
        (registers, memory)
    };
    let len = ((descriptor >> 8) & 0xff) as usize;
    let big = (descriptor >> 16) & 1 == 1;
    let expected = registers.hostcall_args[0];
    let operand = registers.hostcall_args[1];
    let outcome = match ::polyasm_format::executable::AtomicOperation::from_byte(
        descriptor as u8,
    ) {
        None => Err(::polytime_portable::error::Error::new(
            ErrorKind::UnsupportedInstruction,
            record,
            pc,
        )),
        Some(::polyasm_format::executable::AtomicOperation::Load) => {
            if big {
                memory.atomic_load_big(address, len, record, pc)
            } else {
                memory.atomic_load_little(address, len, record, pc)
            }
        }
        Some(::polyasm_format::executable::AtomicOperation::Store) => {
            let stored = if big {
                memory.atomic_store_big(address, len, operand, record, pc)
            } else {
                memory.atomic_store_little(address, len, operand, record, pc)
            };
            stored.map(|()| 0)
        }
        Some(operation) => {
            if big {
                memory.atomic_update_big(
                    address, len, operation, expected, operand, record, pc,
                )
            } else {
                memory.atomic_update_little(
                    address, len, operation, expected, operand, record, pc,
                )
            }
        }
    };
    match outcome {
        Ok(observed) => {
            registers.hostcall_result = observed;
            lower::STATUS_OK as u32
        }
        Err(error) => {
            registers.hostcall_result = error.kind() as u64;
            #[cfg(feature = "guard-stat")]
            {
                registers.fault_pc = u64::from(pc);
                registers.fault_record = u64::from(record);
            }
            lower::STATUS_HOST as u32
        }
    }
}

/// Answers whether one linear-memory store lands on non-writable bytes.
///
/// The lowering tests the one range covering every non-writable byte inline,
/// so this is reached only by a store that falls inside that hull -- which a
/// guest that never writes its own read-only data never does. The exact
/// answer needs the range table, and a table a lakehouse guest carries
/// hundreds of thousands of entries of is not something a store can search
/// inline.
///
/// # Safety
///
/// `registers` must address a live [`Registers`] whose `memory` was set from
/// a `&mut Memory<M>` that outlives the call.
pub unsafe extern "C" fn readonly_shim<
    M,
    const INTEGER: usize,
    const FLOAT: usize,
    const VECTOR: usize,
>(
    registers: *mut Registers<INTEGER, FLOAT, VECTOR>,
    offset: u64,
    len: u64,
) -> u32
where
    M: FixedMemory,
{
    // SAFETY: the caller pledges a live `Registers` whose erased memory was
    // written from a borrow of exactly this type.
    let memory = unsafe { &*((*registers).memory as *const Memory<M>) };
    let (Ok(offset), Ok(len)) = (usize::try_from(offset), usize::try_from(len))
    else {
        return 1;
    };
    u32::from(memory.refuses_write(offset, len))
}

/// One entry point of this lane, and every body it can reach.
///
/// Compilation happens once, when the guest is prepared, and never again:
/// the requirement this lane is measured under is that a guest starts already
/// compiled, loaded and instantiated, and a body compiled on first call puts
/// that compilation inside the first measured iteration.
#[derive(Copy, Clone, Debug)]
pub struct Compiled {
    /// Linked program counter this artifact was prepared to be entered at.
    entry: u32,
    /// Address of the entry record's compiled body.
    entry_point: *const u8,
    /// Whether these bodies charge an instruction budget as they retire.
    ///
    /// The charge is emitted or not emitted at compile time, so a caller that
    /// changes its mind is answered by preparing again rather than by running
    /// bodies that meter what the caller asked to leave unmetered.
    metered: bool,
    /// Whether these bodies were emitted with no read-only test of their own.
    enforced: bool,
    /// The record `entry` names.
    record: u32,
    /// Where the entered call leaves its result.
    ///
    /// Resolved when the guest was prepared, so that entering it needs no
    /// decoded program at all. That is what keeps `enter` from being able to
    /// compile: the records are not in its hands.
    result_register: ResultRegister,
}

impl Compiled {
    /// Returns whether this artifact can serve a call under `limits`.
    ///
    /// Only the budget flag reaches the emitted code; the ceiling and the
    /// remaining budget are read at run time from the register file.
    #[inline]
    pub const fn enforced(&self) -> bool {
        self.enforced
    }

    #[inline]
    pub const fn metered(&self) -> bool {
        self.metered
    }

    /// Returns the record the entered call starts in.
    #[inline]
    pub const fn record(&self) -> u32 {
        self.record
    }

    pub fn serves(&self, entry: u32) -> bool {
        self.entry == entry
    }
}

/// The one executable image every entry point of an artifact is entered in.
///
/// One arena, one entry table and one index serve every declared entry point
/// rather than one set per entry: the reachable closures of a guest's
/// lifecycle roles overlap almost entirely, and compiling each closure into
/// an arena of its own emitted the shared part once per role.
#[derive(Debug)]
struct Image {
    code: ExecutableMemory,
    table: ::alloc::boxed::Box<[u64]>,
    index: ::alloc::boxed::Box<[u64]>,
    index_len: u64,
}

/// Every declared entry point of one artifact, compiled once.
///
/// The bodies are immutable once this exists: the entry table is filled
/// before any of them runs and never written again, and the mappings are
/// already write-xor-execute. That is what lets one preparation be shared by
/// every clone of an artifact and by every instance made from it.
#[derive(Debug)]
pub struct Prepared {
    /// One compiled body per declared entry, or the refusal it earned.
    ///
    /// A failure is kept beside its entry rather than failing the whole
    /// preparation: only the entry a guest actually calls is refused today,
    /// so a role with an unlowered opcode that a run never reaches must stay
    /// as harmless as it is now. A cache that changed which guests run is
    /// not a cache.
    entries: Vec<(u32, Result<Compiled>)>,
    /// The mapping, entry table and index every one of those bodies runs in.
    image: Option<Image>,
    host: usize,
    /// Whether these bodies charge an instruction budget as they retire.
    metered: bool,
    readonly: usize,
    host_ty: &'static str,
    mem_ty: &'static str,
}

// SAFETY: nothing in a `Prepared` is written after it is built. The mappings
// carry no write permission, the entry table is filled before the first body
// runs, and the addresses are immutable. Sharing one across threads therefore
// shares only reads.
unsafe impl Send for Prepared {}
// SAFETY: as above.
unsafe impl Sync for Prepared {}

impl Prepared {
    /// Returns whether these bodies were emitted for exactly this caller.
    ///
    /// The two shim addresses are part of the key because `prepare` plants
    /// them as constants: a preparation made for one provider type serves
    /// only that type, and reusing it for another would call the wrong shim
    /// with a re-typed pointer. The budget flag is part of it because it
    /// decides whether a charge was emitted at all.
    pub fn serves<M, H>(&self) -> bool
    where
        M: FixedMemory,
        H: PortableHost,
    {
        self.host_ty == ::core::any::type_name::<H>()
            && self.mem_ty == ::core::any::type_name::<M>()
    }

    /// Returns the addresses the emitted bodies were given as constants.
    #[inline]
    pub const fn shims(&self) -> (usize, usize, bool) {
        (self.host, self.readonly, self.metered)
    }

    /// Returns whether any entry point of this preparation was compiled.
    #[inline]
    pub fn is_ready(&self) -> bool {
        self.image.is_some()
    }

    /// Returns what this preparation made of one declared entry point.
    pub fn entry(&self, entry: u32) -> Option<&Result<Compiled>> {
        self.entries
            .iter()
            .find(|(declared, _)| *declared == entry)
            .map(|(_, compiled)| compiled)
    }
}

/// Compiles every declared entry point of one artifact, in one pass.
///
/// Called once, when the guest is instantiated, and never again: nothing on
/// the measured path compiles, and an entry point this did not reach is
/// refused there rather than compiled there.
///
/// A refusal earned by one entry point is kept beside it rather than
/// returned, because the caller may never reach that entry point and today
/// never pays for it.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "jit_prepare_entries",
    level = tracing::Level::INFO,
    skip(program, read_only, addressed, entries, options, plugin),
))]
pub fn prepare_entries<
    M,
    H,
    const INTEGER: usize,
    const FLOAT: usize,
    const VECTOR: usize,
    G,
>(
    program: &Program,
    read_only: &[::core::ops::Range<usize>],
    addressed: &[u32],
    entries: &[u32],
    options: LoweringOptions,
    plugin: &G,
) -> Prepared
where
    M: FixedMemory,
    H: PortableHost,
    G: Guard + ?Sized,
{
    let mut wanted: Vec<u32> = Vec::with_capacity(entries.len());
    for entry in entries {
        if !wanted.contains(entry) {
            wanted.push(*entry);
        }
    }
    let mut prepared = Prepared {
        entries: Vec::new(),
        image: None,
        host: host_shim::<M, H, INTEGER, FLOAT, VECTOR> as *const () as usize,
        metered: false,
        readonly: readonly_shim::<M, INTEGER, FLOAT, VECTOR> as *const ()
            as usize,
        host_ty: ::core::any::type_name::<H>(),
        mem_ty: ::core::any::type_name::<M>(),
    };
    match compile_program::<M, H, INTEGER, FLOAT, VECTOR, G>(
        program, read_only, addressed, &wanted, options, plugin,
    ) {
        Ok((image, compiled)) => {
            prepared.image = Some(image);
            prepared.entries = compiled;
        }
        Err(error) => {
            prepared.entries =
                wanted.iter().map(|entry| (*entry, Err(error))).collect();
        }
    }
    prepared
}

/// Compiles every record any declared entry point or relocation can reach.
///
/// Reachability is what bounds this: a record no call arrives at is not
/// compiled, so an opcode with no lowering sitting in one costs this guest
/// nothing. The whole closure of every entry is walked once and each record
/// is emitted once, so a record shared by several roles is emitted for all of
/// them rather than once per role.
fn compile_program<
    M,
    H,
    const INTEGER: usize,
    const FLOAT: usize,
    const VECTOR: usize,
    G,
>(
    program: &Program,
    read_only: &[::core::ops::Range<usize>],
    addressed: &[u32],
    entries: &[u32],
    options: LoweringOptions,
    plugin: &G,
) -> Result<(Image, Vec<(u32, Result<Compiled>)>)>
where
    M: FixedMemory,
    H: PortableHost,
    G: Guard + ?Sized,
{
    let isa = host_isa()?;
    // An artifact whose non-writable bytes are one host-page-aligned extent
    // is one the instance makes unwritable in the host, so no test is emitted
    // for it at all and a store that reaches it is refused where it is
    // performed. `enter` refuses an instance that did not get that, because
    // these bodies carry no test to fall back on.
    let enforced = read_only_enforceable(read_only);
    let slots = program.record_count();
    if slots == 0 {
        return Err(refused(u32::MAX, u32::MAX));
    }
    // One slot per record, at an address every compiled body plants as a
    // constant. A direct call reaches its callee through this slot rather
    // than through the callee's address, because the callee may not be
    // compiled yet -- and in a cycle of mutually recursive records, no
    // compilation order exists in which it always is.
    let mut table = ::alloc::vec![0_u64; slots].into_boxed_slice();
    let table_address = table.as_mut_ptr() as usize;
    // The index an indirect call resolves its callee through: one packed
    // `(pc << 32) | slot` per record, sorted, so a linked program counter
    // reaches the same entry table a direct call reaches by name.
    let mut index = ::alloc::vec![0_u64; slots];
    for (slot, record) in program.records().enumerate() {
        let start = program
            .function_by_record(record)
            .ok_or_else(|| refused(record, u32::MAX))?
            .start;
        index[slot] = (u64::from(start) << 32) | slot as u64;
    }
    index.sort_unstable();
    let index = index.into_boxed_slice();
    let index_address = index.as_ptr() as usize;
    let (clobbers, indirect_union, called) =
        lower::clobber_closure(program, addressed);
    let shims = Shims {
        aot: false,
        index: index_address,
        index_len: index.len() as u64,
        host: host_shim::<M, H, INTEGER, FLOAT, VECTOR> as *const () as usize,
        table: table_address,
        metered: false,
        called: ::alloc::sync::Arc::from(called),
        clobbers: ::alloc::sync::Arc::from(clobbers),
        indirect: indirect_union,
        jump: false,
        open: ::alloc::sync::Arc::from(lower::open_entries(program, addressed)),
    };

    let mut bodies: Vec<Option<::alloc::vec::Vec<u8>>> =
        ::alloc::vec![None; slots];
    let mut callees: Vec<Vec<u32>> = ::alloc::vec![Vec::new(); slots];
    let mut visited = ::alloc::vec![false; slots];
    let mut pending: Vec<u32> = Vec::new();
    for entry in entries {
        if let Some(record) = program.record_at(*entry) {
            pending.push(record);
        }
    }
    // Every record a relocation named, whether the naming site was an
    // `Xpcadd` in code or an entry in a `dyn` dispatch table in read-only
    // data. The second kind is invisible to any walk over instructions, and
    // an indirect call that lands on one of them is exactly what a guest
    // built on trait objects performs.
    for start in addressed {
        if let Some(record) = program.record_at(*start) {
            pending.push(record);
        }
    }
    while let Some(next) = pending.pop() {
        let Some(slot) = program.record_slot(next) else {
            continue;
        };
        if visited[slot] {
            continue;
        }
        visited[slot] = true;
        let Ok((body, called, named)) =
            compile_record(program, next, &isa, shims.clone(), options, plugin)
        else {
            continue;
        };
        for callee in &called {
            if let Some(callee) = program.record_slot(*callee)
                && !callees[slot].contains(&(callee as u32))
            {
                callees[slot].push(callee as u32);
            }
        }
        bodies[slot] = Some(body);
        pending.extend_from_slice(&called);
        pending.extend_from_slice(&named);
    }

    // A direct call reads its callee's slot and jumps to what it finds, with
    // no test that anything was written there. So a body may only be given a
    // slot once every body it can directly call has one too, and a record
    // whose closure did not lower entirely keeps its slot empty rather than
    // handing a caller address zero.
    let mut complete: Vec<bool> =
        bodies.iter().map(|body| body.is_some()).collect();
    loop {
        let mut settled = true;
        for slot in 0..slots {
            if !complete[slot] {
                continue;
            }
            if callees[slot]
                .iter()
                .any(|callee| !complete[*callee as usize])
            {
                complete[slot] = false;
                settled = false;
            }
        }
        if settled {
            break;
        }
    }

    let mut offsets = ::alloc::vec![0_usize; slots];
    let mut cursor = 0_usize;
    for slot in 0..slots {
        if !complete[slot] {
            continue;
        }
        let Some(body) = bodies[slot].as_ref() else {
            continue;
        };
        let offset = (cursor + 31) & !31;
        offsets[slot] = offset;
        cursor = offset + body.len();
    }
    let total = cursor;
    if total == 0 {
        return Err(refused(u32::MAX, u32::MAX));
    }
    let mut arena = VirtualMemory::anonymous(total)
        .map_err(|_| refused(u32::MAX, u32::MAX))?;
    let base = arena.as_mut_ptr().cast::<u8>();
    for slot in 0..slots {
        if !complete[slot] {
            continue;
        }
        let Some(body) = bodies[slot].as_ref() else {
            continue;
        };
        let offset = offsets[slot];
        // SAFETY: `offset` and `offset + body.len()` were both produced by
        // the layout walk above, which bounded `cursor` by `total`, and the
        // arena owns exactly `total` writable bytes.
        unsafe {
            ::core::ptr::copy_nonoverlapping(
                body.as_ptr(),
                base.add(offset),
                body.len(),
            );
        }
        table[slot] = base.wrapping_add(offset) as usize as u64;
    }
    let code = arena
        .into_executable()
        .map_err(|_| refused(u32::MAX, u32::MAX))?;

    let mut compiled = Vec::with_capacity(entries.len());
    for entry in entries {
        compiled
            .push((*entry, entry_of(program, &table, *entry, false, enforced)));
    }
    Ok((
        Image {
            code,
            table,
            index_len: index.len() as u64,
            index,
        },
        compiled,
    ))
}

/// Names what one declared entry point became, or why it has no body.
fn entry_of(
    program: &Program,
    table: &[u64],
    entry: u32,
    metered: bool,
    enforced: bool,
) -> Result<Compiled> {
    let record = program
        .record_at(entry)
        .ok_or_else(|| refused(u32::MAX, entry))?;
    let function = program
        .function_by_record(record)
        .ok_or_else(|| refused(record, entry))?;
    // Both lanes place arguments and read results through `portable::abi`.
    // Restating either here would hand the same guest different inputs than
    // the interpreter for the same call, and a float argument landing in an
    // integer register is a confident wrong answer rather than a refusal.
    let result_register = ResultRegister::of(function, entry)?;
    let entry_point = program
        .record_slot(record)
        .and_then(|slot| table.get(slot).copied())
        .filter(|address| *address != 0)
        .ok_or_else(|| refused(record, entry))? as usize
        as *const u8;
    Ok(Compiled {
        enforced,
        entry,
        entry_point,
        metered,
        record,
        result_register,
    })
}

pub const MAX_ENTRY_ARGUMENTS: usize = 4;

#[repr(transparent)]
pub struct Frame<
    const INTEGER: usize = {
        ::polytime_portable::portable::abi::REGISTER_SET_WIDTH
    },
    const FLOAT: usize = {
        ::polytime_portable::portable::abi::REGISTER_SET_WIDTH
    },
    const VECTOR: usize = {
        ::polytime_portable::portable::abi::REGISTER_SET_WIDTH
    },
> {
    registers: Registers<INTEGER, FLOAT, VECTOR>,
}

impl<const INTEGER: usize, const FLOAT: usize, const VECTOR: usize> Default
    for Frame<INTEGER, FLOAT, VECTOR>
{
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<const INTEGER: usize, const FLOAT: usize, const VECTOR: usize>
    Frame<INTEGER, FLOAT, VECTOR>
{
    #[inline]
    pub const fn new() -> Self {
        Self {
            registers: Registers::<INTEGER, FLOAT, VECTOR> {
                integer: [0; INTEGER],
                floating: [0; FLOAT],
                vector: [[0; lower::VECTOR_SLOT_BYTES]; VECTOR],
                linear_base: ::core::ptr::null_mut(),
                linear_len: 0,
                stack_base: ::core::ptr::null_mut(),
                stack_len: 0,
                host: ::core::ptr::null_mut(),
                memory: ::core::ptr::null_mut(),
                hostcall_result: 0,
                hostcall_args: [0; 8],
                fp: 0,
                lr: 0,
                #[cfg(feature = "guard-stat")]
                fault_pc: 0,
                #[cfg(feature = "guard-stat")]
                fault_record: 0,
                #[cfg(feature = "guard-stat")]
                fault_kind: 0,
                #[cfg(feature = "guard-fuel")]
                fuel: 0,
                #[cfg(feature = "guard-call-depth")]
                call_depth: 0,
                #[cfg(feature = "guard-call-depth")]
                call_limit: 0,
                #[cfg(feature = "guard-scrub")]
                stack_floor: 0,
            },
        }
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "jit_bind",
        level = tracing::Level::INFO,
        skip(self, memory),
        err(Display),
    ))]
    pub fn bind<M>(
        &mut self,
        memory: &mut Memory<M>,
        enforced: bool,
    ) -> Result<()>
    where
        M: FixedMemory,
    {
        let placed = memory
            .linear_base_mut_ptr()
            .wrapping_add(PORTABLE_STACK_BASE as usize);
        if memory.stack_len() != 0 && memory.stack_base_mut_ptr() != placed {
            return Err(refused(u32::MAX, u32::MAX));
        }
        if memory.linear_base_mut_ptr() as usize
            != ::polyasm::LINEAR_MEMORY_BASE
        {
            return Err(refused(u32::MAX, u32::MAX));
        }
        if enforced && !memory.read_only_enforced() {
            return Err(refused(u32::MAX, u32::MAX));
        }
        self.registers.linear_base = memory.linear_base_mut_ptr();
        self.registers.linear_len = memory.len() as u64;
        self.registers.stack_base = memory.stack_base_mut_ptr();
        self.registers.stack_len = memory.stack_len() as u64;
        Ok(())
    }
}

#[derive(Copy, Clone)]
pub struct Entry<
    const INTEGER: usize = {
        ::polytime_portable::portable::abi::REGISTER_SET_WIDTH
    },
    const FLOAT: usize = {
        ::polytime_portable::portable::abi::REGISTER_SET_WIDTH
    },
    const VECTOR: usize = {
        ::polytime_portable::portable::abi::REGISTER_SET_WIDTH
    },
> {
    entry_point:
        unsafe extern "C" fn(*mut Registers<INTEGER, FLOAT, VECTOR>) -> u32,
    arguments: u8,
    entry: u32,
    masks: [u64; MAX_ENTRY_ARGUMENTS],
    record: u32,
    result_register: ResultRegister,
}

impl<const INTEGER: usize, const FLOAT: usize, const VECTOR: usize>
    Entry<INTEGER, FLOAT, VECTOR>
{
    pub fn of(
        compiled: &Compiled,
        function: &::polytime_portable::portable::decode::Function,
    ) -> Result<Self> {
        if !compiled.serves(compiled.entry) {
            return Err(refused(compiled.record, compiled.entry));
        }
        if function.record != compiled.record
            || function.params.len() > MAX_ENTRY_ARGUMENTS
        {
            return Err(refused(compiled.record, compiled.entry));
        }
        let mut masks = [0_u64; MAX_ENTRY_ARGUMENTS];
        for (mask, param) in masks.iter_mut().zip(&function.params) {
            if !normal_scalar(*param) {
                return Err(refused(compiled.record, compiled.entry));
            }
            *mask = match param.ty() {
                AbiType::I8 => 0xff,
                AbiType::I16 => 0xffff,
                AbiType::I32 => 0xffff_ffff,
                AbiType::I64 => u64::MAX,
                _ => return Err(refused(compiled.record, compiled.entry)),
            };
        }
        let entry_point = unsafe {
            ::core::mem::transmute::<
                *const u8,
                unsafe extern "C" fn(
                    *mut Registers<INTEGER, FLOAT, VECTOR>,
                ) -> u32,
            >(compiled.entry_point)
        };
        Ok(Self {
            entry_point,
            arguments: function.params.len() as u8,
            entry: compiled.entry,
            masks,
            record: compiled.record,
            result_register: compiled.result_register,
        })
    }
}

#[inline(always)]
pub unsafe fn call<
    M,
    H,
    const INTEGER: usize,
    const FLOAT: usize,
    const VECTOR: usize,
>(
    frame: &mut Frame<INTEGER, FLOAT, VECTOR>,
    entry: Entry<INTEGER, FLOAT, VECTOR>,
    memory: &mut Memory<M>,
    host: &mut H,
    args: &[u64; MAX_ENTRY_ARGUMENTS],
    #[cfg(feature = "guard-fuel")] fuel: Option<u64>,
) -> Result<(u64, Option<u64>)>
where
    M: FixedMemory,
    H: PortableHost,
{
    memory.reset_stack(entry.record, entry.entry)?;
    let stack_pointer = memory.stack_pointer();
    let registers = &mut frame.registers;
    #[cfg(feature = "guard-scrub")]
    {
        registers.integer = [0; INTEGER];
        registers.floating = [0; FLOAT];
    }
    for index in 0..entry.arguments as usize {
        let value = unsafe { *args.get_unchecked(index) };
        let mask = unsafe { *entry.masks.get_unchecked(index) };
        unsafe {
            *registers.integer.get_unchecked_mut(index) = value & mask;
        }
    }
    registers.integer[STACK_POINTER] = stack_pointer;
    #[cfg(feature = "guard-stat")]
    {
        registers.fault_pc = 0;
        registers.fault_record = 0;
        registers.fault_kind = 0;
        registers.hostcall_result = 0;
    }
    #[cfg(feature = "guard-fuel")]
    {
        registers.fuel = fuel.unwrap_or(crate::consts::NO_FUEL_CEILING);
    }
    #[cfg(feature = "guard-call-depth")]
    {
        registers.call_depth = 0;
    }
    registers.fp = stack_pointer;
    registers.lr = u64::from(LINK_REGISTER_SENTINEL);
    #[cfg(feature = "guard-scrub")]
    {
        registers.stack_floor = registers.stack_len;
    }
    registers.host = (host as *mut H).cast();
    registers.memory = (memory as *mut Memory<M>).cast();
    let status = unsafe { (entry.entry_point)(&raw mut *registers) };
    #[cfg(feature = "guard-scrub")]
    memory.mark_stack_dirty(registers.stack_floor as usize);
    finish(
        registers,
        status,
        entry.record,
        entry.entry,
        entry.result_register,
    )
}

#[derive(Copy, Clone)]
pub struct Direct<
    const INTEGER: usize = {
        ::polytime_portable::portable::abi::REGISTER_SET_WIDTH
    },
    const FLOAT: usize = {
        ::polytime_portable::portable::abi::REGISTER_SET_WIDTH
    },
    const VECTOR: usize = {
        ::polytime_portable::portable::abi::REGISTER_SET_WIDTH
    },
> {
    entry_point:
        unsafe extern "C" fn(*mut Registers<INTEGER, FLOAT, VECTOR>) -> u32,
    registers: *mut Registers<INTEGER, FLOAT, VECTOR>,
    stack_base: *mut u8,
    stack_dirty: *mut usize,
    stack_len: usize,
    reset_floor: usize,
    stack_pointer: u64,
    fuel: u64,
    mask: u64,
    arguments: u8,
    result_register: ResultRegister,
}

impl<const INTEGER: usize, const FLOAT: usize, const VECTOR: usize>
    Direct<INTEGER, FLOAT, VECTOR>
{
    pub unsafe fn bind<M>(
        entry: Entry<INTEGER, FLOAT, VECTOR>,
        frame: &mut Frame<INTEGER, FLOAT, VECTOR>,
        memory: &mut Memory<M>,
        host: *mut (),
        host_slot: *mut *mut (),
        fuel: Option<u64>,
    ) -> Self
    where
        M: FixedMemory,
    {
        unsafe { host_slot.write(host) };
        let registers = &raw mut frame.registers;
        let stack_len = memory.stack_len();
        let window = Memory::<M>::stack_reset_window();
        unsafe {
            (*registers).host = host_slot.cast();
            (*registers).memory = (memory as *mut Memory<M>).cast();
        }
        Self {
            entry_point: entry.entry_point,
            registers,
            stack_base: memory.stack_base_mut_ptr(),
            stack_dirty: memory.stack_dirty_mut_ptr(),
            stack_len,
            reset_floor: stack_len.saturating_sub(window),
            stack_pointer: memory.stack_pointer(),
            fuel: fuel.unwrap_or(crate::consts::NO_FUEL_CEILING),
            mask: entry.masks[0],
            arguments: entry.arguments,
            result_register: entry.result_register,
        }
    }

    #[inline(always)]
    pub unsafe fn call(&self, argument: u64) -> Option<u64> {
        let registers = unsafe { &mut *self.registers };
        #[cfg(feature = "guard-scrub")]
        {
            let dirty = unsafe { *self.stack_dirty };
            let start = if dirty > self.reset_floor {
                dirty
            } else {
                self.reset_floor
            };
            unsafe {
                ::core::ptr::write_bytes(
                    self.stack_base.add(start),
                    0,
                    self.stack_len - start,
                );
            }
            registers.integer = [0; INTEGER];
            registers.floating = [0; FLOAT];
        }
        if self.arguments != 0 {
            registers.integer[0] = argument & self.mask;
        }
        registers.integer[STACK_POINTER] = self.stack_pointer;
        #[cfg(feature = "guard-stat")]
        {
            registers.fault_pc = 0;
            registers.fault_record = 0;
            registers.fault_kind = 0;
            registers.hostcall_result = 0;
        }
        #[cfg(feature = "guard-fuel")]
        {
            registers.fuel = self.fuel;
        }
        #[cfg(feature = "guard-call-depth")]
        {
            registers.call_depth = 0;
        }
        registers.fp = self.stack_pointer;
        registers.lr = u64::from(LINK_REGISTER_SENTINEL);
        #[cfg(feature = "guard-scrub")]
        {
            registers.stack_floor = self.stack_len as u64;
        }
        let status = unsafe { (self.entry_point)(self.registers) };
        #[cfg(feature = "guard-scrub")]
        {
            let floor = registers.stack_floor as usize;
            unsafe {
                *self.stack_dirty = if floor < self.stack_len {
                    floor
                } else {
                    self.stack_len
                };
            }
        }
        if i64::from(status) == lower::STATUS_OK {
            self.result_register
                .read(&registers.integer, &registers.floating)
                .ok()
        } else {
            None
        }
    }
}

fn finish<const INTEGER: usize, const FLOAT: usize, const VECTOR: usize>(
    registers: &Registers<INTEGER, FLOAT, VECTOR>,
    status: u32,
    record: u32,
    entry: u32,
    result_register: ResultRegister,
) -> Result<(u64, Option<u64>)> {
    let pc = ::core::cfg_select! {
        feature = "guard-stat" => registers.fault_pc as u32,
        _ => 0_u32,
    };
    let refusing = ::core::cfg_select! {
        feature = "guard-stat" => registers.fault_record as u32,
        _ => 0_u32,
    };
    match i64::from(status) {
        lower::STATUS_OK => Ok((
            result_register.read(&registers.integer, &registers.floating)?,
            fuel_of(registers),
        )),
        lower::STATUS_MEMORY_OUT_OF_BOUNDS => {
            Err(Error::new(ErrorKind::MemoryOutOfBounds, refusing, pc))
        }
        lower::STATUS_TRAP => Err(Error::new(ErrorKind::Trap, refusing, pc)),
        lower::STATUS_FUEL_EXHAUSTED => {
            Err(Error::new(ErrorKind::FuelExhausted, refusing, pc))
        }
        lower::STATUS_HOST => Err(Error::new(
            encoded_kind(registers.hostcall_result),
            refusing,
            pc,
        )),
        lower::STATUS_KIND => Err(Error::new(
            encoded_kind(fault_kind(registers)),
            refusing,
            pc,
        )),
        _ => Err(refused(record, entry)),
    }
}

/// Retires one call on this lane, reporting the fuel it did not spend.
///
/// Nothing is compiled here. The budget is spent one unit per retired
/// instruction and reported back unspent, exactly as the switch loop spends
/// and reports it: a lane that left it untouched would let a guest outrun a
/// ceiling the other lane enforces, and the caller that threads the remainder
/// onward would carry a budget that never fell.
///
/// `limits` is what the caller has left, not a fresh budget:
/// the ceiling is state the caller keeps across invocations and hands in one
/// call at a time, so a guest that exhausts it over many small calls trips on
/// the call that crosses the line. Handing a full budget in per call would
/// leave the guard structurally unable to fire.
///
/// The budget is one always-present value rather than a pair of feature-gated
/// arguments: what the guards decide is whether this lane *emits* the
/// counters that spend it, not whether a caller may state one.
#[inline(always)]
#[cfg_attr(feature = "tracing-debug", ::tracing::instrument(
    name = "jit_enter",
    level = tracing::Level::INFO,
    skip(compiled, function, memory, host, args, limits),
    err(Display),
))]
pub fn enter<
    M,
    H,
    const INTEGER: usize,
    const FLOAT: usize,
    const VECTOR: usize,
>(
    compiled: &Compiled,
    function: &::polytime_portable::portable::decode::Function,
    memory: &mut Memory<M>,
    host: &mut H,
    entry: u32,
    args: &[u64],
    limits: Limits,
) -> Result<(u64, Option<u64>)>
where
    M: FixedMemory,
    H: PortableHost,
{
    // Read only where a guard is compiled in, so the parameter is consumed
    // unconditionally rather than named away behind a cfg.
    let _ = limits;
    if !compiled.serves(entry) {
        return Err(refused(compiled.record, entry));
    }
    let record = compiled.record;
    let result_register = compiled.result_register;
    let entry_point = compiled.entry_point;

    memory.reset_stack(record, entry)?;
    // The emitted bodies resolve every guest address by adding its low
    // thirty-two bits to one base, which is the whole address space reserved
    // at the linear extent's own address. An instance whose private stack was
    // not admitted inside that reservation is not one those bodies can run,
    // and it is refused here rather than answered with a wrong address.
    let placed = memory.linear_base_mut_ptr().wrapping_add(
        ::polytime_portable::portable::memory::PORTABLE_STACK_BASE as usize,
    );
    if memory.stack_len() != 0 && memory.stack_base_mut_ptr() != placed {
        return Err(refused(record, entry));
    }
    if memory.linear_base_mut_ptr() as usize != ::polyasm::LINEAR_MEMORY_BASE {
        return Err(refused(record, entry));
    }
    if compiled.enforced && !memory.read_only_enforced() {
        return Err(refused(record, entry));
    }
    let mut registers = Registers::<INTEGER, FLOAT, VECTOR> {
        vector: [[0; lower::VECTOR_SLOT_BYTES]; VECTOR],
        integer: [0; INTEGER],
        floating: [0; FLOAT],
        linear_len: memory.len() as u64,
        linear_base: memory.linear_base_mut_ptr(),
        stack_len: memory.stack_len() as u64,
        stack_base: memory.stack_base_mut_ptr(),
        host: (host as *mut H).cast(),
        memory: ::core::ptr::null_mut(),
        hostcall_result: 0,
        hostcall_args: [0; 8],
        fp: memory.stack_pointer(),
        lr: u64::from(LINK_REGISTER_SENTINEL),
        #[cfg(feature = "guard-stat")]
        fault_pc: 0,
        #[cfg(feature = "guard-stat")]
        fault_record: 0,
        #[cfg(feature = "guard-stat")]
        fault_kind: 0,
        #[cfg(feature = "guard-fuel")]
        fuel: limits.fuel.unwrap_or(crate::consts::NO_FUEL_CEILING),
        #[cfg(feature = "guard-call-depth")]
        call_depth: 0,
        #[cfg(feature = "guard-call-depth")]
        call_limit: limits
            .call_depth
            .map_or(crate::consts::NO_CALL_DEPTH_CEILING, u64::from),
        #[cfg(feature = "guard-scrub")]
        stack_floor: memory.stack_len() as u64,
    };
    // Only the window a call lands its arguments in is offered: the ceiling is
    // the slice's own length, so a function naming more scalars than the guest
    // reads back is refused here rather than answered from a register the
    // guest never looks at.
    initialize_arguments(
        function,
        args,
        &mut registers.integer,
        &mut registers.floating,
        entry,
    )?;
    registers.integer[STACK_POINTER] = memory.stack_pointer();

    // The erased pair is written last so both borrows are already reborrowed
    // into raw form: `host_shim` re-types them as exactly `H` and `Memory<M>`,
    // which are the types this call compiled its shim for.
    registers.memory = (memory as *mut Memory<M>).cast();

    // SAFETY: `code` holds an executable mapping emitted for exactly this
    // host's ISA and calling convention, whose one parameter is the address
    // of a `Registers`. `registers` outlives the call and is not aliased for
    // its duration.
    let status = unsafe {
        let entry_point: unsafe extern "C" fn(
            *mut Registers<INTEGER, FLOAT, VECTOR>,
        ) -> u32 = ::core::mem::transmute(entry_point);
        entry_point(&raw mut registers)
    };
    // What the call dirtied is reported however the call ended: a refusal
    // leaves the stack as written as a success does, and the instance the
    // caller keeps is reused either way.
    #[cfg(feature = "guard-scrub")]
    memory.mark_stack_dirty(registers.stack_floor as usize);
    // Each status names one refusal. A status added without a kind beside it
    // would be reported as whichever kind happened to be listed last, so the
    // unknown arm refuses rather than guessing.
    #[cfg(feature = "guard-stat")]
    let pc = registers.fault_pc as u32;
    #[cfg(not(feature = "guard-stat"))]
    let pc = 0_u32;
    // A refusal names the body that raised it, which a call makes a different
    // record from the one the caller entered.
    #[cfg(feature = "guard-stat")]
    let refusing = registers.fault_record as u32;
    #[cfg(not(feature = "guard-stat"))]
    let refusing = 0_u32;
    match i64::from(status) {
        lower::STATUS_OK => {}
        lower::STATUS_MEMORY_OUT_OF_BOUNDS => {
            return Err(Error::new(ErrorKind::MemoryOutOfBounds, refusing, pc));
        }
        lower::STATUS_TRAP => {
            return Err(Error::new(ErrorKind::Trap, refusing, pc));
        }
        lower::STATUS_FUEL_EXHAUSTED => {
            return Err(Error::new(ErrorKind::FuelExhausted, refusing, pc));
        }
        // The shim reports the provider's own refusal rather than one blanket
        // kind, so the caller sees what the switch loop would have shown it.
        lower::STATUS_HOST => {
            return Err(Error::new(
                encoded_kind(registers.hostcall_result),
                refusing,
                pc,
            ));
        }
        // The frame and call opcodes refuse with whichever kind the switch
        // loop raises there, so the kind travels in the record rather than in
        // a status of its own.
        lower::STATUS_KIND => {
            return Err(Error::new(
                encoded_kind(fault_kind(&registers)),
                refusing,
                pc,
            ));
        }
        // A body that reports a resumed caller to a caller that is not there
        // returned through a link register this lane did not set. The switch
        // loop would have resumed at it; refusing is what keeps this lane
        // from resuming somewhere else.
        lower::STATUS_RETURN => return Err(refused(record, entry)),
        _ => return Err(refused(record, entry)),
    }
    // An unmetered body left the budget untouched, and an unbounded budget
    // has no remainder worth reporting: neither lane can exhaust it, so it is
    // handed back exactly as it arrived.
    Ok((
        result_register.read(&registers.integer, &registers.floating)?,
        fuel_of(&registers),
    ))
}

#[inline(always)]
fn fault_kind<const INTEGER: usize, const FLOAT: usize, const VECTOR: usize>(
    registers: &Registers<INTEGER, FLOAT, VECTOR>,
) -> u64 {
    ::core::cfg_select! {
        feature = "guard-stat" => registers.fault_kind,
        _ => {
            let _ = registers;
            0
        }
    }
}

/// Returns the fuel a compiled body left unspent, or `None` when nothing
/// metered it.
///
/// The saturated ceiling this lane loads for an unmetered call is not a
/// remainder any caller may thread onward, and a build without the fuel guard
/// has no remainder at all; both answer `None` so that neither is mistaken for
/// a budget of that size.
#[inline(always)]
fn fuel_of<const INTEGER: usize, const FLOAT: usize, const VECTOR: usize>(
    registers: &Registers<INTEGER, FLOAT, VECTOR>,
) -> Option<u64> {
    ::core::cfg_select! {
        feature = "guard-fuel" => {
            if registers.fuel == crate::consts::NO_FUEL_CEILING {
                None
            } else {
                Some(registers.fuel)
            }
        }
        _ => {
            let _ = registers;
            None
        }
    }
}

/// Returns the kind one compiled body or host shim encoded into a slot.
///
/// The discriminants are pinned by `#[repr(u8)]` on `ErrorKind`, so a value
/// outside the enum is a shim that wrote something it should not have and is
/// reported as an invalid module rather than transmuted into a kind.
fn encoded_kind(encoded: u64) -> ErrorKind {
    const KINDS: &[ErrorKind] = &[
        ErrorKind::CallDepthExceeded,
        ErrorKind::DivisionByZero,
        ErrorKind::FuelExhausted,
        ErrorKind::InvalidArgument,
        ErrorKind::InvalidModule,
        ErrorKind::InvalidWasm,
        ErrorKind::KernelLoaderInfrastructure,
        ErrorKind::KernelVerifierRejected,
        ErrorKind::LaneUnavailable,
        ErrorKind::MemoryOutOfBounds,
        ErrorKind::MemoryReadOnly,
        ErrorKind::MemoryUnavailable,
        ErrorKind::MissingDemandBounds,
        ErrorKind::NumericOverflow,
        ErrorKind::OpenEbpfRegion,
        ErrorKind::TerminationPending,
        ErrorKind::Trap,
        ErrorKind::UnsupportedEbpfAbiType,
        ErrorKind::UnsupportedEbpfArity,
        ErrorKind::UnsupportedInstruction,
        ErrorKind::UnsupportedSyscall,
    ];
    usize::try_from(encoded)
        .ok()
        .and_then(|index| KINDS.get(index).copied())
        .unwrap_or(ErrorKind::InvalidModule)
}

/// Returns the refusal this lane reports for work it cannot yet compile.
///
/// The kind is deliberate: an opcode with no lowering leaves the caller
/// without a lane, and saying so is what stops the run from continuing
/// somewhere else and reporting the time under this lane's name.
#[inline]
/// Returns whether one artifact's non-writable bytes are one extent a host
/// can refuse on its own.
///
/// The linker offers exactly one host-page-aligned range where it could group
/// the guest's non-writable objects without reaching past the guest's own
/// heap, and nothing otherwise. This reads that answer off the ranges, so the
/// compile-time decision and the instance-time protection are one rule.
pub(crate) fn read_only_enforceable(
    read_only: &[::core::ops::Range<usize>],
) -> bool {
    let alignment =
        ::polytime_portable::portable::link::PROTECT_ALIGNMENT as usize;
    match read_only {
        [] => true,
        [range] => {
            range.start.is_multiple_of(alignment)
                && range.end.is_multiple_of(alignment)
        }
        _ => false,
    }
}

pub(crate) const fn refused(record: u32, pc: u32) -> Error {
    Error::new(ErrorKind::LaneUnavailable, record, pc)
}
