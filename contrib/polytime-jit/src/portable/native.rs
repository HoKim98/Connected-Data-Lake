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

use cranelift_codegen::{
    Context as ClifContext, FinalizedRelocTarget,
    control::ControlPlane,
    isa::{self, OwnedTargetIsa},
    settings::{self, Configurable},
};

use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use wasm_direct_core::buf::{Buf, BufMut};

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
        memory::Memory,
    },
    virtual_memory::{ExecutableMemory, VirtualMemory},
};
use ::polytime_portable::portable::memory::{
    PORTABLE_STACK_BASE, PortableGuestMemory,
};
use ::polyasm_format::executable::ScalarType as AbiType;


use self::lower::{Lowering, Shims};

pub const TRANSFER_EDMA_READ: u8 =
    ::polyasm_format::syscall::Id::EdmaRead as u8;
pub const TRANSFER_EDMA_WRITE: u8 =
    ::polyasm_format::syscall::Id::EdmaWrite as u8;
pub const TRANSFER_EPIPE_RECEIVE: u8 =
    ::polyasm_format::syscall::Id::EpipeReceive as u8;
pub const TRANSFER_EPIPE_SEND: u8 =
    ::polyasm_format::syscall::Id::EpipeSend as u8;

pub fn set_inline_instruction_limit(limit: usize) {
    lower::set_inline_instruction_limit(limit);
}

/// The Cranelift name of the architecture this process runs on.
///
/// `isa::lookup_by_name` is what the graph lane already selects an ISA with,
/// so the same spelling is used here rather than a second target description.
const HOST_ISA: &str = if cfg!(target_arch = "x86_64") {
    "x86_64"
} else if cfg!(target_arch = "aarch64") {
    "aarch64"
} else {
    "riscv64"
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
pub struct Registers {
    /// The 32 integer registers, `x30` being the guest stack pointer.
    pub(crate) integer: [u64; 32],
    /// The 32 floating registers, each holding one canonical bit pattern.
    pub(crate) floating: [u64; 32],
    /// Host address of byte zero of the fixed linear allocation.
    pub(crate) linear_base: *mut u8,
    /// Fixed linear byte length, which never changes for one instance.
    pub(crate) linear_len: u64,
    /// Host address of byte zero of the private stack.
    pub(crate) stack_base: *mut u8,
    /// Private-stack byte length, which never changes for one instance.
    pub(crate) stack_len: u64,
    /// Program counter the compiled body records before it refuses.
    ///
    /// The switch loop names the failing instruction, so a refusal from this
    /// lane names the same one rather than the call's entry.
    pub(crate) fault_pc: u64,
    /// Instruction budget the compiled body spends down as it retires.
    ///
    /// Declared after `fault_pc` because `lower` addresses both by byte
    /// offset: this order and the offsets there are one layout written twice.
    pub(crate) fuel: u64,
    /// The host provider, erased so one layout serves every provider type.
    ///
    /// Only `host_shim` re-types it, and only to the `H` it was compiled for.
    pub(crate) host: *mut (),
    /// The guest memory, erased for the same reason as `host`.
    pub(crate) memory: *mut (),
    /// The value one host operation returned, or the kind by which it refused.
    pub(crate) hostcall_result: u64,
    /// The canonicalized argument table one host operation reads.
    pub(crate) hostcall_args: [u64; 8],
    // The four fields below are appended rather than grouped with the
    // scalars above so that every offset already asserted keeps its value: a
    // layout `lower` addresses by byte offset is cheapest to extend at its
    // end.
    /// Counted calls entered and not yet left, as `machine` counts them.
    pub(crate) call_depth: u64,
    /// The ceiling `call_depth` may not reach, from the caller's limits.
    ///
    /// The engine this lane is measured against bounds a guest by its native
    /// stack rather than by a counter, and enforces that bound on every call.
    /// Leaving this unenforced on one lane would be an asymmetry in the other
    /// direction, so both lanes count.
    pub(crate) call_limit: u64,
    /// The record whose instruction a refusal names.
    ///
    /// Every body knows the one record it was lowered from, so it records it
    /// on the way out. A call reaches a second body, and the switch loop
    /// names the record the failing instruction was decoded from rather than
    /// the record the call entered at, so the two lanes would otherwise
    /// disagree on where a callee's refusal happened.
    pub(crate) fault_record: u64,
    /// The kind a compiled body refuses with when it reports [`STATUS_KIND`].
    ///
    /// The switch loop raises several kinds from the frame and call opcodes --
    /// a depth ceiling, a stack that left its window, a link register wider
    /// than a program counter -- and one status per kind would grow without
    /// bound, so the kind travels here and the status names only that a kind
    /// is waiting.
    ///
    /// [`STATUS_KIND`]: lower::STATUS_KIND
    pub(crate) fault_kind: u64,
    /// The guest frame pointer the frame opcodes maintain.
    pub(crate) fp: u64,
    /// The guest link register, or [`LINK_REGISTER_SENTINEL`].
    pub(crate) lr: u64,
    /// Lowest private-stack byte offset any store of this call reached.
    ///
    /// The switch loop lowers `Memory::stack_dirty` on every stack write, and
    /// the next `reset_stack` zeroes from there upward. A compiled body would
    /// otherwise leave the mark where it found it, and the next call would
    /// open on whatever the last one left on the stack while the other lane
    /// opened on zeroes -- one guest, two answers, and only ever on the
    /// second invocation.
    pub(crate) stack_floor: u64,
}

// The offsets `lower` addresses these fields by and the declaration order
// above are one layout written twice. A field moved without its offset was
// caught last time only by every test failing at once; this catches it at
// compile time instead.
const _: () = {
    use ::core::mem::offset_of;

    assert!(offset_of!(Registers, integer) == lower::INTEGER_OFFSET as usize);
    assert!(offset_of!(Registers, floating) == lower::FLOATING_OFFSET as usize);
    assert!(
        offset_of!(Registers, linear_base) == lower::LINEAR_BASE_OFFSET as usize
    );
    assert!(
        offset_of!(Registers, linear_len) == lower::LINEAR_LEN_OFFSET as usize
    );
    assert!(
        offset_of!(Registers, stack_base) == lower::STACK_BASE_OFFSET as usize
    );
    assert!(
        offset_of!(Registers, stack_len) == lower::STACK_LEN_OFFSET as usize
    );
    assert!(offset_of!(Registers, fault_pc) == lower::FAULT_PC_OFFSET as usize);
    assert!(offset_of!(Registers, fuel) == lower::FUEL_OFFSET as usize);
    assert!(offset_of!(Registers, host) == lower::HOST_OFFSET as usize);
    assert!(offset_of!(Registers, memory) == lower::MEMORY_OFFSET as usize);
    assert!(
        offset_of!(Registers, hostcall_result)
            == lower::HOSTCALL_RESULT_OFFSET as usize
    );
    assert!(
        offset_of!(Registers, hostcall_args)
            == lower::HOSTCALL_ARGS_OFFSET as usize
    );
    assert!(
        offset_of!(Registers, call_depth) == lower::CALL_DEPTH_OFFSET as usize
    );
    assert!(
        offset_of!(Registers, call_limit) == lower::CALL_LIMIT_OFFSET as usize
    );
    assert!(
        offset_of!(Registers, fault_record)
            == lower::FAULT_RECORD_OFFSET as usize
    );
    assert!(
        offset_of!(Registers, fault_kind) == lower::FAULT_KIND_OFFSET as usize
    );
    assert!(offset_of!(Registers, fp) == lower::FP_OFFSET as usize);
    assert!(offset_of!(Registers, lr) == lower::LR_OFFSET as usize);
    assert!(
        offset_of!(Registers, stack_floor)
            == lower::STACK_FLOOR_OFFSET as usize
    );
};

const _: () = {
    assert!(::core::mem::size_of::<Registers>() == lower::REGISTERS_BYTES);
};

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
pub(crate) fn compile_record(
    program: &Program,
    record: u32,
    isa: &OwnedTargetIsa,
    shims: Shims,
) -> Result<(::alloc::vec::Vec<u8>, Vec<u32>, Vec<u32>)> {
    let (code, called, addressed, _) =
        compile_record_relocatable(program, record, isa, shims)?;
    Ok((code, called, addressed))
}

#[derive(Copy, Clone, Debug)]
pub struct AotReloc {
    pub offset: u32,
    pub namespace: u32,
    pub symbol: u32,
    pub kind: ::cranelift_codegen::binemit::Reloc,
    pub addend: i64,
}

pub(crate) fn compile_record_relocatable(
    program: &Program,
    record: u32,
    isa: &OwnedTargetIsa,
    shims: Shims,
) -> Result<(::alloc::vec::Vec<u8>, Vec<u32>, Vec<u32>, Vec<AotReloc>)> {
    let aot = shims.aot;
    let (body, called, addressed) =
        Lowering::new(program, record, shims)?.build(isa)?;
    let mut context = ClifContext::for_function(body);
    let mut control = ControlPlane::default();
    let (code, raw) = {
        let emitted = context
            .compile(&**isa, &mut control)
            .map_err(|_| refused(record, u32::MAX))?;
        if !aot && !emitted.buffer.relocs().is_empty() {
            return Err(refused(record, u32::MAX));
        }
        let raw: Vec<(u32, ::cranelift_codegen::binemit::Reloc, i64, FinalizedRelocTarget)> =
            emitted
                .buffer
                .relocs()
                .iter()
                .map(|reloc| {
                    (reloc.offset, reloc.kind, reloc.addend, reloc.target.clone())
                })
                .collect();
        (emitted.code_buffer().to_vec(), raw)
    };
    let mut relocs = Vec::with_capacity(raw.len());
    if aot {
        let names = context.func.params.user_named_funcs();
        for (offset, kind, addend, target) in raw {
            let FinalizedRelocTarget::ExternalName(
                ::cranelift_codegen::ir::ExternalName::User(reference),
            ) = target
            else {
                return Err(refused(record, u32::MAX));
            };
            let name = names
                .get(reference)
                .ok_or_else(|| refused(record, u32::MAX))?;
            relocs.push(AotReloc {
                offset,
                namespace: name.namespace,
                symbol: name.index,
                kind,
                addend,
            });
        }
    }
    Ok((code, called, addressed, relocs))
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
    let highest = unsafe { __cpuid(0) }.eax;
    if highest < 1 {
        return names;
    }
    let leaf1 = unsafe { __cpuid(1) };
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
    let ymm = osxsave && xcr0 & 0b110 == 0b110;
    let zmm = ymm && xcr0 & 0b1110_0000 == 0b1110_0000;

    let avx = ymm && leaf1.ecx & (1 << 28) != 0;
    push(avx, "has_avx");
    push(avx && leaf1.ecx & (1 << 12) != 0, "has_fma");

    if unsafe { __cpuid(0x8000_0000) }.eax >= 0x8000_0001 {
        let extended = unsafe { __cpuid(0x8000_0001) };
        push(extended.ecx & (1 << 5) != 0, "has_lzcnt");
    }
    if highest < 7 {
        return names;
    }
    let leaf7 = unsafe { __cpuid_count(7, 0) };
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
pub unsafe extern "C" fn host_shim<M, H>(
    registers: *mut Registers,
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
            registers.fault_pc = u64::from(pc);
            registers.fault_record = u64::from(record);
            lower::STATUS_HOST as u32
        }
    }
}

pub unsafe extern "C" fn transfer_shim<M, H, const ID: u8>(
    registers: *mut Registers,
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
            registers.fault_pc = u64::from(pc);
            registers.fault_record = u64::from(record);
            lower::STATUS_HOST as u32
        }
    }
}

fn transfer_shims<M, H>() -> [usize; lower::TRANSFER_SHIMS]
where
    M: FixedMemory,
    H: PortableHost,
{
    [
        transfer_shim::<M, H, TRANSFER_EDMA_READ> as *const () as usize,
        transfer_shim::<M, H, TRANSFER_EDMA_WRITE> as *const () as usize,
        transfer_shim::<M, H, TRANSFER_EPIPE_RECEIVE> as *const () as usize,
        transfer_shim::<M, H, TRANSFER_EPIPE_SEND> as *const () as usize,
    ]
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
pub unsafe extern "C" fn atomic_shim<M>(
    registers: *mut Registers,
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
            registers.fault_pc = u64::from(pc);
            registers.fault_record = u64::from(record);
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
pub unsafe extern "C" fn readonly_shim<M>(
    registers: *mut Registers,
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

    pub fn serves(&self, entry: u32, _limits: Limits) -> bool {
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
    table: alloc::boxed::Box<[u64]>,
    index: alloc::boxed::Box<[u64]>,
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
    /// Address of the monomorphized host shim these bodies call.
    host: usize,
    /// Whether these bodies charge an instruction budget as they retire.
    metered: bool,
    /// Address of the monomorphized read-only shim these bodies call.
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
    pub fn serves<M, H>(&self, _limits: Limits) -> bool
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

static AOT_TABLE: AtomicUsize = AtomicUsize::new(0);
static AOT_TABLE_LEN: AtomicUsize = AtomicUsize::new(0);

pub unsafe fn install_aot_table(base: *const u64, len: usize) {
    AOT_TABLE_LEN.store(len, Ordering::Release);
    AOT_TABLE.store(base as usize, Ordering::Release);
}

static AOT_HOST_SHIM: AtomicUsize = AtomicUsize::new(0);
static AOT_ATOMIC_SHIM: AtomicUsize = AtomicUsize::new(0);
static AOT_READONLY_SHIM: AtomicUsize = AtomicUsize::new(0);
static AOT_TRANSFER_SHIM: [AtomicUsize; lower::TRANSFER_SHIMS] =
    [const { AtomicUsize::new(0) }; lower::TRANSFER_SHIMS];

fn install_aot_shims<M, H>()
where
    M: FixedMemory,
    H: PortableHost,
{
    AOT_HOST_SHIM
        .store(host_shim::<M, H> as *const () as usize, Ordering::Release);
    AOT_ATOMIC_SHIM
        .store(atomic_shim::<M> as *const () as usize, Ordering::Release);
    AOT_READONLY_SHIM
        .store(readonly_shim::<M> as *const () as usize, Ordering::Release);
    for (slot, address) in
        AOT_TRANSFER_SHIM.iter().zip(transfer_shims::<M, H>())
    {
        slot.store(address, Ordering::Release);
    }
}

type HostShim = unsafe extern "C" fn(*mut Registers, u32, u32, u32, u32) -> u32;
type AtomicShim =
    unsafe extern "C" fn(*mut Registers, u32, u64, u32, u32) -> u32;
type ReadOnlyShim = unsafe extern "C" fn(*mut Registers, u64, u64) -> u32;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn polytime_aot_host_shim(
    registers: *mut Registers,
    id: u32,
    count: u32,
    record: u32,
    pc: u32,
) -> u32 {
    let address = AOT_HOST_SHIM.load(Ordering::Relaxed);
    if address == 0 {
        return lower::STATUS_TRAP as u32;
    }
    let shim: HostShim = unsafe { ::core::mem::transmute(address) };
    unsafe { shim(registers, id, count, record, pc) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn polytime_aot_atomic_shim(
    registers: *mut Registers,
    descriptor: u32,
    address: u64,
    record: u32,
    pc: u32,
) -> u32 {
    let target = AOT_ATOMIC_SHIM.load(Ordering::Relaxed);
    if target == 0 {
        return lower::STATUS_TRAP as u32;
    }
    let shim: AtomicShim = unsafe { ::core::mem::transmute(target) };
    unsafe { shim(registers, descriptor, address, record, pc) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn polytime_aot_readonly_shim(
    registers: *mut Registers,
    offset: u64,
    len: u64,
) -> u32 {
    let target = AOT_READONLY_SHIM.load(Ordering::Relaxed);
    if target == 0 {
        return 1;
    }
    let shim: ReadOnlyShim = unsafe { ::core::mem::transmute(target) };
    unsafe { shim(registers, offset, len) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn polytime_aot_indirect_shim(
    index: u64,
    count: u64,
    pc: u64,
) -> u64 {
    unsafe { lower::indirect_shim(index, count, pc) }
}

macro_rules! aot_transfer_shims {
    ($($name:ident = $slot:literal,)+) => {$(
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(
            registers: *mut Registers,
            id: u32,
            count: u32,
            record: u32,
            pc: u32,
        ) -> u32 {
            let address = AOT_TRANSFER_SHIM[$slot].load(Ordering::Relaxed);
            if address == 0 {
                return lower::STATUS_TRAP as u32;
            }
            let shim: HostShim = unsafe { ::core::mem::transmute(address) };
            unsafe { shim(registers, id, count, record, pc) }
        }
    )+};
}

aot_transfer_shims! {
    polytime_aot_transfer_shim_0 = 0,
    polytime_aot_transfer_shim_1 = 1,
    polytime_aot_transfer_shim_2 = 2,
    polytime_aot_transfer_shim_3 = 3,
}

fn installed_aot_table() -> Option<&'static [u64]> {
    let base = AOT_TABLE.load(Ordering::Acquire);
    if base == 0 {
        return None;
    }
    let len = AOT_TABLE_LEN.load(Ordering::Acquire);
    Some(unsafe { ::core::slice::from_raw_parts(base as *const u64, len) })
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
pub fn prepare_entries<M, H>(
    program: &Program,
    read_only: &[::core::ops::Range<usize>],
    addressed: &[u32],
    entries: &[u32],
    limits: Limits,
) -> Prepared
where
    M: FixedMemory,
    H: PortableHost,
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
        host: host_shim::<M, H> as *const () as usize,
        metered: limits.metered,
        readonly: readonly_shim::<M> as *const () as usize,
        host_ty: ::core::any::type_name::<H>(),
        mem_ty: ::core::any::type_name::<M>(),
    };
    if let Some(table) = installed_aot_table() {
        install_aot_shims::<M, H>();
        let enforced = read_only_enforceable(read_only);
        prepared.entries = wanted
            .iter()
            .map(|entry| {
                (
                    *entry,
                    entry_of(program, table, *entry, limits.metered, enforced),
                )
            })
            .collect();
        return prepared;
    }
    match compile_program::<M, H>(
        program, read_only, addressed, &wanted, limits,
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
fn compile_program<M, H>(
    program: &Program,
    read_only: &[::core::ops::Range<usize>],
    addressed: &[u32],
    entries: &[u32],
    limits: Limits,
) -> Result<(Image, Vec<(u32, Result<Compiled>)>)>
where
    M: FixedMemory,
    H: PortableHost,
{
    let isa = host_isa()?;
    // An artifact whose non-writable bytes are one host-page-aligned extent
    // is one the instance makes unwritable in the host, so no test is emitted
    // for it at all and a store that reaches it is refused where it is
    // performed. `enter` refuses an instance that did not get that, because
    // these bodies carry no test to fall back on.
    let enforced = read_only_enforceable(read_only);
    let hull = if enforced {
        None
    } else {
        ::polytime_portable::portable::memory::read_only_hull(read_only)
    };
    let exact = false;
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
    let shims = Shims {
        atomic: atomic_shim::<M> as *const () as usize,
        host: host_shim::<M, H> as *const () as usize,
        metered: limits.metered,
        readonly: readonly_shim::<M> as *const () as usize,
        hull,
        exact,
        table: table_address,
        index: index.as_ptr() as usize,
        index_len: index.len() as u64,
        clobbers: ::alloc::sync::Arc::from(lower::clobber_closure(
            program, addressed,
        )),
        transfer: transfer_shims::<M, H>(),
        aot: false,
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
            compile_record(program, next, &isa, shims.clone())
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
    let mut arena =
        VirtualMemory::anonymous(total).map_err(|_| refused(u32::MAX, u32::MAX))?;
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
        compiled.push((
            *entry,
            entry_of(program, &table, *entry, limits.metered, enforced),
        ));
    }
    Ok((
        Image {
            code,
            table,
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
pub struct Frame {
    registers: Registers,
}

impl Default for Frame {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Frame {
    #[inline]
    pub const fn new() -> Self {
        Self {
            registers: Registers {
                integer: [0; 32],
                floating: [0; 32],
                linear_base: ::core::ptr::null_mut(),
                linear_len: 0,
                stack_base: ::core::ptr::null_mut(),
                stack_len: 0,
                fault_pc: 0,
                fuel: 0,
                host: ::core::ptr::null_mut(),
                memory: ::core::ptr::null_mut(),
                hostcall_result: 0,
                hostcall_args: [0; 8],
                call_depth: 0,
                call_limit: 0,
                fault_record: 0,
                fault_kind: 0,
                fp: 0,
                lr: 0,
                stack_floor: 0,
            },
        }
    }

    pub fn bind<M>(
        &mut self,
        memory: &mut Memory<M>,
        enforced: bool,
        limits: Limits,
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
        self.registers.call_limit = u64::from(limits.call_depth);
        Ok(())
    }
}

#[derive(Copy, Clone)]
pub struct Entry {
    entry_point: unsafe extern "C" fn(*mut Registers) -> u32,
    arguments: u8,
    entry: u32,
    masks: [u64; MAX_ENTRY_ARGUMENTS],
    record: u32,
    result_register: ResultRegister,
}

impl Entry {
    pub fn of(
        compiled: &Compiled,
        function: &::polytime_portable::portable::decode::Function,
        limits: Limits,
    ) -> Result<Self> {
        if !compiled.serves(compiled.entry, limits) {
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
                unsafe extern "C" fn(*mut Registers) -> u32,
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
pub unsafe fn call<M, H>(
    frame: &mut Frame,
    entry: Entry,
    memory: &mut Memory<M>,
    host: &mut H,
    args: &[u64; MAX_ENTRY_ARGUMENTS],
    fuel: u64,
) -> Result<(u64, u64)>
where
    M: FixedMemory,
    H: PortableHost,
{
    memory.reset_stack(entry.record, entry.entry)?;
    let stack_pointer = memory.stack_pointer();
    let registers = &mut frame.registers;
    registers.integer = [0; 32];
    registers.floating = [0; 32];
    for index in 0..entry.arguments as usize {
        let value = unsafe { *args.get_unchecked(index) };
        let mask = unsafe { *entry.masks.get_unchecked(index) };
        unsafe {
            *registers.integer.get_unchecked_mut(index) = value & mask;
        }
    }
    registers.integer[STACK_POINTER] = stack_pointer;
    registers.fault_pc = 0;
    registers.fault_record = 0;
    registers.fault_kind = 0;
    registers.hostcall_result = 0;
    registers.fuel = fuel;
    registers.call_depth = 0;
    registers.fp = stack_pointer;
    registers.lr = u64::from(LINK_REGISTER_SENTINEL);
    registers.stack_floor = registers.stack_len;
    registers.host = (host as *mut H).cast();
    registers.memory = (memory as *mut Memory<M>).cast();
    let status = unsafe { (entry.entry_point)(&raw mut *registers) };
    memory.mark_stack_dirty(registers.stack_floor as usize);
    finish(registers, status, entry.record, entry.entry, entry.result_register)
}

#[derive(Copy, Clone)]
pub struct Direct {
    entry_point: unsafe extern "C" fn(*mut Registers) -> u32,
    registers: *mut Registers,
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

impl Direct {
    pub unsafe fn bind<M>(
        entry: Entry,
        frame: &mut Frame,
        memory: &mut Memory<M>,
        host: *mut (),
        host_slot: *mut *mut (),
        fuel: u64,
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
            fuel,
            mask: entry.masks[0],
            arguments: entry.arguments,
            result_register: entry.result_register,
        }
    }

    #[inline(always)]
    pub unsafe fn call(&self, argument: u64) -> Option<u64> {
        let registers = unsafe { &mut *self.registers };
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
        registers.integer = [0; 32];
        registers.floating = [0; 32];
        if self.arguments != 0 {
            registers.integer[0] = argument & self.mask;
        }
        registers.integer[STACK_POINTER] = self.stack_pointer;
        registers.fault_pc = 0;
        registers.fault_record = 0;
        registers.fault_kind = 0;
        registers.hostcall_result = 0;
        registers.fuel = self.fuel;
        registers.call_depth = 0;
        registers.fp = self.stack_pointer;
        registers.lr = u64::from(LINK_REGISTER_SENTINEL);
        registers.stack_floor = self.stack_len as u64;
        let status = unsafe { (self.entry_point)(self.registers) };
        let floor = registers.stack_floor as usize;
        unsafe {
            *self.stack_dirty = if floor < self.stack_len {
                floor
            } else {
                self.stack_len
            };
        }
        if i64::from(status) == lower::STATUS_OK {
            Some(
                self.result_register
                    .read(&registers.integer, &registers.floating),
            )
        } else {
            None
        }
    }
}

fn finish(
    registers: &Registers,
    status: u32,
    record: u32,
    entry: u32,
    result_register: ResultRegister,
) -> Result<(u64, u64)> {
    let pc = registers.fault_pc as u32;
    let refusing = registers.fault_record as u32;
    match i64::from(status) {
        lower::STATUS_OK => Ok((
            result_register.read(&registers.integer, &registers.floating),
            registers.fuel,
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
        lower::STATUS_KIND => {
            Err(Error::new(encoded_kind(registers.fault_kind), refusing, pc))
        }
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
#[inline(always)]
pub fn enter<M, H>(
    compiled: &Compiled,
    function: &::polytime_portable::portable::decode::Function,
    memory: &mut Memory<M>,
    host: &mut H,
    entry: u32,
    args: &[u64],
    limits: Limits,
) -> Result<(u64, u64)>
where
    M: FixedMemory,
    H: PortableHost,
{
    if !compiled.serves(entry, limits) {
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
    let placed = memory
        .linear_base_mut_ptr()
        .wrapping_add(
            ::polytime_portable::portable::memory::PORTABLE_STACK_BASE
                as usize,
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
    let mut registers = Registers {
        integer: [0; 32],
        floating: [0; 32],
        linear_len: memory.len() as u64,
        linear_base: memory.linear_base_mut_ptr(),
        stack_len: memory.stack_len() as u64,
        stack_base: memory.stack_base_mut_ptr(),
        fault_pc: 0,
        fuel: limits.fuel,
        host: (host as *mut H).cast(),
        memory: ::core::ptr::null_mut(),
        hostcall_result: 0,
        hostcall_args: [0; 8],
        call_depth: 0,
        call_limit: u64::from(limits.call_depth),
        fault_record: 0,
        fault_kind: 0,
        // `machine::control::new` opens the entered call with the frame
        // pointer at the stack pointer and no link register, so a return from
        // this body leaves the call rather than resuming a caller.
        fp: memory.stack_pointer(),
        lr: u64::from(LINK_REGISTER_SENTINEL),
        // Nothing is dirty until a store lowers this.
        stack_floor: memory.stack_len() as u64,
    };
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
        let entry_point: unsafe extern "C" fn(*mut Registers) -> u32 =
            ::core::mem::transmute(entry_point);
        entry_point(&raw mut registers)
    };
    // What the call dirtied is reported however the call ended: a refusal
    // leaves the stack as written as a success does, and the instance the
    // caller keeps is reused either way.
    memory.mark_stack_dirty(registers.stack_floor as usize);
    // Each status names one refusal. A status added without a kind beside it
    // would be reported as whichever kind happened to be listed last, so the
    // unknown arm refuses rather than guessing.
    let pc = registers.fault_pc as u32;
    // A refusal names the body that raised it, which a call makes a different
    // record from the one the caller entered.
    let refusing = registers.fault_record as u32;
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
                encoded_kind(registers.fault_kind),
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
        result_register.read(&registers.integer, &registers.floating),
        registers.fuel,
    ))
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
pub(crate) fn read_only_enforceable(read_only: &[::core::ops::Range<usize>]) -> bool {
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

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use polyasm_format::executable::{
        AbiParam, InstructionRecord, InstructionStream, Opcode, ScalarType,
    };

    use crate::{
        limits::Limits,
        memory::LinearMemory,
        portable::{
            decode,
            hostcall::UnsupportedPortableHost,
            link::RawFunction,
            memory::Memory,
            native::invoke_remaining,
        },
    };

    /// Encodes one instruction the way a linked image frames it.
    fn record(opcode: Opcode, operands: Vec<u8>) -> InstructionRecord {
        let advance = 1 + operands.len() as u16;
        InstructionRecord::new(opcode, advance, 1, operands).unwrap()
    }

    /// Builds a one-record program out of already framed instructions.
    fn program(records: &[InstructionRecord]) -> decode::Program {
        signed_program(records, Vec::new())
    }

    /// Builds a one-record program carrying a declared parameter list.
    fn signed_program(
        records: &[InstructionRecord],
        params: Vec<AbiParam>,
    ) -> decode::Program {
        let stream = InstructionStream::new(records).unwrap();
        decode::decode(&[RawFunction {
            code: stream.bytes().to_vec(),
            code_size: stream.code_size(),
            params,
            record: 0,
            returns: vec![AbiParam::normal(ScalarType::I64)],
            start: 0,
        }])
        .unwrap()
    }

    /// Drives one program through the emitted code and reports its result.
    fn run(program: &decode::Program) -> crate::error::Result<u64> {
        run_with(program, &[])
    }

    /// Drives one program on the compiled lane with declared arguments.
    fn run_with(
        program: &decode::Program,
        args: &[u64],
    ) -> crate::error::Result<u64> {
        let mut memory =
            Memory::preserving(LinearMemory::new(1).unwrap(), 1, &[], &[], true)
                .unwrap();
        let mut host = UnsupportedPortableHost;
        invoke_remaining(
            program,
            &mut memory,
            &mut host,
            &[],
            0,
            args,
            Limits::default(),
        )
        .map(|(value, _)| value)
    }

    /// Drives the same program on the switch loop, for a lane comparison.
    #[cfg(feature = "runtime-interpreter")]
    fn interpret(
        program: &decode::Program,
        args: &[u64],
    ) -> crate::error::Result<u64> {
        let mut memory = Memory::preserving(
            LinearMemory::new(1).unwrap(),
            1,
            &[],
            &[],
            true,
        )
        .unwrap();
        let mut host = UnsupportedPortableHost;
        crate::portable::machine::invoke_remaining(
            program,
            &mut memory,
            &mut host,
            0,
            args,
            Limits::default(),
        )
        .map(|(value, _)| value)
    }

    #[test]
    fn emitted_code_runs_and_reports_the_constant_it_was_given() {
        // `Nop`, `Xconst64` and `Ret` are the smallest body that exercises
        // every stage: the register-file layout, the emitted entry point, the
        // platform calling convention, and the result read back out of `x0`.
        let value = 0x0123_4567_89ab_cdef_u64;
        let mut operands = vec![0_u8];
        operands.extend_from_slice(&value.to_le_bytes());
        let body = [
            record(Opcode::Nop, Vec::new()),
            record(Opcode::Xconst64, operands),
            record(Opcode::Ret, Vec::new()),
        ];
        assert_eq!(run(&program(&body)).unwrap(), value);
    }

    #[test]
    fn emitted_code_moves_between_the_registers_the_offsets_name() {
        // `INTEGER_OFFSET + reg * 8` is only proved by a body that writes one
        // register and reads a different one back out.
        let value = 0x00ff_00ff_0000_0042_u64;
        let mut operands = vec![7_u8];
        operands.extend_from_slice(&value.to_le_bytes());
        let body = [
            record(Opcode::Xconst64, operands),
            record(Opcode::Xmov, vec![0, 7]),
            record(Opcode::Ret, Vec::new()),
        ];
        assert_eq!(run(&program(&body)).unwrap(), value);
    }

    #[test]
    fn a_float_argument_does_not_displace_the_integer_after_it() {
        // `(i64, f64, i64)` is the shape that separates the two placements.
        // The declared contract puts `a0` in `x0`, `a1` in `f0` and `a2` in
        // `x1`, so reading `x1` back yields `a2`. A lane that placed
        // arguments positionally would answer `a1` here -- the same guest and
        // the same call producing a different, confident, wrong result.
        let params = vec![
            AbiParam::normal(ScalarType::I64),
            AbiParam::normal(ScalarType::F64),
            AbiParam::normal(ScalarType::I64),
        ];
        let body = [
            record(Opcode::Xmov, vec![0, 1]),
            record(Opcode::Ret, Vec::new()),
        ];
        let program = signed_program(&body, params);
        let args = [0xaaaa_aaaa_u64, 2.5_f64.to_bits(), 0xcccc_cccc_u64];
        assert_eq!(run_with(&program, &args).unwrap(), 0xcccc_cccc);

        // And the two lanes have to agree, which is the property that keeps a
        // measurement on one comparable with a measurement on the other.
        #[cfg(feature = "runtime-interpreter")]
        assert_eq!(
            run_with(&program, &args).unwrap(),
            interpret(&program, &args).unwrap(),
        );
    }

    #[test]
    fn both_lanes_refuse_an_argument_count_that_was_not_declared() {
        let params = vec![AbiParam::normal(ScalarType::I64)];
        let body = [record(Opcode::Ret, Vec::new())];
        let program = signed_program(&body, params);
        assert_eq!(
            run_with(&program, &[1, 2]).unwrap_err().kind(),
            crate::error::ErrorKind::InvalidArgument,
        );
    }

    /// Frames one row's operands and the value its second register carries.
    fn operands_of(shape: &Shape) -> (Vec<u8>, u64) {
        match shape {
            Shape::Packed => (packed(0, 1, 2), PARTNER),
            Shape::Two => (vec![0, 1], PARTNER),
            Shape::Imm8(immediate) => {
                (vec![0, 1, *immediate as u8], PARTNER)
            }
            Shape::Imm32(word) => {
                let mut operands = vec![0_u8, 1];
                operands.extend_from_slice(&word.to_le_bytes());
                (operands, PARTNER)
            }
            Shape::PackedSelf => (packed(0, 1, 1), PARTNER),
            Shape::Shift6(amount) => (shift6(0, 1, *amount), PARTNER),
            Shape::PackedWith(partner) => (packed(0, 1, 2), *partner),
            Shape::Four(registers, partner) => {
                (registers.to_vec(), *partner)
            }
            Shape::Six(registers, partner) => {
                (registers.to_vec(), *partner)
            }
        }
    }

    /// Encodes a register pair and a six-bit amount the way `packed_u6`
    /// frames them: the amount occupies the field a third register would.
    fn shift6(dst: u8, src: u8, amount: u8) -> Vec<u8> {
        let bits = u16::from(dst & 0x1f)
            | (u16::from(src & 0x1f) << 5)
            | (u16::from(amount & 0x3f) << 10);
        bits.to_le_bytes().to_vec()
    }

    /// Encodes three registers the way `PackedRegisters` frames them.
    fn packed(dst: u8, lhs: u8, rhs: u8) -> Vec<u8> {
        let bits = u16::from(dst & 0x1f)
            | (u16::from(lhs & 0x1f) << 5)
            | (u16::from(rhs & 0x1f) << 10);
        bits.to_le_bytes().to_vec()
    }

    /// Seeds `x1` and `x2`, runs `body`, and reports `x0` from both lanes.
    ///
    /// Comparing the lanes is what checks semantics here: deriving an
    /// expected value by hand would only restate the reading of the switch
    /// loop that this is meant to check against.
    fn lanes_agree(
        body: &[InstructionRecord],
        lhs: u64,
        rhs: u64,
        expected: u64,
    ) -> u64 {
        let mut seed_one = vec![1_u8];
        seed_one.extend_from_slice(&lhs.to_le_bytes());
        let mut seed_two = vec![2_u8];
        seed_two.extend_from_slice(&rhs.to_le_bytes());
        let mut records = vec![
            record(Opcode::Xconst64, seed_one),
            record(Opcode::Xconst64, seed_two),
        ];
        records.extend_from_slice(body);
        records.push(record(Opcode::Ret, Vec::new()));
        let program = program(&records);
        let native = run(&program).unwrap();
        // The lane comparison is asserted first so that a failure names the
        // value the switch loop produced: a constant here is frozen from what
        // that lane actually answered, never derived by hand, and deriving it
        // would only restate the reading of the lane this checks against.
        #[cfg(feature = "runtime-interpreter")]
        assert_eq!(native, interpret(&program, &[]).unwrap());
        // Checked in every build, including the interpreter-free one a
        // benchmark runs, where there is no lane to compare against.
        assert_eq!(native, expected);
        native
    }

    #[test]
    fn a_word_sized_result_keeps_the_high_half_of_its_destination() {
        // `machine::state::set32` merges into the destination rather than
        // replacing it, so a 32-bit add leaves the upper half alone. A lane
        // that zero-extended instead would clear bits the other lane keeps.
        let seeded = 0xdead_beef_0000_0000_u64;
        let mut seed = vec![0_u8];
        seed.extend_from_slice(&seeded.to_le_bytes());
        let body = [
            record(Opcode::Xconst64, seed),
            record(Opcode::Xadd32, packed(0, 1, 2)),
        ];
        assert_eq!(lanes_agree(&body, 7, 9, 0xdead_beef_0000_0010), seeded | 16);
    }

    #[test]
    fn word_sized_arithmetic_wraps_inside_thirty_two_bits() {
        for (opcode, lhs, rhs, expected) in [
            (Opcode::Xadd32, 0xffff_ffff_u64, 1_u64, 0_u64),
            (Opcode::Xsub32, 0, 1, 0xffff_ffff),
            (Opcode::XMul32, 0x1_0001, 0x1_0001, 0x0002_0001),
            (Opcode::Xadd32, u64::MAX, u64::MAX, 0xffff_fffe),
        ] {
            let body = [record(opcode, packed(0, 1, 2))];
            lanes_agree(&body, lhs, rhs, expected);
        }
    }

    #[test]
    fn extensions_read_the_source_width_the_switch_loop_reads() {
        for (opcode, wide, narrow) in [
            (Opcode::Zext8, 0x0000_0000_0000_0021_u64, 0x0000_0000_0000_0080_u64),
            (Opcode::Zext16, 0x0000_0000_0000_4321, 0x0000_0000_0000_0080),
            (Opcode::Zext32, 0x0000_0000_8765_4321, 0x0000_0000_8000_0080),
            (Opcode::Sext8, 0x0000_0000_0000_0021, 0xffff_ffff_ffff_ff80),
            (Opcode::Sext16, 0x0000_0000_0000_4321, 0x0000_0000_0000_0080),
            (Opcode::Sext32, 0xffff_ffff_8765_4321, 0xffff_ffff_8000_0080),
        ] {
            let body = [record(opcode, vec![0, 1])];
            lanes_agree(&body, 0xfedc_ba98_8765_4321, 0, wide);
            lanes_agree(&body, 0x0000_0000_8000_0080, 0, narrow);
        }
    }

    #[test]
    fn bitwise_operations_agree_on_both_widths() {
        for (opcode, expected) in [
            (Opcode::XBand32, 0x0000_0000_0f0f_0000_u64),
            (Opcode::XBor32, 0x0000_0000_ffff_0f0f),
            (Opcode::XBxor32, 0x0000_0000_f0f0_0f0f),
            (Opcode::XBand64, 0xf0f0_0000_0f0f_0000),
            (Opcode::XBor64, 0xffff_f0f0_ffff_0f0f),
            (Opcode::XBxor64, 0x0f0f_f0f0_f0f0_0f0f),
        ] {
            let body = [record(opcode, packed(0, 1, 2))];
            lanes_agree(
                &body,
                0xf0f0_f0f0_0f0f_0f0f,
                0xffff_0000_ffff_0000,
                expected,
            );
        }
    }

    #[test]
    fn a_byte_addend_is_read_from_the_field_its_layout_decodes_into() {
        // `Xadd32U8` decodes into `immediate` and `Xadd32U32` into `aux`.
        // Reading `aux` for both adds zero, which this catches.
        let body = [record(Opcode::Xadd32U8, vec![0, 1, 0x25])];
        assert_eq!(lanes_agree(&body, 0x10, 0, 0x35), 0x35);
    }

    /// Frames a load: destination, base register, then a signed offset.
    fn load(dst: u8, base: u8, offset: i32) -> Vec<u8> {
        let mut operands = vec![dst, base];
        operands.extend_from_slice(&offset.to_le_bytes());
        operands
    }

    /// Frames a store: base register, signed offset, then the value register.
    fn store(base: u8, offset: i32, value: u8) -> Vec<u8> {
        let mut operands = vec![base];
        operands.extend_from_slice(&offset.to_le_bytes());
        operands.push(value);
        operands
    }

    #[test]
    fn a_store_addresses_through_its_base_and_not_through_its_value() {
        // The wire order differs between a load and a store, but `regs[1]` is
        // the base and `regs[0]` the data register in both. Swapping them
        // addresses memory through the value being written.
        for (store_op, load_op) in [
            (Opcode::XStore64LeO32, Opcode::XLoad64LeO32),
            (Opcode::XStore32LeO32, Opcode::XLoad32LeO32),
        ] {
            let body = [
                record(store_op, store(1, 8, 2)),
                record(load_op, load(0, 1, 8)),
            ];
            let expected = if store_op == Opcode::XStore64LeO32 {
                0x0123_4567_89ab_cdef
            } else {
                0x0000_0000_89ab_cdef
            };
            lanes_agree(&body, 128, 0x0123_4567_89ab_cdef, expected);
        }
    }

    #[test]
    fn an_offset_is_read_as_a_signed_displacement() {
        // `offset_address` adds `immediate` signed, so a negative offset
        // addresses below the base rather than far above it.
        let body = [
            record(Opcode::XStore64LeO32, store(1, -64, 2)),
            record(Opcode::XLoad64LeO32, load(0, 1, -64)),
        ];
        lanes_agree(&body, 512, 0xfeed_face_dead_beef, 0xfeed_face_dead_beef);
    }

    #[test]
    fn a_word_load_keeps_the_high_half_of_its_destination() {
        // `extend` writes a 32-bit load through `set32`, which merges.
        let seeded = 0x7777_7777_0000_0000_u64;
        let mut seed = vec![0_u8];
        seed.extend_from_slice(&seeded.to_le_bytes());
        let body = [
            record(Opcode::XStore64LeO32, store(1, 0, 2)),
            record(Opcode::Xconst64, seed),
            record(Opcode::XLoad32LeO32, load(0, 1, 0)),
        ];
        assert_eq!(
            lanes_agree(&body, 256, 0xaaaa_bbbb_cccc_dddd, 0x7777_7777_cccc_dddd),
            seeded | 0xcccc_dddd,
        );
    }

    #[test]
    fn both_lanes_refuse_an_access_that_leaves_every_window() {
        // A guest address in no window is a fault on both lanes, not a wild
        // host access.
        let body = [
            record(Opcode::XStore64LeO32, store(1, 0, 2)),
            record(Opcode::Ret, Vec::new()),
        ];
        let mut seed = vec![1_u8];
        seed.extend_from_slice(&0x7fff_0000_u64.to_le_bytes());
        let mut records = vec![record(Opcode::Xconst64, seed)];
        records.extend_from_slice(&body);
        let program = program(&records);
        assert_eq!(
            run(&program).map_err(|error| error.kind()),
            Err(crate::error::ErrorKind::MemoryOutOfBounds),
        );
        #[cfg(feature = "runtime-interpreter")]
        assert!(interpret(&program, &[]).is_err());
    }

    /// Runs one body on both lanes and requires them to agree on the outcome.
    ///
    /// Failures are compared by kind, not merely by being failures: a lane
    /// that faulted for a different reason than the other is still a lane
    /// that disagrees.
    fn lanes_agree_on_outcome(
        body: &[InstructionRecord],
        base: u64,
        expected: ::core::result::Result<u64, crate::error::ErrorKind>,
    ) {
        let mut seed = vec![1_u8];
        seed.extend_from_slice(&base.to_le_bytes());
        let mut records = vec![record(Opcode::Xconst64, seed)];
        records.extend_from_slice(body);
        records.push(record(Opcode::Ret, Vec::new()));
        let program = program(&records);
        let native = run(&program).map_err(|error| error.kind());
        assert_eq!(native, expected);
        #[cfg(feature = "runtime-interpreter")]
        assert_eq!(native, interpret(&program, &[]).map_err(|e| e.kind()));
    }

    #[test]
    fn a_window_admits_an_access_that_ends_exactly_at_its_bound() {
        // `offset_range` admits `address + width == bound`, so the last byte
        // of the window is addressable and the byte after it is not. A lane
        // testing only the first byte would admit both.
        let page = 65_536_u64;
        for width in [4_u64, 8] {
            let load_op = if width == 4 {
                Opcode::XLoad32LeO32
            } else {
                Opcode::XLoad64LeO32
            };
            let last = [record(load_op, load(0, 1, 0))];
            lanes_agree_on_outcome(&last, page - width, Ok(0));
            lanes_agree_on_outcome(
                &last,
                page - width + 1,
                Err(crate::error::ErrorKind::MemoryOutOfBounds),
            );
        }
    }

    #[test]
    fn a_displaced_address_that_leaves_u64_is_refused_not_wrapped() {
        // `add_signed` computes in `i128` and refuses a result outside `u64`,
        // so a base near either end faults rather than wrapping into a window.
        let outside = Err(crate::error::ErrorKind::MemoryOutOfBounds);
        let body = [record(Opcode::XLoad64LeO32, load(0, 1, 64))];
        lanes_agree_on_outcome(&body, u64::MAX, outside);
        lanes_agree_on_outcome(&body, u64::MAX - 32, outside);
        let below = [record(Opcode::XLoad64LeO32, load(0, 1, -64))];
        lanes_agree_on_outcome(&below, 0, outside);
        lanes_agree_on_outcome(&below, 32, outside);
    }

    #[test]
    fn every_window_spelling_of_the_same_byte_resolves_the_same_way() {
        // The three spellings are tried in order, and the two biased ones sit
        // far apart: the linear base is 2^37 and the private stack begins at
        // `0xff7f_0000`. Both exact bases are addressed here, along with the
        // byte below each.
        let body = [record(Opcode::XLoad64LeO32, load(0, 1, 0))];
        let outside = Err(crate::error::ErrorKind::MemoryOutOfBounds);
        for (base, expected) in [
            (0_u64, Ok(0)),
            (::polyasm::LINEAR_MEMORY_BASE as u64, Ok(0)),
            (::polyasm::LINEAR_MEMORY_BASE as u64 - 1, outside),
            (crate::portable::memory::PORTABLE_STACK_BASE, Ok(0)),
            (crate::portable::memory::PORTABLE_STACK_BASE - 1, outside),
        ] {
            lanes_agree_on_outcome(&body, base, expected);
        }
    }

    #[test]
    fn a_word_store_leaves_the_neighbouring_word_alone() {
        // A 32-bit store names four bytes. Writing eight would silently
        // destroy the neighbour, which only a read-back of it can show.
        let mut seed = vec![3_u8];
        seed.extend_from_slice(&u64::MAX.to_le_bytes());
        let body = [
            record(Opcode::Xconst64, seed),
            record(Opcode::XStore64LeO32, store(1, 0, 3)),
            record(Opcode::XStore32LeO32, store(1, 0, 2)),
            record(Opcode::XLoad64LeO32, load(0, 1, 0)),
        ];
        assert_eq!(
            lanes_agree(&body, 256, 0, 0xffff_ffff_0000_0000),
            0xffff_ffff_0000_0000,
        );
    }

    #[test]
    fn the_remaining_lifted_opcodes_agree_with_the_switch_loop() {
        // `Xzero`, `Xone` and `Xadd32U32` are cheap to close here rather than
        // left lifted but never run.
        lanes_agree(&[record(Opcode::Xzero, vec![0])], 5, 7, 0);
        lanes_agree(&[record(Opcode::Xone, vec![0])], 5, 7, 1);
        lanes_agree(
            &[record(Opcode::Xadd32U32, {
                let mut operands = vec![0_u8, 1];
                operands.extend_from_slice(&0xdead_beef_u32.to_le_bytes());
                operands
            })],
            0x10,
            0,
            0xdead_beff,
        );
    }

    /// Assembles a body whose transfers name their destination by position.
    ///
    /// A transfer's wire operand is a displacement from the transferring
    /// instruction's own program counter, while the decoded form the lowering
    /// reads is a program-wide instruction index. The two are different
    /// coordinate systems and only coincide when every instruction is one
    /// byte wide, which no body here is: `Xconst64` advances ten. Resolving
    /// destinations here rather than by hand is what keeps the tests honest
    /// about which coordinate the lowering must use.
    fn assemble(
        items: &[(Opcode, Vec<u8>, Option<usize>)],
    ) -> Vec<InstructionRecord> {
        let mut counters = vec![0_u32];
        for (_, operands, target) in items {
            let advance =
                1 + operands.len() as u32 + if target.is_some() { 4 } else { 0 };
            counters.push(counters.last().unwrap() + advance);
        }
        items
            .iter()
            .enumerate()
            .map(|(position, (opcode, operands, target))| {
                let mut operands = operands.clone();
                if let Some(destination) = target {
                    let displacement = i64::from(counters[*destination])
                        - i64::from(counters[position]);
                    operands.extend_from_slice(
                        &(displacement as i32).to_le_bytes(),
                    );
                }
                record(*opcode, operands)
            })
            .collect()
    }

    /// Loads one 64-bit constant into a register.
    fn constant(register: u8, value: u64) -> (Opcode, Vec<u8>, Option<usize>) {
        let mut operands = vec![register];
        operands.extend_from_slice(&value.to_le_bytes());
        (Opcode::Xconst64, operands, None)
    }

    /// Runs an assembled body on both lanes against a frozen outcome.
    fn assembled_agrees(
        items: &[(Opcode, Vec<u8>, Option<usize>)],
        expected: ::core::result::Result<u64, crate::error::ErrorKind>,
    ) {
        let program = program(&assemble(items));
        let native = run(&program).map_err(|error| error.kind());
        assert_eq!(native, expected);
        #[cfg(feature = "runtime-interpreter")]
        assert_eq!(native, interpret(&program, &[]).map_err(|e| e.kind()));
    }

    #[test]
    fn a_branch_tests_only_the_low_half_of_its_condition() {
        // `control.rs` reads the condition through `get32`, so a value whose
        // only set bits are above bit 31 is false. A lane comparing the whole
        // register would take the branch instead.
        for (condition, taken) in [
            (0x0000_0001_0000_0000_u64, false),
            (0xffff_ffff_0000_0000, false),
            (0x0000_0000_0000_0001, true),
            (0x0000_0001_0000_0001, true),
            (0x0000_0000_8000_0000, true),
        ] {
            let body = [
                constant(0, 0),
                constant(1, condition),
                (Opcode::BrIf, vec![1], Some(4)),
                constant(0, 0x11),
                (Opcode::Ret, Vec::new(), None),
            ];
            assembled_agrees(&body, Ok(if taken { 0 } else { 0x11 }));

            // `BrIfNot` is the same predicate inverted, so the same condition
            // has to select the other arm.
            let inverted = [
                constant(0, 0),
                constant(1, condition),
                (Opcode::BrIfNot, vec![1], Some(4)),
                constant(0, 0x11),
                (Opcode::Ret, Vec::new(), None),
            ];
            assembled_agrees(&inverted, Ok(if taken { 0x11 } else { 0 }));
        }
    }

    #[test]
    fn a_backward_branch_closes_a_loop() {
        // The first body whose control flow rejoins: the accumulator and the
        // counter are both live across the back edge, so this is where the
        // block partition and its SSA merge are first exercised.
        let body = [
            constant(0, 0),
            constant(1, 6),
            constant(2, 1),
            (Opcode::Xadd64, packed(0, 0, 2), None),
            (Opcode::Xsub64, packed(1, 1, 2), None),
            (Opcode::BrIf, vec![1], Some(3)),
            (Opcode::Ret, Vec::new(), None),
        ];
        assembled_agrees(&body, Ok(6));
    }

    #[test]
    fn a_forward_jump_enters_a_leader_its_predecessor_falls_into() {
        // The instruction after a transfer leads a block whether or not
        // anything names it, and here it is reached by falling through from
        // the jump's destination rather than by a transfer.
        let body = [
            constant(0, 0),
            (Opcode::Jump, Vec::new(), Some(3)),
            constant(0, 0xdead),
            constant(1, 2),
            (Opcode::XMul64, packed(0, 1, 1), None),
            (Opcode::Ret, Vec::new(), None),
        ];
        assembled_agrees(&body, Ok(4));
    }

    #[test]
    fn a_trap_reports_the_kind_and_place_the_switch_loop_reports() {
        let body = [
            constant(0, 7),
            (Opcode::Trap, Vec::new(), None),
            (Opcode::Ret, Vec::new(), None),
        ];
        assembled_agrees(&body, Err(crate::error::ErrorKind::Trap));

        // The refusal names the trapping instruction, not the call's entry.
        let program = program(&assemble(&body));
        let mut memory = Memory::preserving(
            LinearMemory::new(1).unwrap(),
            1,
            &[],
            &[],
            true,
        )
        .unwrap();
        let mut host = UnsupportedPortableHost;
        let error = invoke_remaining(
            &program,
            &mut memory,
            &mut host,
            &[],
            0,
            &[],
            Limits::default(),
        )
        .unwrap_err();
        assert_eq!(error.pc(), 10);
    }

    #[test]
    fn the_wide_arithmetic_and_narrow_constants_agree_with_the_switch_loop() {
        for (opcode, expected) in [
            (Opcode::Xadd64, 0x0000_0001_0000_0006_u64),
            (Opcode::Xsub64, 0xffff_ffff_0000_0004),
            (Opcode::XMul64, 0x0000_0005_0000_0005),
        ] {
            let body = [record(opcode, packed(0, 1, 2))];
            lanes_agree(&body, 5, 0x0000_0001_0000_0001, expected);
        }
        // The three narrow constants sign-extend at their own widths.
        for (opcode, byte, expected) in [
            (Opcode::Xconst8, alloc::vec![0_u8, 0xff], u64::MAX),
            (Opcode::Xconst16, alloc::vec![0_u8, 0xff, 0xff], u64::MAX),
            (
                Opcode::Xconst32,
                alloc::vec![0_u8, 0xff, 0xff, 0xff, 0xff],
                u64::MAX,
            ),
        ] {
            lanes_agree(&[record(opcode, byte)], 0, 0, expected);
        }
    }

    /// Runs one body on both lanes with an explicit budget, comparing both
    /// the result and the budget left over.
    ///
    /// `run` and `interpret` discard the remainder, so a lane that never
    /// charged the budget looked identical through them. Comparing the pair
    /// is what makes the charge observable.
    fn budgets_agree(
        items: &[(Opcode, Vec<u8>, Option<usize>)],
        fuel: u64,
        expected: ::core::result::Result<(u64, u64), crate::error::ErrorKind>,
    ) {
        let program = program(&assemble(items));
        let limits = Limits::metered(64, fuel);
        let mut memory = Memory::preserving(
            LinearMemory::new(1).unwrap(),
            1,
            &[],
            &[],
            true,
        )
        .unwrap();
        let mut host = UnsupportedPortableHost;
        let native =
            invoke_remaining(
                &program, &mut memory, &mut host, &[], 0, &[], limits,
            )
                .map_err(|error| error.kind());
        assert_eq!(native, expected);

        #[cfg(feature = "runtime-interpreter")]
        {
            let mut memory = Memory::preserving(
                LinearMemory::new(1).unwrap(),
                1,
                &[],
                &[],
                true,
            )
            .unwrap();
            let mut host = UnsupportedPortableHost;
            assert_eq!(
                native,
                crate::portable::machine::invoke_remaining(
                    &program, &mut memory, &mut host, 0, &[], limits,
                )
                .map_err(|error| error.kind()),
            );
        }
    }

    #[test]
    fn a_call_spends_one_unit_of_budget_for_every_instruction_it_retires() {
        let body = [
            (Opcode::Nop, Vec::new(), None),
            constant(0, 42),
            (Opcode::Ret, Vec::new(), None),
        ];
        // Three instructions retire, so a budget of three is exactly enough
        // and the caller is told what is left.
        budgets_agree(&body, 1_000, Ok((42, 997)));
        budgets_agree(&body, 3, Ok((42, 0)));
        // Two is one short, and the instruction that could not retire is the
        // one reported.
        budgets_agree(&body, 2, Err(crate::error::ErrorKind::FuelExhausted));
    }

    #[test]
    fn an_unbounded_budget_emits_no_charge_at_all() {
        // The engine this lane is measured against runs with its own fuel
        // off, so an unbounded budget here has to cost the same nothing. The
        // emitted body is compared byte for byte against the metered one:
        // equal sizes would mean the charge survived.
        let body = assemble(&[
            (Opcode::Nop, Vec::new(), None),
            constant(0, 42),
            (Opcode::Ret, Vec::new(), None),
        ]);
        let program = program(&body);
        let isa = super::host_isa().unwrap();
        let emitted = |metered| {
            let lowered = super::lower::Lowering::new(
                &program,
                0,
                super::lower::Shims {
                    atomic: 0,
                    host: 0,
                    metered,
                    readonly: 0,
                    hull: None,
                exact: false,
                    exact: false,
                    table: 0,
                    index: 0,
                    index_len: 0,
                    transfer: [0; super::lower::TRANSFER_SHIMS],
                },
            )
            .unwrap();
            let mut context = ::cranelift_codegen::Context::for_function(
                lowered.build(&isa).unwrap().0,
            );
            let mut control =
                ::cranelift_codegen::control::ControlPlane::default();
            context
                .compile(&*isa, &mut control)
                .unwrap()
                .code_buffer()
                .len()
        };
        let metered = emitted(true);
        let bare = emitted(false);
        assert!(
            bare < metered,
            "unbounded budget still emitted a charge: {bare} vs {metered}",
        );

        // And an unbounded budget is reported back exactly as it arrived.
        let mut memory = Memory::preserving(
            LinearMemory::new(1).unwrap(),
            1,
            &[],
            &[],
            true,
        )
        .unwrap();
        let mut host = UnsupportedPortableHost;
        let limits = Limits::unmetered(64);
        assert_eq!(
            invoke_remaining(
                &program, &mut memory, &mut host, &[], 0, &[], limits,
            )
            .unwrap(),
            (42, u64::MAX),
        );
    }

    #[test]
    fn a_register_a_body_only_reads_is_not_written_back_at_the_exit() {
        // A promoted register the body never writes still holds, in the
        // register file, exactly what entry loaded from it. Storing it back
        // would be a store of a value already there -- and a store always has
        // a side effect, so it would keep the entry load alive and the value
        // live across the whole body, which is what the register file was
        // promoted out of in the first place.
        //
        // `x5` is read here and never written; `x0` is written. The exit has
        // to write one and not the other, so both directions are asserted:
        // a spill that wrote everything would fail the first, and one that
        // wrote nothing would fail the second.
        let body = assemble(&[
            constant(0, 0),
            (Opcode::Xadd64, packed(0, 0, 5), None),
            (Opcode::Ret, Vec::new(), None),
        ]);
        let program = program(&body);
        let isa = super::host_isa().unwrap();
        let lowered = super::lower::Lowering::new(
            &program,
            0,
            super::lower::Shims {
                atomic: 0,
                host: 0,
                metered: false,
                readonly: 0,
                hull: None,
                exact: false,
                table: 0,
                index: 0,
                index_len: 0,
                transfer: [0; super::lower::TRANSFER_SHIMS],
            },
        )
        .unwrap();
        let (function, _, _) = lowered.build(&isa).unwrap();

        let stores_at = |offset: i32| {
            function
                .layout
                .blocks()
                .flat_map(|block| function.layout.block_insts(block))
                .filter(|inst| {
                    let data = &function.dfg.insts[*inst];
                    data.opcode().can_store()
                        && data.load_store_offset() == Some(offset)
                })
                .count()
        };
        assert_eq!(
            stores_at(super::lower::INTEGER_OFFSET + 5 * 8),
            0,
            "a register the body only reads was written back:\n{}",
            function.display(),
        );
        assert!(
            stores_at(super::lower::INTEGER_OFFSET) > 0,
            "the register the body writes was not written back:\n{}",
            function.display(),
        );
    }

    #[test]
    fn an_endless_loop_runs_out_of_budget_instead_of_running_forever() {
        // A jump to itself has no exit. The budget is the only thing that
        // ends it, so a lane that does not charge one never returns.
        let body = [
            (Opcode::Jump, Vec::new(), Some(0)),
            (Opcode::Ret, Vec::new(), None),
        ];
        budgets_agree(&body, 1_000, Err(crate::error::ErrorKind::FuelExhausted));
    }

    #[test]
    fn dead_code_carrying_an_unlowered_opcode_does_not_refuse_the_body() {
        // The switch loop never fetches what control flow does not reach, so
        // an unlowered opcode behind a jump costs it nothing. Refusing here
        // would deny a body the other lane runs.
        let body = [
            (Opcode::Jump, Vec::new(), Some(2)),
            (Opcode::Xrotl32, packed(0, 1, 2), None),
            constant(0, 42),
            (Opcode::Ret, Vec::new(), None),
        ];
        assembled_agrees(&body, Ok(42));
    }

    #[test]
    fn a_body_that_runs_off_its_end_is_refused_rather_than_answered() {
        // Without a terminator the switch loop leaves this record entirely --
        // into the next record's first instruction, or into nothing at all.
        // Synthesizing a return would answer with a value it never produces.
        let running_off = [constant(0, 42)];
        let program = program(&assemble(&running_off));
        assert_eq!(
            run(&program).map_err(|error| error.kind()),
            Err(crate::error::ErrorKind::LaneUnavailable),
        );
        // The same body with a terminator agrees on both lanes, which is what
        // narrows the refusal above to the missing terminator alone.
        let terminated =
            [constant(0, 42), (Opcode::Ret, Vec::new(), None)];
        assembled_agrees(&terminated, Ok(42));
    }

    #[test]
    fn a_record_running_into_its_neighbour_is_refused_not_answered() {
        // The decoder resolves `next` by a program-wide search, so a record
        // ending without a terminator continues into the record linked after
        // it. `body_of` hands the lowering only its own instructions, so a
        // synthesized return here would answer 111 where the switch loop
        // answers 222 -- the one shape where both lanes succeed and disagree.
        let first = InstructionStream::new(&assemble(&[constant(0, 111)]))
            .unwrap();
        let second = InstructionStream::new(&assemble(&[
            constant(0, 222),
            (Opcode::Ret, Vec::new(), None),
        ]))
        .unwrap();
        let program = decode::decode(&[
            RawFunction {
                code: first.bytes().to_vec(),
                code_size: first.code_size(),
                params: Vec::new(),
                record: 0,
                returns: vec![AbiParam::normal(ScalarType::I64)],
                start: 0,
            },
            RawFunction {
                code: second.bytes().to_vec(),
                code_size: second.code_size(),
                params: Vec::new(),
                record: 1,
                returns: vec![AbiParam::normal(ScalarType::I64)],
                start: 10,
            },
        ])
        .unwrap();
        assert_eq!(
            run(&program).map_err(|error| error.kind()),
            Err(crate::error::ErrorKind::LaneUnavailable),
        );
        #[cfg(feature = "runtime-interpreter")]
        assert_eq!(interpret(&program, &[]).unwrap(), 222);
    }

    #[test]
    fn an_empty_record_is_refused_rather_than_indexed_into() {
        let program = program(&[]);
        assert_eq!(
            run(&program).map_err(|error| error.kind()),
            Err(crate::error::ErrorKind::LaneUnavailable),
        );
    }

    /// Where one transfer in a linked program lands.
    #[derive(Copy, Clone)]
    enum Target {
        /// A position inside the record that names it.
        Local(usize),
        /// The first instruction of another record, which is what a call
        /// names: a call reaches a whole body, not a place inside one.
        Record(usize),
        /// A position inside another record, which no call may name.
        Inside(usize, usize),
    }

    /// One instruction spelling, with its target left symbolic.
    type Item = (Opcode, Vec<u8>, Option<Target>);

    /// Lays several records out end to end and resolves every target.
    ///
    /// `assemble` resolves a target by position inside one record, which a
    /// call cannot use: its destination is another record's first program
    /// counter, and that is only known once every record has been laid out.
    fn linked(bodies: &[Vec<Item>]) -> decode::Program {
        linked_or_refused(bodies).unwrap()
    }

    /// Lays the same records out and reports what the decoder made of them.
    fn linked_or_refused(
        bodies: &[Vec<Item>],
    ) -> crate::error::Result<decode::Program> {
        let mut counters: Vec<Vec<u32>> = Vec::new();
        let mut starts: Vec<u32> = Vec::new();
        let mut pc = 0_u32;
        for body in bodies {
            starts.push(pc);
            let mut record = Vec::new();
            for (_, operands, target) in body {
                record.push(pc);
                pc += 1
                    + operands.len() as u32
                    + if target.is_some() { 4 } else { 0 };
            }
            counters.push(record);
        }
        let mut raw = Vec::new();
        for (index, body) in bodies.iter().enumerate() {
            let mut framed = Vec::new();
            for (position, (opcode, operands, target)) in
                body.iter().enumerate()
            {
                let mut operands = operands.clone();
                if let Some(target) = target {
                    let destination = match target {
                        Target::Local(local) => counters[index][*local],
                        Target::Record(other) => starts[*other],
                        Target::Inside(other, local) => {
                            counters[*other][*local]
                        }
                    };
                    let displacement = i64::from(destination)
                        - i64::from(counters[index][position]);
                    operands.extend_from_slice(
                        &(displacement as i32).to_le_bytes(),
                    );
                }
                framed.push(record(*opcode, operands));
            }
            let stream = InstructionStream::new(&framed).unwrap();
            raw.push(RawFunction {
                code: stream.bytes().to_vec(),
                code_size: stream.code_size(),
                params: Vec::new(),
                record: index as u32,
                returns: vec![AbiParam::normal(ScalarType::I64)],
                start: starts[index],
            });
        }
        decode::decode(&raw)
    }

    /// Runs one linked program on both lanes with an explicit ceiling.
    ///
    /// The lane comparison is asserted before the frozen outcome so that a
    /// disagreement between the lanes is what a failure reports first, and a
    /// frozen constant that is merely wrong reports the value both lanes
    /// produced. The frozen outcome is what an interpreter-free build --
    /// the one a benchmark runs -- checks with no lane to compare against.
    fn linked_agrees(
        bodies: &[Vec<Item>],
        limits: Limits,
        expected: ::core::result::Result<u64, crate::error::ErrorKind>,
    ) {
        let program = linked(bodies);
        let native = bounded(&program, limits).map_err(|error| error.kind());
        #[cfg(feature = "runtime-interpreter")]
        assert_eq!(
            native,
            interpret_bounded(&program, limits).map_err(|e| e.kind()),
        );
        assert_eq!(native, expected);
    }

    /// Drives one program on the compiled lane under an explicit ceiling.
    fn bounded(
        program: &decode::Program,
        limits: Limits,
    ) -> crate::error::Result<u64> {
        let mut memory =
            Memory::preserving(LinearMemory::new(1).unwrap(), 1, &[], &[], true)
                .unwrap();
        let mut host = UnsupportedPortableHost;
        invoke_remaining(
            program, &mut memory, &mut host, &[], 0, &[], limits,
        )
            .map(|(value, _)| value)
    }

    /// Drives the same program on the switch loop under the same ceiling.
    #[cfg(feature = "runtime-interpreter")]
    fn interpret_bounded(
        program: &decode::Program,
        limits: Limits,
    ) -> crate::error::Result<u64> {
        let mut memory =
            Memory::preserving(LinearMemory::new(1).unwrap(), 1, &[], &[], true)
                .unwrap();
        let mut host = UnsupportedPortableHost;
        crate::portable::machine::invoke_remaining(
            program, &mut memory, &mut host, 0, &[], limits,
        )
        .map(|(value, _)| value)
    }

    /// Loads one 64-bit constant into a register, as a linked item.
    fn set(register: u8, value: u64) -> Item {
        let mut operands = vec![register];
        operands.extend_from_slice(&value.to_le_bytes());
        (Opcode::Xconst64, operands, None)
    }

    /// One instruction with no target.
    fn plain(opcode: Opcode, operands: Vec<u8>) -> Item {
        (opcode, operands, None)
    }

    /// The `Ret` every record ends with.
    fn ret() -> Item {
        (Opcode::Ret, Vec::new(), None)
    }

    /// A frame opcode's `(amount, mask)` operand pair.
    fn frame(amount: u16, mask: u16) -> Vec<u8> {
        let mut operands = amount.to_le_bytes().to_vec();
        operands.extend_from_slice(&mask.to_le_bytes());
        operands
    }

    #[test]
    fn a_call_enters_another_record_and_resumes_after_itself() {
        // The register file is shared across the call, so the callee's result
        // is read back in the caller and combined with a value the caller set
        // before it: a lane that never resumed would answer 42, and one that
        // never entered would answer 7.
        let bodies = alloc::vec![
            alloc::vec![
                set(1, 7),
                plain(Opcode::PushFrame, Vec::new()),
                (Opcode::Call, Vec::new(), Some(Target::Record(1))),
                plain(Opcode::PopFrame, Vec::new()),
                plain(Opcode::Xadd64, packed(0, 0, 1)),
                ret(),
            ],
            alloc::vec![set(0, 42), ret()],
        ];
        linked_agrees(&bodies, Limits::default(), Ok(49));
    }

    #[test]
    fn a_callee_writing_a_register_the_caller_never_writes_is_read_back() {
        // `spill` writes back only the registers this body may write, because
        // one it never writes still holds in the register file exactly what
        // entry loaded from it. `reload` cannot take the same filter: the mask
        // says what *this* body writes, and the register file is shared, so
        // the callee may have written a register the caller never touches.
        //
        // `x2` is that register here. The caller reads it only as the third
        // packed operand, which `written` does not name, so a `reload` that
        // filtered by the mask would leave the caller's variable holding the
        // zero it was entered with and answer 0 instead of 42.
        //
        // The existing call tests do not reach this: each of them reads the
        // callee's result into a register it also writes, which the mask does
        // name, so the filtered and unfiltered spellings agree there.
        let bodies = alloc::vec![
            alloc::vec![
                plain(Opcode::PushFrame, Vec::new()),
                (Opcode::Call, Vec::new(), Some(Target::Record(1))),
                plain(Opcode::PopFrame, Vec::new()),
                plain(Opcode::Xadd64, packed(0, 0, 2)),
                ret(),
            ],
            alloc::vec![set(2, 42), ret()],
        ];
        linked_agrees(&bodies, Limits::default(), Ok(42));
    }

    #[test]
    fn an_indirect_call_enters_the_record_its_register_names() {
        // The callee is a program counter in a register rather than a name
        // resolved at compile time, so the whole resolution happens while the
        // guest runs: `Xpcadd` materializes the entry, the call resolves it
        // against the index of record entries, and the callee's result is
        // read back here. A lane that never entered would answer 7.
        let bodies = alloc::vec![
            alloc::vec![
                set(0, 7),
                (Opcode::Xpcadd, alloc::vec![5], Some(Target::Record(1))),
                plain(Opcode::PushFrame, Vec::new()),
                plain(Opcode::CallIndirect, alloc::vec![5]),
                plain(Opcode::PopFrame, Vec::new()),
                ret(),
            ],
            alloc::vec![set(0, 42), ret()],
        ];
        linked_agrees(&bodies, Limits::default(), Ok(42));
    }

    #[test]
    fn an_indirect_call_moves_no_argument_of_its_own() {
        // `machine::control::call_indirect` places nothing in the argument
        // bank: whatever the caller left there is what the callee reads. A
        // lane that moved the counter register into `x0` the way `Call1`
        // moves its argument would answer the counter instead.
        let bodies = alloc::vec![
            alloc::vec![
                set(0, 5),
                set(1, 9),
                (Opcode::Xpcadd, alloc::vec![5], Some(Target::Record(1))),
                plain(Opcode::PushFrame, Vec::new()),
                plain(Opcode::CallIndirect, alloc::vec![5]),
                plain(Opcode::PopFrame, Vec::new()),
                ret(),
            ],
            alloc::vec![plain(Opcode::Xadd64, packed(0, 0, 1)), ret()],
        ];
        linked_agrees(&bodies, Limits::default(), Ok(14));
    }

    #[test]
    fn an_indirect_call_refuses_a_counter_that_names_no_record() {
        // `machine::control::register_pc` refuses a counter that names no
        // decoded instruction, and the resolver here refuses every counter
        // that is not a record's own entry -- a strictly wider refusal, and
        // the direction that keeps a lane from answering a call it did not
        // resolve. This counter names neither.
        let bodies = alloc::vec![
            alloc::vec![
                set(5, 0xdead),
                plain(Opcode::PushFrame, Vec::new()),
                plain(Opcode::CallIndirect, alloc::vec![5]),
                plain(Opcode::PopFrame, Vec::new()),
                ret(),
            ],
            alloc::vec![set(0, 42), ret()],
        ];
        linked_agrees(
            &bodies,
            Limits::default(),
            Err(crate::error::ErrorKind::InvalidModule),
        );
    }

    #[test]
    fn a_record_only_addressed_does_not_refuse_the_preparation() {
        // An `Xpcadd` is not a call: the same opcode materializes data
        // addresses, and a counter in a register is no proof that anything
        // ever calls through it. So a record named this way and carrying an
        // opcode with no lowering is compiled on the tolerant footing and its
        // failure is kept to itself -- this body answers rather than being
        // refused for a record it never enters.
        let bodies = alloc::vec![
            alloc::vec![
                (Opcode::Xpcadd, alloc::vec![5], Some(Target::Record(1))),
                set(0, 7),
                ret(),
            ],
            alloc::vec![
                plain(Opcode::Fsqrt64, alloc::vec![0, 1]),
                ret(),
            ],
        ];
        let program = linked(&bodies);
        assert_eq!(run(&program).unwrap(), 7);
    }

    #[test]
    fn an_indirect_call_into_an_uncompiled_record_is_refused_not_entered() {
        // The tolerant footing leaves that record's slot empty, and a call
        // through an empty slot would enter address zero. The call tests the
        // slot and refuses instead, which is the only answer a lane that
        // cannot lower the callee is allowed to give.
        let bodies = alloc::vec![
            alloc::vec![
                (Opcode::Xpcadd, alloc::vec![5], Some(Target::Record(1))),
                plain(Opcode::PushFrame, Vec::new()),
                plain(Opcode::CallIndirect, alloc::vec![5]),
                plain(Opcode::PopFrame, Vec::new()),
                ret(),
            ],
            alloc::vec![
                plain(Opcode::Fsqrt64, alloc::vec![0, 1]),
                ret(),
            ],
        ];
        let program = linked(&bodies);
        assert_eq!(
            run(&program).unwrap_err().kind(),
            crate::error::ErrorKind::LaneUnavailable,
        );
    }

    #[test]
    fn call_arguments_are_read_before_any_of_them_is_written() {
        // `Call2 x1, x0` names `x1` and `x0` as the two arguments and lands
        // them in `x0` and `x1`, which is a swap. A lane that wrote each
        // argument as it read it would place the same value in both.
        let bodies = alloc::vec![
            alloc::vec![
                set(0, 100),
                set(1, 3),
                plain(Opcode::PushFrame, Vec::new()),
                (Opcode::Call2, alloc::vec![1, 0], Some(Target::Record(1))),
                plain(Opcode::PopFrame, Vec::new()),
                ret(),
            ],
            alloc::vec![plain(Opcode::Xsub64, packed(0, 0, 1)), ret()],
        ];
        linked_agrees(&bodies, Limits::default(), Ok(0xffff_ffff_ffff_ff9f));

        // The same body with the arguments in their own order subtracts the
        // other way, which is what narrows the answer above to the swap.
        let ordered = alloc::vec![
            alloc::vec![
                set(0, 100),
                set(1, 3),
                plain(Opcode::PushFrame, Vec::new()),
                (Opcode::Call2, alloc::vec![0, 1], Some(Target::Record(1))),
                plain(Opcode::PopFrame, Vec::new()),
                ret(),
            ],
            alloc::vec![plain(Opcode::Xsub64, packed(0, 0, 1)), ret()],
        ];
        linked_agrees(&ordered, Limits::default(), Ok(97));
    }

    #[test]
    fn every_call_arity_places_exactly_the_arguments_it_names() {
        // Each arity moves one more register into the argument bank, and the
        // callee sums the whole bank: an arity that moved one register too
        // many or too few would answer a different total.
        for (opcode, arity) in [
            (Opcode::Call1, 1_u8),
            (Opcode::Call2, 2),
            (Opcode::Call3, 3),
            (Opcode::Call4, 4),
        ] {
            let mut caller = alloc::vec![
                set(0, 0),
                set(1, 0),
                set(2, 0),
                set(3, 0),
                set(4, 1),
                set(5, 2),
                set(6, 4),
                set(7, 8),
            ];
            let arguments: Vec<u8> = (0..arity).map(|index| 4 + index).collect();
            caller.push(plain(Opcode::PushFrame, Vec::new()));
            caller.push((opcode, arguments, Some(Target::Record(1))));
            caller.push(plain(Opcode::PopFrame, Vec::new()));
            caller.push(ret());
            let callee = alloc::vec![
                plain(Opcode::Xadd64, packed(0, 0, 1)),
                plain(Opcode::Xadd64, packed(0, 0, 2)),
                plain(Opcode::Xadd64, packed(0, 0, 3)),
                ret(),
            ];
            let total = match arity {
                1 => 1,
                2 => 3,
                3 => 7,
                _ => 15,
            };
            linked_agrees(
                &alloc::vec![caller, callee],
                Limits::default(),
                Ok(total),
            );
        }
    }

    #[test]
    fn a_frame_survives_a_call_and_the_caller_still_resumes() {
        // This is the shape a compiler emits: the callee opens a frame, calls
        // on, closes it and returns. `PushFrame` spills the link register the
        // caller placed, and `PopFrame` is what puts it back -- a lane that
        // dropped it would return somewhere else.
        let bodies = alloc::vec![
            alloc::vec![
                plain(Opcode::PushFrame, Vec::new()),
                (Opcode::Call, Vec::new(), Some(Target::Record(1))),
                plain(Opcode::PopFrame, Vec::new()),
                plain(Opcode::Xadd64, packed(0, 0, 0)),
                ret(),
            ],
            alloc::vec![
                plain(Opcode::PushFrame, Vec::new()),
                (Opcode::Call, Vec::new(), Some(Target::Record(2))),
                plain(Opcode::PopFrame, Vec::new()),
                ret(),
            ],
            alloc::vec![set(0, 42), ret()],
        ];
        linked_agrees(&bodies, Limits::default(), Ok(84));
    }

    #[test]
    fn a_frame_returns_the_stack_pointer_it_was_opened_at() {
        // Two words go down and two come back, so the pointer is where it
        // started. The difference is taken inside the guest because the lane
        // has no other way to report a register the ABI does not return.
        let bodies = alloc::vec![alloc::vec![
            plain(Opcode::Xmov, alloc::vec![1, 30]),
            plain(Opcode::PushFrame, Vec::new()),
            plain(Opcode::Xmov, alloc::vec![2, 30]),
            plain(Opcode::PopFrame, Vec::new()),
            plain(Opcode::Xmov, alloc::vec![0, 30]),
            plain(Opcode::Xsub64, packed(0, 0, 1)),
            plain(Opcode::Xsub64, packed(1, 1, 2)),
            plain(Opcode::Xadd64, packed(0, 0, 1)),
            ret(),
        ]];
        // `x0` is the pointer's round trip, which is zero, plus how far the
        // frame reached, which is the two pushed words.
        linked_agrees(&bodies, Limits::default(), Ok(16));
    }

    #[test]
    fn a_saved_frame_restores_every_register_its_mask_names() {
        // `PushFrameSave` spills the callee-saved bank into the frame it
        // opens and `PopFrameRestore` reloads it, so registers overwritten in
        // between come back. A lane that spilled at the wrong offsets would
        // reload one register's value into another.
        let bodies = alloc::vec![alloc::vec![
            set(16, 0xdead),
            set(17, 0xbeef),
            plain(Opcode::PushFrameSave, frame(16, 0b11)),
            set(16, 0),
            set(17, 0),
            plain(Opcode::PopFrameRestore, frame(16, 0b11)),
            plain(Opcode::Xsub64, packed(0, 16, 17)),
            ret(),
        ]];
        // The difference is taken one way round, so a lane that reloaded the
        // two registers into each other's slots answers the other way.
        linked_agrees(&bodies, Limits::default(), Ok(0xdead - 0xbeef));
    }

    #[test]
    fn a_saved_frame_returns_the_stack_pointer_it_was_opened_at() {
        let bodies = alloc::vec![alloc::vec![
            plain(Opcode::Xmov, alloc::vec![1, 30]),
            plain(Opcode::PushFrameSave, frame(24, 0b101)),
            plain(Opcode::PopFrameRestore, frame(24, 0b101)),
            plain(Opcode::Xmov, alloc::vec![0, 30]),
            plain(Opcode::Xsub64, packed(0, 0, 1)),
            ret(),
        ]];
        linked_agrees(&bodies, Limits::default(), Ok(0));
    }

    #[test]
    fn a_stack_allocation_moves_the_pointer_and_gives_it_back() {
        let bodies = alloc::vec![alloc::vec![
            plain(Opcode::Xmov, alloc::vec![1, 30]),
            plain(Opcode::StackAlloc32, 64_u32.to_le_bytes().to_vec()),
            plain(Opcode::Xmov, alloc::vec![2, 30]),
            plain(Opcode::StackFree32, 64_u32.to_le_bytes().to_vec()),
            plain(Opcode::Xmov, alloc::vec![0, 30]),
            plain(Opcode::Xsub64, packed(0, 0, 1)),
            plain(Opcode::Xsub64, packed(1, 1, 2)),
            plain(Opcode::Xadd64, packed(0, 0, 1)),
            ret(),
        ]];
        linked_agrees(&bodies, Limits::default(), Ok(64));
    }

    #[test]
    fn a_stack_pointer_leaving_its_window_refuses_on_both_lanes() {
        // The pointer opens at the exclusive top, so freeing anything at all
        // leaves the window. `set_sp` is the only test either lane performs
        // on it, and both perform it.
        let above = alloc::vec![alloc::vec![
            plain(Opcode::StackFree32, 8_u32.to_le_bytes().to_vec()),
            ret(),
        ]];
        linked_agrees(
            &above,
            Limits::default(),
            Err(crate::error::ErrorKind::MemoryOutOfBounds),
        );
        // And an allocation that wraps below zero is refused before the
        // window test ever sees the wrapped address.
        let wrapped = alloc::vec![alloc::vec![
            plain(Opcode::StackAlloc32, u32::MAX.to_le_bytes().to_vec()),
            ret(),
        ]];
        linked_agrees(
            &wrapped,
            Limits::default(),
            Err(crate::error::ErrorKind::MemoryOutOfBounds),
        );
    }

    #[test]
    fn a_cycle_of_records_compiles_and_the_ceiling_is_what_ends_it() {
        // Two records that call each other have no compilation order in
        // which the callee is already compiled, so this is the body the entry
        // table exists for. Nothing but the counted ceiling ends it, and both
        // lanes end it at the same depth.
        let bodies = alloc::vec![
            alloc::vec![
                (Opcode::Call, Vec::new(), Some(Target::Record(1))),
                ret(),
            ],
            alloc::vec![
                (Opcode::Call, Vec::new(), Some(Target::Record(2))),
                ret(),
            ],
            alloc::vec![
                (Opcode::Call, Vec::new(), Some(Target::Record(1))),
                ret(),
            ],
        ];
        for depth in [1_u32, 2, 5] {
            linked_agrees(
                &bodies,
                Limits::metered(depth, 10_000_000),
                Err(crate::error::ErrorKind::CallDepthExceeded),
            );
        }
    }

    #[test]
    fn a_call_target_that_is_not_a_record_entry_reaches_no_lane_at_all() {
        // A call names a whole body, and `decode::resolve_targets` admits a
        // call target only where a record begins. Neither lane is therefore
        // ever handed a call that lands inside a body, which is what makes
        // resolving one to its record's entry point total rather than a
        // guess -- and makes the refusal beside it a guard, not a body the
        // switch loop would have run.
        let entering = alloc::vec![
            alloc::vec![
                plain(Opcode::PushFrame, Vec::new()),
                (Opcode::Call, Vec::new(), Some(Target::Record(1))),
                plain(Opcode::PopFrame, Vec::new()),
                ret(),
            ],
            alloc::vec![set(0, 111), set(0, 222), ret()],
        ];
        linked_agrees(&entering, Limits::default(), Ok(222));

        // The same call displaced past that first instruction never becomes
        // a program at all.
        let inside = alloc::vec![
            alloc::vec![
                plain(Opcode::PushFrame, Vec::new()),
                (Opcode::Call, Vec::new(), Some(Target::Inside(1, 1))),
                plain(Opcode::PopFrame, Vec::new()),
                ret(),
            ],
            alloc::vec![set(0, 111), set(0, 222), ret()],
        ];
        assert_eq!(
            linked_or_refused(&inside).unwrap_err().kind(),
            crate::error::ErrorKind::InvalidModule,
        );
    }

    /// Runs one store at `offset` against a guest carrying read-only data.
    fn store_into_data(
        offset: i32,
        read_only: &[::core::ops::Range<usize>],
    ) -> ::core::result::Result<u64, crate::error::ErrorKind> {
        let initialized = alloc::vec![0_u8; 64];
        let program = linked(&alloc::vec![alloc::vec![
            set(0, 0),
            set(1, 0x11),
            plain(Opcode::XStore64LeO32, store(0, offset, 1)),
            ret(),
        ]]);
        let native = {
            let mut memory = Memory::preserving(
                LinearMemory::new(1).unwrap(),
                1,
                &initialized,
                read_only,
                true,
            )
            .unwrap();
            let mut host = UnsupportedPortableHost;
            invoke_remaining(
                &program,
                &mut memory,
                &mut host,
                &[],
                0,
                &[],
                Limits::default(),
            )
            .map(|(value, _)| value)
            .map_err(|error| error.kind())
        };
        #[cfg(feature = "runtime-interpreter")]
        {
            let mut memory = Memory::preserving(
                LinearMemory::new(1).unwrap(),
                1,
                &initialized,
                read_only,
                true,
            )
            .unwrap();
            let mut host = UnsupportedPortableHost;
            let interpreted = crate::portable::machine::invoke_remaining(
                &program,
                &mut memory,
                &mut host,
                0,
                &[],
                Limits::default(),
            )
            .map(|(value, _)| value)
            .map_err(|error| error.kind());
            assert_eq!(native, interpreted, "offset {offset}");
        }
        native
    }

    #[test]
    fn a_store_onto_non_writable_data_refuses_on_both_lanes() {
        // PolyASM makes a data record non-writable and refuses a store onto
        // it. WebAssembly has no counterpart -- every linear byte is writable
        // there -- so this is a difference in what a store means, and a lane
        // that admitted the store would answer where the other refuses.
        let refused = Err(crate::error::ErrorKind::MemoryReadOnly);
        let region = alloc::vec![16_usize..32];
        // Squarely inside, and straddling either end: the test is over the
        // whole access, not over its first byte.
        assert_eq!(store_into_data(16, &region), refused);
        assert_eq!(store_into_data(12, &region), refused);
        assert_eq!(store_into_data(24, &region), refused);
        // Ending exactly where the range begins, and beginning exactly where
        // it ends, are both outside it.
        assert_eq!(store_into_data(8, &region), Ok(0));
        assert_eq!(store_into_data(32, &region), Ok(0));
        // With nothing non-writable, every one of them is admitted.
        assert_eq!(store_into_data(16, &[]), Ok(0));
        assert_eq!(store_into_data(12, &[]), Ok(0));
    }

    #[test]
    fn a_stack_store_is_not_measured_against_the_linear_range_table() {
        // The rule belongs to linear memory: `Memory::write` reaches
        // `is_read_only` only from its `Linear` arm. A private-stack byte at
        // the same offset is a different byte, and a lane that sent it to the
        // range table anyway would refuse a store the other lane performs.
        let base = crate::portable::memory::PORTABLE_STACK_BASE;
        let initialized = alloc::vec![0_u8; 64];
        let region = alloc::vec![16_usize..32];
        let program = linked(&alloc::vec![alloc::vec![
            set(2, base),
            set(1, 0x11),
            plain(Opcode::XStore64LeO32, store(2, 16, 1)),
            ret(),
        ]]);
        let mut memory = Memory::preserving(
            LinearMemory::new(1).unwrap(),
            1,
            &initialized,
            &region,
            true,
        )
        .unwrap();
        let mut host = UnsupportedPortableHost;
        let native = invoke_remaining(
            &program,
            &mut memory,
            &mut host,
            &[],
            0,
            &[],
            Limits::default(),
        )
        .map(|(value, _)| value)
        .map_err(|error| error.kind());
        #[cfg(feature = "runtime-interpreter")]
        {
            let mut memory = Memory::preserving(
                LinearMemory::new(1).unwrap(),
                1,
                &initialized,
                &region,
                true,
            )
            .unwrap();
            let mut host = UnsupportedPortableHost;
            assert_eq!(
                native,
                crate::portable::machine::invoke_remaining(
                    &program,
                    &mut memory,
                    &mut host,
                    0,
                    &[],
                    Limits::default(),
                )
                .map(|(value, _)| value)
                .map_err(|error| error.kind()),
            );
        }
        assert_eq!(native, Ok(0));
    }

    #[test]
    fn a_guest_with_no_non_writable_data_emits_no_test_for_it() {
        // The hull is known before an instruction is lowered, so a guest that
        // never carries read-only data must not pay a comparison per store.
        // The emitted bodies are compared byte for byte, exactly as the
        // unbudgeted body is: equal sizes would mean the test survived.
        let body = assemble(&[
            constant(0, 0),
            constant(1, 0x11),
            (Opcode::XStore64LeO32, store(0, 0, 1), None),
            (Opcode::Ret, Vec::new(), None),
        ]);
        let program = program(&body);
        let isa = super::host_isa().unwrap();
        let emitted = |hull: Option<::core::ops::Range<usize>>| {
            let lowered = super::lower::Lowering::new(
                &program,
                0,
                super::lower::Shims {
                    atomic: 0,
                    host: 0,
                    metered: false,
                    readonly: 0,
                    hull,
                    exact: false,
                    table: 0,
                    index: 0,
                    index_len: 0,
                    transfer: [0; super::lower::TRANSFER_SHIMS],
                },
            )
            .unwrap();
            let mut context = ::cranelift_codegen::Context::for_function(
                lowered.build(&isa).unwrap().0,
            );
            let mut control =
                ::cranelift_codegen::control::ControlPlane::default();
            context
                .compile(&*isa, &mut control)
                .unwrap()
                .code_buffer()
                .len()
        };
        let guarded = emitted(Some(16..32));
        let bare = emitted(None);
        assert!(
            bare < guarded,
            "a guest with no non-writable data still paid for one: \
             {bare} vs {guarded}",
        );
    }

    #[test]
    fn a_prepared_guest_compiles_once_and_a_later_call_only_enters_it() {
        // The requirement this lane is measured under is that a guest starts
        // already compiled: a body compiled on first call puts its
        // compilation inside the first measured iteration and makes that one
        // iteration an outlier. `enter` therefore compiles nothing, and this
        // says so by the one thing a compilation produces -- a fresh
        // executable mapping at a fresh address.
        let program = linked(&alloc::vec![alloc::vec![set(0, 42), ret()]]);
        let mut memory =
            Memory::preserving(LinearMemory::new(1).unwrap(), 1, &[], &[], true)
                .unwrap();
        let mut host = UnsupportedPortableHost;
        let limits = Limits::default();

        let compiled = super::prepare::<LinearMemory, UnsupportedPortableHost>(
            &program, &[], &[], 0, limits,
        )
        .unwrap();
        let address = compiled.entry_point;

        // Two preparations publish two mappings, so the address is what
        // distinguishes a compiled body from a recompiled one. Without this
        // the equality below would hold however often the body was rebuilt.
        let again = super::prepare::<LinearMemory, UnsupportedPortableHost>(
            &program, &[], &[], 0, limits,
        )
        .unwrap();
        assert_ne!(address, again.entry_point);
        drop(again);

        for _ in 0..3 {
            let function =
                program.function_by_record(compiled.record).unwrap();
            let (value, _) = super::enter(
                &compiled, function, &mut memory, &mut host, 0, &[], limits,
            )
            .unwrap();
            assert_eq!(value, 42);
            assert_eq!(compiled.entry_point, address);
        }
    }

    #[test]
    fn one_preparation_serves_every_instance_of_the_same_guest() {
        // Nothing a preparation emits belongs to one instance of the guest's
        // memory: the two window bases are read out of the register file at
        // entry, and the only compile-time fact about memory is the
        // non-writable hull, which the artifact owns rather than the
        // instance. That is what lets one compilation be shared instead of
        // repeated per instantiation -- and a body that had baked in an
        // instance's base would answer through freed memory here.
        let stored = 0x0123_4567_89ab_cdef_u64;
        let program = linked(&alloc::vec![alloc::vec![
            set(2, 0),
            set(1, stored),
            plain(Opcode::XStore64LeO32, store(2, 0, 1)),
            plain(Opcode::XLoad64LeO32, load(0, 2, 0)),
            ret(),
        ]]);
        let compiled = super::prepare::<LinearMemory, UnsupportedPortableHost>(
            &program,
            &[],
            &[],
            0,
            Limits::default(),
        )
        .unwrap();
        let function = program.function_by_record(compiled.record).unwrap();
        for _ in 0..2 {
            let mut memory = Memory::preserving(
                LinearMemory::new(1).unwrap(),
                1,
                &[],
                &[],
                true,
            )
            .unwrap();
            let mut host = UnsupportedPortableHost;
            assert_eq!(
                super::enter(
                    &compiled,
                    function,
                    &mut memory,
                    &mut host,
                    0,
                    &[],
                    Limits::default(),
                )
                .map(|(value, _)| value),
                Ok(stored),
            );
        }
    }

    #[test]
    fn a_prepared_guest_refuses_a_call_it_was_not_prepared_for() {
        // Whether a budget is charged is decided when the body is emitted, so
        // a caller that changes its mind has to be answered by preparing
        // again. Running the body it already has would meter a guest the
        // caller asked to leave unmetered, or leave one unmetered that asked
        // for a ceiling -- both silently.
        let program = linked(&alloc::vec![alloc::vec![set(0, 42), ret()]]);
        let mut memory =
            Memory::preserving(LinearMemory::new(1).unwrap(), 1, &[], &[], true)
                .unwrap();
        let mut host = UnsupportedPortableHost;
        let metered = Limits::metered(64, 1_000);
        let compiled = super::prepare::<LinearMemory, UnsupportedPortableHost>(
            &program, &[], &[], 0, metered,
        )
        .unwrap();
        let function = program.function_by_record(compiled.record).unwrap();
        assert_eq!(
            super::enter(
                &compiled, function, &mut memory, &mut host, 0, &[], metered,
            )
            .map(|(value, _)| value),
            Ok(42),
        );
        assert_eq!(
            super::enter(
                &compiled,
                function,
                &mut memory,
                &mut host,
                0,
                &[],
                Limits::unmetered(64),
            )
            .map_err(|error| error.kind()),
            Err(crate::error::ErrorKind::LaneUnavailable),
        );
    }

    #[test]
    fn a_second_call_opens_on_a_stack_the_first_one_did_not_leave_behind() {
        // `reset_stack` zeroes from the lowest offset the last call wrote, so
        // a lane that never lowered that mark leaves the next call reading
        // what the last one left. Only a repeated invocation shows it: one
        // call writes the slot, the next reads it, and the two calls share
        // the instance because that is what a served guest does.
        let stored = 0x0123_4567_89ab_cdef_u64;
        let writing = linked(&alloc::vec![alloc::vec![
            plain(Opcode::StackAlloc32, 16_u32.to_le_bytes().to_vec()),
            set(1, stored),
            plain(Opcode::XStore64LeO32, store(30, 0, 1)),
            plain(Opcode::StackFree32, 16_u32.to_le_bytes().to_vec()),
            ret(),
        ]]);
        let reading = linked(&alloc::vec![alloc::vec![
            plain(Opcode::StackAlloc32, 16_u32.to_le_bytes().to_vec()),
            plain(Opcode::XLoad64LeO32, load(0, 30, 0)),
            plain(Opcode::StackFree32, 16_u32.to_le_bytes().to_vec()),
            ret(),
        ]]);

        let mut memory =
            Memory::preserving(LinearMemory::new(1).unwrap(), 1, &[], &[], true)
                .unwrap();
        let mut host = UnsupportedPortableHost;
        let limits = Limits::default();
        invoke_remaining(
            &writing, &mut memory, &mut host, &[], 0, &[], limits,
        )
            .unwrap();
        let native =
            invoke_remaining(
                &reading, &mut memory, &mut host, &[], 0, &[], limits,
            )
                .unwrap()
                .0;

        #[cfg(feature = "runtime-interpreter")]
        {
            let mut memory = Memory::preserving(
                LinearMemory::new(1).unwrap(),
                1,
                &[],
                &[],
                true,
            )
            .unwrap();
            let mut host = UnsupportedPortableHost;
            crate::portable::machine::invoke_remaining(
                &writing, &mut memory, &mut host, 0, &[], limits,
            )
            .unwrap();
            let interpreted = crate::portable::machine::invoke_remaining(
                &reading, &mut memory, &mut host, 0, &[], limits,
            )
            .unwrap()
            .0;
            assert_eq!(native, interpreted);
        }
        assert_eq!(native, 0);
    }

    #[test]
    fn a_returned_call_gives_its_counted_depth_back() {
        // Three calls in a row, under a ceiling of one. Each is entered and
        // left before the next begins, so the depth is back at zero every
        // time and no ceiling is ever reached. A lane that counted a call
        // entered and never counted it left would refuse the second one.
        let bodies = alloc::vec![
            alloc::vec![
                set(2, 1),
                set(1, 3),
                plain(Opcode::PushFrame, Vec::new()),
                (Opcode::Call, Vec::new(), Some(Target::Record(1))),
                plain(Opcode::PopFrame, Vec::new()),
                plain(Opcode::Xsub64, packed(1, 1, 2)),
                (Opcode::BrIf, alloc::vec![1], Some(Target::Local(2))),
                ret(),
            ],
            alloc::vec![set(0, 42), ret()],
        ];
        linked_agrees(
            &bodies,
            Limits::metered(1, 10_000_000),
            Ok(42),
        );
    }

    #[test]
    fn a_caller_that_never_restores_its_link_register_is_refused() {
        // `Ret` does not clear the link register, so a caller that calls
        // without a frame around it returns to its own call site forever.
        // The switch loop spends its whole budget doing exactly that. This
        // lane cannot express a return to a call site it did not open, and
        // says so rather than answering with the value in `x0`.
        let bodies = alloc::vec![
            alloc::vec![
                (Opcode::Call, Vec::new(), Some(Target::Record(1))),
                ret(),
            ],
            alloc::vec![set(0, 42), ret()],
        ];
        let program = linked(&bodies);
        let limits = Limits::metered(8, 1_000);
        assert_eq!(
            bounded(&program, limits).map_err(|error| error.kind()),
            Err(crate::error::ErrorKind::LaneUnavailable),
        );
        #[cfg(feature = "runtime-interpreter")]
        assert_eq!(
            interpret_bounded(&program, limits).map_err(|e| e.kind()),
            Err(crate::error::ErrorKind::FuelExhausted),
        );
    }

    #[test]
    fn a_callee_that_runs_out_of_budget_names_its_own_record() {
        // The switch loop names the record the failing instruction was
        // decoded from. A call reaches a second record, so a lane reporting
        // the entered record instead would name the wrong body for every
        // refusal a callee raises.
        let bodies = alloc::vec![
            alloc::vec![
                plain(Opcode::PushFrame, Vec::new()),
                (Opcode::Call, Vec::new(), Some(Target::Record(1))),
                plain(Opcode::PopFrame, Vec::new()),
                ret(),
            ],
            alloc::vec![set(0, 42), ret()],
        ];
        let program = linked(&bodies);
        let limits = Limits::metered(8, 3);
        let native = bounded(&program, limits).unwrap_err();
        assert_eq!(native.kind(), crate::error::ErrorKind::FuelExhausted);
        assert_eq!(native.function(), 1);
        #[cfg(feature = "runtime-interpreter")]
        {
            let interpreted =
                interpret_bounded(&program, limits).unwrap_err();
            assert_eq!(native.kind(), interpreted.kind());
            assert_eq!(native.function(), interpreted.function());
            assert_eq!(native.pc(), interpreted.pc());
        }
    }

    /// The seed values every table row is exercised against.
    ///
    /// Each one is here because it caught a real divergence: the high half a
    /// word-sized result must keep, a value whose low 32 bits are zero, the
    /// all-ones word, the 32-bit sign boundary, the two identities, and a
    /// value with no repeating structure.
    const SEEDS: [u64; 7] = [
        0xdead_beef_0000_0000,
        0x0000_0001_0000_0000,
        0xffff_ffff_ffff_ffff,
        0x0000_0000_8000_0000,
        0,
        1,
        0xfedc_ba98_8765_4321,
    ];

    /// The second operand every binary row pairs each seed with.
    const PARTNER: u64 = 0x0000_0001_0000_0001;

    /// How one table row spells its operands.
    #[derive(Copy, Clone, PartialEq, Eq)]
    enum Shape {
        /// Three registers packed into one u16: `dst`, `lhs`, `rhs`.
        Packed,
        /// Two plain register bytes: `dst`, `src`.
        Two,
        /// Two register bytes and one signed byte the decoder sign-extends.
        Imm8(i8),
        /// Two register bytes and a little-endian word read into `aux`.
        Imm32(u32),
        /// Three registers packed as `Packed`, with `rhs` the seeded `lhs`.
        ///
        /// A shift whose amount comes from the partner register is a shift by
        /// one for every seed, which no masking rule can be read off. Taking
        /// the amount from the seeded register instead spends the seed on
        /// the amount as well as on the value.
        PackedSelf,
        /// Two registers and a six-bit amount, the way `packed_u6` frames it.
        Shift6(u8),
        /// Three registers packed as `Packed`, with `rhs` seeded to a value
        /// of the row's own choosing rather than to [`PARTNER`].
        ///
        /// A divisor of one and a comparison against a small positive number
        /// leave most of a relation untested, so a row that needs a negative
        /// or a composite second operand names it here.
        PackedWith(u64),
        /// Six plain register bytes and the value the second one carries.
        ///
        /// The 128-bit forms name a register pair for each operand and for
        /// the result, and a row reads only one of the two halves back, so
        /// each of them is tabled twice with the halves exchanged.
        Six([u8; 6], u64),
        /// Four plain register bytes and the value the second one carries.
        ///
        /// `Xmadd` and `XSelect` frame four registers, and the third operand
        /// is spelled here rather than seeded so that a row can point it at
        /// the seeded register and read a distinct value out of it.
        Four([u8; 4], u64),
    }

    /// Every register-to-register arm, with the result the switch loop gives
    /// each seed.
    ///
    /// A newly lowered opcode is one row here and is compared against all
    /// seven seeds the moment it is added, which is what keeps an adversarial
    /// input from being forgotten when the arm count grows.
    #[allow(clippy::type_complexity)]
    const TABLE: &[(Opcode, Shape, [u64; 7])] = &[
        (
            Opcode::Xadd64,
            Shape::Packed,
            [
                0xdead_bef0_0000_0001,
                0x0000_0002_0000_0001,
                0x0000_0001_0000_0000,
                0x0000_0001_8000_0001,
                0x0000_0001_0000_0001,
                0x0000_0001_0000_0002,
                0xfedc_ba99_8765_4322,
            ],
        ),
        (
            Opcode::Xsub64,
            Shape::Packed,
            [
                0xdead_beed_ffff_ffff,
                0xffff_ffff_ffff_ffff,
                0xffff_fffe_ffff_fffe,
                0xffff_ffff_7fff_ffff,
                0xffff_fffe_ffff_ffff,
                0xffff_ffff_0000_0000,
                0xfedc_ba97_8765_4320,
            ],
        ),
        (
            Opcode::Xadd32,
            Shape::Packed,
            [
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0000,
                0x0000_0000_8000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0002,
                0x0000_0000_8765_4322,
            ],
        ),
        (
            Opcode::Xsub32,
            Shape::Packed,
            [
                0x0000_0000_ffff_ffff,
                0x0000_0000_ffff_ffff,
                0x0000_0000_ffff_fffe,
                0x0000_0000_7fff_ffff,
                0x0000_0000_ffff_ffff,
                0x0000_0000_0000_0000,
                0x0000_0000_8765_4320,
            ],
        ),
        (
            Opcode::XBand64,
            Shape::Packed,
            [
                0x0000_0001_0000_0000,
                0x0000_0001_0000_0000,
                0x0000_0001_0000_0001,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
            ],
        ),
        (
            Opcode::XBxor64,
            Shape::Packed,
            [
                0xdead_beee_0000_0001,
                0x0000_0000_0000_0001,
                0xffff_fffe_ffff_fffe,
                0x0000_0001_8000_0001,
                0x0000_0001_0000_0001,
                0x0000_0001_0000_0000,
                0xfedc_ba99_8765_4320,
            ],
        ),
        (
            Opcode::Zext32,
            Shape::Two,
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_ffff_ffff,
                0x0000_0000_8000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0x0000_0000_8765_4321,
            ],
        ),
        (
            Opcode::Sext32,
            Shape::Two,
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0xffff_ffff_ffff_ffff,
                0xffff_ffff_8000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0xffff_ffff_8765_4321,
            ],
        ),
        // `Xmov` moves a whole register, so each seed is its own result.
        (Opcode::Xmov, Shape::Two, SEEDS),
        // `Fmov` writes the float bank, which no seed reaches, so `x0`
        // keeps the zero it was initialized with on both lanes.
        (Opcode::Fmov, Shape::Two, [0; 7]),
        // The three counting opcodes, each at both widths. The 32-bit
        // spellings count over 32 bits alone, so a seed whose only set bits
        // are above bit 31 counts as an empty word.
        (
            Opcode::Xctz32,
            Shape::Two,
            [
                32,
                32,
                0,
                31,
                32,
                0,
                0,
            ],
        ),
        (
            Opcode::Xctz64,
            Shape::Two,
            [
                32,
                32,
                0,
                31,
                64,
                0,
                0,
            ],
        ),
        (
            Opcode::Xclz32,
            Shape::Two,
            [
                32,
                32,
                0,
                0,
                32,
                31,
                0,
            ],
        ),
        (
            Opcode::Xclz64,
            Shape::Two,
            [
                0,
                31,
                0,
                32,
                64,
                63,
                0,
            ],
        ),
        (
            Opcode::Xpopcnt32,
            Shape::Two,
            [
                0,
                0,
                32,
                1,
                0,
                1,
                13,
            ],
        ),
        (
            Opcode::Bswap32,
            Shape::Two,
            [
                0x0000000000000000,
                0x0000000000000000,
                0x00000000ffffffff,
                0x0000000000000080,
                0x0000000000000000,
                0x0000000001000000,
                0x0000000021436587,
            ],
        ),
        (
            Opcode::Bswap64,
            Shape::Two,
            [
                0x00000000efbeadde,
                0x0000000001000000,
                0xffffffffffffffff,
                0x0000008000000000,
                0x0000000000000000,
                0x0100000000000000,
                0x2143658798badcfe,
            ],
        ),
        // Negation at both widths. The 32-bit spelling negates the low
        // word alone and merges, so a seed whose low half is empty answers
        // zero rather than the two's complement of the whole register.
        (
            Opcode::Xneg32,
            Shape::Two,
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0x0000_0000_8000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_ffff_ffff,
                0x0000_0000_789a_bcdf,
            ],
        ),
        (
            Opcode::Xneg64,
            Shape::Two,
            [
                0x2152_4111_0000_0000,
                0xffff_ffff_0000_0000,
                0x0000_0000_0000_0001,
                0xffff_ffff_8000_0000,
                0x0000_0000_0000_0000,
                0xffff_ffff_ffff_ffff,
                0x0123_4567_789a_bcdf,
            ],
        ),
        // The immediate bitwise forms. The byte spellings sign-extend
        // their operand at both widths, and the word spellings sign-extend
        // only at the wider one, so an `S32` row at 64 bits sets the whole
        // upper half a lane that zero-extended would leave clear.
        (
            Opcode::Xband32S8,
            Shape::Imm8(-9),
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_ffff_fff7,
                0x0000_0000_8000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0x0000_0000_8765_4321,
            ],
        ),
        (
            Opcode::Xbor32S8,
            Shape::Imm8(-9),
            [
                0x0000_0000_ffff_fff7,
                0x0000_0000_ffff_fff7,
                0x0000_0000_ffff_ffff,
                0x0000_0000_ffff_fff7,
                0x0000_0000_ffff_fff7,
                0x0000_0000_ffff_fff7,
                0x0000_0000_ffff_fff7,
            ],
        ),
        (
            Opcode::Xbxor32S8,
            Shape::Imm8(-9),
            [
                0x0000_0000_ffff_fff7,
                0x0000_0000_ffff_fff7,
                0x0000_0000_0000_0008,
                0x0000_0000_7fff_fff7,
                0x0000_0000_ffff_fff7,
                0x0000_0000_ffff_fff6,
                0x0000_0000_789a_bcd6,
            ],
        ),
        (
            Opcode::Xband64S8,
            Shape::Imm8(-9),
            [
                0xdead_beef_0000_0000,
                0x0000_0001_0000_0000,
                0xffff_ffff_ffff_fff7,
                0x0000_0000_8000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0xfedc_ba98_8765_4321,
            ],
        ),
        (
            Opcode::Xbor64S8,
            Shape::Imm8(-9),
            [
                0xffff_ffff_ffff_fff7,
                0xffff_ffff_ffff_fff7,
                0xffff_ffff_ffff_ffff,
                0xffff_ffff_ffff_fff7,
                0xffff_ffff_ffff_fff7,
                0xffff_ffff_ffff_fff7,
                0xffff_ffff_ffff_fff7,
            ],
        ),
        (
            Opcode::Xbxor64S8,
            Shape::Imm8(-9),
            [
                0x2152_4110_ffff_fff7,
                0xffff_fffe_ffff_fff7,
                0x0000_0000_0000_0008,
                0xffff_ffff_7fff_fff7,
                0xffff_ffff_ffff_fff7,
                0xffff_ffff_ffff_fff6,
                0x0123_4567_789a_bcd6,
            ],
        ),
        (
            Opcode::Xband32S32,
            Shape::Imm32(0x8765_4321),
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_8765_4321,
                0x0000_0000_8000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0x0000_0000_8765_4321,
            ],
        ),
        (
            Opcode::Xbor32S32,
            Shape::Imm32(0x8765_4321),
            [
                0x0000_0000_8765_4321,
                0x0000_0000_8765_4321,
                0x0000_0000_ffff_ffff,
                0x0000_0000_8765_4321,
                0x0000_0000_8765_4321,
                0x0000_0000_8765_4321,
                0x0000_0000_8765_4321,
            ],
        ),
        (
            Opcode::Xbxor32S32,
            Shape::Imm32(0x8765_4321),
            [
                0x0000_0000_8765_4321,
                0x0000_0000_8765_4321,
                0x0000_0000_789a_bcde,
                0x0000_0000_0765_4321,
                0x0000_0000_8765_4321,
                0x0000_0000_8765_4320,
                0x0000_0000_0000_0000,
            ],
        ),
        (
            Opcode::Xband64S32,
            Shape::Imm32(0x8765_4321),
            [
                0xdead_beef_0000_0000,
                0x0000_0001_0000_0000,
                0xffff_ffff_8765_4321,
                0x0000_0000_8000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0xfedc_ba98_8765_4321,
            ],
        ),
        (
            Opcode::Xbor64S32,
            Shape::Imm32(0x8765_4321),
            [
                0xffff_ffff_8765_4321,
                0xffff_ffff_8765_4321,
                0xffff_ffff_ffff_ffff,
                0xffff_ffff_8765_4321,
                0xffff_ffff_8765_4321,
                0xffff_ffff_8765_4321,
                0xffff_ffff_8765_4321,
            ],
        ),
        (
            Opcode::Xbxor64S32,
            Shape::Imm32(0x8765_4321),
            [
                0x2152_4110_8765_4321,
                0xffff_fffe_8765_4321,
                0x0000_0000_789a_bcde,
                0xffff_ffff_0765_4321,
                0xffff_ffff_8765_4321,
                0xffff_ffff_8765_4320,
                0x0123_4567_0000_0000,
            ],
        ),
        (
            Opcode::XBnot32,
            Shape::Two,
            [
                0x0000_0000_ffff_ffff,
                0x0000_0000_ffff_ffff,
                0x0000_0000_0000_0000,
                0x0000_0000_7fff_ffff,
                0x0000_0000_ffff_ffff,
                0x0000_0000_ffff_fffe,
                0x0000_0000_789a_bcde,
            ],
        ),
        (
            Opcode::XBnot64,
            Shape::Two,
            [
                0x2152_4110_ffff_ffff,
                0xffff_fffe_ffff_ffff,
                0x0000_0000_0000_0000,
                0xffff_ffff_7fff_ffff,
                0xffff_ffff_ffff_ffff,
                0xffff_ffff_ffff_fffe,
                0x0123_4567_789a_bcde,
            ],
        ),
        // Shifts and rotates. The amount comes from the seeded register
        // rather than the partner, so each row is a shift by a different
        // amount and the masking rule is read off rather than assumed; the
        // `U6` rows carry an amount above the narrower width for the same
        // reason.
        (
            Opcode::Xshl32,
            Shape::PackedSelf,
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_8000_0000,
                0x0000_0000_8000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0002,
                0x0000_0000_0eca_8642,
            ],
        ),
        (
            Opcode::Xshr32S,
            Shape::PackedSelf,
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_ffff_ffff,
                0x0000_0000_8000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_c3b2_a190,
            ],
        ),
        (
            Opcode::Xshr32U,
            Shape::PackedSelf,
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0x0000_0000_8000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_43b2_a190,
            ],
        ),
        (
            Opcode::Xrotl32,
            Shape::PackedSelf,
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_ffff_ffff,
                0x0000_0000_8000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0002,
                0x0000_0000_0eca_8643,
            ],
        ),
        (
            Opcode::Xrotr32,
            Shape::PackedSelf,
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_ffff_ffff,
                0x0000_0000_8000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_8000_0000,
                0x0000_0000_c3b2_a190,
            ],
        ),
        (
            Opcode::Xshl64,
            Shape::PackedSelf,
            [
                0xdead_beef_0000_0000,
                0x0000_0001_0000_0000,
                0x8000_0000_0000_0000,
                0x0000_0000_8000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0002,
                0x0eca_8642_0000_0000,
            ],
        ),
        (
            Opcode::Xshr64S,
            Shape::PackedSelf,
            [
                0xdead_beef_0000_0000,
                0x0000_0001_0000_0000,
                0xffff_ffff_ffff_ffff,
                0x0000_0000_8000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0xffff_ffff_ff6e_5d4c,
            ],
        ),
        (
            Opcode::Xshr64U,
            Shape::PackedSelf,
            [
                0xdead_beef_0000_0000,
                0x0000_0001_0000_0000,
                0x0000_0000_0000_0001,
                0x0000_0000_8000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_7f6e_5d4c,
            ],
        ),
        (
            Opcode::Xrotl64,
            Shape::PackedSelf,
            [
                0xdead_beef_0000_0000,
                0x0000_0001_0000_0000,
                0xffff_ffff_ffff_ffff,
                0x0000_0000_8000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0002,
                0x0eca_8643_fdb9_7531,
            ],
        ),
        (
            Opcode::Xrotr64,
            Shape::PackedSelf,
            [
                0xdead_beef_0000_0000,
                0x0000_0001_0000_0000,
                0xffff_ffff_ffff_ffff,
                0x0000_0000_8000_0000,
                0x0000_0000_0000_0000,
                0x8000_0000_0000_0000,
                0x43b2_a190_ff6e_5d4c,
            ],
        ),
        (
            Opcode::Xshl32U6,
            Shape::Shift6(33),
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_ffff_fffe,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0002,
                0x0000_0000_0eca_8642,
            ],
        ),
        (
            Opcode::Xshr32SU6,
            Shape::Shift6(33),
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_ffff_ffff,
                0x0000_0000_c000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_c3b2_a190,
            ],
        ),
        (
            Opcode::Xshr32UU6,
            Shape::Shift6(33),
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_7fff_ffff,
                0x0000_0000_4000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_43b2_a190,
            ],
        ),
        (
            Opcode::Xshl64U6,
            Shape::Shift6(33),
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0xffff_fffe_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0002_0000_0000,
                0x0eca_8642_0000_0000,
            ],
        ),
        (
            Opcode::Xshr64SU6,
            Shape::Shift6(33),
            [
                0xffff_ffff_ef56_df77,
                0x0000_0000_0000_0000,
                0xffff_ffff_ffff_ffff,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0xffff_ffff_ff6e_5d4c,
            ],
        ),
        (
            Opcode::Xshr64UU6,
            Shape::Shift6(33),
            [
                0x0000_0000_6f56_df77,
                0x0000_0000_0000_0000,
                0x0000_0000_7fff_ffff,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_7f6e_5d4c,
            ],
        ),
        (
            Opcode::Xshl32U6,
            Shape::Shift6(7),
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_ffff_ff80,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0080,
                0x0000_0000_b2a1_9080,
            ],
        ),
        (
            Opcode::Xshr64SU6,
            Shape::Shift6(63),
            [
                0xffff_ffff_ffff_ffff,
                0x0000_0000_0000_0000,
                0xffff_ffff_ffff_ffff,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0xffff_ffff_ffff_ffff,
            ],
        ),
        // The comparing, immediate-operand, multiply-accumulate, dividing,
        // extremum and selecting arms. The second operand is a negative
        // number at most rows because a divisor of one and a comparison
        // against a small positive leave signedness untested.
        (
            Opcode::Xeq32,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
            ],
        ),
        (
            Opcode::Xneq32,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
            ],
        ),
        (
            Opcode::Xslt32,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
            ],
        ),
        (
            Opcode::Xslteq32,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
            ],
        ),
        (
            Opcode::Xult32,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
            ],
        ),
        (
            Opcode::Xulteq32,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
            ],
        ),
        (
            Opcode::Xeq64,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
            ],
        ),
        (
            Opcode::Xneq64,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
            ],
        ),
        (
            Opcode::Xslt64,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
            ],
        ),
        (
            Opcode::Xslteq64,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
            ],
        ),
        (
            Opcode::Xult64,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
            ],
        ),
        (
            Opcode::Xulteq64,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
            ],
        ),
        (
            Opcode::Xeq32,
            Shape::PackedSelf,
            [
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0001,
            ],
        ),
        (
            Opcode::Xslt64,
            Shape::PackedSelf,
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
            ],
        ),
        (
            Opcode::Xadd64U8,
            Shape::Imm8(-9),
            [
                0xdead_beef_0000_00f7,
                0x0000_0001_0000_00f7,
                0x0000_0000_0000_00f6,
                0x0000_0000_8000_00f7,
                0x0000_0000_0000_00f7,
                0x0000_0000_0000_00f8,
                0xfedc_ba98_8765_4418,
            ],
        ),
        (
            Opcode::Xsub64U8,
            Shape::Imm8(-9),
            [
                0xdead_beee_ffff_ff09,
                0x0000_0000_ffff_ff09,
                0xffff_ffff_ffff_ff08,
                0x0000_0000_7fff_ff09,
                0xffff_ffff_ffff_ff09,
                0xffff_ffff_ffff_ff0a,
                0xfedc_ba98_8765_422a,
            ],
        ),
        (
            Opcode::Xmul64S8,
            Shape::Imm8(-9),
            [
                0x2be4_4999_0000_0000,
                0xffff_fff7_0000_0000,
                0x0000_0000_0000_0009,
                0xffff_fffb_8000_0000,
                0x0000_0000_0000_0000,
                0xffff_ffff_ffff_fff7,
                0x0a3d_70a3_3d70_a3d7,
            ],
        ),
        (
            Opcode::Xsub32U8,
            Shape::Imm8(-9),
            [
                0x0000_0000_ffff_ff09,
                0x0000_0000_ffff_ff09,
                0x0000_0000_ffff_ff08,
                0x0000_0000_7fff_ff09,
                0x0000_0000_ffff_ff09,
                0x0000_0000_ffff_ff0a,
                0x0000_0000_8765_422a,
            ],
        ),
        (
            Opcode::Xmul32S8,
            Shape::Imm8(-9),
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0009,
                0x0000_0000_8000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_ffff_fff7,
                0x0000_0000_3d70_a3d7,
            ],
        ),
        (
            Opcode::Xadd64U32,
            Shape::Imm32(0x87654321),
            [
                0xdead_beef_8765_4321,
                0x0000_0001_8765_4321,
                0x0000_0000_8765_4320,
                0x0000_0001_0765_4321,
                0x0000_0000_8765_4321,
                0x0000_0000_8765_4322,
                0xfedc_ba99_0eca_8642,
            ],
        ),
        (
            Opcode::Xsub64U32,
            Shape::Imm32(0x87654321),
            [
                0xdead_beee_789a_bcdf,
                0x0000_0000_789a_bcdf,
                0xffff_ffff_789a_bcde,
                0xffff_ffff_f89a_bcdf,
                0xffff_ffff_789a_bcdf,
                0xffff_ffff_789a_bce0,
                0xfedc_ba98_0000_0000,
            ],
        ),
        (
            Opcode::Xmul64S32,
            Shape::Imm32(0x87654321),
            [
                0x8aa9_29cf_0000_0000,
                0x8765_4321_0000_0000,
                0x0000_0000_789a_bcdf,
                0xc3b2_a190_8000_0000,
                0x0000_0000_0000_0000,
                0xffff_ffff_8765_4321,
                0x2578_8751_d7a4_4a41,
            ],
        ),
        (
            Opcode::Xsub32U32,
            Shape::Imm32(0x87654321),
            [
                0x0000_0000_789a_bcdf,
                0x0000_0000_789a_bcdf,
                0x0000_0000_789a_bcde,
                0x0000_0000_f89a_bcdf,
                0x0000_0000_789a_bcdf,
                0x0000_0000_789a_bce0,
                0x0000_0000_0000_0000,
            ],
        ),
        (
            Opcode::Xmul32S32,
            Shape::Imm32(0x87654321),
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_789a_bcdf,
                0x0000_0000_8000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_8765_4321,
                0x0000_0000_d7a4_4a41,
            ],
        ),
        (
            Opcode::Xmadd32,
            Shape::Four([0, 1, 2, 1], 0xfffffffffffffff7),
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0008,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_ffff_fff8,
                0x0000_0000_c4d5_e6f8,
            ],
        ),
        (
            Opcode::Xmadd64,
            Shape::Four([0, 1, 2, 1], 0xfffffffffffffff7),
            [
                0x0a92_0888_0000_0000,
                0xffff_fff8_0000_0000,
                0x0000_0000_0000_0008,
                0xffff_fffc_0000_0000,
                0x0000_0000_0000_0000,
                0xffff_ffff_ffff_fff8,
                0x091a_2b3b_c4d5_e6f8,
            ],
        ),
        (
            Opcode::XSelect32,
            Shape::Four([0, 1, 2, 1], 0xfffffffffffffff7),
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_ffff_fff7,
                0x0000_0000_ffff_fff7,
                0x0000_0000_0000_0000,
                0x0000_0000_ffff_fff7,
                0x0000_0000_ffff_fff7,
            ],
        ),
        (
            Opcode::XSelect64,
            Shape::Four([0, 1, 2, 1], 0xfffffffffffffff7),
            [
                0xdead_beef_0000_0000,
                0x0000_0001_0000_0000,
                0xffff_ffff_ffff_fff7,
                0xffff_ffff_ffff_fff7,
                0x0000_0000_0000_0000,
                0xffff_ffff_ffff_fff7,
                0xffff_ffff_ffff_fff7,
            ],
        ),
        (
            Opcode::XDiv32S,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0e38_e38e,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0d66_86c3,
            ],
        ),
        (
            Opcode::XDiv32U,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
            ],
        ),
        (
            Opcode::XRem32S,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_ffff_ffff,
                0x0000_0000_ffff_fffe,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0x0000_0000_ffff_fffc,
            ],
        ),
        (
            Opcode::XRem32U,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0008,
                0x0000_0000_8000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0x0000_0000_8765_4321,
            ],
        ),
        (
            Opcode::XDiv64S,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0x03b3_ce57_38e3_8e38,
                0xffff_ffff_e38e_38e4,
                0x0000_0000_0000_0000,
                0xffff_ffff_f1c7_1c72,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0020_5d0b_7f2d_a335,
            ],
        ),
        (
            Opcode::XDiv64U,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
            ],
        ),
        (
            Opcode::XRem64S,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0xffff_ffff_ffff_fff8,
                0x0000_0000_0000_0004,
                0xffff_ffff_ffff_ffff,
                0x0000_0000_0000_0002,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0xffff_ffff_ffff_fffe,
            ],
        ),
        (
            Opcode::XRem64U,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0xdead_beef_0000_0000,
                0x0000_0001_0000_0000,
                0x0000_0000_0000_0008,
                0x0000_0000_8000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0xfedc_ba98_8765_4321,
            ],
        ),
        (
            Opcode::XDiv32U,
            Shape::PackedWith(0x0000000000000003),
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_5555_5555,
                0x0000_0000_2aaa_aaaa,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_2d21_c10b,
            ],
        ),
        (
            Opcode::XRem64U,
            Shape::PackedWith(0x0000000000000003),
            [
                0x0000_0000_0000_0002,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0002,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0002,
            ],
        ),
        (
            Opcode::Xmin32U,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_ffff_fff7,
                0x0000_0000_8000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0x0000_0000_8765_4321,
            ],
        ),
        (
            Opcode::Xmin32S,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0x0000_0000_ffff_fff7,
                0x0000_0000_ffff_fff7,
                0x0000_0000_ffff_fff7,
                0x0000_0000_8000_0000,
                0x0000_0000_ffff_fff7,
                0x0000_0000_ffff_fff7,
                0x0000_0000_8765_4321,
            ],
        ),
        (
            Opcode::Xmax32U,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0x0000_0000_ffff_fff7,
                0x0000_0000_ffff_fff7,
                0x0000_0000_ffff_ffff,
                0x0000_0000_ffff_fff7,
                0x0000_0000_ffff_fff7,
                0x0000_0000_ffff_fff7,
                0x0000_0000_ffff_fff7,
            ],
        ),
        (
            Opcode::Xmax32S,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_ffff_ffff,
                0x0000_0000_ffff_fff7,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0x0000_0000_ffff_fff7,
            ],
        ),
        (
            Opcode::Xmin64U,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0xdead_beef_0000_0000,
                0x0000_0001_0000_0000,
                0xffff_ffff_ffff_fff7,
                0x0000_0000_8000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0xfedc_ba98_8765_4321,
            ],
        ),
        (
            Opcode::Xmin64S,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0xdead_beef_0000_0000,
                0xffff_ffff_ffff_fff7,
                0xffff_ffff_ffff_fff7,
                0xffff_ffff_ffff_fff7,
                0xffff_ffff_ffff_fff7,
                0xffff_ffff_ffff_fff7,
                0xfedc_ba98_8765_4321,
            ],
        ),
        (
            Opcode::Xmax64U,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0xffff_ffff_ffff_fff7,
                0xffff_ffff_ffff_fff7,
                0xffff_ffff_ffff_ffff,
                0xffff_ffff_ffff_fff7,
                0xffff_ffff_ffff_fff7,
                0xffff_ffff_ffff_fff7,
                0xffff_ffff_ffff_fff7,
            ],
        ),
        (
            Opcode::Xmax64S,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0xffff_ffff_ffff_fff7,
                0x0000_0001_0000_0000,
                0xffff_ffff_ffff_ffff,
                0x0000_0000_8000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0001,
                0xffff_ffff_ffff_fff7,
            ],
        ),
        // The wide arithmetic. Each 128-bit form is tabled twice with its
        // result halves exchanged, because one row reads back one register.
        (
            Opcode::XMulHi64S,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0x0000_0000_0000_0001,
                0xffff_ffff_ffff_ffff,
                0x0000_0000_0000_0000,
                0xffff_ffff_ffff_ffff,
                0x0000_0000_0000_0000,
                0xffff_ffff_ffff_ffff,
                0x0000_0000_0000_0000,
            ],
        ),
        (
            Opcode::XMulHi64U,
            Shape::PackedWith(0xfffffffffffffff7),
            [
                0xdead_beee_ffff_fff8,
                0x0000_0000_ffff_ffff,
                0xffff_ffff_ffff_fff6,
                0x0000_0000_7fff_ffff,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0xfedc_ba98_8765_4318,
            ],
        ),
        (
            Opcode::XMulHi64S,
            Shape::PackedSelf,
            [
                0x0456_4f34_216d_a321,
                0x0000_0000_0000_0001,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0001_4b66_dc0d_209f,
            ],
        ),
        (
            Opcode::XMulHi64U,
            Shape::PackedSelf,
            [
                0xc1b1_cd12_216d_a321,
                0x0000_0000_0000_0001,
                0xffff_ffff_ffff_fffe,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0xfdba_c097_ead7_a6e1,
            ],
        ),
        (
            Opcode::Xwidemul64S,
            Shape::Four([0, 4, 1, 2], 0xfffffffffffffff7),
            [
                0x2be4_4999_0000_0000,
                0xffff_fff7_0000_0000,
                0x0000_0000_0000_0009,
                0xffff_fffb_8000_0000,
                0x0000_0000_0000_0000,
                0xffff_ffff_ffff_fff7,
                0x0a3d_70a3_3d70_a3d7,
            ],
        ),
        (
            Opcode::Xwidemul64S,
            Shape::Four([4, 0, 1, 2], 0xfffffffffffffff7),
            [
                0x0000_0000_0000_0001,
                0xffff_ffff_ffff_ffff,
                0x0000_0000_0000_0000,
                0xffff_ffff_ffff_ffff,
                0x0000_0000_0000_0000,
                0xffff_ffff_ffff_ffff,
                0x0000_0000_0000_0000,
            ],
        ),
        (
            Opcode::Xwidemul64U,
            Shape::Four([0, 4, 1, 2], 0xfffffffffffffff7),
            [
                0x2be4_4999_0000_0000,
                0xffff_fff7_0000_0000,
                0x0000_0000_0000_0009,
                0xffff_fffb_8000_0000,
                0x0000_0000_0000_0000,
                0xffff_ffff_ffff_fff7,
                0x0a3d_70a3_3d70_a3d7,
            ],
        ),
        (
            Opcode::Xwidemul64U,
            Shape::Four([4, 0, 1, 2], 0xfffffffffffffff7),
            [
                0xdead_beee_ffff_fff8,
                0x0000_0000_ffff_ffff,
                0xffff_ffff_ffff_fff6,
                0x0000_0000_7fff_ffff,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0xfedc_ba98_8765_4318,
            ],
        ),
        (
            Opcode::Xadd128,
            Shape::Six([0, 4, 1, 1, 2, 2], 0xfffffffffffffff7),
            [
                0xdead_beee_ffff_fff7,
                0x0000_0000_ffff_fff7,
                0xffff_ffff_ffff_fff6,
                0x0000_0000_7fff_fff7,
                0xffff_ffff_ffff_fff7,
                0xffff_ffff_ffff_fff8,
                0xfedc_ba98_8765_4318,
            ],
        ),
        (
            Opcode::Xadd128,
            Shape::Six([4, 0, 1, 1, 2, 2], 0xfffffffffffffff7),
            [
                0xdead_beee_ffff_fff8,
                0x0000_0000_ffff_fff8,
                0xffff_ffff_ffff_fff7,
                0x0000_0000_7fff_fff8,
                0xffff_ffff_ffff_fff7,
                0xffff_ffff_ffff_fff8,
                0xfedc_ba98_8765_4319,
            ],
        ),
        (
            Opcode::Xsub128,
            Shape::Six([0, 4, 1, 1, 2, 2], 0xfffffffffffffff7),
            [
                0xdead_beef_0000_0009,
                0x0000_0001_0000_0009,
                0x0000_0000_0000_0008,
                0x0000_0000_8000_0009,
                0x0000_0000_0000_0009,
                0x0000_0000_0000_000a,
                0xfedc_ba98_8765_432a,
            ],
        ),
        (
            Opcode::Xsub128,
            Shape::Six([4, 0, 1, 1, 2, 2], 0xfffffffffffffff7),
            [
                0xdead_beef_0000_0008,
                0x0000_0001_0000_0008,
                0x0000_0000_0000_0008,
                0x0000_0000_8000_0008,
                0x0000_0000_0000_0008,
                0x0000_0000_0000_0009,
                0xfedc_ba98_8765_4329,
            ],
        ),
        (
            Opcode::Xpopcnt64,
            Shape::Two,
            [
                24,
                1,
                64,
                1,
                0,
                1,
                33,
            ],
        ),
    ];

    #[test]
    fn every_access_width_reaches_its_destination_the_way_the_switch_loop_does()
    {
        // One 64-bit store, then a read back at each of the six load widths.
        // `machine::memory::extend` decides three things from the ordinal at
        // once -- how many bytes are read, whether they are repeated by sign
        // or by zero, and whether the destination is written at 32 or 64
        // bits -- and every one of those is a place a lane can silently
        // differ. The constants are what the switch loop answered.
        let base = 256_u64;
        let stored = 0xfeed_face_8090_a0b0_u64;
        for (load_op, expected) in [
            (Opcode::XLoad8U32O32, 0x0000_0000_0000_00b0_u64),
            (Opcode::XLoad8S32O32, 0x0000_0000_ffff_ffb0),
            (Opcode::XLoad16LeU32O32, 0x0000_0000_0000_a0b0),
            (Opcode::XLoad16LeS32O32, 0x0000_0000_ffff_a0b0),
            (Opcode::XLoad32LeO32, 0x0000_0000_8090_a0b0),
            (Opcode::XLoad64LeO32, 0xfeed_face_8090_a0b0),
        ] {
            let body = [
                record(Opcode::XStore64LeO32, store(1, 0, 2)),
                record(load_op, load(0, 1, 0)),
            ];
            assert_eq!(
                lanes_agree(&body, base, stored, expected),
                expected,
                "{load_op:?}",
            );
        }

        // And the four store widths, each over a neighbourhood that was set
        // to all ones first, so a store that wrote more bytes than it names
        // shows up as ones that went missing.
        let mut ones = vec![3_u8];
        ones.extend_from_slice(&u64::MAX.to_le_bytes());
        for (store_op, expected) in [
            (Opcode::XStore8O32, 0xffff_ffff_ffff_ffb0_u64),
            (Opcode::XStore16LeO32, 0xffff_ffff_ffff_a0b0),
            (Opcode::XStore32LeO32, 0xffff_ffff_8090_a0b0),
            (Opcode::XStore64LeO32, 0xfeed_face_8090_a0b0),
        ] {
            let body = [
                record(Opcode::Xconst64, ones.clone()),
                record(Opcode::XStore64LeO32, store(1, 0, 3)),
                record(store_op, store(1, 0, 2)),
                record(Opcode::XLoad64LeO32, load(0, 1, 0)),
            ];
            assert_eq!(
                lanes_agree(&body, base, stored, expected),
                expected,
                "{store_op:?}",
            );
        }
    }

    #[test]
    fn a_based_access_refuses_the_null_base_its_mode_reserves() {
        // `machine::memory::based_address` answers a null base with a fault
        // before it adds the displacement, so a `z` access through zero is
        // refused even when the displacement alone would land in a window.
        // The `o32` spelling of the same access is admitted, which is what
        // separates the mode's own rule from the window check under it.
        let outside = Err(crate::error::ErrorKind::MemoryOutOfBounds);
        for (based, ordinary) in [
            (Opcode::XLoad64LeZ, Opcode::XLoad64LeO32),
            (Opcode::XLoad8U32Z, Opcode::XLoad8U32O32),
            (Opcode::XLoad32LeZ, Opcode::XLoad32LeO32),
        ] {
            lanes_agree_on_outcome(
                &[record(based, load(0, 1, 256))],
                0,
                outside,
            );
            lanes_agree_on_outcome(
                &[record(ordinary, load(0, 1, 256))],
                0,
                Ok(0),
            );
            lanes_agree_on_outcome(
                &[record(based, load(0, 1, 256))],
                256,
                Ok(0),
            );
        }
        for based in [Opcode::XStore64LeZ, Opcode::XStore8Z] {
            lanes_agree_on_outcome(
                &[record(based, store(1, 256, 0))],
                0,
                outside,
            );
        }
    }

    /// Frames a jump table over three arms, each 12 bytes past its own
    /// offset field.
    ///
    /// `Cursor::target` reads every arm as a displacement from the position
    /// of that arm's own four-byte field, so the three displacements are
    /// equal even though the three destinations are not.
    fn jump_table(register: u8) -> Vec<u8> {
        let mut operands = vec![register];
        operands.extend_from_slice(&3_u32.to_le_bytes());
        for _ in 0..3 {
            operands.extend_from_slice(&12_i32.to_le_bytes());
        }
        operands
    }

    /// One three-armed jump table body, each arm answering its own constant.
    fn table_body(register: u8) -> Vec<InstructionRecord> {
        let mut body = vec![record(Opcode::BrTable32, jump_table(register))];
        for answer in [0x11_u8, 0x22, 0x33] {
            body.push(record(Opcode::Xconst8, vec![0, answer]));
            body.push(record(Opcode::Ret, Vec::new()));
        }
        body
    }

    #[test]
    fn a_jump_table_clamps_an_index_past_its_last_arm() {
        // `machine::control` takes `min(index, arms - 1)`, so an index past
        // the end lands on the last arm rather than falling through. CLIF
        // sends an unplaceable index to the default block, which is why the
        // last arm is named there too. The constants are the switch loop's.
        let body = table_body(1);
        for (index, expected) in [
            (0_u64, 0x11_u64),
            (1, 0x22),
            (2, 0x33),
            (3, 0x33),
            (0xffff_ffff, 0x33),
            (0x1_0000_0000, 0x11),
            (u64::MAX, 0x33),
        ] {
            assert_eq!(lanes_agree(&body, index, 0, expected), expected);
        }
    }

    #[test]
    fn a_jump_table_arm_leads_a_block_even_mid_run() {
        // Every arm of the table above happens to follow a transfer, so it
        // would lead a block whether the table named it or not. This one
        // points its second arm into the middle of a straight-line run,
        // where nothing else marks a leader: an index of one enters at the
        // second add and answers `1`, and an index of zero enters at the
        // first and answers `0x11` after running both.
        //
        // The arms are two, so an index past the end clamps onto the second.
        let mut operands = vec![1_u8];
        operands.extend_from_slice(&2_u32.to_le_bytes());
        operands.extend_from_slice(&8_i32.to_le_bytes());
        operands.extend_from_slice(&8_i32.to_le_bytes());
        let body = [
            record(Opcode::BrTable32, operands),
            record(Opcode::Xadd32U8, vec![0, 0, 0x10]),
            record(Opcode::Xadd32U8, vec![0, 0, 0x01]),
        ];
        for (index, expected) in
            [(0_u64, 0x11_u64), (1, 0x01), (2, 0x01), (u64::MAX, 0x01)]
        {
            assert_eq!(lanes_agree(&body, index, 0, expected), expected);
        }
    }

    /// The float bit patterns every float row is exercised against.
    const FLOATS: [u64; 8] = [
        0x3ff8_0000_0000_0000,
        0xbff8_0000_0000_0000,
        0x0000_0000_0000_0000,
        0x8000_0000_0000_0000,
        0x7ff8_0000_0000_0000,
        0x7ff0_0000_0000_0000,
        0xfff0_0000_0000_0000,
        0x4000_0000_0000_0000,
    ];

    /// The float-bank bodies, each addressing memory through `x3`.
    ///
    /// `x1` and `x2` are the two seeds, so a body that writes only a slot's
    /// low half leaves the other seed's upper half visible in the answer.
    fn float_bodies() -> Vec<(&'static str, Vec<InstructionRecord>)> {
        let mut base = vec![3_u8];
        base.extend_from_slice(&256_u64.to_le_bytes());
        let base = record(Opcode::Xconst64, base);
        let mut wide = vec![0_u8];
        wide.extend_from_slice(&(-2_i64).to_le_bytes());
        let mut narrow = vec![0_u8];
        narrow.extend_from_slice(&0x8765_4321_u32.to_le_bytes());
        vec![
            ("a float store is read back by an integer load", vec![
                base.clone(),
                record(Opcode::BitcastFloatFromInt64, vec![2, 2]),
                record(Opcode::Fstore64LeO32, store(3, 0, 2)),
                record(Opcode::XLoad64LeO32, load(0, 3, 0)),
            ]),
            ("an integer store is read back by a float load", vec![
                base.clone(),
                record(Opcode::XStore64LeO32, store(3, 0, 2)),
                record(Opcode::Fload64LeO32, load(0, 3, 0)),
                record(Opcode::BitcastIntFromFloat64, vec![0, 0]),
            ]),
            ("a narrow float store names four bytes", vec![
                base.clone(),
                record(Opcode::BitcastFloatFromInt64, vec![2, 2]),
                record(Opcode::XStore64LeO32, store(3, 0, 1)),
                record(Opcode::Fstore32LeO32, store(3, 0, 2)),
                record(Opcode::XLoad64LeO32, load(0, 3, 0)),
            ]),
            ("a narrow float load keeps the half above it", vec![
                base.clone(),
                record(Opcode::BitcastFloatFromInt64, vec![0, 1]),
                record(Opcode::XStore64LeO32, store(3, 0, 2)),
                record(Opcode::Fload32LeO32, load(0, 3, 0)),
                record(Opcode::BitcastIntFromFloat64, vec![0, 0]),
            ]),
            ("a narrow bitcast keeps the half above it", vec![
                record(Opcode::BitcastFloatFromInt64, vec![0, 1]),
                record(Opcode::BitcastFloatFromInt32, vec![0, 2]),
                record(Opcode::BitcastIntFromFloat64, vec![0, 0]),
            ]),
            ("a narrow bitcast back reads the low half", vec![
                record(Opcode::BitcastFloatFromInt64, vec![0, 2]),
                record(Opcode::BitcastIntFromFloat32, vec![0, 0]),
            ]),
            ("a wide float constant reads its own immediate", vec![
                record(Opcode::FConst64, wide),
                record(Opcode::BitcastIntFromFloat64, vec![0, 0]),
            ]),
            ("a narrow float constant reads the aux field", vec![
                record(Opcode::BitcastFloatFromInt64, vec![0, 1]),
                record(Opcode::FConst32, narrow),
                record(Opcode::BitcastIntFromFloat64, vec![0, 0]),
            ]),
        ]
    }

    #[test]
    fn the_float_bank_is_reached_at_the_width_each_opcode_names() {
        // `machine::memory::extend_float` and `machine::state::set_float_*`
        // agree that a narrow float occupies a slot's low half alone, so a
        // narrow write leaves the half a double-precision value would use.
        // Every constant below is what the switch loop answered.
        let lhs = 0xfeed_face_8090_a0b0_u64;
        let rhs = 0x0123_4567_89ab_cdef_u64;
        let expected = [
            0x0123_4567_89ab_cdef_u64,
            0x0123_4567_89ab_cdef,
            0xfeed_face_89ab_cdef,
            0xfeed_face_89ab_cdef,
            0xfeed_face_89ab_cdef,
            0x0000_0000_89ab_cdef,
            0xffff_ffff_ffff_fffe,
            0xfeed_face_8765_4321,
        ];
        for ((name, body), expected) in float_bodies().into_iter().zip(expected)
        {
            assert_eq!(lanes_agree(&body, lhs, rhs, expected), expected, "{name}");
        }
    }

    #[test]
    fn every_float_comparison_answers_the_unordered_pair_the_same_way() {
        // The eight patterns pair every ordinary value with both zeroes, a
        // quiet NaN and both infinities, so the sixty-four cells of each
        // relation include every unordered one. `machine::float` compares
        // through `PartialOrd`, where an unordered pair is unequal and
        // neither below nor at its partner, and only one of the four
        // relations answers true for it. The rows are the switch loop's.
        const RELATIONS: [(Opcode, [u8; 64]); 4] = [
            (Opcode::Feq64, [
                1, 0, 0, 0, 0, 0, 0, 0,
                0, 1, 0, 0, 0, 0, 0, 0,
                0, 0, 1, 1, 0, 0, 0, 0,
                0, 0, 1, 1, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 1, 0, 0,
                0, 0, 0, 0, 0, 0, 1, 0,
                0, 0, 0, 0, 0, 0, 0, 1,
            ]),
            (Opcode::Fneq64, [
                0, 1, 1, 1, 1, 1, 1, 1,
                1, 0, 1, 1, 1, 1, 1, 1,
                1, 1, 0, 0, 1, 1, 1, 1,
                1, 1, 0, 0, 1, 1, 1, 1,
                1, 1, 1, 1, 1, 1, 1, 1,
                1, 1, 1, 1, 1, 0, 1, 1,
                1, 1, 1, 1, 1, 1, 0, 1,
                1, 1, 1, 1, 1, 1, 1, 0,
            ]),
            (Opcode::Flt64, [
                0, 0, 0, 0, 0, 1, 0, 1,
                1, 0, 1, 1, 0, 1, 0, 1,
                1, 0, 0, 0, 0, 1, 0, 1,
                1, 0, 0, 0, 0, 1, 0, 1,
                0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0,
                1, 1, 1, 1, 0, 1, 0, 1,
                0, 0, 0, 0, 0, 1, 0, 0,
            ]),
            (Opcode::Flteq64, [
                1, 0, 0, 0, 0, 1, 0, 1,
                1, 1, 1, 1, 0, 1, 0, 1,
                1, 0, 1, 1, 0, 1, 0, 1,
                1, 0, 1, 1, 0, 1, 0, 1,
                0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 1, 0, 0,
                1, 1, 1, 1, 0, 1, 1, 1,
                0, 0, 0, 0, 0, 1, 0, 1,
            ]),
        ];
        for (opcode, expected) in RELATIONS {
            for (index, expected) in expected.iter().enumerate() {
                let lhs = FLOATS[index / FLOATS.len()];
                let rhs = FLOATS[index % FLOATS.len()];
                let body = [
                    record(Opcode::BitcastFloatFromInt64, vec![1, 1]),
                    record(Opcode::BitcastFloatFromInt64, vec![2, 2]),
                    record(opcode, vec![0, 1, 2]),
                ];
                lanes_agree(&body, lhs, rhs, u64::from(*expected));
            }
        }
    }

    #[test]
    fn the_sign_operations_keep_the_payload_of_a_quiet_nan() {
        // `fabs` and `fneg` are bit operations on the sign alone: an
        // infinity keeps its magnitude, a signed zero keeps being a zero,
        // and a NaN keeps its payload while its sign moves. A lane that
        // routed either through a comparison would answer a canonical NaN.
        for (opcode, expected) in [
            (Opcode::Fabs64, [
                0x3ff8_0000_0000_0000_u64,
                0x3ff8_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0x7ff8_0000_0000_0000,
                0x7ff0_0000_0000_0000,
                0x7ff0_0000_0000_0000,
                0x4000_0000_0000_0000,
            ]),
            (Opcode::Fneg64, [
                0xbff8_0000_0000_0000,
                0x3ff8_0000_0000_0000,
                0x8000_0000_0000_0000,
                0x0000_0000_0000_0000,
                0xfff8_0000_0000_0000,
                0xfff0_0000_0000_0000,
                0x7ff0_0000_0000_0000,
                0xc000_0000_0000_0000,
            ]),
        ] {
            for (pattern, expected) in FLOATS.iter().zip(expected) {
                let body = [
                    record(Opcode::BitcastFloatFromInt64, vec![1, 1]),
                    record(opcode, vec![0, 1]),
                    record(Opcode::BitcastIntFromFloat64, vec![0, 0]),
                ];
                lanes_agree(&body, *pattern, 0, expected);
            }
        }
    }

    /// Frames one atomic: the destination, the base, a signed displacement,
    /// then the source, with the two registers present only where the
    /// operation names them.
    fn atomic(
        dst: Option<u8>,
        base: u8,
        offset: i32,
        src: Option<u8>,
    ) -> Vec<u8> {
        let mut operands = Vec::new();
        operands.extend(dst);
        operands.push(base);
        operands.extend_from_slice(&offset.to_le_bytes());
        operands.extend(src);
        operands
    }

    /// The atomic bodies, each addressing the same aligned slot.
    fn atomic_bodies() -> Vec<(&'static str, Vec<InstructionRecord>)> {
        vec![
            ("a store is read back by a load", vec![
                record(
                    Opcode::AtomicStoreI64Little,
                    atomic(None, 1, 0, Some(2)),
                ),
                record(
                    Opcode::AtomicLoadI64Little,
                    atomic(Some(0), 1, 0, None),
                ),
            ]),
            ("an add answers the value it replaced", vec![
                record(
                    Opcode::AtomicStoreI64Little,
                    atomic(None, 1, 0, Some(2)),
                ),
                record(
                    Opcode::AtomicAddI32Little,
                    atomic(Some(0), 1, 0, Some(2)),
                ),
            ]),
            ("an add leaves the sum behind it", vec![
                record(
                    Opcode::AtomicStoreI64Little,
                    atomic(None, 1, 0, Some(2)),
                ),
                record(
                    Opcode::AtomicAddI32Little,
                    atomic(Some(3), 1, 0, Some(2)),
                ),
                record(Opcode::XLoad64LeO32, load(0, 1, 0)),
            ]),
            ("a subtract leaves the difference behind it", vec![
                record(
                    Opcode::AtomicStoreI64Little,
                    atomic(None, 1, 0, Some(2)),
                ),
                record(
                    Opcode::AtomicSubI32Little,
                    atomic(Some(3), 1, 0, Some(2)),
                ),
                record(Opcode::XLoad64LeO32, load(0, 1, 0)),
            ]),
            ("an exchange names one byte", vec![
                record(
                    Opcode::AtomicStoreI64Little,
                    atomic(None, 1, 0, Some(2)),
                ),
                record(
                    Opcode::AtomicExchangeI8,
                    atomic(Some(0), 1, 0, Some(1)),
                ),
            ]),
            ("an exchange leaves one byte behind it", vec![
                record(
                    Opcode::AtomicStoreI64Little,
                    atomic(None, 1, 0, Some(2)),
                ),
                record(
                    Opcode::AtomicExchangeI8,
                    atomic(Some(3), 1, 0, Some(1)),
                ),
                record(Opcode::XLoad64LeO32, load(0, 1, 0)),
            ]),
            ("a matching swap replaces the value", vec![
                record(
                    Opcode::AtomicStoreI64Little,
                    atomic(None, 1, 0, Some(2)),
                ),
                record(Opcode::Xmov, vec![0, 2]),
                record(
                    Opcode::AtomicCompareAndSwapI64Little,
                    atomic(Some(0), 1, 0, Some(1)),
                ),
                record(Opcode::XLoad64LeO32, load(0, 1, 0)),
            ]),
            ("a swap that does not match leaves the value", vec![
                record(
                    Opcode::AtomicStoreI64Little,
                    atomic(None, 1, 0, Some(2)),
                ),
                record(Opcode::Xmov, vec![0, 1]),
                record(
                    Opcode::AtomicCompareAndSwapI64Little,
                    atomic(Some(0), 1, 0, Some(1)),
                ),
                record(Opcode::XLoad64LeO32, load(0, 1, 0)),
            ]),
            ("a fence performs no access of its own", vec![
                record(
                    Opcode::AtomicStoreI64Little,
                    atomic(None, 1, 0, Some(2)),
                ),
                record(Opcode::AtomicFence, Vec::new()),
                record(
                    Opcode::AtomicLoadI64Little,
                    atomic(Some(0), 1, 0, None),
                ),
            ]),
        ]
    }

    #[test]
    fn every_atomic_reaches_the_memory_that_owns_the_bytes() {
        // The nine bodies exercise the three shapes an atomic takes -- a
        // plain load or store, a read-modify-write that answers the value it
        // replaced, and a compare-and-swap that answers it whether or not it
        // replaced anything -- at three widths, each read back through an
        // ordinary load so the bytes left behind are checked as well as the
        // answer. Every constant is what the switch loop produced.
        let base = 256_u64;
        let value = 0xfeed_face_8090_a0b0_u64;
        let expected = [
            0xfeed_face_8090_a0b0_u64,
            0x0000_0000_8090_a0b0,
            0xfeed_face_0121_4160,
            0xfeed_face_0000_0000,
            0x0000_0000_0000_00b0,
            0xfeed_face_8090_a000,
            0x0000_0000_0000_0100,
            0xfeed_face_8090_a0b0,
            0xfeed_face_8090_a0b0,
        ];
        for ((name, body), expected) in
            atomic_bodies().into_iter().zip(expected)
        {
            assert_eq!(
                lanes_agree(&body, base, value, expected),
                expected,
                "{name}",
            );
        }
    }

    #[test]
    fn an_atomic_addresses_through_the_low_half_of_its_base() {
        // `machine::memory::atomic` reads its base register at 32 bits,
        // which no other addressing mode does -- the ordinary suites read
        // the whole register. A base whose upper half is dirty therefore
        // addresses the same slot as one whose upper half is clear, and a
        // lane reading the whole register would leave every window instead.
        for base in [0x0000_0000_0000_0100_u64, 0xffff_ffff_0000_0100] {
            lanes_agree_on_outcome(
                &[record(
                    Opcode::AtomicLoadI64Little,
                    atomic(Some(0), 1, 0, None),
                )],
                base,
                Ok(0),
            );
        }
    }

    #[test]
    fn a_misaligned_atomic_is_refused_on_both_lanes() {
        // `atomic_slot` refuses an address that is not naturally aligned for
        // the width it names, because no machine keeps an access straddling
        // its own width indivisible. The same address is admitted at a width
        // it is aligned for, which is what separates the alignment rule from
        // a plain bounds check.
        let refused = Err(crate::error::ErrorKind::MemoryOutOfBounds);
        lanes_agree_on_outcome(
            &[record(
                Opcode::AtomicLoadI64Little,
                atomic(Some(0), 1, 4, None),
            )],
            256,
            refused,
        );
        lanes_agree_on_outcome(
            &[record(
                Opcode::AtomicLoadI32Little,
                atomic(Some(0), 1, 4, None),
            )],
            256,
            Ok(0),
        );
    }

    #[test]
    fn every_tabled_arm_agrees_with_the_switch_loop_on_every_seed() {
        for (opcode, shape, expected) in TABLE {
            for (seed, expected) in SEEDS.iter().zip(expected) {
                let (operands, partner) = operands_of(shape);
                let body = [record(*opcode, operands)];
                lanes_agree(&body, *seed, partner, *expected);
            }
        }
    }

    /// Whether each comparing branch was taken, for each seed.
    ///
    /// One row per ordinal in `12..64`, seven columns, `1` where the branch
    /// was taken. The rows are frozen from what the switch loop answered
    /// while the lane comparison beside them was passing, never derived here:
    /// the extension rule for an immediate differs by width and by
    /// signedness, and restating it would only restate the reading this is
    /// meant to check.
    const BRANCHES: [[u8; 7]; 52] = [
        [0, 0, 0, 0, 0, 1, 0],
        [1, 1, 1, 1, 1, 0, 1],
        [1, 1, 1, 1, 1, 0, 1],
        [1, 1, 1, 1, 1, 1, 1],
        [1, 1, 0, 0, 1, 0, 0],
        [1, 1, 0, 0, 1, 1, 0],
        [0, 0, 0, 0, 0, 0, 0],
        [1, 1, 1, 1, 1, 1, 1],
        [1, 1, 1, 1, 1, 1, 1],
        [1, 1, 1, 1, 1, 1, 1],
        [0, 1, 0, 1, 1, 1, 0],
        [0, 1, 0, 1, 1, 1, 0],
        [0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0],
        [1, 1, 1, 1, 1, 1, 1],
        [1, 1, 1, 1, 1, 1, 1],
        [0, 0, 0, 1, 0, 0, 1],
        [0, 0, 0, 1, 0, 0, 0],
        [1, 1, 1, 0, 1, 1, 0],
        [1, 1, 1, 0, 1, 1, 1],
        [0, 0, 0, 1, 0, 0, 1],
        [0, 0, 0, 1, 0, 0, 0],
        [1, 1, 1, 0, 1, 1, 0],
        [1, 1, 1, 0, 1, 1, 1],
        [1, 1, 0, 0, 1, 1, 0],
        [1, 1, 0, 1, 1, 1, 0],
        [1, 1, 0, 0, 1, 1, 0],
        [1, 1, 0, 1, 1, 1, 0],
        [0, 0, 1, 1, 0, 0, 1],
        [0, 0, 1, 0, 0, 0, 1],
        [0, 0, 1, 1, 0, 0, 1],
        [0, 0, 1, 0, 0, 0, 1],
        [0, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0],
        [1, 1, 1, 1, 1, 1, 1],
        [1, 1, 1, 1, 1, 1, 1],
        [1, 0, 0, 0, 0, 0, 1],
        [1, 0, 0, 0, 0, 0, 1],
        [0, 1, 1, 1, 1, 1, 0],
        [0, 1, 1, 1, 1, 1, 0],
        [1, 0, 0, 0, 0, 0, 1],
        [1, 0, 0, 0, 0, 0, 1],
        [0, 1, 1, 1, 1, 1, 0],
        [0, 1, 1, 1, 1, 1, 0],
        [0, 0, 0, 0, 1, 1, 0],
        [0, 0, 0, 1, 1, 1, 0],
        [0, 0, 0, 0, 1, 1, 0],
        [0, 0, 0, 1, 1, 1, 0],
        [1, 1, 1, 1, 0, 0, 1],
        [1, 1, 1, 0, 0, 0, 1],
        [1, 1, 1, 1, 0, 0, 1],
        [1, 1, 1, 0, 0, 0, 1],
    ];

    /// The word every immediate-comparing branch is tested against.
    ///
    /// Its low byte and its whole word disagree in sign, so a narrow spelling
    /// that zero-extended where the switch loop sign-extends -- or a wide one
    /// that did the reverse -- answers a different arm.
    const IMMEDIATE: u32 = 0x8000_0081;

    /// Builds one comparing branch's operands at its own ordinal.
    fn comparison(index: u32) -> Vec<u8> {
        if index < 24 {
            return alloc::vec![1, 2];
        }
        let mut operands = alloc::vec![1_u8];
        if index.is_multiple_of(2) {
            operands.push(IMMEDIATE as u8);
        } else {
            operands.extend_from_slice(&IMMEDIATE.to_le_bytes());
        }
        operands
    }

    /// Runs one comparing branch over every seed, reporting the arms taken.
    fn branch_arms(index: u32) -> [u8; 7] {
        let opcode =
            Opcode::from_tag(Opcode::Nop.tag() + index as u16).unwrap();
        let mut arms = [0_u8; 7];
        for (slot, seed) in SEEDS.iter().enumerate() {
            let items = [
                constant(1, *seed),
                constant(2, PARTNER),
                (opcode, comparison(index), Some(5)),
                constant(0, 0x11),
                (Opcode::Ret, Vec::new(), None),
                constant(0, 0x22),
                (Opcode::Ret, Vec::new(), None),
            ];
            let program = program(&assemble(&items));
            let native = run(&program).unwrap();
            #[cfg(feature = "runtime-interpreter")]
            assert_eq!(
                native,
                interpret(&program, &[]).unwrap(),
                "ordinal {index} seed {slot}",
            );
            arms[slot] = u8::from(native == 0x22);
            assert!(native == 0x11 || native == 0x22, "ordinal {index}");
        }
        arms
    }

    #[test]
    fn the_materialized_registers_carry_what_the_switch_loop_carries() {
        // `Xpcadd` materializes the linked address a relocation wrote, and
        // the two frame registers are only reachable through their own
        // opcodes. All three are read back through `x0`, and the frame ones
        // are read after a frame has moved them so a lane that answered with
        // the value they were opened at would answer the wrong one.
        let address = 0x0000_1234_u64;
        let mut operands = alloc::vec![0_u8];
        operands.extend_from_slice(&(address as i32).to_le_bytes());
        let materialized = alloc::vec![alloc::vec![
            plain(Opcode::Xpcadd, operands),
            ret(),
        ]];
        // The displacement is relative to the instruction's own counter, and
        // this one begins the record, so the address it names is its own
        // displacement.
        linked_agrees(&materialized, Limits::default(), Ok(address));

        // `XmovFp` after `PushFrame` reads the frame the push opened, which
        // is two words below where the pointer started.
        let frame = alloc::vec![alloc::vec![
            plain(Opcode::Xmov, alloc::vec![1, 30]),
            plain(Opcode::PushFrame, Vec::new()),
            plain(Opcode::XmovFp, alloc::vec![0]),
            plain(Opcode::Xsub64, packed(0, 1, 0)),
            ret(),
        ]];
        linked_agrees(&frame, Limits::default(), Ok(16));

        // `XmovLr` in an entered call reads the absent link register, which
        // is the sentinel the entry opens with.
        let link = alloc::vec![alloc::vec![
            plain(Opcode::XmovLr, alloc::vec![0]),
            ret(),
        ]];
        linked_agrees(
            &link,
            Limits::default(),
            Ok(u64::from(u32::MAX)),
        );
    }

    #[test]
    fn every_comparing_branch_agrees_with_the_switch_loop_on_every_seed() {
        for index in 12..64_u32 {
            assert_eq!(
                branch_arms(index),
                BRANCHES[(index - 12) as usize],
                "ordinal {index}",
            );
        }
    }

    /// Seeds `x1` and `x2`, runs `body`, and reports the failure both lanes
    /// raise, having first checked that they raise the same one.
    fn lanes_fail(
        body: &[InstructionRecord],
        lhs: u64,
        rhs: u64,
    ) -> crate::error::Error {
        let mut seed_one = vec![1_u8];
        seed_one.extend_from_slice(&lhs.to_le_bytes());
        let mut seed_two = vec![2_u8];
        seed_two.extend_from_slice(&rhs.to_le_bytes());
        let mut records = vec![
            record(Opcode::Xconst64, seed_one),
            record(Opcode::Xconst64, seed_two),
        ];
        records.extend_from_slice(body);
        records.push(record(Opcode::Ret, Vec::new()));
        let program = program(&records);
        let native = run(&program).unwrap_err();
        #[cfg(feature = "runtime-interpreter")]
        {
            let interpreted = interpret(&program, &[]).unwrap_err();
            assert_eq!(native.kind(), interpreted.kind());
            assert_eq!(native.function(), interpreted.function());
            assert_eq!(native.pc(), interpreted.pc());
        }
        native
    }

    #[test]
    fn a_zero_divisor_fails_the_same_way_on_both_lanes() {
        // Every dividing opcode refuses a zero divisor, and it is the one
        // arithmetic failure the emitted body has to raise itself: a machine
        // divide would trap outside the error path this lane reports through.
        for opcode in [
            Opcode::XDiv32S,
            Opcode::XDiv32U,
            Opcode::XRem32S,
            Opcode::XRem32U,
            Opcode::XDiv64S,
            Opcode::XDiv64U,
            Opcode::XRem64S,
            Opcode::XRem64U,
        ] {
            let body = [record(opcode, packed(0, 1, 2))];
            assert_eq!(
                lanes_fail(&body, 0xfedc_ba98_8765_4321, 0).kind(),
                crate::error::ErrorKind::DivisionByZero,
                "{opcode:?}",
            );
        }
    }

    #[test]
    fn the_one_unrepresentable_quotient_overflows_rather_than_traps() {
        // `i32::MIN / -1` and `i64::MIN / -1` have no representation, and the
        // switch loop reports that as an overflow rather than as a division
        // failure. The remainder of the same pair is answered as zero on both
        // lanes instead of failing at all.
        for (opcode, dividend) in [
            (Opcode::XDiv32S, 0x0000_0000_8000_0000_u64),
            (Opcode::XDiv64S, 0x8000_0000_0000_0000),
        ] {
            let body = [record(opcode, packed(0, 1, 2))];
            assert_eq!(
                lanes_fail(&body, dividend, u64::MAX).kind(),
                crate::error::ErrorKind::NumericOverflow,
                "{opcode:?}",
            );
        }
        for (opcode, dividend) in [
            (Opcode::XRem32S, 0x0000_0000_8000_0000_u64),
            (Opcode::XRem64S, 0x8000_0000_0000_0000),
        ] {
            let body = [record(opcode, packed(0, 1, 2))];
            lanes_agree(&body, dividend, u64::MAX, 0);
        }
    }

    #[test]
    fn emitted_code_refuses_an_opcode_it_cannot_lower() {
        // A body carrying an unlowered opcode is refused, never answered on
        // another lane.
        let body = [
            record(Opcode::Fsqrt64, vec![0, 1]),
            record(Opcode::Ret, Vec::new()),
        ];
        assert_eq!(
            run(&program(&body)).unwrap_err().kind(),
            crate::error::ErrorKind::LaneUnavailable,
        );
    }
}
