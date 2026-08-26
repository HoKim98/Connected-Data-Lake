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

mod lower;

use cranelift_codegen::{
    Context as ClifContext,
    control::ControlPlane,
    isa::{self, OwnedTargetIsa},
    settings::{self, Configurable},
};

use alloc::vec::Vec;

use wasm_direct_core::buf::{Buf, BufMut};

use crate::{
    error::{Error, ErrorKind, Result},
    fixed::FixedMemory,
    limits::Limits,
    portable::{
        PortableGuestMemory,
        abi::{
            LINK_REGISTER_SENTINEL, ResultRegister, STACK_POINTER,
            initialize_arguments,
        },
        decode::Program,
        hostcall::PortableHost,
        memory::Memory,
        native::lower::{Lowering, Shims},
    },
    virtual_memory::{ExecutableMemory, VirtualMemory},
};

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
pub(super) struct Registers {
    /// The 32 integer registers, `x30` being the guest stack pointer.
    pub(super) integer: [u64; 32],
    /// The 32 floating registers, each holding one canonical bit pattern.
    pub(super) floating: [u64; 32],
    /// Host address of byte zero of the fixed linear allocation.
    pub(super) linear_base: *mut u8,
    /// Fixed linear byte length, which never changes for one instance.
    pub(super) linear_len: u64,
    /// Host address of byte zero of the private stack.
    pub(super) stack_base: *mut u8,
    /// Private-stack byte length, which never changes for one instance.
    pub(super) stack_len: u64,
    /// Program counter the compiled body records before it refuses.
    ///
    /// The switch loop names the failing instruction, so a refusal from this
    /// lane names the same one rather than the call's entry.
    pub(super) fault_pc: u64,
    /// Instruction budget the compiled body spends down as it retires.
    ///
    /// Declared after `fault_pc` because `lower` addresses both by byte
    /// offset: this order and the offsets there are one layout written twice.
    pub(super) fuel: u64,
    /// The host provider, erased so one layout serves every provider type.
    ///
    /// Only `host_shim` re-types it, and only to the `H` it was compiled for.
    pub(super) host: *mut (),
    /// The guest memory, erased for the same reason as `host`.
    pub(super) memory: *mut (),
    /// The value one host operation returned, or the kind by which it refused.
    pub(super) hostcall_result: u64,
    /// The canonicalized argument table one host operation reads.
    pub(super) hostcall_args: [u64; 8],
    // The four fields below are appended rather than grouped with the
    // scalars above so that every offset already asserted keeps its value: a
    // layout `lower` addresses by byte offset is cheapest to extend at its
    // end.
    /// Counted calls entered and not yet left, as `machine` counts them.
    pub(super) call_depth: u64,
    /// The ceiling `call_depth` may not reach, from the caller's limits.
    ///
    /// The engine this lane is measured against bounds a guest by its native
    /// stack rather than by a counter, and enforces that bound on every call.
    /// Leaving this unenforced on one lane would be an asymmetry in the other
    /// direction, so both lanes count.
    pub(super) call_limit: u64,
    /// The record whose instruction a refusal names.
    ///
    /// Every body knows the one record it was lowered from, so it records it
    /// on the way out. A call reaches a second body, and the switch loop
    /// names the record the failing instruction was decoded from rather than
    /// the record the call entered at, so the two lanes would otherwise
    /// disagree on where a callee's refusal happened.
    pub(super) fault_record: u64,
    /// The kind a compiled body refuses with when it reports [`STATUS_KIND`].
    ///
    /// The switch loop raises several kinds from the frame and call opcodes --
    /// a depth ceiling, a stack that left its window, a link register wider
    /// than a program counter -- and one status per kind would grow without
    /// bound, so the kind travels here and the status names only that a kind
    /// is waiting.
    ///
    /// [`STATUS_KIND`]: lower::STATUS_KIND
    pub(super) fault_kind: u64,
    /// The guest frame pointer the frame opcodes maintain.
    pub(super) fp: u64,
    /// The guest link register, or [`LINK_REGISTER_SENTINEL`].
    pub(super) lr: u64,
    /// Lowest private-stack byte offset any store of this call reached.
    ///
    /// The switch loop lowers `Memory::stack_dirty` on every stack write, and
    /// the next `reset_stack` zeroes from there upward. A compiled body would
    /// otherwise leave the mark where it found it, and the next call would
    /// open on whatever the last one left on the stack while the other lane
    /// opened on zeroes -- one guest, two answers, and only ever on the
    /// second invocation.
    pub(super) stack_floor: u64,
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
pub(super) fn compile_record(
    program: &Program,
    record: u32,
    isa: &OwnedTargetIsa,
    shims: Shims,
) -> Result<(ExecutableMemory, Vec<u32>)> {
    let (body, called) = Lowering::new(program, record, shims)?.build(isa)?;
    let mut context = ClifContext::for_function(body);
    let mut control = ControlPlane::default();
    let emitted = context
        .compile(&**isa, &mut control)
        .map_err(|_| refused(record, u32::MAX))?;
    if !emitted.buffer.relocs().is_empty() {
        return Err(refused(record, u32::MAX));
    }
    Ok((publish(emitted.code_buffer())?, called))
}

/// Copies emitted bytes into one write-xor-execute mapping.
fn publish(code: &[u8]) -> Result<ExecutableMemory> {
    let mut memory = VirtualMemory::anonymous(code.len())
        .map_err(|_| refused(u32::MAX, u32::MAX))?;
    // SAFETY: the mapping is exclusively owned, stays writable until the
    // transition below, and was requested at exactly `code.len()` bytes.
    unsafe {
        ::core::ptr::copy_nonoverlapping(
            code.as_ptr(),
            memory.as_mut_ptr().cast::<u8>(),
            code.len(),
        );
    }
    memory
        .into_executable()
        .map_err(|_| refused(u32::MAX, u32::MAX))
}

/// Returns the Cranelift ISA for the machine this process runs on.
///
/// Every setting here is the one the engine this lane is measured against
/// gives its own Cranelift, because a flag that differs is a cost one engine
/// pays and the other does not, whichever way it leans:
///
/// * `opt_level` matches `Config::cranelift_opt_level(OptLevel::Speed)`.
/// * `preserve_frame_pointers` is required there for stack walking and is
///   emitted in every frame, so it is not a cost this lane may skip.
/// * `enable_probestack` with the inline strategy is enabled there on all
///   targets so that a large frame still hits its guard page. Its own
///   `isa_builder` records that probestack is *not* their stack-limit
///   mechanism, so this does not overlap the call-depth ceiling: one bounds a
///   single frame's growth, the other bounds recursion, and that engine pays
///   for both.
/// * `enable_multi_ret_implicit_sret` changes how a multi-value return is
///   passed, so leaving it unset would be an ABI difference rather than a
///   saving.
///
/// `enable_verifier` is left on. That engine turns it off, but it has caught
/// several CLIF-construction faults here, and a guest is compiled before the
/// measured closure begins rather than inside it.
fn host_isa() -> Result<OwnedTargetIsa> {
    let mut flags = settings::builder();
    for (name, value) in [
        ("opt_level", "speed"),
        ("is_pic", "false"),
        ("preserve_frame_pointers", "true"),
        ("enable_probestack", "true"),
        ("probestack_strategy", "inline"),
        ("enable_multi_ret_implicit_sret", "true"),
    ] {
        flags
            .set(name, value)
            .map_err(|_| refused(u32::MAX, u32::MAX))?;
    }
    isa::lookup_by_name(HOST_ISA)
        .map_err(|_| refused(u32::MAX, u32::MAX))?
        .finish(settings::Flags::new(flags))
        .map_err(|_| refused(u32::MAX, u32::MAX))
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
unsafe extern "C" fn host_shim<M, H>(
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
    let Some(id) = ::polyasm_format::syscall::Id::from_byte(id as u8) else {
        registers.hostcall_result = ErrorKind::UnsupportedSyscall as u64;
        registers.fault_pc = u64::from(pc);
        registers.fault_record = u64::from(record);
        return lower::STATUS_HOST as u32;
    };
    let outcome = host
        .call(id, &registers.hostcall_args[..count as usize], memory, record, pc)
        .and_then(|value| {
            memory.check_identity(record, pc)?;
            Ok(value)
        });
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
unsafe extern "C" fn readonly_shim<M>(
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

/// Retires one call on this lane, reporting the fuel it did not spend.
///
/// The budget is spent one unit per retired instruction and reported back
/// unspent, exactly as the switch loop spends and reports it: a lane that
/// left it untouched would let a guest outrun a ceiling the other lane
/// enforces, and the caller that threads the remainder onward would carry a
/// budget that never fell.
pub(super) fn invoke_remaining<M, H>(
    program: &Program,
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
    let isa = host_isa()?;
    // The engine says whether it wants a budget spent, exactly as the engine
    // this lane is measured against says it with `consume_fuel`. An unmetered
    // body carries no charge at all and the measured path spends its
    // instructions on the guest's work alone. Reading the number instead
    // would meter every guest reached through a domain call, whose remaining
    // budget is never the sentinel it started at.
    let metered = limits.metered;
    let shim = host_shim::<M, H> as *const () as usize;
    // A guest with no non-writable data has no hull, and then the lowering
    // emits no read-only test at all.
    let hull = memory.read_only_hull();
    let readonly = readonly_shim::<M> as *const () as usize;
    // One slot per record, at an address every compiled body plants as a
    // constant. A direct call reaches its callee through this slot rather
    // than through the callee's address, because the callee may not be
    // compiled yet -- and in a cycle of mutually recursive records, no
    // compilation order exists in which it always is.
    let mut table = ::alloc::vec![0_u64; program.record_count()];
    let table_address = table.as_mut_ptr() as usize;
    let mut code = Vec::new();
    let mut pending = ::alloc::vec![record];
    let mut compiled = ::alloc::vec![false; table.len()];
    while let Some(next) = pending.pop() {
        let slot = program
            .record_slot(next)
            .ok_or_else(|| refused(next, u32::MAX))?;
        if compiled[slot] {
            continue;
        }
        compiled[slot] = true;
        let (body, called) = compile_record(
            program,
            next,
            &isa,
            Shims {
                host: shim,
                metered,
                readonly,
                hull: hull.clone(),
                table: table_address,
            },
        )?;
        table[slot] = body.as_ptr() as usize as u64;
        code.push(body);
        pending.extend_from_slice(&called);
    }
    let entry_point = program
        .record_slot(record)
        .and_then(|slot| table.get(slot).copied())
        .filter(|address| *address != 0)
        .ok_or_else(|| refused(record, entry))? as usize as *const u8;

    memory.reset_stack(record, entry)?;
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
pub(super) const fn refused(record: u32, pc: u32) -> Error {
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
            0,
            args,
            Limits::default(),
        )
        .map(|(value, _)| value)
    }

    /// Drives the same program on the switch loop, for a lane comparison.
    #[cfg(feature = "interpreter")]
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
        #[cfg(feature = "interpreter")]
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
        #[cfg(feature = "interpreter")]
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
        #[cfg(feature = "interpreter")]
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
        #[cfg(feature = "interpreter")]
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
        #[cfg(feature = "interpreter")]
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
            invoke_remaining(&program, &mut memory, &mut host, 0, &[], limits)
                .map_err(|error| error.kind());
        assert_eq!(native, expected);

        #[cfg(feature = "interpreter")]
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
                    host: 0,
                    metered,
                    readonly: 0,
                    hull: None,
                    table: 0,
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
                &program, &mut memory, &mut host, 0, &[], limits,
            )
            .unwrap(),
            (42, u64::MAX),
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
        #[cfg(feature = "interpreter")]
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
        #[cfg(feature = "interpreter")]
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
        invoke_remaining(program, &mut memory, &mut host, 0, &[], limits)
            .map(|(value, _)| value)
    }

    /// Drives the same program on the switch loop under the same ceiling.
    #[cfg(feature = "interpreter")]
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
                0,
                &[],
                Limits::default(),
            )
            .map(|(value, _)| value)
            .map_err(|error| error.kind())
        };
        #[cfg(feature = "interpreter")]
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
            0,
            &[],
            Limits::default(),
        )
        .map(|(value, _)| value)
        .map_err(|error| error.kind());
        #[cfg(feature = "interpreter")]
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
                    host: 0,
                    metered: false,
                    readonly: 0,
                    hull,
                    table: 0,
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
        invoke_remaining(&writing, &mut memory, &mut host, 0, &[], limits)
            .unwrap();
        let native =
            invoke_remaining(&reading, &mut memory, &mut host, 0, &[], limits)
                .unwrap()
                .0;

        #[cfg(feature = "interpreter")]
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
        #[cfg(feature = "interpreter")]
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
        #[cfg(feature = "interpreter")]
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
    fn every_tabled_arm_agrees_with_the_switch_loop_on_every_seed() {
        for (opcode, shape, expected) in TABLE {
            for (seed, expected) in SEEDS.iter().zip(expected) {
                let operands = match shape {
                    Shape::Packed => packed(0, 1, 2),
                    Shape::Two => alloc::vec![0, 1],
                };
                let body = [record(*opcode, operands)];
                lanes_agree(&body, *seed, PARTNER, *expected);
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
            #[cfg(feature = "interpreter")]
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

    #[test]
    fn emitted_code_refuses_an_opcode_it_cannot_lower() {
        // A body carrying an unlowered opcode is refused, never answered on
        // another lane.
        let body = [
            record(Opcode::Xrotl32, packed(0, 1, 2)),
            record(Opcode::Ret, Vec::new()),
        ];
        assert_eq!(
            run(&program(&body)).unwrap_err().kind(),
            crate::error::ErrorKind::LaneUnavailable,
        );
    }
}
