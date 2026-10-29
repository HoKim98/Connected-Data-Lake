// SPDX-License-Identifier: GPL-2.0-or-later
//! Linux admission and invocation of statically checked signal transitions.

use core::{
    alloc::Layout,
    ffi::c_void,
    marker::PhantomData,
    mem,
    ptr::{self, NonNull},
};
use kernel::{
    alloc::{
        allocator::KVmalloc, flags::GFP_KERNEL_ACCOUNT, Allocator, KVVec,
        NumaNode,
    },
    bindings,
    prelude::*,
    sync::{
        atomic::{Acquire, Atomic, Full},
        rcu,
    },
    types::Opaque,
    uaccess::{UserPtr, UserSlice},
};

#[allow(unreachable_pub)]
mod abi;
mod circuit;
mod memory;
#[path = "../../polytime-plugin-signal/src/engine.rs"]
#[allow(unreachable_pub)]
mod signal;
#[path = "../src/types.rs"]
#[allow(unreachable_pub)]
mod types;
use abi::{Operations as sigbpf_ops, Step};

module! {
    type: SigBpf,
    name: "sigbpf",
    authors: ["sigBPF contributors"],
    description: "Static signal admission for BPF device transitions",
    license: "GPL",
}

// The function fields have the C BTF representation. A kernel-owned instance
// holds null members where an operation is absent, so invocation reads these
// fields as Option<Step> through raw pointers, one field at a time.
static CHANNELS: [Atomic<usize>; 65536] = [const { Atomic::new(0) }; 65536];

struct KernelMemory;

// SAFETY: KVmalloc provides the requested layout and exclusive ownership.
// Admission releases each allocation with its original layout exactly once.
unsafe impl signal::Memory for KernelMemory {
    fn allocate(&self, layout: Layout) -> Option<NonNull<u8>> {
        KVmalloc::alloc(layout, GFP_KERNEL_ACCOUNT, NumaNode::NO_NODE)
            .ok()
            .map(NonNull::cast)
    }

    unsafe fn release(&self, allocation: NonNull<u8>, layout: Layout) {
        // SAFETY: The caller transfers the original allocation and layout.
        unsafe { KVmalloc::free(allocation, layout) };
    }

    fn checkpoint(&self) -> bool {
        // SAFETY: Admission runs in sleepable process context with no spinlock
        // or RCU read-side lock held.
        unsafe { bindings::__cond_resched() };
        !kernel::current!().signal_pending()
    }
}

unsafe fn member_offset(
    t: *const bindings::btf_type,
    member: *const bindings::btf_member,
) -> u32 {
    // SAFETY: BPF supplies live BTF descriptors for the duration of its
    // callback.
    unsafe {
        ((*member).offset
            & if (*t).info >> 31 != 0 {
                0xffffff
            } else {
                u32::MAX
            })
            / 8
    }
}

unsafe extern "C" fn check_member(
    t: *const bindings::btf_type,
    member: *const bindings::btf_member,
    program: *const bindings::bpf_prog,
) -> i32 {
    // SAFETY: BPF owns these immutable descriptors throughout admission.
    let offset = unsafe { member_offset(t, member) };
    let rule = match offset {
        0 => types::Rule::hold(),
        8 => types::Rule::paired(),
        24 => types::Rule {
            projection_count: 1,
            ..types::Rule::default()
        },
        _ => return EINVAL.to_errno(),
    };
    // SAFETY: BPF retains the immutable program during this callback. The
    // general member establishes a total circuit here; registration binds its
    // device-specific relations to the actual program retained by the map.
    unsafe { admit_program(program, &[rule]) }
}

unsafe fn admit_program(
    program: *const bindings::bpf_prog,
    rules: &[types::Rule],
) -> i32 {
    // SAFETY: The caller retains this immutable program throughout admission.
    match unsafe { program_outcome(program, rules, None) } {
        Ok(outcome) => match outcome.status {
            0 => 0,
            3 => E2BIG.to_errno(),
            4 => EINVAL.to_errno(),
            _ => EACCES.to_errno(),
        },
        Err(error) => error.to_errno(),
    }
}

unsafe fn program_outcome(
    program: *const bindings::bpf_prog,
    rules: &[types::Rule],
    circuit: Option<(&[types::Gate], &[u32; 64])>,
) -> Result<types::Outcome> {
    // SAFETY: The caller retains the program through this synchronous call.
    unsafe { program_operation(program, rules, circuit, &mut |_| true) }
}

unsafe fn program_operation(
    program: *const bindings::bpf_prog,
    rules: &[types::Rule],
    circuit: Option<(&[types::Gate], &[u32; 64])>,
    emit: &mut dyn FnMut(signal::Circuit<'_>) -> bool,
) -> Result<types::Outcome> {
    // SAFETY: The caller retains a live, immutable BPF program throughout.
    let (length, image) = unsafe {
        if (*program).sleepable() != 0 {
            return Err(EINVAL);
        }
        // Named BTF functions permit later freplace attachments. This scalar
        // interface admits fixed instruction images; composed instrumentation
        // must enter through the same signal analysis as its transition.
        if (*(*program).aux).func_info_cnt != 0 {
            return Err(Error::from_errno(-(bindings::EOPNOTSUPP as i32)));
        }
        (
            (*program).len as usize,
            ptr::addr_of!((*program).__bindgen_anon_2).cast::<u8>(),
        )
    };
    if length == 0 || length > 65536 {
        return Err(E2BIG);
    }
    // SAFETY: bpf_prog stores len bpf_insn entries in its trailing union.
    // The checked length bounds the multiplication and slice size.
    let image = unsafe { core::slice::from_raw_parts(image, length * 8) };
    let mut linked = KVVec::new();
    // SAFETY: The held program owns the finalized subprogram descriptors.
    // jit_subprogs stores a function index in call.imm and the old relative
    // displacement in call.off. Reconstruct the ordinary eBPF call from the
    // retained function's start, without interpreting a JIT address as code.
    let functions = unsafe { (*(*program).aux).func_cnt as usize };
    let image = if functions != 0 {
        if linked.extend_from_slice(image, GFP_KERNEL_ACCOUNT).is_err() {
            return Err(ENOMEM);
        }
        for (index, instruction) in linked.chunks_exact_mut(8).enumerate() {
            if instruction[0] != 0x85 || instruction[1] != 0x10 {
                continue;
            }
            let function = i32::from_le_bytes([
                instruction[4],
                instruction[5],
                instruction[6],
                instruction[7],
            ]);
            if function < 0 || function as usize >= functions {
                return Err(EINVAL);
            }
            // SAFETY: The index is within the immutable auxiliary function
            // array, whose elements remain owned by the held main program.
            let start = unsafe {
                let table = (*(*program).aux).func;
                if table.is_null() {
                    return Err(EINVAL);
                }
                let function = *table.add(function as usize);
                if function.is_null() || (*function).blinded() != 0 {
                    return Err(EACCES);
                }
                (*(*function).aux).subprog_start as usize
            };
            if start >= length {
                return Err(EINVAL);
            }
            let displacement = start as i32 - index as i32 - 1;
            let stored = i16::from_le_bytes([instruction[2], instruction[3]]);
            if stored != displacement as i16 {
                return Err(EINVAL);
            }
            instruction[2..4].fill(0);
            instruction[4..8].copy_from_slice(&displacement.to_le_bytes());
        }
        linked.as_slice()
    } else {
        image
    };
    let outcome = match circuit {
        Some((gates, outputs)) => signal::equivalent_circuit_with(
            image,
            gates,
            outputs,
            rules,
            types::Options::default(),
            &KernelMemory,
        ),
        None => signal::synthesize_with(
            image,
            rules,
            types::Options::default(),
            &KernelMemory,
            emit,
        ),
    };
    if kernel::current!().signal_pending() {
        return Err(EINTR);
    }
    Ok(outcome)
}

struct Program(*mut bindings::bpf_prog);

impl Drop for Program {
    fn drop(&mut self) {
        // SAFETY: A successful bpf_prog_get_type_dev transfers one reference.
        unsafe { bindings::bpf_prog_put(self.0) };
    }
}

unsafe fn init_rules(
    destination: *mut sigbpf_ops,
    source: *const sigbpf_ops,
) -> i32 {
    // SAFETY: BPF holds its map initialization mutex and both complete data
    // buffers. The previous transition member has replaced its source fd with
    // the ID of the program retained by the map. Only integer fields are read.
    unsafe {
        let fd = (*destination).rule_reserved;
        (*destination).rule_reserved = 0;
        let count = (*source).rule_count as usize;
        if count > types::MAX_RULES || (*source).rule_reserved != 0 {
            return EINVAL.to_errno();
        }
        let id = ptr::addr_of!((*source).transition).cast::<u64>().read();
        if id == 0 {
            return if count == 0 { 1 } else { EINVAL.to_errno() };
        }
        if count == 0 || fd == 0 {
            return EINVAL.to_errno();
        }
        let program = bindings::bpf_prog_get_type_dev(
            fd,
            bindings::bpf_prog_type_BPF_PROG_TYPE_STRUCT_OPS,
            false,
        );
        let program = match kernel::error::from_err_ptr(program) {
            Ok(program) => Program(program),
            Err(error) => return error.to_errno(),
        };
        // The ID comparison closes the fd-replacement race between our
        // callback and the upstream map's reference acquisition. The map's
        // retained reference keeps that ID unique throughout this operation.
        if u64::from((*(*program.0).aux).id) != id {
            return EINVAL.to_errno();
        }
        // A generated circuit carries the source program's retained ID into
        // registration. Close the interval between export and map insertion.
        if (*source).reserved != 0 && u64::from((*source).reserved) != id {
            return EINVAL.to_errno();
        }
        let rules = core::slice::from_raw_parts(
            ptr::addr_of!((*source).rules).cast::<types::Rule>(),
            count,
        );
        let status = admit_program(program.0, rules);
        if status != 0 {
            return status;
        }
        (*destination).rule_count = count as u32;
        1
    }
}

unsafe extern "C" fn access(
    offset: i32,
    size: i32,
    kind: bindings::bpf_access_type,
    program: *const bindings::bpf_prog,
    info: *mut bindings::bpf_insn_access_aux,
) -> bool {
    if !(0..40).contains(&offset)
        || ![1, 2, 4, 8].contains(&size)
        || kind != bindings::bpf_access_type_BPF_READ
        || offset % size != 0
    {
        return false;
    }
    // SAFETY: These descriptors and output storage are supplied by BPF. The
    // checks match the read-only tracing context before BTF field resolution.
    unsafe { bindings::btf_ctx_access(offset, size, kind, program, info) }
}

unsafe extern "C" fn init_btf(_: *mut bindings::btf) -> i32 {
    0
}

unsafe extern "C" fn init_member(
    t: *const bindings::btf_type,
    member: *const bindings::btf_member,
    destination: *mut c_void,
    source: *const c_void,
) -> i32 {
    // SAFETY: BPF supplies buffers sized and aligned for sigbpf_ops, under
    // exclusive initialization. Only integer fields are read from user data.
    unsafe {
        match member_offset(t, member) {
            16 => {
                let channel = (*source.cast::<sigbpf_ops>()).channel;
                if channel > 65535 {
                    return EINVAL.to_errno();
                }
                (*destination.cast::<sigbpf_ops>()).channel = channel;
                1
            }
            20 => {
                (*destination.cast::<sigbpf_ops>()).reserved =
                    (*source.cast::<sigbpf_ops>()).reserved;
                1
            }
            24 => {
                let fd = source.cast::<u8>().add(24).cast::<u64>().read();
                if fd > i32::MAX as u64 {
                    return EINVAL.to_errno();
                }
                // Carry only an integer fd to the following member callback;
                // upstream owns program acquisition and all failure cleanup.
                (*destination.cast::<sigbpf_ops>()).rule_reserved = fd as u32;
                0
            }
            32 => init_rules(destination.cast(), source.cast()),
            36 => 1,
            40 => {
                let source = source.cast::<sigbpf_ops>();
                let count = (*source).rule_count as usize;
                if count > types::MAX_RULES {
                    return EINVAL.to_errno();
                }
                let rules =
                    ptr::addr_of!((*source).rules).cast::<types::Rule>();
                let unused = core::slice::from_raw_parts(
                    rules.add(count).cast::<u8>(),
                    (types::MAX_RULES - count) * mem::size_of::<types::Rule>(),
                );
                if unused.iter().any(|byte| *byte != 0) {
                    return EINVAL.to_errno();
                }
                ptr::copy_nonoverlapping(
                    rules,
                    ptr::addr_of_mut!(
                        (*destination.cast::<sigbpf_ops>()).rules
                    )
                    .cast::<types::Rule>(),
                    count,
                );
                1
            }
            _ => 0,
        }
    }
}

unsafe extern "C" fn register(
    data: *mut c_void,
    _: *mut bindings::bpf_link,
) -> i32 {
    // SAFETY: BPF has completed all member initialization and keeps the
    // allocation alive until unregister has returned.
    let channel = unsafe { (*data.cast::<sigbpf_ops>()).channel } as usize;
    let Some(slot) = CHANNELS.get(channel) else {
        return EINVAL.to_errno();
    };
    match slot.cmpxchg(0, data.expose_provenance(), Full) {
        Ok(_) => 0,
        Err(_) => EBUSY.to_errno(),
    }
}

unsafe extern "C" fn unregister(data: *mut c_void, _: *mut bindings::bpf_link) {
    // SAFETY: BPF retains this allocation through the entire callback.
    let channel = unsafe { (*data.cast::<sigbpf_ops>()).channel } as usize;
    if let Some(slot) = CHANNELS.get(channel) {
        let _ = slot.cmpxchg(data.expose_provenance(), 0, Full);
    }
    // SAFETY: This callback runs in process context outside an RCU read-side
    // critical section. The grace period drains channel acquisitions; retained
    // commands own a separate map reference through their final output store.
    unsafe { bindings::synchronize_rcu() };
}

struct Invocation<'a> {
    step: Step,
    operations: NonNull<sigbpf_ops>,
    _guard: rcu::Guard,
    _retained: PhantomData<&'a RetainedInvocation>,
}

impl Invocation<'_> {
    fn new(channel: u32, member: u32) -> Result<Self> {
        let offset = match member {
            0 => 0,
            1 => 8,
            2 => 24,
            _ => return Err(EINVAL),
        };
        let slot = CHANNELS.get(channel as usize).ok_or(EINVAL)?;
        let guard = rcu::read_lock();
        let operations =
            ptr::with_exposed_provenance_mut::<sigbpf_ops>(slot.load(Acquire));
        if operations.is_null() {
            return Err(ENODEV);
        }
        // SAFETY: RCU retains the immutable BPF allocation. Acquire observes
        // initialized fields; every non-null member has the five-word ABI.
        let step = unsafe {
            operations
                .cast::<u8>()
                .add(offset)
                .cast::<Option<Step>>()
                .read()
        }
        .ok_or(ENODEV)?;
        Ok(Self {
            step,
            operations: NonNull::new(operations).ok_or(ENODEV)?,
            _guard: guard,
            _retained: PhantomData,
        })
    }

    fn retain(self) -> Result<RetainedInvocation> {
        // SAFETY: The RCU guard protects the registered struct_ops data while
        // get acquires its map reference. That reference owns the immutable
        // members, trampolines and programs across a command's scheduling gaps.
        if !unsafe { bindings::bpf_struct_ops_get(self.operations.as_ptr().cast()) } {
            return Err(ENODEV);
        }
        Ok(RetainedInvocation {
            operations: self.operations,
            step: self.step,
        })
    }

    fn call(&self, arguments: [u64; 5]) -> u64 {
        // SAFETY: The owned RCU guard retains the trampoline through this
        // non-sleepable call and prevents transfer to another task.
        unsafe {
            (self.step)(
                arguments[0],
                arguments[1],
                arguments[2],
                arguments[3],
                arguments[4],
            )
        }
    }
}

struct RetainedInvocation {
    operations: NonNull<sigbpf_ops>,
    step: Step,
}

impl RetainedInvocation {
    fn scope(&self) -> Invocation<'_> {
        Invocation {
            step: self.step,
            operations: self.operations,
            _guard: rcu::read_lock(),
            _retained: PhantomData,
        }
    }
}

impl Drop for RetainedInvocation {
    fn drop(&mut self) {
        // SAFETY: retain acquired exactly one map reference. Every scoped
        // invocation borrows this owner and finishes before its release.
        unsafe { bindings::bpf_struct_ops_put(self.operations.as_ptr().cast()) };
    }
}

fn invoke(channel: u32, member: u32, arguments: [u64; 5]) -> Result<u64> {
    Ok(Invocation::new(channel, member)?.call(arguments))
}

/// # Safety
/// arguments points to five readable u64 words, output to one writable word.
/// Both remain live for the call; output is exclusively writable.
#[no_mangle]
pub unsafe extern "C" fn sigbpf_channel_step(
    channel: u32,
    member: u32,
    arguments: *const u64,
    output: *mut u64,
) -> i32 {
    if arguments.is_null() || output.is_null() {
        return EINVAL.to_errno();
    }
    // SAFETY: The caller supplies five aligned readable words.
    let arguments = unsafe { arguments.cast::<[u64; 5]>().read() };
    match invoke(channel, member, arguments) {
        Ok(value) => {
            // SAFETY: The caller provides exclusive output storage.
            unsafe { output.write(value) };
            0
        }
        Err(error) => error.to_errno(),
    }
}

/// # Safety
/// The argument and output requirements match sigbpf_channel_step.
#[no_mangle]
pub unsafe extern "C" fn sigbpf_step(
    member: u32,
    arguments: *const u64,
    output: *mut u64,
) -> i32 {
    // SAFETY: The caller meets the same pointer requirements.
    unsafe { sigbpf_channel_step(0, member, arguments, output) }
}

// Linux's export section format, expressed inside the Rust translation unit.
// Kbuild derives the symbol type information from Rust DWARF.
core::arch::global_asm!(
    r#"
.pushsection .export_symbol,"a"
__export_symbol_sigbpf_step:
.asciz "GPL"
.asciz ""
.balign 8
.quad sigbpf_step
__export_symbol_sigbpf_channel_step:
.asciz "GPL"
.asciz ""
.balign 8
.quad sigbpf_channel_step
.popsection
"#
);

#[no_mangle]
unsafe extern "C" fn sigbpf_hold_stub(
    state: u64,
    _: u64,
    _: u64,
    _: u64,
    _: u64,
) -> u64 {
    state
}
#[no_mangle]
unsafe extern "C" fn sigbpf_pair_stub(
    state: u64,
    _: u64,
    _: u64,
    _: u64,
    _: u64,
) -> u64 {
    state
}

#[no_mangle]
unsafe extern "C" fn sigbpf_transition_stub(
    state: u64,
    _: u64,
    _: u64,
    _: u64,
    _: u64,
) -> u64 {
    state
}

// Module initialization initializes these slots before publishing them. BPF
// exclusively owns later descriptor mutations; file/device tables stay fixed.
struct Slot<T>(Opaque<T>);
// SAFETY: All accesses occur through the explicitly documented raw-pointer
// initialization and kernel callback protocols above. The type stays private.
unsafe impl<T> Sync for Slot<T> {}
impl<T> Slot<T> {
    const fn new(value: T) -> Self {
        Self(Opaque::new(value))
    }

    fn get(&self) -> *mut T {
        self.0.get()
    }
}

static STUBS: Slot<sigbpf_ops> = Slot::new(sigbpf_ops {
    hold: sigbpf_hold_stub,
    paired: sigbpf_pair_stub,
    channel: 0,
    reserved: 0,
    transition: sigbpf_transition_stub,
    rule_count: 0,
    rule_reserved: 0,
    // SAFETY: Rule consists exclusively of integer fields with zero valid.
    rules: unsafe { mem::zeroed() },
});
static ADMISSION: Slot<bindings::bpf_verifier_ops> =
    Slot::new(bindings::bpf_verifier_ops {
        is_valid_access: Some(access),
        // SAFETY: The remaining fields are nullable function pointers.
        ..unsafe { mem::zeroed() }
    });
// SAFETY: These C descriptor types contain only integers, raw pointers and
// nullable function pointers. Initialization fills them before registration.
static OPERATIONS: Slot<bindings::bpf_struct_ops> =
    Slot::new(unsafe { mem::zeroed() });
// SAFETY: The zeroed descriptor is filled before file operations are published.
static FILES: Slot<bindings::file_operations> =
    Slot::new(unsafe { mem::zeroed() });
// SAFETY: The zeroed descriptor is filled before device registration.
static DEVICE: Slot<bindings::miscdevice> = Slot::new(unsafe { mem::zeroed() });

fn ioctl(command: u32, argument: usize) -> Result<isize> {
    if command == circuit::GENERATE_IOCTL {
        return circuit::generate(argument);
    }
    if command == types::CIRCUIT_IOCTL {
        return circuit::admit(argument);
    }
    if command == types::MEMORY_IOCTL {
        return memory_ioctl(argument);
    }
    if command != 0xc0385301 {
        return Err(ENOTTY);
    }
    let (mut reader, mut writer) =
        UserSlice::new(UserPtr::from_addr(argument), 56).reader_writer();
    let mut request = [0u8; 56];
    reader.read_slice(&mut request)?;
    let mut arguments = [0u64; 5];
    for (index, value) in arguments.iter_mut().enumerate() {
        *value = u64::from_ne_bytes(
            request[index * 8..index * 8 + 8]
                .try_into()
                .map_err(|_| EINVAL)?,
        );
    }
    let member =
        u32::from_ne_bytes(request[48..52].try_into().map_err(|_| EINVAL)?);
    let channel =
        u32::from_ne_bytes(request[52..56].try_into().map_err(|_| EINVAL)?);
    let output = invoke(channel, member, arguments)?;
    request[40..48].copy_from_slice(&output.to_ne_bytes());
    writer.write_slice(&request)?;
    Ok(0)
}

fn memory_ioctl(argument: usize) -> Result<isize> {
    let (mut reader, mut writer) =
        UserSlice::new(UserPtr::from_addr(argument), 40).reader_writer();
    let mut bytes = [0u8; 40];
    reader.read_slice(&mut bytes)?;
    let mut request = types::MemoryRequest {
        address: u64::from_ne_bytes(bytes[..8].try_into().map_err(|_| EINVAL)?),
        count: u32::from_ne_bytes(bytes[8..12].try_into().map_err(|_| EINVAL)?),
        stride: u32::from_ne_bytes(
            bytes[12..16].try_into().map_err(|_| EINVAL)?,
        ),
        member: u32::from_ne_bytes(
            bytes[16..20].try_into().map_err(|_| EINVAL)?,
        ),
        channel: u32::from_ne_bytes(
            bytes[20..24].try_into().map_err(|_| EINVAL)?,
        ),
        reserved: u32::from_ne_bytes(
            bytes[36..40].try_into().map_err(|_| EINVAL)?,
        ),
        ..types::MemoryRequest::default()
    };
    let result = memory::execute(&mut request);
    bytes[24..32].copy_from_slice(&request.output.to_ne_bytes());
    bytes[32..36].copy_from_slice(&request.completed.to_ne_bytes());
    writer.write_slice(&bytes)?;
    result.map(|_| 0)
}

unsafe extern "C" fn ioctl_entry(
    _: *mut bindings::file,
    command: u32,
    argument: usize,
) -> isize {
    ioctl(command, argument).unwrap_or_else(|error| error.to_errno() as isize)
}

struct SigBpf;

impl kernel::Module for SigBpf {
    fn init(module: &'static ThisModule) -> Result<Self> {
        // SAFETY: Module initialization owns these static slots exclusively.
        // Kernel callbacks borrow them only after registration, through module
        // teardown. miscdevice mode retains the original owner-only access.
        unsafe {
            FILES.get().write(bindings::file_operations {
                owner: module.as_ptr(),
                unlocked_ioctl: Some(ioctl_entry),
                compat_ioctl: bindings::compat_ptr_ioctl,
                ..mem::zeroed()
            });
            DEVICE.get().write(bindings::miscdevice {
                minor: bindings::MISC_DYNAMIC_MINOR as i32,
                name: c"sigbpf".as_ptr().cast(),
                fops: FILES.get(),
                mode: 0o600,
                ..mem::zeroed()
            });
            OPERATIONS.get().write(bindings::bpf_struct_ops {
                verifier_ops: ADMISSION.get(),
                init: Some(init_btf),
                check_member: Some(check_member),
                init_member: Some(init_member),
                reg: Some(register),
                unreg: Some(unregister),
                cfi_stubs: STUBS.get().cast(),
                owner: module.as_ptr(),
                name: c"sigbpf_ops".as_ptr().cast(),
                ..mem::zeroed()
            });
            kernel::error::to_result(bindings::misc_register(DEVICE.get()))?;
            let status = bindings::__register_bpf_struct_ops(OPERATIONS.get());
            if status != 0 {
                bindings::misc_deregister(DEVICE.get());
                return Err(Error::from_errno(status));
            }
        }
        pr_info!("Rust signal admission registered\n");
        Ok(Self)
    }
}

impl Drop for SigBpf {
    fn drop(&mut self) {
        // SAFETY: Successful initialization registered this pinned static
        // device. Open files and BPF registrations hold module references.
        unsafe { bindings::misc_deregister(DEVICE.get()) };
    }
}
