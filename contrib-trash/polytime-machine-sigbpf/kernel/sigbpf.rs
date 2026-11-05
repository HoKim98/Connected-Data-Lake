// SPDX-License-Identifier: GPL-2.0-or-later
//! Linux admission and invocation of statically checked signal transitions.

use core::{
    cell::UnsafeCell,
    ffi::c_void,
    marker::PhantomData,
    mem,
    ptr::{self, NonNull},
};
use kernel::{
    alloc::{KBox, KVVec, flags::GFP_KERNEL_ACCOUNT},
    bindings,
    prelude::*,
    sync::{
        aref::ARef,
        atomic::{Acquire, Atomic, Full},
        rcu,
    },
    task::Task,
    types::Opaque,
    uaccess::{UserPtr, UserSlice},
};

#[allow(unreachable_pub)]
mod abi;
mod memory;
#[path = "../../polytime-plugin-signal/kernel/admission.rs"]
#[allow(unreachable_pub)]
mod admission;
use admission::{access, check_member, frame_access, init_btf, init_member};
use admission::{circuit, memo};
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

struct RetainedFrame {
    operations: NonNull<sigbpf_ops>,
    step: abi::FrameStep,
}

impl RetainedFrame {
    fn new(channel: u32, words: usize) -> Result<Self> {
        let slot = CHANNELS.get(channel as usize).ok_or(EINVAL)?;
        let _guard = rcu::read_lock();
        let operations = NonNull::new(ptr::with_exposed_provenance_mut::<sigbpf_ops>(
            slot.load(Acquire))).ok_or(ENODEV)?;
        // SAFETY: RCU retains the registered immutable object through the map
        // reference acquisition. Its frame member has the declared frame ABI.
        let step = unsafe {
            if (*operations.as_ptr()).frame_words as usize != words { return Err(EINVAL); }
            let step = ptr::addr_of!((*operations.as_ptr()).frame)
                .cast::<Option<abi::FrameStep>>().read().ok_or(ENODEV)?;
            if !bindings::bpf_struct_ops_get(operations.as_ptr().cast()) { return Err(ENODEV); }
            step
        };
        Ok(Self { operations, step })
    }

    fn call(&self, frame: &mut abi::Frame) {
        let _guard = rcu::read_lock();
        // SAFETY: The retained map owns this callback and the caller owns all
        // 256 initialized words throughout the bounded non-sleepable call.
        unsafe { (self.step)(frame); }
    }
}

impl Drop for RetainedFrame {
    fn drop(&mut self) {
        // SAFETY: new acquired the reference owned by this object. Every call
        // borrows it and releases its RCU guard before this final put.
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
    frame: sigbpf_frame_stub,
    meaning: 0,
    frame_words: 0,
    frame_reserved: 0,
    meaning_bytes: 0,
    frame_padding: 0,
    ordering: [0; 128],
});

#[no_mangle]
unsafe extern "C" fn sigbpf_frame_stub(_: *mut abi::Frame) -> u64 { 0 }
static ADMISSION: Slot<bindings::bpf_verifier_ops> =
    Slot::new(bindings::bpf_verifier_ops {
        is_valid_access: Some(access),
        btf_struct_access: Some(frame_access),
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

struct FrameSession {
    program: RetainedFrame,
    words: usize,
    workspace: KVVec<u64>,
}

struct FileContext {
    owner: ARef<Task>,
    session: UnsafeCell<Option<FrameSession>>,
}

unsafe extern "C" fn open_entry(_: *mut bindings::inode, file: *mut bindings::file) -> i32 {
    let context = KBox::new(FileContext {
        owner: ARef::from(&**kernel::current!()),
        session: UnsafeCell::new(None),
    }, GFP_KERNEL_ACCOUNT);
    match context {
        Ok(context) => {
            // SAFETY: VFS owns this fresh file exclusively until open returns.
            // release_entry recovers its allocation after every call finishes.
            unsafe { (*file).private_data = KBox::into_raw(context).cast(); }
            0
        }
        Err(_) => ENOMEM.to_errno(),
    }
}

unsafe extern "C" fn release_entry(_: *mut bindings::inode, file: *mut bindings::file) -> i32 {
    // SAFETY: Successful open installed exactly one allocation. VFS retains a
    // file reference around each operation and calls release at its final put.
    unsafe { drop(KBox::from_raw((*file).private_data.cast::<FileContext>())); }
    0
}

#[inline(never)]
unsafe fn session_ioctl(file: *mut bindings::file, command: u32, argument: usize) -> Result<isize> {
    // SAFETY: open_entry installed this owner before exposing the file. The
    // current VFS call keeps the file and its context alive until return.
    let context = unsafe { &*(*file).private_data.cast::<FileContext>() };
    if context.owner.as_ptr() != Task::current_raw() { return Err(EPERM); }
    // SAFETY: The retained Task reference prevents address reuse. Only that
    // task enters this cell; a task executes one syscall at a time. Duplicated
    // and transferred descriptors retain the same owner and fail the check.
    let session = unsafe { &mut *context.session.get() };
    if command == 0x4008530b {
        if session.is_some() { return Err(EBUSY); }
        let mut header = [0_u8; 8];
        UserSlice::new(UserPtr::from_addr(argument), header.len()).reader().read_slice(&mut header)?;
        let channel = u32::from_ne_bytes(header[..4].try_into().unwrap());
        let words = u32::from_ne_bytes(header[4..].try_into().unwrap()) as usize;
        if !(1..=128).contains(&words) { return Err(EINVAL); }
        let program = RetainedFrame::new(channel, words)?;
        let size = words * 8 + 256;
        let mut workspace = KVVec::with_capacity(size, GFP_KERNEL_ACCOUNT)?;
        for _ in 0..size { workspace.push(0, GFP_KERNEL_ACCOUNT)?; }
        *session = Some(FrameSession { program, words, workspace });
        return Ok(0);
    }
    let session = session.as_mut().ok_or(ENODEV)?;
    let mut header = [0_u8; 24];
    UserSlice::new(UserPtr::from_addr(argument), header.len()).reader().read_slice(&mut header)?;
    let carried = u32::from_ne_bytes(header[..4].try_into().unwrap()) as usize;
    let count = u32::from_ne_bytes(header[4..8].try_into().unwrap()) as usize;
    let words = session.words;
    if carried > words || !(1..=8).contains(&count) { return Err(EINVAL); }
    let address = |at| usize::try_from(u64::from_ne_bytes(header[at..at + 8].try_into().unwrap()))
        .map_err(|_| EINVAL);
    let mut reader = UserSlice::new(UserPtr::from_addr(address(8)?), count * words * 8).reader();
    let mut writer = UserSlice::new(UserPtr::from_addr(address(16)?), count * words * 8).writer();
    let (rows, storage) = session.workspace.split_at_mut(words * 8);
    storage.fill(0);
    // SAFETY: The tail consists of 256 initialized, aligned u64 words and is
    // disjoint from all input/output rows. This task exclusively owns both.
    let frame = unsafe { &mut *storage.as_mut_ptr().cast::<abi::Frame>() };
    let input = if count == 1 { &mut frame.words[..words] } else { &mut rows[..count * words] };
    let bytes = unsafe { core::slice::from_raw_parts_mut(input.as_mut_ptr().cast::<u8>(), count * words * 8) };
    reader.read_slice(bytes)?;
    {
        let _guard = rcu::read_lock();
        for row in 0..count {
            let at = row * words;
            if count > 1 {
                frame.words[..words].copy_from_slice(&rows[at..at + words]);
                if row > 0 {
                    frame.words[..carried].copy_from_slice(&rows[at - words..at - words + carried]);
                }
                frame.words[words..words * 2].fill(0);
            }
            // SAFETY: The session owns the registered map, trampoline and all
            // initialized frame words throughout this bounded RCU section.
            unsafe { (session.program.step)(frame); }
            if count > 1 { rows[at..at + words].copy_from_slice(&frame.words[words..words * 2]); }
        }
    }
    let output = if count == 1 { &frame.words[words..words * 2] } else { &rows[..count * words] };
    let bytes = unsafe { core::slice::from_raw_parts(output.as_ptr().cast::<u8>(), count * words * 8) };
    writer.write_slice(bytes)?;
    Ok(0)
}

#[inline(never)]
fn ioctl(command: u32, argument: usize) -> Result<isize> {
    if command == 0xc030530a { return frame_stream_ioctl(argument); }
    if command & 0xc000ffff == 0xc0005309 {
        return frame_chain_ioctl(argument, ((command >> 16) & 0x3fff) as usize);
    }
    if command & 0xc000ffff == 0xc0005308 {
        return frame_ioctl(argument, ((command >> 16) & 0x3fff) as usize);
    }
    if command == memo::IOCTL {
        return memo::control(argument);
    }
    if command & 0xc000ffff == 0xc0005306 {
        return restricted_ioctl(argument, ((command >> 16) & 0x3fff) as usize);
    }
    if command & 0xc000ffff == 0xc0005307 {
        return rows_ioctl(argument, ((command >> 16) & 0x3fff) as usize);
    }
    if command == circuit::RESTRICT_IOCTL {
        return circuit::restrict(argument);
    }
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

fn frame_stream_ioctl(argument: usize) -> Result<isize> {
    let (mut reader, mut writer) = UserSlice::new(UserPtr::from_addr(argument), 48).reader_writer();
    let mut header = [0_u8; 48];
    reader.read_slice(&mut header)?;
    let field = |at| u32::from_ne_bytes(header[at..at + 4].try_into().unwrap());
    if field(20) != 0 || header[40..].iter().any(|byte| *byte != 0) { return Err(EINVAL); }
    let address = usize::try_from(u64::from_ne_bytes(header[24..32].try_into().unwrap()))
        .map_err(|_| EINVAL)?;
    let completed = memory::frame_stream(address, field(0), field(4) as usize,
        field(8) as usize, field(12), field(16))?;
    header[32..40].copy_from_slice(&completed.to_ne_bytes());
    writer.write_slice(&header)?;
    Ok(0)
}

#[inline(never)]
fn frame_ioctl(argument: usize, length: usize) -> Result<isize> {
    if !(24..=2056).contains(&length) || (length - 8) % 16 != 0 { return Err(EINVAL); }
    let (mut reader, mut writer) = UserSlice::new(UserPtr::from_addr(argument), length).reader_writer();
    let mut header = [0_u8; 8];
    reader.read_slice(&mut header)?;
    let channel = u32::from_ne_bytes(header[..4].try_into().map_err(|_| EINVAL)?) as usize;
    let words = u32::from_ne_bytes(header[4..].try_into().map_err(|_| EINVAL)?) as usize;
    if words == 0 || words > 128 || length != 8 + words * 16 { return Err(EINVAL); }
    let mut frame = abi::Frame { words: [0; 256] };
    // This invocation owns 256 aligned words. Only the declared input
    // span comes from the caller; the output span starts fully zeroed.
    let input = unsafe { core::slice::from_raw_parts_mut(frame.words.as_mut_ptr().cast::<u8>(), words * 8) };
    reader.read_slice(input)?;
    {
        let _guard = rcu::read_lock();
        let slot = CHANNELS.get(channel).ok_or(EINVAL)?;
        let operations = ptr::with_exposed_provenance::<sigbpf_ops>(slot.load(Acquire));
        if operations.is_null() { return Err(ENODEV); }
        // The RCU guard retains the immutable registered object and callback.
        unsafe {
            if (*operations).frame_words as usize != words { return Err(EINVAL); }
            let step = ptr::addr_of!((*operations).frame).cast::<Option<abi::FrameStep>>().read().ok_or(ENODEV)?;
            step(&mut frame);
        }
    }
    writer.write_slice(&header)?;
    // The whole initialized input/output span stays owned through copying.
    let bytes = unsafe { core::slice::from_raw_parts(frame.words.as_ptr().cast::<u8>(), words * 16) };
    writer.write_slice(bytes)?;
    Ok(0)
}

#[inline(never)]
fn frame_chain_ioctl(argument: usize, length: usize) -> Result<isize> {
    if length < 32 || (length - 16) % 16 != 0 { return Err(EINVAL); }
    let (mut reader, mut writer) = UserSlice::new(UserPtr::from_addr(argument), length).reader_writer();
    let mut header = [0_u8; 16];
    reader.read_slice(&mut header)?;
    let field = |at| u32::from_ne_bytes(header[at..at + 4].try_into().unwrap()) as usize;
    let (channel, words, carried, count) = (field(0), field(4), field(8), field(12));
    if !(1..=128).contains(&words) || carried > words || !(1..=8).contains(&count)
        || length != 16 + count * words * 16 { return Err(EINVAL); }
    let mut rows = KVVec::<u64>::with_capacity(count * words * 2, GFP_KERNEL_ACCOUNT)?;
    for _ in 0..count * words * 2 { rows.push(0, GFP_KERNEL_ACCOUNT)?; }
    // One private snapshot retains all inputs throughout this ordered call.
    let bytes = unsafe { core::slice::from_raw_parts_mut(rows.as_mut_ptr().cast::<u8>(), length - 16) };
    reader.read_slice(bytes)?;
    let mut frame = abi::Frame { words: [0; 256] };
    {
        let _guard = rcu::read_lock();
        let slot = CHANNELS.get(channel).ok_or(EINVAL)?;
        let operations = ptr::with_exposed_provenance::<sigbpf_ops>(slot.load(Acquire));
        if operations.is_null() { return Err(ENODEV); }
        // RCU retains the immutable program for the complete bounded chain.
        let step = unsafe {
            if (*operations).frame_words as usize != words { return Err(EINVAL); }
            ptr::addr_of!((*operations).frame).cast::<Option<abi::FrameStep>>().read().ok_or(ENODEV)?
        };
        for row in 0..count {
            let at = row * words * 2;
            frame.words[..words].copy_from_slice(&rows[at..at + words]);
            if row > 0 {
                frame.words[..carried].copy_from_slice(&rows[at - words..at - words + carried]);
            }
            frame.words[words..words * 2].fill(0);
            unsafe { step(&mut frame); }
            rows[at + words..at + words * 2].copy_from_slice(&frame.words[words..words * 2]);
        }
    }
    writer.write_slice(&header)?;
    let bytes = unsafe { core::slice::from_raw_parts(rows.as_ptr().cast::<u8>(), length - 16) };
    writer.write_slice(bytes)?;
    Ok(0)
}

fn rows_ioctl(argument: usize, length: usize) -> Result<isize> {
    if !(56..=392).contains(&length) || (length - 8) % 48 != 0 {
        return Err(EINVAL);
    }
    let (mut reader, mut writer) =
        UserSlice::new(UserPtr::from_addr(argument), length).reader_writer();
    let mut request = [0u8; 392];
    reader.read_slice(&mut request[..length])?;
    let member = u32::from_ne_bytes(request[..4].try_into().map_err(|_| EINVAL)?);
    let channel = u32::from_ne_bytes(request[4..8].try_into().map_err(|_| EINVAL)?);
    {
        // A single bounded invocation retains the admitted image for every
        // row. User accesses occur outside this RCU read-side section.
        let invocation = Invocation::new(channel, member)?;
        for row in request[8..length].chunks_exact_mut(48) {
            let mut arguments = [0u64; 5];
            for (value, bytes) in arguments.iter_mut().zip(row[..40].chunks_exact(8)) {
                *value = u64::from_ne_bytes(bytes.try_into().map_err(|_| EINVAL)?);
            }
            row[40..48].copy_from_slice(&invocation.call(arguments).to_ne_bytes());
        }
    }
    writer.write_slice(&request[..length])?;
    Ok(0)
}

fn restricted_ioctl(argument: usize, length: usize) -> Result<isize> {
    if !(60..=312).contains(&length) || length & 3 != 0 {
        return Err(EINVAL);
    }
    let mut reader = UserSlice::new(UserPtr::from_addr(argument), length).reader();
    let mut request = [0u8; 312];
    reader.read_slice(&mut request[..length])?;
    let count = u32::from_ne_bytes(request[48..52].try_into().map_err(|_| EINVAL)?) as usize;
    if count == 0 || count > 64 || length != 56 + count * 4 {
        return Err(EINVAL);
    }
    let mut arguments = [0u64; 5];
    for (value, bytes) in arguments.iter_mut().zip(request[..40].chunks_exact(8)) {
        *value = u64::from_ne_bytes(bytes.try_into().map_err(|_| EINVAL)?);
    }
    let current = u32::from_ne_bytes(request[52..56].try_into().map_err(|_| EINVAL)?);
    let output = {
        let selected = Invocation::new(current, 2)?;
        let result = selected.call(arguments);
        if result != arguments[0] {
            for bytes in request[56..56 + count * 4].chunks_exact(4) {
                let channel = u32::from_ne_bytes(bytes.try_into().map_err(|_| EINVAL)?);
                let preceding = Invocation::new(channel, 2)?;
                if result != preceding.call(arguments) {
                    return Err(EACCES);
                }
            }
        }
        result
    };
    let result_pointer = argument.checked_add(40).ok_or(EINVAL)?;
    UserSlice::new(UserPtr::from_addr(result_pointer), 8).writer()
        .write_slice(&output.to_ne_bytes())?;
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
    file: *mut bindings::file,
    command: u32,
    argument: usize,
) -> isize {
    if matches!(command, 0x4008530b | 0x4018530c) {
        // SAFETY: VFS retains the file created by open_entry for this call.
        return unsafe { session_ioctl(file, command, argument) }
            .unwrap_or_else(|error| error.to_errno() as isize);
    }
    ioctl(command, argument).unwrap_or_else(|error| error.to_errno() as isize)
}

struct SigBpf;

impl kernel::Module for SigBpf {
    fn init(module: &'static ThisModule) -> Result<Self> {
        // SAFETY: Initialization precedes publication of the device and BPF operations.
        unsafe { memo::init() };
        // SAFETY: Module initialization owns these static slots exclusively.
        // Kernel callbacks borrow them only after registration, through module
        // teardown. miscdevice mode retains the original owner-only access.
        unsafe {
            FILES.get().write(bindings::file_operations {
                owner: module.as_ptr(),
                open: Some(open_entry),
                release: Some(release_entry),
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
        memo::clear();
    }
}
