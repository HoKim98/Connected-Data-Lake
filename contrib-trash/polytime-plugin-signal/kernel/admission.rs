// SPDX-License-Identifier: GPL-2.0-or-later
//! Kernel binding for the signal plugin's admission operations.
use core::{alloc::Layout, ffi::c_void, mem, ptr::{self, NonNull}};
use kernel::{alloc::{allocator::KVmalloc, flags::GFP_KERNEL_ACCOUNT, Allocator, KVVec, NumaNode}, bindings, prelude::*, uaccess::{UserPtr, UserSlice}};
use crate::{abi::Operations as sigbpf_ops, types};
#[path = "../src/engine.rs"]
mod signal;
#[path = "circuit.rs"]
pub(crate) mod circuit;
#[path = "memo.rs"]
pub(crate) mod memo;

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

pub(crate) unsafe extern "C" fn check_member(
    t: *const bindings::btf_type,
    member: *const bindings::btf_member,
    program: *const bindings::bpf_prog,
) -> i32 {
    // SAFETY: BPF owns these immutable descriptors throughout admission.
    let offset = unsafe { member_offset(t, member) };
    if offset as usize == mem::offset_of!(sigbpf_ops, frame) {
        return 0;
    }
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
    unsafe { program_comparison(program, rules, circuit, false) }
}

unsafe fn program_encoded(
    program: *const bindings::bpf_prog,
    rules: &[types::Rule],
) -> Result<(types::Outcome, Option<KVVec<u8>>)> {
    // SAFETY: The caller retains the immutable loaded image throughout copying.
    let image = unsafe { program_bytes(program)? };
    let key = memo::key(&image, rules, None, 3);
    let result = memo::run(key, || {
        let mut encoded = None;
        let outcome = signal::synthesize_with(
            &image, rules, types::Options::default(), &KernelMemory, &mut |graph| {
                encoded = Some(circuit::encode(graph));
                encoded.as_ref().is_some_and(|result| result.is_ok())
            },
        );
        if kernel::current!().signal_pending() {
            return Err(EINTR);
        }
        Ok((outcome, encoded.transpose()?))
    })?;
    if kernel::current!().signal_pending() {
        return Err(EINTR);
    }
    Ok(result)
}

unsafe fn program_bytes(
    program: *const bindings::bpf_prog,
) -> Result<KVVec<u8>> {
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
    let mut linked = KVVec::with_capacity(image.len(), GFP_KERNEL_ACCOUNT)?;
    linked.extend_from_slice(image, GFP_KERNEL_ACCOUNT)?;
    // SAFETY: The held program owns the finalized subprogram descriptors.
    // jit_subprogs stores a function index in call.imm and the old relative
    // displacement in call.off. Reconstruct the ordinary eBPF call from the
    // retained function's start, without interpreting a JIT address as code.
    let functions = unsafe { (*(*program).aux).func_cnt as usize };
    if functions != 0 {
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
    }
    Ok(linked)
}

unsafe fn program_comparison(
    program: *const bindings::bpf_prog,
    rules: &[types::Rule],
    circuit: Option<(&[types::Gate], &[u32; 64])>,
    restriction: bool,
) -> Result<types::Outcome> {
    // SAFETY: The caller retains the immutable loaded image throughout copying.
    let bytes = unsafe { program_bytes(program)? };
    let image = bytes.as_slice();
    // Success reuse covers complete immutable semantic inputs. Graph production
    // has a separate operation tag and owns the original encoded result.
    // The fixed Options::default() applies equally to fresh and reused work.
    let operation = if circuit.is_none() { 0 } else if restriction { 2 } else { 1 };
    let key = memo::key(image, rules, circuit, operation);
    let (outcome, _) = memo::run(key, || {
    let outcome = match circuit {
        Some((gates, outputs)) if restriction => signal::restrict_circuit_with(
            image,
            gates,
            outputs,
            rules,
            types::Options::default(),
            &KernelMemory,
        ),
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
            &mut |_| true,
        ),
    };
    if kernel::current!().signal_pending() {
        return Err(EINTR);
    }
    Ok((outcome, None))
    })?;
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

pub(crate) unsafe extern "C" fn access(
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

pub(crate) unsafe extern "C" fn init_btf(_: *mut bindings::btf) -> i32 {
    0
}

pub(crate) unsafe extern "C" fn init_member(
    t: *const bindings::btf_type,
    member: *const bindings::btf_member,
    destination: *mut c_void,
    source: *const c_void,
) -> i32 {
    // SAFETY: BPF supplies buffers sized and aligned for sigbpf_ops, under
    // exclusive initialization. Only integer fields are read from user data.
    unsafe {
        let offset = member_offset(t, member) as usize;
        let output = destination.cast::<sigbpf_ops>();
        let input = source.cast::<sigbpf_ops>();
        if offset == mem::offset_of!(sigbpf_ops, frame) {
            let fd = source.cast::<u8>().add(offset).cast::<u64>().read();
            if fd > i32::MAX as u64 { return EINVAL.to_errno(); }
            (*output).frame_reserved = fd as u32;
            return 0;
        }
        if offset == mem::offset_of!(sigbpf_ops, meaning)
            || offset == mem::offset_of!(sigbpf_ops, meaning_bytes) {
            return 1;
        }
        if offset == mem::offset_of!(sigbpf_ops, frame_words) {
            (*output).frame_words = (*input).frame_words;
            return 1;
        }
        if offset == mem::offset_of!(sigbpf_ops, frame_reserved)
            || offset == mem::offset_of!(sigbpf_ops, frame_padding)
        {
            return if source.cast::<u8>().add(offset).cast::<u32>().read() == 0 { 1 } else { EINVAL.to_errno() };
        }
        if offset == mem::offset_of!(sigbpf_ops, ordering) {
            return init_frame(output, input).map_or_else(|error| error.to_errno(), |_| 1);
        }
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

pub(crate) unsafe extern "C" fn frame_access(
    _: *mut bindings::bpf_verifier_log, _: *const bindings::bpf_reg_state,
    offset: i32, size: i32,
) -> i32 {
    // The only pointer-bearing callback argument is the flat integer frame.
    // Its BTF contains integer fields exclusively; this family exposes zero helpers.
    if offset < 0 || ![1,2,4,8].contains(&size)
        || offset.checked_add(size).is_none_or(|end| end > mem::size_of::<crate::abi::Frame>() as i32)
    { return EACCES.to_errno(); }
    bindings::bpf_reg_type_SCALAR_VALUE as i32
}

unsafe fn init_frame(destination: *mut sigbpf_ops, source: *const sigbpf_ops) -> Result<()> {
    // BPF holds both complete descriptors throughout this member callback.
    unsafe {
        let words = (*source).frame_words as usize;
        let program_fd = (*destination).frame_reserved;
        (*destination).frame_reserved = 0;
        let id = ptr::addr_of!((*source).frame).cast::<u64>().read();
        let meaning_address = (*source).meaning;
        let meaning_length = (*source).meaning_bytes as usize;
        let ordering = &(*source).ordering;
        if words == 0 {
            return if id == 0 && program_fd == 0 && meaning_address == 0 && meaning_length == 0
                && ordering.iter().all(|value| *value == 0) { Ok(()) } else { Err(EINVAL) };
        }
        if words > 128 || program_fd == 0 || meaning_address == 0
            || meaning_address > usize::MAX as u64 || meaning_length == 0
            || meaning_length % 8 != 0 || meaning_length / 8 > 65536
            || ordering[words..].iter().any(|value| *value != 0)
        { return Err(EINVAL); }
        let get = |fd| kernel::error::from_err_ptr(bindings::bpf_prog_get_type_dev(
            fd, bindings::bpf_prog_type_BPF_PROG_TYPE_STRUCT_OPS, false)).map(Program);
        let program = get(program_fd)?;
        if u64::from((*(*program.0).aux).id) != id { return Err(EINVAL); }
        let body_bytes = program_bytes(program.0)?;
        // Copy the declarative expression once into exclusively owned storage.
        // Its instructions run only in the bounded symbolic engine.
        let mut meaning_bytes = KVVec::<u8>::with_capacity(meaning_length, GFP_KERNEL_ACCOUNT)?;
        for _ in 0..meaning_length { meaning_bytes.push(0, GFP_KERNEL_ACCOUNT)?; }
        UserSlice::new(UserPtr::from_addr(meaning_address as usize), meaning_length)
            .reader().read_slice(&mut meaning_bytes)?;
        let outcome = signal::owned_with(&body_bytes, &meaning_bytes, words, &ordering[..words],
            types::Options { nodes: 16777216, paths: 8192, steps: 4000000000, ..Default::default() },
            &KernelMemory, &mut |_| {});
        if kernel::current!().signal_pending() { return Err(EINTR); }
        pr_info!("owned frame status {} instruction {} paths {} steps {} nodes {}\n",
            outcome.status, outcome.instruction, outcome.paths, outcome.steps, outcome.nodes);
        match outcome.status {
            0 => { (*destination).ordering.copy_from_slice(ordering); Ok(()) },
            3 => Err(E2BIG),
            4 => Err(EINVAL),
            _ => Err(EACCES),
        }
    }
}

