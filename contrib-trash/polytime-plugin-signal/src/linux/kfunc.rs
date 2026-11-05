// SPDX-License-Identifier: GPL-2.0-or-later

use super::{
    Arc, Box, Decision, Inputs, Instruction, KernelOwner, KernelPointer,
    KernelType, KernelTypes, Number, State, Value, btf, reject, ring,
    unsupported,
};
use ::wasm_direct_core::primitive::{ShortPrimitive, SplitPrimitive};

#[derive(Copy, Clone, Debug)]
pub struct KernelFunction {
    pub id: i32,
    pub offset: i16,
    pub target: KernelType,
    pub flags: u32,
    pub program_type: u32,
    /// Runtime registration filters require a caller-resolved policy result.
    pub allowed: Option<bool>,
    pub required_attachment: Option<u32>,
    pub operator_members: Option<(KernelType, u64)>,
    /// The loader selects ordinary prototype-driven calls here. Functions
    /// with callbacks, implicit arguments, locking, or specialized state use
    /// their corresponding effect implementation.
    pub ordinary: bool,
}

#[derive(Copy, Clone, Debug)]
pub struct KernelEnvironment<'a> {
    pub types: &'a Arc<KernelTypes>,
    pub symbols: Option<&'a [KernelType]>,
    pub btf_descriptors: &'a [(i32, usize)],
    pub map_descriptors: Option<&'a [(i32, i32)]>,
    pub functions: &'a [KernelFunction],
    pub map_object_types: &'a [(u32, KernelType)],
    pub rcu_protected_types: Option<&'a [KernelType]>,
    pub attachment: Option<KernelAttachment>,
    pub context_arguments: Option<&'a [KernelContextArgument]>,
    pub program_attachment: Option<&'a ProgramAttachment>,
}

#[derive(Clone, Debug)]
pub struct ProgramAttachment {
    pub types: Arc<KernelTypes>,
    pub program_type: u32,
    pub original_type: Option<u32>,
    pub expected_attach_type: Option<u32>,
    pub changes_packet: Option<bool>,
    pub jited: bool,
    pub function_present: bool,
    pub unreliable: bool,
    pub exception_callback: bool,
    pub nested_tracing: bool,
}

#[derive(Copy, Clone, Debug)]
pub struct KernelContextArgument {
    pub offset: u32,
    pub supported: bool,
    pub target: KernelType,
    pub nullable: bool,
    pub trusted: Option<bool>,
    pub buffer_read_only: Option<bool>,
    pub refcounted: bool,
}

#[derive(Copy, Clone, Debug)]
pub struct KernelAttachment {
    pub target: KernelType,
    pub tracepoint_template: Option<KernelType>,
    pub tracepoint_argument_mask: Option<u64>,
    pub program_descriptor: u32,
    /// Eligibility from registration, address, and deny-list metadata.
    pub available: Option<bool>,
    pub sleepable: Option<bool>,
    pub boolean_return: bool,
    pub trusted_arguments: Option<bool>,
    pub path_allowed: Option<bool>,
    pub socket_options: Option<bool>,
}

pub(super) fn throws(
    instruction: Instruction,
    kernel: Option<&KernelEnvironment<'_>>,
) -> bool {
    instruction.code == 0x85
        && instruction.src == 2
        && instruction.off == 0
        && kernel.is_some_and(|kernel| {
            kernel.functions.iter().any(|function| {
                function.id == instruction.imm
                    && function.offset == 0
                    && function.target.object == 0
                    && kernel
                        .types
                        .type_name(function.target)
                        .is_ok_and(|name| name == b"bpf_throw")
            })
        })
}

pub(super) fn arena_function(
    instruction: Instruction,
    kernel: Option<&KernelEnvironment<'_>>,
) -> bool {
    let Some(kernel) = kernel else { return false };
    kernel.functions.iter().any(|function| {
        function.id == instruction.imm
            && function.offset == instruction.off
            && function.target.object == 0
            && kernel.types.type_name(function.target).is_ok_and(|name| {
                matches!(
                    name,
                    b"bpf_arena_alloc_pages"
                        | b"bpf_arena_free_pages"
                        | b"bpf_arena_reserve_pages"
                )
            })
    })
}

pub(super) fn mutates_packet(
    instruction: Instruction,
    kernel: Option<&KernelEnvironment<'_>>,
) -> bool {
    instruction.code == 0x85
        && instruction.src == 2
        && kernel.is_some_and(|kernel| {
            kernel.functions.iter().any(|function| {
                function.id == instruction.imm
                    && function.offset == instruction.off
                    && function.target.object == 0
                    && kernel
                        .types
                        .type_name(function.target)
                        .is_ok_and(|name| name == b"bpf_xdp_pull_data")
            })
        })
}

pub(super) fn critical_section_call(
    pc: usize,
    instruction: Instruction,
    kernel: Option<&KernelEnvironment<'_>>,
) -> Result<bool, Box<Decision>> {
    if instruction.off != 0 {
        return Ok(false);
    }
    if arena_function(instruction, kernel)
        || super::iterator::spin_allowed(instruction, kernel)
        || super::irq::spin_allowed(instruction, kernel)
    {
        return Ok(true);
    }
    let kernel =
        kernel.ok_or_else(|| unsupported(pc, "locked call registration"))?;
    let function = kernel
        .functions
        .iter()
        .find(|function| {
            function.id == instruction.imm && function.offset == instruction.off
        })
        .ok_or_else(|| unsupported(pc, "locked call registration"))?;
    if function.target.object != 0 {
        return Ok(false);
    }
    let name = kernel
        .types
        .type_name(function.target)
        .map_err(|error| btf::type_error(pc, error))?;
    Ok(matches!(
        name,
        b"bpf_list_push_front_impl"
            | b"bpf_list_push_back_impl"
            | b"bpf_list_pop_front"
            | b"bpf_list_pop_back"
            | b"bpf_list_front"
            | b"bpf_list_back"
            | b"bpf_rbtree_add_impl"
            | b"bpf_rbtree_remove"
            | b"bpf_rbtree_first"
            | b"bpf_rbtree_root"
            | b"bpf_rbtree_left"
            | b"bpf_rbtree_right"
            | b"bpf_refcount_acquire_impl"
            | b"bpf_stream_vprintk"
            | b"bpf_stream_print_stack"
    ))
}

pub(super) fn call(
    state: &mut State,
    instruction: Instruction,
    inputs: Inputs<'_>,
    attach: u32,
    depths: &mut [usize],
    identity: usize,
    callback: &mut Option<super::object::Callback>,
    asynchronous: &mut Option<super::AsyncCallback>,
) -> Result<Option<State>, Box<Decision>> {
    let Inputs {
        profile,
        access,
        maps,
        btf: program_btf,
        kernel,
    } = inputs;
    let pc = state.pc;
    match access.gpl_compatible {
        Some(true) => {}
        Some(false) => return Err(reject(pc, "kernel function license")),
        None => return Err(unsupported(pc, "kernel function license")),
    }
    let kernel = kernel
        .ok_or_else(|| unsupported(pc, "kernel function registration"))?;
    let function = kernel
        .functions
        .iter()
        .find(|function| {
            function.id == instruction.imm
                && function.offset == instruction.off
                && function.program_type == profile.program_type
        })
        .ok_or_else(|| reject(pc, "kernel function registration"))?;
    if function.allowed == Some(false) {
        return Err(reject(pc, "kernel function registration policy"));
    }
    if function
        .required_attachment
        .is_some_and(|expected| expected != attach)
    {
        return Err(reject(pc, "kernel function attachment policy"));
    }
    if let Some((operator, members)) = function.operator_members
        && (profile.program_type != 27
            || kernel
                .attachment
                .is_none_or(|target| target.target != operator)
            || attach >= 64
            || members & (1u64 << attach) == 0)
    {
        return Err(reject(pc, "kernel function operator member policy"));
    }
    let types = kernel.types;
    let prototype_target = if function.flags & (1 << 16) != 0 {
        let mut name = types
            .type_name(function.target)
            .map_err(|error| btf::type_error(pc, error))?
            .to_vec();
        name.extend_from_slice(b"_impl");
        types
            .named_types(12)
            .map_err(|error| btf::type_error(pc, error))?
            .into_iter()
            .find(|(candidate, target)| {
                candidate == &name && target.object == function.target.object
            })
            .map(|(_, target)| target)
            .ok_or_else(|| reject(pc, "implicit kernel function prototype"))?
    } else {
        function.target
    };
    let prototype = types
        .prototype(prototype_target)
        .map_err(|error| btf::type_error(pc, error))?;
    if prototype.parameters.len() > 5 {
        return Err(unsupported(pc, "kernel function argument registers"));
    }
    if function.flags & (1 << 5) != 0 && profile.flags & 16 == 0 {
        return Err(reject(pc, "sleepable kernel function"));
    }
    if function.flags & (1 << 5) != 0 && state.irq_disabled() {
        return Err(reject(pc, "sleepable kernel function in IRQ region"));
    }
    if function.flags & (1 << 5) != 0 && state.explicit_rcu() {
        return Err(reject(pc, "sleepable kernel function in RCU region"));
    }
    if function.flags & (1 << 5) != 0 && state.preempt_disabled() {
        return Err(reject(
            pc,
            "sleepable kernel function in preemption region",
        ));
    }
    if function.flags & (1 << 11) != 0 && !state.rcu_active(profile) {
        return Err(reject(pc, "kernel function requires RCU region"));
    }
    if function.target.object == 0 {
        let name = types
            .type_name(function.target)
            .map_err(|error| btf::type_error(pc, error))?;
        if matches!(name, b"bpf_preempt_disable" | b"bpf_preempt_enable") {
            if function.allowed.is_none()
                || function.flags != 0
                || !prototype.parameters.is_empty()
            {
                return Err(unsupported(
                    pc,
                    "preemption function registration",
                ));
            }
            if name == b"bpf_preempt_disable" {
                state.preempt_depth = state
                    .preempt_depth
                    .checked_add(1)
                    .ok_or_else(|| reject(pc, "preemption nesting overflow"))?;
            } else {
                state.preempt_depth = state
                    .preempt_depth
                    .checked_sub(1)
                    .ok_or_else(|| reject(pc, "unmatched preemption enable"))?;
            }
            state.regs[..6].fill(Value::Unset);
            return Ok(None);
        }
        if name == b"bpf_iter_css_task_new"
            && !(profile.program_type == 29
                || profile.program_type == 26 && attach == 28
                || profile.flags & 16 != 0)
        {
            return Err(reject(pc, "cgroup task iterator execution context"));
        }
        if matches!(name, b"bpf_rcu_read_lock" | b"bpf_rcu_read_unlock") {
            if state.frames.iter().any(|frame| frame.tree_callback) {
                return Err(reject(
                    pc,
                    "RCU transition in tree comparison callback",
                ));
            }
            if function.allowed.is_none()
                || function.flags != 0
                || !prototype.parameters.is_empty()
            {
                return Err(unsupported(pc, "RCU function registration"));
            }
            if name == b"bpf_rcu_read_lock" {
                state.rcu_depth = state
                    .rcu_depth
                    .checked_add(1)
                    .ok_or_else(|| reject(pc, "RCU nesting overflow"))?;
            } else {
                state.rcu_depth = state
                    .rcu_depth
                    .checked_sub(1)
                    .ok_or_else(|| reject(pc, "unmatched RCU read unlock"))?;
                if state.rcu_depth == 0 {
                    state.expire_rcu();
                }
            }
            state.regs[..6].fill(Value::Unset);
            return Ok(None);
        }
        if matches!(name, b"bpf_session_is_return" | b"bpf_session_cookie") {
            if function.allowed.is_none() || function.flags != 0 {
                return Err(unsupported(pc, "session function registration"));
            }
            if !(profile.program_type == 2 && matches!(attach, 56 | 57)
                || profile.program_type == 26 && attach == 58)
            {
                return Err(reject(pc, "session function attachment"));
            }
            if state.regs[1] != Value::Context(0) {
                return Err(reject(pc, "session function context"));
            }
            state.regs[1..6].fill(Value::Unset);
            state.regs[0] = if name == b"bpf_session_cookie" {
                Value::Memory(super::memory::Region {
                    bounds: super::Allocation {
                        identity,
                        nullable: false,
                        size: 8,
                        fixed: 0,
                        offset: Number::constant(0),
                    },
                    read_only: false,
                    untrusted: false,
                    rcu: false,
                    fixed_only: false,
                    reference: None,
                    dynptr: None,
                    local_type: None,
                })
            } else {
                Value::numeric(Number::unknown(), identity << 4)
            };
            return Ok(None);
        }
        if matches!(
            name,
            b"bpf_dynptr_from_xdp"
                | b"bpf_dynptr_from_skb"
                | b"bpf_dynptr_from_skb_meta"
                | b"bpf_dynptr_slice"
                | b"bpf_dynptr_slice_rdwr"
                | b"bpf_dynptr_clone"
                | b"bpf_dynptr_from_file"
                | b"bpf_dynptr_file_discard"
        ) {
            return super::dynptr::kfunc(
                state, name, function, inputs, kernel, depths, identity,
            )
            .map(|()| None);
        }
        if matches!(
            name,
            b"bpf_list_push_front_impl"
                | b"bpf_list_push_back_impl"
                | b"bpf_list_pop_front"
                | b"bpf_list_pop_back"
                | b"bpf_list_front"
                | b"bpf_list_back"
                | b"bpf_refcount_acquire_impl"
                | b"bpf_rbtree_add_impl"
                | b"bpf_rbtree_remove"
                | b"bpf_rbtree_first"
                | b"bpf_rbtree_root"
                | b"bpf_rbtree_left"
                | b"bpf_rbtree_right"
        ) {
            let in_rcu = state.rcu_active(profile);
            *callback = super::object::call(
                state,
                name,
                function,
                maps,
                program_btf,
                identity,
                in_rcu,
            )?;
            return Ok(None);
        }
        if matches!(
            name,
            b"bpf_obj_new_impl"
                | b"bpf_obj_drop_impl"
                | b"bpf_percpu_obj_new_impl"
                | b"bpf_percpu_obj_drop_impl"
        ) {
            let allocate = matches!(
                name,
                b"bpf_obj_new_impl" | b"bpf_percpu_obj_new_impl"
            );
            let per_cpu = name.starts_with(b"bpf_percpu_");
            if function.allowed.is_none()
                || function.flags != if allocate { 5 } else { 2 }
            {
                return Err(unsupported(
                    pc,
                    "allocated object registration effects",
                ));
            }
            let returned = if allocate {
                let type_id = state.regs[1]
                    .number()
                    .and_then(Number::exact)
                    .filter(|&id| id <= u64::from(u32::MAX))
                    .ok_or_else(|| {
                        reject(pc, "allocated object constant type identifier")
                    })?
                    .low_half();
                let program = program_btf.ok_or_else(|| {
                    reject(pc, "allocated object program BTF")
                })?;
                let layout = if per_cpu {
                    program.per_cpu_layout(type_id)?
                } else {
                    program.allocation_layout(type_id)?
                };
                let size = layout.size;
                state.object_layouts.insert(type_id, Arc::new(layout));
                state.references.insert(identity);
                Value::Memory(super::memory::Region {
                    bounds: super::Allocation {
                        identity,
                        nullable: true,
                        size,
                        fixed: 0,
                        offset: Number::constant(0),
                    },
                    read_only: false,
                    untrusted: false,
                    rcu: false,
                    fixed_only: false,
                    reference: Some(identity),
                    dynptr: None,
                    local_type: Some(super::memory::LocalType {
                        per_cpu,
                        ..super::memory::LocalType::owned(type_id)
                    }),
                })
            } else {
                let Value::Memory(region) = state.regs[1] else {
                    return Err(reject(
                        pc,
                        "allocated object release argument",
                    ));
                };
                if region.local_type.map(|local| local.per_cpu) != Some(per_cpu)
                    || region.bounds.nullable
                    || region.bounds.fixed != 0
                    || region.bounds.offset.exact() != Some(0)
                {
                    return Err(reject(
                        pc,
                        "allocated object release identity",
                    ));
                }
                let reference = region
                    .reference
                    .filter(|reference| state.references.remove(reference))
                    .ok_or_else(|| reject(pc, "allocated object ownership"))?;
                btf::release(state, reference, profile.privileged);
                Value::Unset
            };
            state.regs[..6].fill(Value::Unset);
            state.regs[0] = returned;
            return Ok(None);
        }
        if matches!(
            name,
            b"bpf_res_spin_lock"
                | b"bpf_res_spin_unlock"
                | b"bpf_res_spin_lock_irqsave"
                | b"bpf_res_spin_unlock_irqrestore"
        ) {
            return super::irq::resource_lock(
                state, name, function, profile, maps, depths, identity,
            );
        }
    }
    if function.target.object == 0
        && types
            .type_name(function.target)
            .is_ok_and(|name| matches!(name, b"bpf_wq_init" | b"bpf_wq_start"))
    {
        if function.allowed.is_none() || function.flags != 0 {
            return Err(unsupported(pc, "workqueue registration effects"));
        }
        let (map, fixed, offset) = state.regs[1]
            .map_address()
            .ok_or_else(|| reject(pc, "workqueue map value argument"))?;
        if offset.exact() != Some(0)
            || fixed < 0
            || btf::opaque_offset(&maps[map], btf::Opaque::WorkQueue)?
                != Some(fixed.cast_unsigned())
        {
            return Err(reject(pc, "workqueue map field identity"));
        }
        let initialize = types
            .type_name(function.target)
            .is_ok_and(|name| name == b"bpf_wq_init");
        if initialize && !state.same_map(state.regs[2], state.regs[1]) {
            return Err(reject(pc, "workqueue map identity"));
        }
        if initialize
            && maps[map].fd < 0
            && state.map_owner(state.regs[1]).is_none()
        {
            return Err(unsupported(pc, "workqueue inner map object identity"));
        }
        if state.regs[if initialize { 3 } else { 2 }]
            .scalar()
            .is_none()
        {
            return Err(reject(pc, "workqueue scalar argument"));
        }
        state.regs[1..6].fill(Value::Unset);
        state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
        return Ok(None);
    }
    if function.flags & super::iterator::FLAGS != 0 {
        return super::iterator::call(
            state, function, &prototype, inputs, kernel, depths, identity,
        );
    }
    if !function.ordinary && function.target.object == 0 {
        let name = types
            .type_name(function.target)
            .map_err(|error| btf::type_error(pc, error))?;
        if name == b"__bpf_trap" {
            return Err(reject(pc, "reachable kernel trap"));
        }
        if name == b"bpf_throw" {
            match access.jit_exceptions {
                Some(true) => {}
                Some(false) => {
                    return Err(reject(pc, "target JIT exception capability"));
                }
                None => {
                    return Err(unsupported(
                        pc,
                        "target JIT exception capability",
                    ));
                }
            }
            if function.allowed.is_none() || function.flags != 0 {
                return Err(unsupported(pc, "exception function registration"));
            }
            if state.regs[1].scalar().is_none() {
                return Err(reject(pc, "exception scalar cookie"));
            }
            if !state.references.is_empty() {
                return Err(reject(pc, "exception owned reference"));
            }
            if !state.locks.is_empty()
                || state.irq_disabled()
                || state.explicit_rcu()
                || state.preempt_disabled()
            {
                return Err(reject(
                    pc,
                    "exception with active critical region",
                ));
            }
            if state.frames.iter().any(|frame| {
                frame.callback.is_some()
                    || frame.asynchronous.is_some()
                    || frame.tree_callback
            }) {
                return Err(reject(pc, "exception from callback"));
            }
            return Ok(None);
        }
        if name == b"bpf_xdp_pull_data" {
            if function.allowed.is_none() || function.flags != 0 {
                return Err(unsupported(
                    pc,
                    "packet pull registration effects",
                ));
            }
            if profile.program_type != 6
                || state.regs[1] != Value::Context(0)
                || state.regs[2].scalar().is_none()
            {
                return Err(reject(pc, "packet pull arguments"));
            }
            super::memory::invalidate_packet(state, profile, identity);
            return Ok(None);
        }
        if matches!(name, b"bpf_local_irq_save" | b"bpf_local_irq_restore") {
            if function.allowed.is_none() {
                return Err(unsupported(
                    pc,
                    "IRQ function registration filter",
                ));
            }
            return super::irq::call(
                state,
                name == b"bpf_local_irq_save",
                profile,
                maps,
                depths,
            )
            .map(|()| None);
        }
    }
    let context_cast = !function.ordinary
        && function.target.object == 0
        && types
            .type_name(function.target)
            .map_err(|error| btf::type_error(pc, error))?
            == b"bpf_cast_to_kern_ctx";
    let readonly_cast = !function.ordinary
        && function.target.object == 0
        && types
            .type_name(function.target)
            .map_err(|error| btf::type_error(pc, error))?
            == b"bpf_rdonly_cast";
    let arena_call = arena_function(instruction, Some(kernel));
    let stream_output = function.target.object == 0
        && types.type_name(function.target).is_ok_and(|name| {
            matches!(name, b"bpf_stream_vprintk" | b"bpf_stream_print_stack")
        });
    let filesystem_write = function.target.object == 0
        && types.type_name(function.target).is_ok_and(|name| {
            matches!(name, b"bpf_set_dentry_xattr" | b"bpf_remove_dentry_xattr")
        });
    let untrusted_cache = function.target.object == 0
        && types
            .type_name(function.target)
            .is_ok_and(|name| name == b"bpf_get_kmem_cache");
    let async_kind = if function.target.object == 0 {
        match types
            .type_name(function.target)
            .map_err(|error| btf::type_error(pc, error))?
        {
            b"bpf_wq_set_callback" => Some(super::Asynchronous::WorkQueue),
            b"bpf_task_work_schedule_resume"
            | b"bpf_task_work_schedule_signal" => {
                Some(super::Asynchronous::TaskWork)
            }
            _ => None,
        }
    } else {
        None
    };
    let async_registers = async_kind.map(|kind| match kind {
        super::Asynchronous::WorkQueue => (1, 2, 4),
        _ => (2, 4, 5),
    });
    if let Some((_, _, implicit)) = async_registers {
        if function.flags != 1 << 16
            || !(implicit - 1..=implicit).contains(&prototype.parameters.len())
        {
            return Err(unsupported(
                pc,
                "asynchronous kernel function signature",
            ));
        }
    }
    let mut async_value = None;
    let mut async_entry = None;
    let mut released = None;
    let mut argument_reference = None;
    let mut return_buffer_size = 0u64;
    let mut return_buffer_readonly = false;
    let mut modified = alloc::vec::Vec::new();
    let mut constant = false;
    let mut program_argument = false;
    for (index, parameter) in prototype.parameters.iter().enumerate() {
        if parameter.name.ends_with(b"__ign") {
            continue;
        }
        if async_registers.is_some_and(|(_, _, implicit)| index + 1 == implicit)
        {
            let (pointer, kind, id) = types
                .kind(parameter.target)
                .map_err(|error| btf::type_error(pc, error))?;
            if kind != 2
                || !types
                    .type_name(KernelType {
                        object: pointer.object,
                        id,
                    })
                    .is_ok_and(|name| name == b"bpf_prog_aux")
            {
                return Err(unsupported(
                    pc,
                    "asynchronous implicit program argument",
                ));
            }
            continue;
        }
        let (parameter_type, kind, size) = types
            .kind(parameter.target)
            .map_err(|error| btf::type_error(pc, error))?;
        if kind == 2
            && types
                .type_name(KernelType {
                    object: parameter_type.object,
                    id: size,
                })
                .is_ok_and(|name| name == b"bpf_prog_aux")
        {
            if program_argument {
                return Err(reject(pc, "multiple implicit program arguments"));
            }
            program_argument = true;
            continue;
        }
        let value = state.regs[index + 1];
        if value == Value::Unset {
            return Err(reject(pc, "uninitialized kernel function argument"));
        }
        if matches!(kind, 1 | 6 | 19) {
            if value.scalar().is_none() {
                return Err(reject(pc, "kernel function scalar argument"));
            }
            if parameter.name.ends_with(b"__k")
                || parameter.name.ends_with(b"__szk")
            {
                if constant || value.number().and_then(Number::exact).is_none()
                {
                    return Err(reject(
                        pc,
                        "kernel function constant argument",
                    ));
                }
                constant = true;
            } else if matches!(
                parameter.name.as_slice(),
                b"rdonly_buf_size" | b"rdwr_buf_size"
            ) {
                if return_buffer_size != 0 {
                    return Err(reject(
                        pc,
                        "multiple kernel return buffer lengths",
                    ));
                }
                return_buffer_size =
                    value.number().and_then(Number::exact).ok_or_else(
                        || reject(pc, "kernel return buffer constant length"),
                    )?;
                return_buffer_readonly |= parameter.name == b"rdonly_buf_size";
            }
            continue;
        }
        if kind != 2 {
            return Err(reject(pc, "kernel function argument type"));
        }
        let nullable = parameter.name.ends_with(b"__nullable");
        if nullable && value == Value::Scalar(Some(0)) {
            continue;
        }
        if value == Value::Scalar(Some(0))
            || matches!(value, Value::Kernel(pointer) if pointer.nullable)
            || matches!(
                value,
                Value::MapElementOrNull { .. }
                    | Value::Socket { nullable: true, .. }
            )
        {
            return Err(reject(pc, "nullable kernel function argument"));
        }
        let reference = match value {
            Value::Kernel(pointer) => pointer.reference,
            Value::Memory(region) => region.reference,
            Value::Socket { reference, .. } => reference,
            _ => None,
        };
        if reference.is_some() {
            if argument_reference.is_some() && function.flags & 2 != 0 {
                return Err(reject(pc, "multiple kernel release arguments"));
            }
            argument_reference = reference;
        }
        let pointee = KernelType {
            object: parameter_type.object,
            id: size,
        };
        let (pointee, pointee_kind, _) = types
            .kind(pointee)
            .map_err(|error| btf::type_error(pc, error))?;
        if parameter.name.ends_with(b"__iter") {
            super::iterator::argument(state, value, pointee, depths)?;
            continue;
        }
        if parameter.name.ends_with(b"__str") {
            super::memory::constant_string(pc, value, maps)?;
            continue;
        }
        let name = if pointee.id == 0 {
            &[][..]
        } else {
            types
                .type_name(pointee)
                .map_err(|error| btf::type_error(pc, error))?
        };
        if async_registers.is_some_and(|(_, callback, _)| index + 1 == callback)
        {
            let Value::Function(entry) = value else {
                return Err(reject(pc, "asynchronous callback function"));
            };
            if pointee_kind != 13 {
                return Err(unsupported(pc, "asynchronous callback signature"));
            }
            async_entry = Some(entry);
            continue;
        }
        if async_registers.is_some_and(|(field, _, _)| index + 1 == field) {
            let expected = match async_kind {
                Some(super::Asynchronous::WorkQueue) if name == b"bpf_wq" => {
                    btf::Opaque::WorkQueue
                }
                Some(super::Asynchronous::TaskWork)
                    if name == b"bpf_task_work" =>
                {
                    btf::Opaque::TaskWork
                }
                _ => {
                    return Err(unsupported(
                        pc,
                        "asynchronous map field signature",
                    ));
                }
            };
            let (map, fixed, offset) = value
                .map_address()
                .ok_or_else(|| reject(pc, "asynchronous map value argument"))?;
            if offset.exact() != Some(0)
                || fixed < 0
                || btf::opaque_offset(&maps[map], expected)?
                    != Some(fixed.cast_unsigned())
            {
                return Err(reject(pc, "asynchronous map field identity"));
            }
            let owner = state.map_owner(value);
            if maps[map].fd < 0 && owner.is_none() {
                return Err(unsupported(pc, "asynchronous inner map identity"));
            }
            async_value = Some((value, map, owner));
            continue;
        }
        if name == b"bpf_dynptr" {
            if parameter.name.ends_with(b"__uninit") {
                return Err(unsupported(
                    pc,
                    "dynamic pointer constructor effects",
                ));
            }
            super::dynptr::get(state, value, false, depths)?;
            continue;
        }
        if name == b"bpf_timer" {
            match access.timers {
                Some(true) => {}
                Some(false) => {
                    return Err(reject(pc, "timer kernel configuration"));
                }
                None => {
                    return Err(unsupported(pc, "timer kernel configuration"));
                }
            }
            let (map, fixed, offset) = value
                .map_address()
                .ok_or_else(|| reject(pc, "timer map value argument"))?;
            let address = offset
                .displaced(fixed)
                .exact()
                .ok_or_else(|| reject(pc, "timer variable offset"))?;
            if btf::timer_offset(&maps[map])? != Some(address) {
                return Err(reject(pc, "timer field offset"));
            }
            if maps[map].fd < 0 && state.map_owner(value).is_none() {
                return Err(unsupported(pc, "inner map timer object identity"));
            }
            continue;
        }
        let context = context_cast
            || match profile.program_type {
                1 | 3 | 4 | 8 | 10 | 11 | 12 | 14 | 19 => name == b"__sk_buff",
                6 => name == b"xdp_md",
                _ => false,
            };
        if context && (context_cast || !matches!(value, Value::Kernel(_))) {
            if value != Value::Context(0) {
                return Err(reject(pc, "kernel function context argument"));
            }
            continue;
        }
        let pointee = if parameter.name.ends_with(b"__map") {
            if async_kind == Some(super::Asynchronous::TaskWork) {
                if async_value
                    .is_none_or(|(field, _, _)| !state.same_map(value, field))
                {
                    return Err(reject(pc, "asynchronous map object identity"));
                }
                continue;
            }
            if value.map_handle().is_some() {
                continue;
            }
            types
                .resolve_struct(b"bpf_map")
                .map_err(|error| btf::type_error(pc, error))?
        } else {
            pointee
        };
        let value = if let Value::Socket {
            identity,
            nullable,
            common,
            tcp,
            xdp: false,
            reference,
            null_releases,
        } = value
        {
            let name: &[u8] = if tcp {
                b"tcp_sock"
            } else if common {
                b"sock_common"
            } else {
                b"sock"
            };
            let target = types
                .resolve_struct(name)
                .map_err(|error| btf::type_error(pc, error))?;
            if target.object != 0 {
                return Err(unsupported(pc, "socket kernel type registration"));
            }
            Value::Kernel(KernelPointer {
                owner: KernelOwner::Program,
                target,
                offset: 0,
                variable: Number::constant(0),
                nullable,
                borrowed: reference.is_none(),
                trusted: Some(true),
                untrusted: false,
                rcu: false,
                reference,
                null_releases,
                identity,
            })
        } else {
            value
        };
        if let Value::Kernel(pointer) = value {
            if pointer.untrusted {
                return Err(reject(pc, "untrusted kernel function object"));
            }
            if pointee_kind != 4 && !parameter.name.ends_with(b"__map") {
                return Err(reject(pc, "kernel function object argument"));
            }
            if pointer.variable.exact() != Some(0)
                || function.flags & 2 != 0 && pointer.offset != 0
            {
                return Err(reject(pc, "kernel function object offset"));
            }
            let origin = pointer.owner.catalog(pc, maps, Some(kernel))?;
            if !Arc::ptr_eq(origin, types) {
                return Err(unsupported(pc, "cross-catalog kernel argument"));
            }
            let object_name = types
                .type_name(pointer.target)
                .map_err(|error| btf::type_error(pc, error))?;
            let projection = pointer.offset == 0
                && matches!(
                    (name, object_name),
                    (b"__sk_buff", b"sk_buff") | (b"xdp_md", b"xdp_buff")
                );
            if !projection
                && !types
                    .matches_at(
                        pointer.target,
                        pointer.offset,
                        pointee,
                        function.flags & 2 != 0,
                    )
                    .map_err(|error| btf::type_error(pc, error))?
            {
                return Err(reject(pc, "kernel function object identity"));
            }
            if pointer.reference.is_none()
                && !(pointer.rcu
                    && function.flags & (1 << 7) != 0
                    && state.rcu_active(profile))
            {
                match pointer.trusted {
                    Some(true) => {}
                    Some(false) => {
                        return Err(reject(
                            pc,
                            "untrusted kernel function object",
                        ));
                    }
                    None => {
                        return Err(unsupported(
                            pc,
                            "borrowed kernel function argument trust",
                        ));
                    }
                }
            }
            if function.flags & 2 != 0 && pointer.reference.is_some() {
                if released.is_some() {
                    return Err(reject(
                        pc,
                        "multiple kernel release arguments",
                    ));
                }
                released = pointer.reference;
            }
            continue;
        }
        if parameter.name.windows(2).any(|part| part == b"__")
            && !parameter.name.ends_with(b"__nullable")
        {
            return Err(unsupported(
                pc,
                "kernel function annotated memory argument",
            ));
        }
        let scalar_size = types
            .scalar_size(pointee)
            .map_err(|error| btf::type_error(pc, error))?;
        let length = prototype.parameters.get(index + 1).filter(|next| {
            next.name.ends_with(b"__sz") || next.name.ends_with(b"__szk")
        });
        let size = if length.is_some() {
            if scalar_size.is_none() && pointee_kind != 0 {
                return Err(reject(pc, "kernel function buffer element type"));
            }
            let number = state.regs[index + 2].number().ok_or_else(|| {
                reject(pc, "kernel function buffer length type")
            })?;
            if number.signed_bounds().0 < 0 || number.hi >= 1 << 29 {
                return Err(reject(pc, "kernel function buffer length bounds"));
            }
            number.hi.to_usize()
        } else {
            scalar_size
                .ok_or_else(|| {
                    reject(pc, "kernel function scalar aggregate argument")
                })?
                .to_usize()
        };
        ring::read_memory(state, value, size, profile, maps, depths)?;
        if let Value::Memory(region) = value {
            if region.untrusted {
                return Err(reject(pc, "untrusted kernel function memory"));
            }
            region.access(state, 0, size, true, false)?;
        }
        if let Value::Buffer(buffer) = value {
            buffer.access(state, 0, size, true, false)?;
        }
        if let Some((map, fixed, offset)) = value.map_address() {
            let mut byte_profile = profile;
            byte_profile.flags &= !1;
            super::map_range_access(
                pc,
                (&maps[map], fixed, offset),
                size,
                true,
                byte_profile,
                None,
            )?;
        }
        modified.push((value, size));
    }
    if function.allowed.is_none() {
        return Err(unsupported(pc, "kernel function registration filter"));
    }
    if !function.ordinary
        && !context_cast
        && !readonly_cast
        && !arena_call
        && !stream_output
        && !filesystem_write
        && !untrusted_cache
        && async_kind.is_none()
        || function.flags
            & !((1 << 0)
                | (1 << 1)
                | (1 << 2)
                | (1 << 5)
                | (1 << 7)
                | (1 << 11)
                | (1 << 12)
                | (1 << 16)
                | if arena_call {
                    (1 << 13) | (1 << 14) | (1 << 15)
                } else {
                    0
                })
            != 0
    {
        return Err(unsupported(pc, "specialized kernel function effects"));
    }
    if let Some(kind) = async_kind {
        let (_, map, owner) = async_value
            .ok_or_else(|| unsupported(pc, "asynchronous map argument"))?;
        let entry = async_entry
            .ok_or_else(|| unsupported(pc, "asynchronous function argument"))?;
        *asynchronous = Some(super::AsyncCallback {
            entry,
            map,
            owner,
            kind,
        });
    }
    if function.flags & 2 != 0 && released.is_none() {
        return Err(reject(pc, "kernel release ownership"));
    }
    for (value, size) in modified {
        if let Some((frame, fixed, offset)) = value.stack_address() {
            let (lo, hi) = offset.displaced(fixed).signed_bounds();
            let start = (512 + lo).to_usize();
            let end = (512 + hi).to_usize() + size;
            super::dynptr::overwrite(
                state,
                frame,
                start,
                end,
                profile.privileged,
            )?;
            let frame = &mut state.frames[frame];
            frame.stack[start..end].fill(256);
            frame.zero_bytes[start..end].fill(false);
            frame.spills.retain(|&at, _| at + 8 <= start || at >= end);
            frame
                .scalar_slots
                .retain(|&at, _| at + 8 <= start || at >= end);
        }
    }
    if let Some(reference) = released {
        if !state.references.remove(&reference) {
            return Err(reject(pc, "released kernel reference"));
        }
        btf::release(state, reference, profile.privileged);
    }
    let (target, kind, size) = types
        .kind(prototype.result)
        .map_err(|error| btf::type_error(pc, error))?;
    if function.flags & 1 != 0
        && (kind != 2
            || types
                .kind(KernelType {
                    object: target.object,
                    id: size,
                })
                .map_err(|error| btf::type_error(pc, error))?
                .1
                != 4)
    {
        return Err(reject(pc, "kernel acquire return object type"));
    }
    let result = if readonly_cast {
        let id = state.regs[2]
            .number()
            .and_then(Number::exact)
            .and_then(|id| u32::try_from(id).ok())
            .ok_or_else(|| reject(pc, "read-only cast type ID"))?;
        let (target, kind, _) = types
            .kind(KernelType { object: 0, id })
            .map_err(|error| btf::type_error(pc, error))?;
        if matches!(kind, 4 | 5) {
            Value::Kernel(KernelPointer {
                owner: KernelOwner::Program,
                target,
                offset: 0,
                variable: Number::constant(0),
                nullable: false,
                borrowed: true,
                trusted: Some(false),
                untrusted: true,
                rcu: false,
                reference: None,
                null_releases: false,
                identity,
            })
        } else if kind == 0 {
            Value::Memory(super::memory::Region {
                bounds: super::Allocation {
                    identity,
                    nullable: false,
                    size: 0,
                    fixed: 0,
                    offset: Number::constant(0),
                },
                read_only: true,
                untrusted: true,
                rcu: false,
                fixed_only: true,
                reference: None,
                dynptr: None,
                local_type: None,
            })
        } else {
            return Err(reject(pc, "read-only cast target type"));
        }
    } else if context_cast {
        let target = types
            .context_type(profile.program_type)
            .map_err(|error| btf::type_error(pc, error))?;
        Value::Kernel(KernelPointer {
            owner: KernelOwner::Program,
            target,
            offset: 0,
            variable: Number::constant(0),
            nullable: false,
            borrowed: true,
            trusted: Some(true),
            untrusted: false,
            rcu: false,
            reference: None,
            null_releases: false,
            identity,
        })
    } else {
        match kind {
            0 => Value::Unset,
            1 | 6 | 19 => Value::numeric(Number::unknown(), identity << 4),
            2 => {
                let (target, kind, _) = types
                    .kind(KernelType {
                        object: target.object,
                        id: size,
                    })
                    .map_err(|error| btf::type_error(pc, error))?;
                if kind == 0 && function.flags & 1 == 0 {
                    state.regs[1..6].fill(Value::Unset);
                    state.regs[0] =
                        Value::numeric(Number::unknown(), identity << 4);
                    return Ok(None);
                }
                if !matches!(kind, 4 | 5) {
                    if return_buffer_size == 0 {
                        return_buffer_size = u64::from(
                            types
                                .object_size(target)
                                .map_err(|error| btf::type_error(pc, error))?,
                        );
                        return_buffer_readonly = true;
                    }
                    if return_buffer_size == 0 {
                        return Err(reject(pc, "kernel return buffer extent"));
                    }
                    state.regs[1..6].fill(Value::Unset);
                    state.regs[0] = Value::Memory(super::memory::Region {
                        bounds: super::Allocation {
                            identity,
                            nullable: function.flags & 4 != 0,
                            size: return_buffer_size.low_half(),
                            fixed: 0,
                            offset: Number::constant(0),
                        },
                        read_only: return_buffer_readonly,
                        untrusted: false,
                        rcu: function.flags & (1 << 11) != 0,
                        fixed_only: false,
                        reference: argument_reference,
                        dynptr: None,
                        local_type: None,
                    });
                    return Ok(None);
                }
                let acquired = function.flags & 1 != 0;
                if acquired {
                    state.references.insert(identity);
                }
                Value::Kernel(KernelPointer {
                    owner: KernelOwner::Program,
                    target,
                    offset: 0,
                    variable: Number::constant(0),
                    nullable: function.flags & 4 != 0,
                    borrowed: !acquired,
                    trusted: Some(
                        !untrusted_cache && function.flags & (1 << 11) == 0,
                    ),
                    untrusted: untrusted_cache,
                    rcu: function.flags & (1 << 11) != 0,
                    reference: acquired.then_some(identity),
                    null_releases: acquired,
                    identity,
                })
            }
            _ => return Err(unsupported(pc, "kernel function return type")),
        }
    };
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = result;
    Ok(None)
}
