// SPDX-License-Identifier: GPL-2.0-or-later

use super::{
    Allocation, Box, Decision, Inputs, Instruction, KernelEnvironment,
    KernelFunction, KernelOwner, KernelPointer, KernelType, Number, Profile,
    State, Value, btf, memory, reject, unsupported,
};
use ::wasm_direct_core::primitive::{ShortPrimitive, U64Primitive};

use alloc::sync::Arc;

use crate::consts::linux::iterator::{DESTROY, NEW, NEXT};
pub(super) use crate::consts::linux::iterator::{FLAGS, SLOT};

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Cursor {
    target: KernelType,
    size: usize,
    pub(super) reference: usize,
    drained: bool,
    rcu: bool,
    expired: bool,
}

pub(super) fn expire_rcu(state: &mut State) {
    for frame in &mut state.frames {
        for cursor in frame.iterators.values_mut() {
            if cursor.rcu {
                cursor.expired = true;
            }
        }
    }
}

pub(super) fn argument(
    state: &State,
    value: Value,
    target: KernelType,
    depths: &mut [usize],
) -> Result<(), Box<Decision>> {
    let pc = state.pc;
    let (frame, fixed, offset) = value
        .stack_address()
        .ok_or_else(|| reject(pc, "iterator stack argument"))?;
    let offset = offset
        .displaced(fixed)
        .exact()
        .ok_or_else(|| reject(pc, "iterator variable offset"))?
        .cast_signed();
    if !(-512..0).contains(&offset) || offset % 8 != 0 {
        return Err(reject(pc, "iterator stack extent"));
    }
    let start = (512 + offset).to_usize();
    let stack = state
        .frames
        .get(frame)
        .ok_or_else(|| reject(pc, "iterator expired frame"))?;
    let cursor = stack
        .iterators
        .get(&start)
        .ok_or_else(|| reject(pc, "iterator initialization"))?;
    if cursor.target != target
        || start + cursor.size > 512
        || stack.stack[start..start + cursor.size]
            .iter()
            .any(|&byte| byte != SLOT)
    {
        return Err(reject(pc, "iterator object identity"));
    }
    if !state.references.contains(&cursor.reference) {
        return Err(reject(pc, "iterator ownership"));
    }
    if cursor.expired {
        return Err(reject(pc, "iterator RCU region expired"));
    }
    depths[stack.function] = depths[stack.function].max((-offset).to_usize());
    Ok(())
}

pub(super) fn next(
    instruction: Instruction,
    profile: Profile,
    kernel: Option<&KernelEnvironment<'_>>,
) -> bool {
    instruction.code == 0x85
        && instruction.src == 2
        && kernel.is_some_and(|kernel| {
            kernel.functions.iter().any(|function| {
                function.id == instruction.imm
                    && function.offset == instruction.off
                    && function.program_type == profile.program_type
                    && function.allowed == Some(true)
                    && function.flags & FLAGS == NEXT
            })
        })
}

pub(super) fn active(state: &State) -> bool {
    let Some((frame, fixed, offset)) = state.regs[1].stack_address() else {
        return false;
    };
    let Some(offset) = offset.displaced(fixed).exact() else {
        return false;
    };
    let offset = offset.cast_signed();
    if !(-512..0).contains(&offset) {
        return false;
    }
    state.frames.get(frame).is_some_and(|frame| {
        frame
            .iterators
            .get(&(512 + offset).to_usize())
            .is_some_and(|cursor| !cursor.drained)
    })
}

pub(super) fn spin_allowed(
    instruction: Instruction,
    kernel: Option<&KernelEnvironment<'_>>,
) -> bool {
    kernel.is_some_and(|kernel| {
        kernel.functions.iter().any(|function| {
            function.id == instruction.imm
                && function.offset == instruction.off
                && function.target.object == 0
                && kernel.types.type_name(function.target).is_ok_and(|name| {
                    matches!(
                        name,
                        b"bpf_iter_num_new"
                            | b"bpf_iter_num_next"
                            | b"bpf_iter_num_destroy"
                    )
                })
        })
    })
}

pub(super) fn call(
    state: &mut State,
    function: &KernelFunction,
    prototype: &super::kernel_types::Prototype,
    inputs: Inputs<'_>,
    kernel: &KernelEnvironment<'_>,
    depths: &mut [usize],
    identity: usize,
) -> Result<Option<State>, Box<Decision>> {
    let Inputs { profile, maps, .. } = inputs;
    let pc = state.pc;
    if function.allowed.is_none()
        || function.flags
            & !(FLAGS | 4 | (1 << 5) | (1 << 7) | (1 << 11) | (1 << 12))
            != 0
    {
        return Err(unsupported(pc, "iterator registration effects"));
    }
    let operation = function.flags & FLAGS;
    if !matches!(operation, NEW | NEXT | DESTROY) {
        return Err(unsupported(pc, "iterator operation flags"));
    }
    let types = kernel.types;
    let argument = prototype
        .parameters
        .first()
        .ok_or_else(|| reject(pc, "iterator argument count"))?;
    let (pointer, kind, target) = types
        .kind(argument.target)
        .map_err(|e| btf::type_error(pc, e))?;
    if kind != 2 {
        return Err(reject(pc, "iterator argument pointer type"));
    }
    let (target, kind, size) = types
        .kind(KernelType {
            object: pointer.object,
            id: target,
        })
        .map_err(|e| btf::type_error(pc, e))?;
    let size = size.to_usize();
    if kind != 4 || size == 0 || size > 512 || !size.is_multiple_of(8) {
        return Err(reject(pc, "iterator object dimensions"));
    }
    for (index, parameter) in prototype.parameters.iter().enumerate().skip(1) {
        if parameter.name.ends_with(b"__ign") {
            continue;
        }
        let (parameter_type, kind, pointee) = types
            .kind(parameter.target)
            .map_err(|e| btf::type_error(pc, e))?;
        let value = state.regs[index + 1];
        if kind == 2 {
            let nullable = parameter.name.ends_with(b"__nullable");
            if nullable && value == Value::Scalar(Some(0)) {
                continue;
            }
            let Value::Kernel(pointer) = value else {
                return Err(reject(pc, "iterator object argument"));
            };
            if pointer.untrusted
                || pointer.nullable && !nullable
                || pointer.variable.exact() != Some(0)
            {
                return Err(reject(pc, "iterator object attributes"));
            }
            if pointer.reference.is_none()
                && pointer.trusted != Some(true)
                && !(pointer.rcu
                    && function.flags & (1 << 7) != 0
                    && state.rcu_active(profile))
            {
                return Err(reject(pc, "iterator object lifetime"));
            }
            let origin = pointer.owner.catalog(pc, maps, Some(kernel))?;
            if !Arc::ptr_eq(origin, types) {
                return Err(unsupported(pc, "iterator object catalog"));
            }
            if !types
                .matches_at(
                    pointer.target,
                    pointer.offset,
                    KernelType {
                        object: parameter_type.object,
                        id: pointee,
                    },
                    false,
                )
                .map_err(|e| btf::type_error(pc, e))?
            {
                return Err(reject(pc, "iterator object identity"));
            }
            continue;
        }
        if !matches!(kind, 1 | 6 | 19) {
            return Err(unsupported(pc, "iterator constructor argument"));
        }
        if value.scalar().is_none() {
            return Err(reject(pc, "iterator scalar argument"));
        }
        if parameter.name.ends_with(b"__k")
            && value.number().and_then(Number::exact).is_none()
        {
            return Err(reject(pc, "iterator constant argument"));
        }
    }
    let value = state.regs[1];
    let (frame, fixed, offset) = value
        .stack_address()
        .ok_or_else(|| reject(pc, "iterator stack argument"))?;
    let offset = (offset
        .displaced(fixed)
        .exact()
        .ok_or_else(|| reject(pc, "iterator variable offset"))?)
    .cast_signed();
    if offset < -512 || offset > -size.to_i64() || offset % 8 != 0 {
        return Err(reject(pc, "iterator stack extent"));
    }
    let start = (512 + offset).to_usize();
    let stack = state
        .frames
        .get(frame)
        .ok_or_else(|| reject(pc, "iterator expired frame"))?;
    if operation == NEW {
        if stack
            .iterators
            .iter()
            .any(|(&at, cursor)| at < start + size && at + cursor.size > start)
        {
            return Err(reject(pc, "iterator already initialized"));
        }
        memory::write_memory(
            state,
            value,
            Number::constant(size.to_u64()),
            profile,
            maps,
            depths,
        )?;
        state.frames[frame].stack[start..start + size].fill(SLOT);
        state.frames[frame].iterators.insert(
            start,
            Cursor {
                target,
                size,
                reference: identity,
                drained: false,
                rcu: function.flags & (1 << 11) != 0,
                expired: false,
            },
        );
        state.references.insert(identity);
        state.regs[1..6].fill(Value::Unset);
        state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
        return Ok(None);
    }
    let cursor = *stack
        .iterators
        .get(&start)
        .ok_or_else(|| reject(pc, "iterator initialization"))?;
    if cursor.target != target
        || cursor.size != size
        || stack.stack[start..start + size]
            .iter()
            .any(|&byte| byte != SLOT)
    {
        return Err(reject(pc, "iterator object identity"));
    }
    if !state.references.contains(&cursor.reference) {
        return Err(reject(pc, "iterator ownership"));
    }
    if cursor.expired {
        return Err(reject(pc, "iterator RCU region expired"));
    }
    depths[stack.function] = depths[stack.function].max((-offset).to_usize());
    if operation == DESTROY {
        state.frames[frame].iterators.remove(&start);
        state.frames[frame].stack[start..start + size].fill(257);
        state.references.remove(&cursor.reference);
        btf::release(state, cursor.reference, profile.privileged);
        state.regs[..6].fill(Value::Unset);
        return Ok(None);
    }
    let (result, kind, pointee) = types
        .kind(prototype.result)
        .map_err(|e| btf::type_error(pc, e))?;
    if kind != 2 {
        return Err(reject(pc, "iterator result pointer type"));
    }
    let pointee = KernelType {
        object: result.object,
        id: pointee,
    };
    let scalar_size = types
        .scalar_size(pointee)
        .map_err(|e| btf::type_error(pc, e))?;
    let (pointee, kind, _) =
        types.kind(pointee).map_err(|e| btf::type_error(pc, e))?;
    if scalar_size.is_none() && !matches!(kind, 4 | 5) {
        return Err(unsupported(pc, "iterator result pointee"));
    }
    state.regs[..6].fill(Value::Unset);
    let branch = if cursor.drained {
        None
    } else {
        let mut branch = state.clone();
        branch.may_goto_depth += 1;
        branch.regs[0] = if let Some(size) = scalar_size {
            Value::Memory(memory::Region {
                bounds: Allocation {
                    identity: cursor.reference,
                    nullable: false,
                    size,
                    fixed: 0,
                    offset: Number::constant(0),
                },
                read_only: true,
                untrusted: false,
                rcu: cursor.rcu,
                fixed_only: false,
                reference: Some(cursor.reference),
                dynptr: None,
                local_type: None,
            })
        } else {
            Value::Kernel(KernelPointer {
                owner: KernelOwner::Program,
                target: pointee,
                offset: 0,
                variable: Number::constant(0),
                nullable: false,
                borrowed: true,
                trusted: Some(!cursor.rcu),
                untrusted: false,
                rcu: cursor.rcu,
                reference: None,
                null_releases: false,
                identity: identity << 4,
            })
        };
        Some(branch)
    };
    state.frames[frame]
        .iterators
        .get_mut(&start)
        .unwrap()
        .drained = true;
    state.regs[0] = Value::Scalar(Some(0));
    Ok(branch)
}
