// SPDX-License-Identifier: GPL-2.0-or-later

use super::{
    Allocation, Decision, Instruction, KernelEnvironment, KernelFunction,
    KernelType, MapInfo, Number, Profile, State, Value, btf, memory, reject,
    unsupported,
};

pub(super) const SLOT: u16 = 259;
const NEW: u32 = 1 << 8;
const NEXT: u32 = 1 << 9;
const DESTROY: u32 = 1 << 10;
pub(super) const FLAGS: u32 = NEW | NEXT | DESTROY;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Cursor {
    target: KernelType,
    size: usize,
    pub(super) reference: usize,
    drained: bool,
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
    let offset = offset as i64;
    if !(-512..0).contains(&offset) {
        return false;
    }
    state.frames.get(frame).is_some_and(|frame| {
        frame
            .iterators
            .get(&((512 + offset) as usize))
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
    profile: Profile,
    maps: &[MapInfo],
    kernel: &KernelEnvironment<'_>,
    depths: &mut [usize],
    identity: usize,
) -> Result<Option<State>, Decision> {
    let pc = state.pc;
    if function.allowed.is_none()
        || function.flags & !(FLAGS | 4 | (1 << 5) | (1 << 12)) != 0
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
    let size = size as usize;
    if kind != 4 || size == 0 || size > 512 || size % 8 != 0 {
        return Err(reject(pc, "iterator object dimensions"));
    }
    for (index, parameter) in prototype.parameters.iter().enumerate().skip(1) {
        if parameter.name.ends_with(b"__ign") {
            continue;
        }
        let (_, kind, _) = types
            .kind(parameter.target)
            .map_err(|e| btf::type_error(pc, e))?;
        if !matches!(kind, 1 | 6 | 19) {
            return Err(unsupported(pc, "iterator constructor argument"));
        }
        if state.regs[index + 1].scalar().is_none() {
            return Err(reject(pc, "iterator scalar argument"));
        }
    }
    let value = state.regs[1];
    let (frame, fixed, offset) = value
        .stack_address()
        .ok_or_else(|| reject(pc, "iterator stack argument"))?;
    let offset = offset
        .displaced(fixed)
        .exact()
        .ok_or_else(|| reject(pc, "iterator variable offset"))?
        as i64;
    if offset < -512 || offset > -(size as i64) || offset % 8 != 0 {
        return Err(reject(pc, "iterator stack extent"));
    }
    let start = (512 + offset) as usize;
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
            Number::constant(size as u64),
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
    depths[stack.function] = depths[stack.function].max((-offset) as usize);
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
    let size = types
        .scalar_size(pointee)
        .map_err(|e| btf::type_error(pc, e))?
        .ok_or_else(|| unsupported(pc, "iterator aggregate result"))?;
    state.regs[..6].fill(Value::Unset);
    let branch = if cursor.drained {
        None
    } else {
        let mut branch = state.clone();
        branch.may_goto_depth += 1;
        branch.regs[0] = Value::Memory(memory::Region {
            bounds: Allocation {
                identity: cursor.reference,
                nullable: false,
                size,
                fixed: 0,
                offset: Number::constant(0),
            },
            read_only: true,
            untrusted: false,
            fixed_only: false,
            reference: Some(cursor.reference),
            dynptr: None,
            local_type: None,
        });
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
