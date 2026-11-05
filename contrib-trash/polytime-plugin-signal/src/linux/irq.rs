// SPDX-License-Identifier: GPL-2.0-or-later

use super::{
    Box, Decision, Instruction, KernelEnvironment, KernelFunction, MapInfo,
    Number, Profile, State, Value, btf, memory, object, reject, unsupported,
};
use ::wasm_direct_core::primitive::{ShortPrimitive, U64Primitive};

pub(super) use crate::consts::linux::irq::SLOT;

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum LockKind {
    Spin,
    Resource,
    ResourceIrq,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum LockOwner {
    Map(usize),
    Allocated,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Lock {
    pub owner: LockOwner,
    pub identity: usize,
    pub kind: LockKind,
}

pub(super) fn lock_pointer(
    state: &State,
    pointer: Value,
    maps: &[MapInfo],
    kind: LockKind,
) -> Result<Lock, Box<Decision>> {
    let (owner, identity, address, fields) =
        object::location(state, pointer, maps)?;
    let offset = fields
        .iter()
        .rev()
        .find(|field| {
            if kind == LockKind::Spin {
                field.lock
            } else {
                field.opaque == Some(btf::Opaque::ResourceLock)
            }
        })
        .map(|field| field.offset.to_u64());
    if offset != Some(address) {
        return Err(reject(state.pc, "lock field offset"));
    }
    Ok(Lock {
        owner,
        identity,
        kind,
    })
}

pub(super) fn spin_allowed(
    instruction: Instruction,
    kernel: Option<&KernelEnvironment<'_>>,
) -> bool {
    instruction.off == 0
        && kernel.is_some_and(|kernel| {
            kernel.functions.iter().any(|function| {
                function.id == instruction.imm
                    && function.offset == 0
                    && function.target.object == 0
                    && kernel.types.type_name(function.target).is_ok_and(
                        |name| {
                            matches!(
                                name,
                                b"bpf_res_spin_lock"
                                    | b"bpf_res_spin_unlock"
                                    | b"bpf_res_spin_lock_irqsave"
                                    | b"bpf_res_spin_unlock_irqrestore"
                            )
                        },
                    )
            })
        })
}

pub(super) fn call(
    state: &mut State,
    save: bool,
    profile: Profile,
    maps: &[MapInfo],
    depths: &mut [usize],
) -> Result<(), Box<Decision>> {
    transition(state, 1, save, false, profile, maps, depths)?;
    state.regs[..6].fill(Value::Unset);
    Ok(())
}

fn transition(
    state: &mut State,
    register: usize,
    save: bool,
    lock_class: bool,
    profile: Profile,
    maps: &[MapInfo],
    depths: &mut [usize],
) -> Result<(), Box<Decision>> {
    let pc = state.pc;
    let pointer = state.regs[register];
    let (frame, fixed, offset) = pointer
        .stack_address()
        .ok_or_else(|| reject(pc, "IRQ flag stack argument"))?;
    let offset = offset
        .displaced(fixed)
        .exact()
        .map(|offset| offset.cast_signed())
        .ok_or_else(|| reject(pc, "IRQ flag variable offset"))?;
    if !(-512..=-8).contains(&offset) || offset % 8 != 0 {
        return Err(reject(pc, "IRQ flag stack extent"));
    }
    let start = (512 + offset).to_usize();
    let stack = state
        .frames
        .get(frame)
        .ok_or_else(|| reject(pc, "IRQ flag expired frame"))?;
    if save {
        if state
            .irq
            .iter()
            .any(|&(owner, slot, _)| owner == frame && slot == start)
        {
            return Err(reject(pc, "IRQ flag already owned"));
        }
        memory::write_memory(
            state,
            pointer,
            Number::constant(8),
            profile,
            maps,
            depths,
        )?;
        state.frames[frame].stack[start..start + 8].fill(SLOT);
        state.irq.push((frame, start, lock_class));
    } else {
        if stack.stack[start..start + 8]
            .iter()
            .any(|&byte| byte != SLOT)
        {
            return Err(reject(pc, "IRQ flag initialization"));
        }
        if state.irq.last() != Some(&(frame, start, lock_class)) {
            return Err(reject(pc, "IRQ restore order"));
        }
        state.irq.pop();
        state.frames[frame].stack[start..start + 8].fill(257);
    }
    Ok(())
}

pub(super) fn resource_lock(
    state: &mut State,
    name: &[u8],
    function: &KernelFunction,
    profile: Profile,
    maps: &[MapInfo],
    depths: &mut [usize],
    identity: usize,
) -> Result<Option<State>, Box<Decision>> {
    let pc = state.pc;
    let acquire =
        matches!(name, b"bpf_res_spin_lock" | b"bpf_res_spin_lock_irqsave");
    let irq = matches!(
        name,
        b"bpf_res_spin_lock_irqsave" | b"bpf_res_spin_unlock_irqrestore"
    );
    if function.allowed.is_none()
        || function.flags != if acquire { 1 << 2 } else { 0 }
    {
        return Err(unsupported(pc, "resource lock registration effects"));
    }
    let lock = lock_pointer(
        state,
        state.regs[1],
        maps,
        if irq {
            LockKind::ResourceIrq
        } else {
            LockKind::Resource
        },
    )?;
    let failed = if acquire {
        if state.locks.iter().any(|held| {
            held.owner == lock.owner
                && held.identity == lock.identity
                && held.kind != LockKind::Spin
        }) {
            return Err(reject(pc, "resource lock reacquisition"));
        }
        let mut failed = state.clone();
        failed.regs[..6].fill(Value::Unset);
        failed.regs[0] = Value::numeric(
            Number::signed_range(-4095, -1).narrow(),
            identity << 4,
        );
        state.locks.push(lock);
        Some(failed)
    } else {
        if state.locks.last() != Some(&lock) {
            return Err(reject(pc, "resource unlock identity or order"));
        }
        state.locks.pop();
        object::expire_borrows(state, profile.privileged);
        None
    };
    if irq {
        transition(state, 2, acquire, true, profile, maps, depths)?;
    }
    state.regs[..6].fill(Value::Unset);
    if acquire {
        state.regs[0] = Value::Scalar(Some(0));
    }
    Ok(failed)
}
