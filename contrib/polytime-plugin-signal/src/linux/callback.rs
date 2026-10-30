// SPDX-License-Identifier: GPL-2.0-or-later

use super::{
    Allocation, Box, Decision, Frame, KernelEnvironment, KernelOwner,
    KernelPointer, MapInfo, Number, Profile, State, Value, btf, dynptr, memory,
    reject, unsupported,
};

pub(super) fn private_scalars(state: &mut State) {
    // A null callback context leaves caller-local scalars inaccessible.
    // The caller continuation is explored separately for every input state.
    let forget = |value: &mut Value| {
        if value.number().is_some() {
            *value = Value::numeric(Number::unknown(), usize::MAX);
        }
    };
    for value in &mut state.regs[6..10] {
        forget(value);
    }
    for frame in &mut state.frames {
        for value in &mut frame.saved {
            forget(value);
        }
        for value in frame.spills.values_mut() {
            forget(value);
        }
        for (_, value) in frame.scalar_slots.values_mut() {
            forget(value);
        }
        for (byte, zero) in frame.stack.iter_mut().zip(&mut frame.zero_bytes) {
            if *byte <= 256 {
                *byte = 256;
                *zero = false;
            }
        }
    }
}

pub(super) fn enter(
    state: &State,
    ordinal: i32,
    profile: Profile,
    starts: &[usize],
    maps: &[MapInfo],
    kernel: Option<&KernelEnvironment<'_>>,
    identity: usize,
) -> Result<Option<State>, Box<Decision>> {
    let pc = state.pc;
    if !profile.bpf_capable {
        return Err(reject(pc, "callback helper requires BPF capability"));
    }
    let scalar_arguments: &[usize] = match ordinal {
        181 => &[1, 4],
        164 | 209 => &[4],
        180 => &[2, 5],
        _ => return Err(unsupported(pc, "callback helper operation")),
    };
    for &register in scalar_arguments {
        let value = state.regs[register];
        if value == Value::Unset
            || value.scalar().is_none() && !profile.privileged
        {
            return Err(reject(pc, "callback scalar argument"));
        }
    }
    let Value::Function(entry) = state.regs[if ordinal == 180 { 3 } else { 2 }]
    else {
        return Err(reject(pc, "callback function argument"));
    };
    let context = state.regs[if ordinal == 180 { 4 } else { 3 }];
    if context != Value::Scalar(Some(0)) && context.stack_address().is_none() {
        return Err(reject(pc, "callback stack context argument"));
    }
    if let Some((frame, fixed, offset)) = context.stack_address() {
        let (low, high) = offset.displaced(fixed).signed_bounds();
        if frame >= state.frames.len() || low < -512 || high > 0 {
            return Err(reject(pc, "callback stack context bounds"));
        }
    }
    let mut arguments = [Value::Unset; 5];
    let mut map_owner = None;
    let limit = match ordinal {
        181 => {
            arguments[0] = Value::numeric(Number::unknown(), identity << 4);
            arguments[1] = context;
            state.regs[1].number().map_or(u64::MAX, |n| n.hi)
        }
        164 | 209 => {
            let Some((map, owner)) = state.regs[1].map_handle() else {
                return Err(reject(pc, "callback helper map argument"));
            };
            let info = &maps[map];
            if ordinal == 209 {
                if info.map_type != 31 {
                    return Err(reject(pc, "callback user ring map kind"));
                }
                arguments[0] =
                    Value::Dynptr(dynptr::Object::formal(identity << 4));
                arguments[1] = context;
                u64::MAX
            } else {
                if !matches!(info.map_type, 1 | 2 | 5 | 6 | 9 | 10) {
                    return Err(reject(pc, "map traversal callback kind"));
                }
                arguments[0] = state.regs[1];
                map_owner = owner;
                arguments[1] = Value::Memory(memory::Region {
                    bounds: Allocation {
                        identity,
                        nullable: false,
                        size: info.key_size,
                        fixed: 0,
                        offset: Number::constant(0),
                    },
                    read_only: true,
                    untrusted: false,
                    rcu: false,
                    fixed_only: false,
                    reference: None,
                    dynptr: None,
                    local_type: None,
                });
                arguments[2] = Value::MapElement {
                    map,
                    offset: 0,
                    identity,
                };
                arguments[3] = context;
                u64::from(info.max_entries)
            }
        }
        180 => {
            if !profile.privileged {
                return Err(reject(pc, "VMA callback helper capability"));
            }
            memory::object_argument(state, 1, b"task_struct", maps, kernel)?;
            let types = kernel
                .ok_or_else(|| unsupported(pc, "VMA callback kernel types"))?
                .types;
            let target = types
                .resolve_struct(b"vm_area_struct")
                .map_err(|error| btf::type_error(pc, error))?;
            arguments[0] = state.regs[1];
            arguments[1] = Value::Kernel(KernelPointer {
                owner: KernelOwner::Program,
                target,
                offset: 0,
                variable: Number::constant(0),
                nullable: false,
                borrowed: true,
                trusted: Some(false),
                untrusted: false,
                rcu: false,
                reference: None,
                null_releases: false,
                identity,
            });
            arguments[2] = context;
            u64::MAX
        }
        _ => unreachable!(),
    };
    if state.frames.last().unwrap().callback_depth >= limit {
        return Ok(None);
    }
    if state.frames.len() >= 8 {
        return Err(reject(pc, "call frame limit"));
    }
    let function = starts
        .binary_search(&entry)
        .map_err(|_| reject(pc, "callback function entry"))?;
    if state.frames.iter().any(|frame| frame.function == function) {
        return Err(reject(pc, "recursive callback call"));
    }
    let mut callee = state.clone();
    if let Some(owner) = map_owner {
        callee.map_origins.insert(identity, owner);
    }
    callee.frames.last_mut().unwrap().callback_depth += 1;
    let mut frame =
        Frame::new(function, pc, state.regs[6..10].try_into().unwrap());
    frame.callback = Some(state.regs[1..6].try_into().unwrap());
    let depth = callee.frames.len();
    callee.frames.push(frame);
    callee.regs.fill(Value::Unset);
    callee.regs[1..6].copy_from_slice(&arguments);
    callee.regs[10] = Value::Stack {
        frame: depth,
        offset: 0,
    };
    callee.pc = entry;
    Ok(Some(callee))
}

pub(super) fn leave(state: &mut State) -> Result<(), Box<Decision>> {
    let number = state.regs[0]
        .number()
        .ok_or_else(|| reject(state.pc, "callback return scalar"))?;
    if number.hi > 1 {
        return Err(reject(state.pc, "callback return range"));
    }
    let frame = state.frames.pop().unwrap();
    state.regs.fill(Value::Unset);
    state.regs[1..6].copy_from_slice(&frame.callback.unwrap());
    state.regs[6..10].copy_from_slice(&frame.saved);
    state.regs[10] = Value::Stack {
        frame: state.frames.len() - 1,
        offset: 0,
    };
    state.pc = frame.return_pc;
    Ok(())
}
