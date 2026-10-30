// SPDX-License-Identifier: GPL-2.0-or-later

use super::{
    Allocation, Arc, Box, Decision, Inputs, KernelEnvironment, KernelFunction,
    MapInfo, Number, Profile, State, Value, btf, memory, reject, unsupported,
};
use ::wasm_direct_core::primitive::{
    ShortPrimitive, SplitPrimitive, U64Primitive,
};

use crate::consts::linux::dynptr::{SIZE, SLOT};

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Kind {
    Local,
    Ring,
    Skb,
    SkbMetadata,
    Xdp,
    File,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Object {
    kind: Kind,
    pub(super) identity: usize,
    pub(super) reference: Option<usize>,
}

impl Object {
    pub fn formal(identity: usize) -> Self {
        Self {
            kind: Kind::Local,
            identity,
            reference: None,
        }
    }

    fn slice(self, identity: usize, size: u32, read_only: bool) -> Value {
        Value::Memory(memory::Region {
            bounds: Allocation {
                identity,
                nullable: true,
                size,
                fixed: 0,
                offset: Number::constant(0),
            },
            read_only,
            untrusted: false,
            rcu: false,
            fixed_only: false,
            reference: self.reference,
            dynptr: Some((
                self.identity,
                matches!(self.kind, Kind::Skb | Kind::SkbMetadata | Kind::Xdp),
            )),
            local_type: None,
        })
    }
}

fn location(
    state: &State,
    value: Value,
) -> Result<(usize, usize), Box<Decision>> {
    let pc = state.pc;
    let (frame, fixed, offset) = value
        .stack_address()
        .ok_or_else(|| reject(pc, "dynamic pointer stack argument"))?;
    let offset = (offset
        .displaced(fixed)
        .exact()
        .ok_or_else(|| reject(pc, "dynamic pointer variable offset"))?)
    .cast_signed();
    if offset < -512 || offset > -SIZE.to_i64() || offset % 8 != 0 {
        return Err(reject(pc, "dynamic pointer stack extent"));
    }
    if frame >= state.frames.len() {
        return Err(reject(pc, "dynamic pointer expired frame"));
    }
    Ok((frame, (512 + offset).to_usize()))
}

pub(super) fn get(
    state: &State,
    value: Value,
    mutable: bool,
    depths: &mut [usize],
) -> Result<Object, Box<Decision>> {
    if let Value::Dynptr(object) = value {
        return if mutable {
            Err(reject(state.pc, "immutable dynamic pointer argument"))
        } else {
            Ok(object)
        };
    }
    let (frame, start) = location(state, value)?;
    let frame = &state.frames[frame];
    let object = *frame
        .dynptrs
        .get(&start)
        .ok_or_else(|| reject(state.pc, "dynamic pointer initialization"))?;
    if frame.stack[start..start + SIZE]
        .iter()
        .any(|&byte| byte != SLOT)
    {
        return Err(reject(state.pc, "dynamic pointer object integrity"));
    }
    if object
        .reference
        .is_some_and(|id| !state.references.contains(&id))
    {
        return Err(reject(state.pc, "dynamic pointer ownership"));
    }
    depths[frame.function] = depths[frame.function].max(512 - start);
    Ok(object)
}

fn invalidate(state: &mut State, identity: usize, privileged: bool) {
    let replace = |value: &mut Value| {
        if matches!(value, Value::Memory(region) if region.dynptr.is_some_and(|(id, _)| id == identity))
        {
            *value = if privileged {
                Value::Scalar(None)
            } else {
                Value::Unset
            };
            true
        } else {
            false
        }
    };
    for value in &mut state.regs {
        replace(value);
    }
    for frame in &mut state.frames {
        for value in &mut frame.saved {
            replace(value);
        }
        if let Some(arguments) = &mut frame.callback {
            for value in arguments {
                replace(value);
            }
        }
        for (&at, value) in &mut frame.spills {
            if replace(value) {
                frame.stack[at..at + 8].fill(if privileged {
                    256
                } else {
                    257
                });
                frame.zero_bytes[at..at + 8].fill(false);
                frame.scalar_slots.remove(&at);
            }
        }
    }
}

pub(super) fn overwrite(
    state: &mut State,
    frame: usize,
    start: usize,
    end: usize,
    privileged: bool,
) -> Result<(), Box<Decision>> {
    let objects = state
        .frames
        .get(frame)
        .ok_or_else(|| reject(state.pc, "dynamic pointer expired frame"))?
        .dynptrs
        .iter()
        .filter(|(at, _)| **at < end && **at + SIZE > start)
        .map(|(&at, &object)| (at, object))
        .collect::<alloc::vec::Vec<_>>();
    if objects.iter().any(|(_, object)| object.reference.is_some()) {
        return Err(reject(state.pc, "owned dynamic pointer overwrite"));
    }
    for (at, object) in objects {
        let frame = &mut state.frames[frame];
        frame.dynptrs.remove(&at);
        frame.stack[at..at + SIZE].fill(257);
        frame.zero_bytes[at..at + SIZE].fill(false);
        invalidate(state, object.identity, privileged);
    }
    Ok(())
}

fn initialize(
    state: &mut State,
    value: Value,
    kind: Kind,
    profile: Profile,
    maps: &[MapInfo],
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let (frame, start) = location(state, value)?;
    memory::write_memory(
        state,
        value,
        Number::constant(SIZE.to_u64()),
        profile,
        maps,
        depths,
    )?;
    let reference = matches!(kind, Kind::Ring | Kind::File).then_some(identity);
    if let Some(reference) = reference {
        state.references.insert(reference);
    }
    state.frames[frame].stack[start..start + SIZE].fill(SLOT);
    state.frames[frame].dynptrs.insert(
        start,
        Object {
            kind,
            identity: identity << 4,
            reference,
        },
    );
    Ok(())
}

fn release(
    state: &mut State,
    object: Object,
    profile: Profile,
) -> Result<(), Box<Decision>> {
    let pc = state.pc;
    let reference = object
        .reference
        .ok_or_else(|| reject(pc, "dynamic pointer release ownership"))?;
    if !state.references.remove(&reference) {
        return Err(reject(pc, "dynamic pointer released reference"));
    }
    for frame in &mut state.frames {
        let starts = frame
            .dynptrs
            .iter()
            .filter(|(_, object)| object.reference == Some(reference))
            .map(|(&at, _)| at)
            .collect::<alloc::vec::Vec<_>>();
        for at in starts {
            frame.dynptrs.remove(&at);
            frame.stack[at..at + SIZE].fill(257);
            frame.zero_bytes[at..at + SIZE].fill(false);
        }
    }
    btf::release(state, reference, profile.privileged);
    invalidate(state, object.identity, profile.privileged);
    Ok(())
}

fn anything(
    state: &State,
    register: usize,
    profile: Profile,
) -> Result<(), Box<Decision>> {
    let value = state.regs[register];
    if value == Value::Unset || value.scalar().is_none() && !profile.privileged
    {
        return Err(reject(state.pc, "dynamic pointer scalar argument"));
    }
    Ok(())
}

fn length(state: &State, register: usize) -> Result<u32, Box<Decision>> {
    let size = state.regs[register]
        .number()
        .and_then(Number::exact)
        .ok_or_else(|| reject(state.pc, "dynamic pointer constant size"))?;
    if size >= 1 << 29 {
        return Err(reject(state.pc, "dynamic pointer size bounds"));
    }
    Ok(size.low_half())
}

pub(super) fn helper(
    state: &mut State,
    ordinal: i32,
    profile: Profile,
    maps: &[MapInfo],
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let pc = state.pc;
    if !profile.bpf_capable {
        return Err(reject(pc, "dynamic pointer helper capability"));
    }
    let result = match ordinal {
        197 => {
            if state.regs[1].map_address().is_none() {
                return Err(reject(pc, "dynamic pointer local backing map"));
            }
            let size = memory::size_argument(state, 2, true)?;
            memory::write_memory(
                state,
                state.regs[1],
                size,
                profile,
                maps,
                depths,
            )?;
            anything(state, 3, profile)?;
            initialize(
                state,
                state.regs[4],
                Kind::Local,
                profile,
                maps,
                depths,
                identity,
            )?;
            Value::numeric(Number::unknown(), identity << 4)
        }
        198 => {
            let Some((map, _)) = state.regs[1].map_handle() else {
                return Err(reject(pc, "dynamic pointer ring map argument"));
            };
            if maps.get(map).is_none_or(|map| map.map_type != 27) {
                return Err(reject(pc, "dynamic pointer ring map kind"));
            }
            anything(state, 2, profile)?;
            anything(state, 3, profile)?;
            initialize(
                state,
                state.regs[4],
                Kind::Ring,
                profile,
                maps,
                depths,
                identity,
            )?;
            Value::numeric(Number::unknown(), identity << 4)
        }
        199 | 200 => {
            let object = get(state, state.regs[1], true, depths)?;
            if object.kind != Kind::Ring {
                return Err(reject(pc, "dynamic pointer release kind"));
            }
            anything(state, 2, profile)?;
            release(state, object, profile)?;
            Value::Unset
        }
        201 => {
            let source = state.regs[3];
            get(state, source, false, depths)?;
            let size = memory::size_argument(state, 2, true)?;
            anything(state, 4, profile)?;
            anything(state, 5, profile)?;
            memory::write_memory(
                state,
                state.regs[1],
                size,
                profile,
                maps,
                depths,
            )?;
            get(state, source, false, depths)?;
            Value::numeric(Number::unknown(), identity << 4)
        }
        202 => {
            let object = get(state, state.regs[1], false, depths)?;
            anything(state, 2, profile)?;
            anything(state, 5, profile)?;
            let size = memory::size_argument(state, 4, true)?;
            super::ring::read_memory(
                state,
                state.regs[3],
                size.hi.to_usize(),
                profile,
                maps,
                depths,
            )?;
            if matches!(object.kind, Kind::Skb | Kind::SkbMetadata) {
                memory::invalidate_packet(state, profile, identity);
            }
            Value::numeric(Number::unknown(), identity << 4)
        }
        203 => {
            let object = get(state, state.regs[1], false, depths)?;
            anything(state, 2, profile)?;
            let size = length(state, 3)?;
            object.slice(identity, size, false)
        }
        _ => return Err(unsupported(pc, "dynamic pointer helper effect")),
    };
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = result;
    Ok(())
}

pub(super) fn kfunc(
    state: &mut State,
    name: &[u8],
    function: &KernelFunction,
    inputs: Inputs<'_>,
    kernel: &KernelEnvironment<'_>,
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let Inputs { profile, maps, .. } = inputs;
    let pc = state.pc;
    if function.allowed.is_none() || function.flags & !4 != 0 {
        return Err(unsupported(pc, "dynamic pointer registration effects"));
    }
    let result = if name == b"bpf_dynptr_from_file" {
        memory::object_argument(state, 1, b"file", maps, Some(kernel))?;
        let Value::Kernel(pointer) = state.regs[1] else {
            return Err(reject(pc, "dynamic pointer file argument"));
        };
        if pointer.trusted != Some(true) && pointer.reference.is_none() {
            return Err(reject(pc, "dynamic pointer trusted file argument"));
        }
        if state.regs[2].scalar().is_none() {
            return Err(reject(pc, "dynamic pointer constructor flags"));
        }
        initialize(
            state,
            state.regs[3],
            Kind::File,
            profile,
            maps,
            depths,
            identity,
        )?;
        Value::numeric(Number::unknown(), identity << 4)
    } else if name == b"bpf_dynptr_file_discard" {
        let object = get(state, state.regs[1], true, depths)?;
        if object.kind != Kind::File {
            return Err(reject(pc, "dynamic pointer file release kind"));
        }
        release(state, object, profile)?;
        Value::numeric(Number::unknown(), identity << 4)
    } else if name == b"bpf_dynptr_clone" {
        let source = state.regs[1];
        let object = get(state, source, false, depths)?;
        let (frame, start) = location(state, state.regs[2])?;
        memory::write_memory(
            state,
            state.regs[2],
            Number::constant(SIZE.to_u64()),
            profile,
            maps,
            depths,
        )?;
        get(state, source, false, depths)?;
        state.frames[frame].stack[start..start + SIZE].fill(SLOT);
        state.frames[frame].dynptrs.insert(
            start,
            Object {
                identity: identity << 4,
                ..object
            },
        );
        Value::numeric(Number::unknown(), identity << 4)
    } else if matches!(name, b"bpf_dynptr_slice" | b"bpf_dynptr_slice_rdwr") {
        let object = get(state, state.regs[1], false, depths)?;
        if state.regs[2].scalar().is_none() {
            return Err(reject(pc, "dynamic pointer slice offset"));
        }
        let size = length(state, 4)?;
        if state.regs[3] != Value::Scalar(Some(0)) {
            memory::write_memory(
                state,
                state.regs[3],
                Number::constant(u64::from(size)),
                profile,
                maps,
                depths,
            )?;
            // The buffer overlaps the opaque object in some calls; it must
            // survive the call.
            get(state, state.regs[1], false, depths)?;
        }
        let writable = name == b"bpf_dynptr_slice_rdwr";
        if writable
            && matches!(object.kind, Kind::Skb | Kind::SkbMetadata)
            && matches!(profile.program_type, 8 | 10 | 11 | 19 | 21 | 22)
        {
            return Err(reject(pc, "program packet write policy"));
        }
        if writable && matches!(object.kind, Kind::Skb | Kind::SkbMetadata) {
            memory::invalidate_packet(state, profile, identity);
        }
        object.slice(identity, size, !writable)
    } else {
        let xdp = name == b"bpf_dynptr_from_xdp";
        let context = state.regs[1];
        if xdp {
            if profile.program_type != 6 || context != Value::Context(0) {
                return Err(reject(pc, "dynamic pointer XDP context"));
            }
        } else if context != Value::Context(0)
            || !matches!(
                profile.program_type,
                1 | 3 | 4 | 8 | 10 | 11 | 12 | 14 | 19 | 22
            )
        {
            let Value::Kernel(pointer) = context else {
                return Err(reject(pc, "dynamic pointer skb context"));
            };
            if pointer.nullable
                || pointer.untrusted
                || pointer.trusted != Some(true) && pointer.reference.is_none()
                || pointer.offset != 0
                || pointer.variable.exact() != Some(0)
            {
                return Err(reject(pc, "dynamic pointer trusted skb argument"));
            }
            let types = pointer.owner.catalog(pc, maps, Some(kernel))?;
            let target = kernel
                .types
                .resolve_struct(b"sk_buff")
                .map_err(|e| btf::type_error(pc, e))?;
            if !Arc::ptr_eq(types, kernel.types)
                || !types
                    .matches_at(pointer.target, 0, target, true)
                    .map_err(|e| btf::type_error(pc, e))?
            {
                return Err(reject(pc, "dynamic pointer skb object type"));
            }
        }
        if state.regs[2].scalar().is_none() {
            return Err(reject(pc, "dynamic pointer constructor flags"));
        }
        initialize(
            state,
            state.regs[3],
            if xdp {
                Kind::Xdp
            } else if name == b"bpf_dynptr_from_skb_meta" {
                Kind::SkbMetadata
            } else {
                Kind::Skb
            },
            profile,
            maps,
            depths,
            identity,
        )?;
        Value::numeric(Number::unknown(), identity << 4)
    };
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = result;
    Ok(())
}
