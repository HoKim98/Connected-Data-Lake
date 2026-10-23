// SPDX-License-Identifier: GPL-2.0-or-later

use super::{
    Allocation, Decision, HelperAccess, MapInfo, Number, Profile, State, Value,
    reject, unsupported,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Region {
    pub bounds: Allocation,
    pub read_only: bool,
    pub untrusted: bool,
    pub fixed_only: bool,
    pub reference: Option<usize>,
    pub dynptr: Option<(usize, bool)>,
    pub local_type: Option<u32>,
}

impl Region {
    pub fn access(
        self,
        pc: usize,
        immediate: i64,
        size: usize,
        write: bool,
        aligned: bool,
    ) -> Result<(), Decision> {
        if write && self.read_only {
            return Err(reject(pc, "read-only memory write"));
        }
        if self.untrusted {
            if self.bounds.nullable || self.bounds.offset.exact() != Some(0) {
                return Err(reject(pc, "untrusted memory offset"));
            }
            self.bounds.fixed.checked_add(immediate).ok_or_else(|| {
                reject(pc, "untrusted memory address overflow")
            })?;
            return Ok(());
        }
        self.bounds.access(pc, immediate, size, aligned)
    }
}

pub(super) fn size_argument(
    state: &State,
    register: usize,
    zero: bool,
) -> Result<Number, Decision> {
    let size = state.regs[register]
        .number()
        .ok_or_else(|| reject(state.pc, "helper size scalar"))?;
    if size.signed_bounds().0 < 0 || size.hi >= 1 << 29 || !zero && size.lo == 0
    {
        return Err(reject(state.pc, "helper size bounds"));
    }
    Ok(size)
}

fn scalar_argument(
    state: &State,
    register: usize,
    profile: Profile,
) -> Result<(), Decision> {
    let value = state.regs[register];
    if value == Value::Unset || !profile.privileged && value.scalar().is_none()
    {
        return Err(reject(state.pc, "helper scalar argument"));
    }
    Ok(())
}

pub(super) fn socket(
    state: &mut State,
    ordinal: i32,
    profile: Profile,
    maps: &[MapInfo],
    kernel: Option<&super::KernelEnvironment<'_>>,
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Decision> {
    let pc = state.pc;
    if profile.program_type == 22 {
        return Err(reject(pc, "flow dissector socket lookup helper"));
    }
    if !matches!(profile.program_type, 3 | 4 | 6 | 8 | 14 | 18)
        && !(ordinal == 86 && profile.program_type == 30)
    {
        return Err(unsupported(pc, "socket lookup helper program type"));
    }
    let result = if ordinal == 86 {
        let reference = match state.regs[1] {
            Value::Socket {
                nullable: false,
                reference: Some(reference),
                ..
            } => reference,
            Value::Kernel(pointer) if !pointer.nullable => {
                socket_object(state, maps, kernel)?;
                pointer.reference.ok_or_else(|| {
                    reject(pc, "socket release owned reference")
                })?
            }
            _ => return Err(reject(pc, "socket release owned reference")),
        };
        if !state.references.remove(&reference) {
            return Err(reject(pc, "released socket reference"));
        }
        super::btf::release(state, reference, profile.privileged);
        Value::numeric(Number::unknown(), identity << 4)
    } else {
        if state.regs[1] != Value::Context(0) {
            return Err(reject(pc, "socket lookup context argument"));
        }
        let size = size_argument(state, 3, true)?;
        scalar_argument(state, 4, profile)?;
        scalar_argument(state, 5, profile)?;
        match state.regs[2] {
            Value::Packet { offset, range, .. }
                if profile.program_type != 18 =>
            {
                if offset < 0
                    || range < 0
                    || offset as u64 + size.hi > range as u64
                {
                    return Err(reject(pc, "socket tuple packet bounds"));
                }
            }
            Value::Scalar(Some(0)) if size.hi == 0 => {}
            pointer => super::ring::read_memory(
                state,
                pointer,
                size.hi as usize,
                profile,
                maps,
                depths,
            )?,
        }
        state.references.insert(identity);
        Value::Socket {
            identity,
            nullable: true,
            common: ordinal == 99,
            tcp: false,
            xdp: false,
            reference: Some(identity),
            null_releases: true,
        }
    };
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = result;
    Ok(())
}

fn socket_object(
    state: &State,
    maps: &[MapInfo],
    kernel: Option<&super::KernelEnvironment<'_>>,
) -> Result<Option<usize>, Decision> {
    let pc = state.pc;
    match state.regs[1] {
        Value::Socket {
            nullable: false,
            reference,
            ..
        } => Ok(reference),
        Value::Kernel(pointer) if !pointer.nullable => {
            if pointer.variable.exact() != Some(0) {
                return Err(reject(pc, "socket object variable offset"));
            }
            let types = pointer.owner.catalog(pc, maps, kernel)?;
            let common = types
                .resolve_struct(b"sock_common")
                .map_err(|error| super::btf::type_error(pc, error))?;
            if !types
                .matches_at(pointer.target, pointer.offset, common, false)
                .map_err(|error| super::btf::type_error(pc, error))?
            {
                return Err(reject(pc, "socket object type"));
            }
            if pointer.untrusted {
                return Err(reject(pc, "socket object trust attributes"));
            }
            Ok(pointer.reference)
        }
        _ => Err(reject(pc, "socket object argument")),
    }
}

pub(super) fn socket_type(
    state: &mut State,
    ordinal: i32,
    profile: Profile,
    maps: &[MapInfo],
    kernel: Option<&super::KernelEnvironment<'_>>,
    identity: usize,
) -> Result<(), Decision> {
    if !matches!(profile.program_type, 26 | 29)
        && (!profile.privileged
            || !matches!(
                profile.program_type,
                1 | 3 | 4 | 6 | 8..=16 | 18 | 19 | 21 | 22 | 30
            ))
    {
        return Err(reject(state.pc, "socket type helper capability"));
    }
    let reference = socket_object(state, maps, kernel)?;
    let types = kernel
        .ok_or_else(|| unsupported(state.pc, "socket kernel metadata"))?
        .types;
    let name: &[u8] = match ordinal {
        136 => b"tcp6_sock",
        137 => b"tcp_sock",
        138 => b"tcp_timewait_sock",
        139 => b"tcp_request_sock",
        140 => b"udp6_sock",
        _ => return Err(unsupported(state.pc, "socket conversion kind")),
    };
    let target = types
        .resolve_struct(name)
        .map_err(|error| super::btf::type_error(state.pc, error))?;
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::Kernel(super::KernelPointer {
        owner: super::KernelOwner::Program,
        target,
        offset: 0,
        variable: Number::constant(0),
        nullable: true,
        borrowed: false,
        trusted: Some(false),
        untrusted: false,
        reference,
        null_releases: false,
        identity,
    });
    Ok(())
}

pub(super) fn stack_trace(
    state: &mut State,
    profile: Profile,
    access: HelperAccess,
    maps: &[MapInfo],
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Decision> {
    let pc = state.pc;
    if !matches!(profile.program_type, 2 | 5 | 7 | 17 | 24 | 26 | 29) {
        return Err(unsupported(pc, "stack trace helper program type"));
    }
    match access.gpl_compatible {
        Some(true) => {}
        Some(false) => return Err(reject(pc, "stack trace helper license")),
        None => return Err(unsupported(pc, "stack trace helper license")),
    }
    if state.regs[1] != Value::Context(0) {
        return Err(reject(pc, "stack trace context argument"));
    }
    let size = size_argument(state, 3, true)?;
    scalar_argument(state, 4, profile)?;
    if !(state.regs[2] == Value::Scalar(Some(0)) && size.hi == 0) {
        write_memory(state, state.regs[2], size, profile, maps, depths)?;
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(
        Number::signed_range(-4095, size.hi as i32),
        identity << 4,
    );
    Ok(())
}

pub(super) fn skb_bytes(
    state: &mut State,
    ordinal: i32,
    profile: Profile,
    maps: &[MapInfo],
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Decision> {
    let allowed = match ordinal {
        9 => matches!(profile.program_type, 3 | 4 | 12 | 14 | 19),
        26 => matches!(
            profile.program_type,
            1 | 3 | 4 | 8 | 10 | 11 | 12 | 14 | 19 | 21 | 22
        ),
        68 => matches!(profile.program_type, 1 | 3 | 4 | 8 | 21),
        _ => false,
    };
    if !allowed {
        return Err(reject(state.pc, "skb byte helper program type"));
    }
    if state.regs[1] != Value::Context(0) {
        return Err(reject(state.pc, "skb byte helper context"));
    }
    scalar_argument(state, 2, profile)?;
    if ordinal != 26 {
        scalar_argument(state, 5, profile)?;
    }
    let size = size_argument(state, 4, false)?;
    if ordinal == 9 {
        super::ring::read_memory(
            state,
            state.regs[3],
            size.hi as usize,
            profile,
            maps,
            depths,
        )?;
        invalidate_packet(state, profile, identity);
    } else {
        write_memory(state, state.regs[3], size, profile, maps, depths)?;
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn checksum(
    state: &mut State,
    profile: Profile,
    maps: &[MapInfo],
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Decision> {
    if !matches!(profile.program_type, 3 | 4 | 6 | 10 | 11 | 12 | 19) {
        return Err(reject(state.pc, "checksum helper program type"));
    }
    scalar_argument(state, 5, profile)?;
    for register in [1, 3] {
        let size = size_argument(state, register + 1, true)?;
        match state.regs[register] {
            Value::Scalar(Some(0)) if size.hi == 0 => {}
            Value::Packet { offset, range, .. } => {
                if offset < 0
                    || range < 0
                    || offset as u64 + size.hi > range as u64
                {
                    return Err(reject(state.pc, "checksum packet bounds"));
                }
            }
            pointer => super::ring::read_memory(
                state,
                pointer,
                size.hi as usize,
                profile,
                maps,
                depths,
            )?,
        }
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn parse_integer(
    state: &mut State,
    profile: Profile,
    maps: &[MapInfo],
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Decision> {
    let size = size_argument(state, 2, false)?;
    scalar_argument(state, 3, profile)?;
    super::ring::read_memory(
        state,
        state.regs[1],
        size.hi as usize,
        profile,
        maps,
        depths,
    )?;
    let pointer = state.regs[4];
    let address = pointer
        .stack_address()
        .map(|(_, fixed, offset)| offset.displaced(fixed))
        .or_else(|| {
            pointer
                .map_address()
                .map(|(_, fixed, offset)| offset.displaced(fixed))
        })
        .or_else(|| match pointer {
            Value::Ring(allocation) => {
                Some(allocation.offset.displaced(allocation.fixed))
            }
            _ => None,
        });
    if address.is_none_or(|address| (address.value | address.mask) & 7 != 0) {
        return Err(reject(state.pc, "integer result alignment"));
    }
    write_memory(state, pointer, Number::constant(8), profile, maps, depths)?;
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn syncookie(
    state: &mut State,
    ordinal: i32,
    profile: Profile,
    access: HelperAccess,
    maps: &[MapInfo],
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Decision> {
    let pc = state.pc;
    if !matches!(profile.program_type, 3 | 4 | 6) {
        return Err(reject(pc, "raw syncookie program type"));
    }
    match access.gpl_compatible {
        Some(true) => {}
        Some(false) => return Err(reject(pc, "raw syncookie helper license")),
        None => return Err(unsupported(pc, "raw syncookie helper license")),
    }
    let mut owned = false;
    for pointer in &state.regs[1..3] {
        if *pointer == Value::Unset {
            return Err(reject(pc, "uninitialized syncookie argument"));
        }
        let reference = match pointer {
            Value::Ring(allocation) => Some(allocation.identity),
            Value::Kernel(pointer) => pointer.reference,
            _ => None,
        };
        if reference.is_some() {
            if owned {
                return Err(reject(pc, "multiple owned helper arguments"));
            }
            owned = true;
        }
    }
    let tcp_size = if ordinal <= 205 {
        let size = state.regs[3]
            .number()
            .ok_or_else(|| reject(pc, "syncookie size scalar"))?;
        if size.signed_bounds().0 < 0 || size.hi >= 1 << 29 {
            return Err(reject(pc, "syncookie size bounds"));
        }
        if size.hi == 0 {
            return Err(unsupported(pc, "zero-size syncookie memory policy"));
        }
        size.hi as usize
    } else {
        20
    };
    for (pointer, size) in [
        (state.regs[1], if ordinal % 2 == 0 { 20 } else { 40 }),
        (state.regs[2], tcp_size),
    ] {
        if let Value::Packet { offset, range, .. } = pointer {
            if offset < 0
                || range < 0
                || offset as u64 + size as u64 > range as u64
            {
                return Err(reject(pc, "syncookie packet bounds"));
            }
        } else {
            super::ring::read_memory(
                state, pointer, size, profile, maps, depths,
            )?;
        }
    }
    match access.syncookies {
        Some(true) => {}
        Some(false) => return Err(reject(pc, "syncookie helper availability")),
        None => return Err(unsupported(pc, "syncookie helper availability")),
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn xdp_adjust(
    state: &mut State,
    profile: Profile,
    identity: usize,
) -> Result<(), Decision> {
    let pc = state.pc;
    if profile.program_type != 6 {
        return Err(reject(pc, "XDP adjustment program type"));
    }
    if state.regs[1] != Value::Context(0) {
        return Err(reject(pc, "XDP adjustment context argument"));
    }
    let offset = state.regs[2];
    if offset == Value::Unset
        || offset.scalar().is_none() && !profile.privileged
    {
        return Err(reject(pc, "XDP adjustment offset argument"));
    }
    invalidate_packet(state, profile, identity);
    Ok(())
}

pub(super) fn vlan(
    state: &mut State,
    ordinal: i32,
    profile: Profile,
    identity: usize,
) -> Result<(), Decision> {
    if !matches!(profile.program_type, 3 | 4) {
        return Err(reject(state.pc, "VLAN program type"));
    }
    if state.regs[1] != Value::Context(0) {
        return Err(reject(state.pc, "VLAN context argument"));
    }
    if ordinal == 18 {
        for value in &state.regs[2..4] {
            if *value == Value::Unset
                || value.scalar().is_none() && !profile.privileged
            {
                return Err(reject(state.pc, "VLAN scalar argument"));
            }
        }
    }
    invalidate_packet(state, profile, identity);
    Ok(())
}

pub(super) fn invalidate_packet(
    state: &mut State,
    profile: Profile,
    identity: usize,
) {
    let invalid = if profile.privileged {
        Value::Scalar(None)
    } else {
        Value::Unset
    };
    let invalidate = |value: &mut Value| {
        if matches!(
            value,
            Value::Packet { .. }
                | Value::PacketVariable { .. }
                | Value::PacketEnd
        ) || matches!(value, Value::Memory(region) if region.dynptr.is_some_and(|(_, packet)| packet))
        {
            *value = invalid;
            true
        } else {
            false
        }
    };
    for value in &mut state.regs {
        invalidate(value);
    }
    for frame in &mut state.frames {
        for value in &mut frame.saved {
            invalidate(value);
        }
        if let Some(arguments) = &mut frame.callback {
            for value in arguments {
                invalidate(value);
            }
        }
        for (&start, value) in &mut frame.spills {
            if invalidate(value) {
                frame.stack[start..start + 8].fill(if profile.privileged {
                    256
                } else {
                    257
                });
                frame.zero_bytes[start..start + 8].fill(false);
                frame.scalar_slots.remove(&start);
            }
        }
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
}

pub(super) fn event_output(
    state: &mut State,
    profile: Profile,
    access: HelperAccess,
    maps: &[MapInfo],
    stack_depths: &mut [usize],
    identity: usize,
) -> Result<(), Decision> {
    let pc = state.pc;
    match access.gpl_compatible {
        Some(true) => {}
        Some(false) => return Err(reject(pc, "event output helper license")),
        None => return Err(unsupported(pc, "event output helper license")),
    }
    if state.regs[1..6].contains(&Value::Unset) {
        return Err(reject(pc, "uninitialized event output argument"));
    }
    if state.regs[1] != Value::Context(0) {
        return Err(reject(pc, "event output context argument"));
    }
    let Value::Map(map) = state.regs[2] else {
        return Err(reject(pc, "event output map argument"));
    };
    if maps[map].map_type != 4 {
        return Err(reject(pc, "event output map kind"));
    }
    if state.regs[3].scalar().is_none() && !profile.privileged {
        return Err(reject(pc, "event output pointer argument privilege"));
    }
    let size = state.regs[5]
        .number()
        .ok_or_else(|| reject(pc, "event output size scalar"))?;
    if size.signed_bounds().0 < 0 || size.hi >= 1 << 29 {
        return Err(reject(pc, "event output size bounds"));
    }
    super::ring::read_memory(
        state,
        state.regs[4],
        size.hi as usize,
        profile,
        maps,
        stack_depths,
    )?;
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn probe_read(
    state: &mut State,
    ordinal: i32,
    profile: Profile,
    access: HelperAccess,
    maps: &[MapInfo],
    stack_depths: &mut [usize],
    identity: usize,
) -> Result<(), Decision> {
    let pc = state.pc;
    if !profile.bpf_capable || !profile.privileged {
        return Err(reject(pc, "kernel read helper capability"));
    }
    for (allowed, reason) in [
        (access.gpl_compatible, "kernel read helper license"),
        (
            if ordinal == 112 {
                access.user_read
            } else {
                access.kernel_read
            },
            "probe read helper availability",
        ),
    ] {
        match allowed {
            Some(true) => {}
            Some(false) => return Err(reject(pc, reason)),
            None => return Err(unsupported(pc, reason)),
        }
    }
    if state.regs[1..4].contains(&Value::Unset) {
        return Err(reject(pc, "uninitialized kernel read argument"));
    }
    let size = state.regs[2]
        .number()
        .ok_or_else(|| reject(pc, "kernel read size scalar"))?;
    if size.signed_bounds().0 < 0 || size.hi >= 1 << 29 {
        return Err(reject(pc, "kernel read size bounds"));
    }
    write_memory(state, state.regs[1], size, profile, maps, stack_depths)?;
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn object_argument(
    state: &State,
    register: usize,
    name: &[u8],
    maps: &[MapInfo],
    kernel: Option<&super::KernelEnvironment<'_>>,
) -> Result<(), Decision> {
    let pc = state.pc;
    let Value::Kernel(pointer) = state.regs[register] else {
        return Err(reject(pc, "kernel object argument"));
    };
    if pointer.nullable
        || pointer.untrusted
        || pointer.variable.exact() != Some(0)
    {
        return Err(reject(pc, "kernel object pointer attributes"));
    }
    let types = pointer.owner.catalog(pc, maps, kernel)?;
    let task = types
        .resolve_struct(name)
        .map_err(|error| super::btf::type_error(pc, error))?;
    if !types
        .matches_at(pointer.target, pointer.offset, task, false)
        .map_err(|error| super::btf::type_error(pc, error))?
    {
        return Err(reject(pc, "kernel object argument type"));
    }
    Ok(())
}

pub(super) fn copy_user(
    state: &mut State,
    ordinal: i32,
    profile: Profile,
    access: HelperAccess,
    maps: &[MapInfo],
    kernel: Option<&super::KernelEnvironment<'_>>,
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Decision> {
    let pc = state.pc;
    if !profile.privileged || profile.flags & 16 == 0 {
        return Err(reject(pc, "user copy helper sleepable capability"));
    }
    if state.irq_disabled() {
        return Err(reject(pc, "user copy with active IRQ state"));
    }
    if ordinal == 191 {
        match access.gpl_compatible {
            Some(true) => {}
            Some(false) => return Err(reject(pc, "user copy helper license")),
            None => return Err(unsupported(pc, "user copy helper license")),
        }
        object_argument(state, 4, b"task_struct", maps, kernel)?;
        scalar_argument(state, 5, profile)?;
    }
    scalar_argument(state, 3, profile)?;
    let size = size_argument(state, 2, true)?;
    if !(state.regs[1] == Value::Scalar(Some(0)) && size.hi == 0) {
        write_memory(state, state.regs[1], size, profile, maps, depths)?;
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn tracing_buffer(
    state: &mut State,
    ordinal: i32,
    profile: Profile,
    attach: u32,
    access: HelperAccess,
    maps: &[MapInfo],
    kernel: Option<&super::KernelEnvironment<'_>>,
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Decision> {
    let pc = state.pc;
    if !matches!(profile.program_type, 26 | 29) {
        return Err(reject(pc, "tracing buffer helper program type"));
    }
    let name: &[u8] = if ordinal == 127 {
        if profile.program_type != 26 || attach != 28 {
            return Err(reject(pc, "sequence helper iterator attachment"));
        }
        match access.gpl_compatible {
            Some(true) => {}
            Some(false) => return Err(reject(pc, "sequence helper license")),
            None => return Err(unsupported(pc, "sequence helper license")),
        }
        b"seq_file"
    } else {
        match kernel
            .and_then(|kernel| kernel.attachment)
            .and_then(|target| target.path_allowed)
        {
            Some(true) => {}
            Some(false) => return Err(reject(pc, "path helper attachment")),
            None => return Err(unsupported(pc, "path helper attachment")),
        }
        b"path"
    };
    object_argument(state, 1, name, maps, kernel)?;
    let size = size_argument(state, 3, true)?;
    if state.regs[2] != Value::Scalar(Some(0)) || size.hi != 0 {
        super::ring::read_memory(
            state,
            state.regs[2],
            size.hi as usize,
            profile,
            maps,
            depths,
        )?;
        if ordinal == 147 {
            write_memory(state, state.regs[2], size, profile, maps, depths)?;
        }
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn task_stack(
    state: &mut State,
    profile: Profile,
    maps: &[MapInfo],
    kernel: Option<&super::KernelEnvironment<'_>>,
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Decision> {
    let pc = state.pc;
    if !profile.privileged {
        return Err(reject(pc, "task stack helper capability"));
    }
    object_argument(state, 1, b"task_struct", maps, kernel)?;
    scalar_argument(state, 4, profile)?;
    let size = size_argument(state, 3, true)?;
    if !(state.regs[2] == Value::Scalar(Some(0)) && size.hi == 0) {
        write_memory(state, state.regs[2], size, profile, maps, depths)?;
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(
        Number::signed_range(-4095, size.hi as i32),
        identity << 4,
    );
    Ok(())
}

pub(super) fn xdp_bytes(
    state: &mut State,
    ordinal: i32,
    profile: Profile,
    maps: &[MapInfo],
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Decision> {
    let pc = state.pc;
    if profile.program_type != 6 || state.regs[1] != Value::Context(0) {
        return Err(reject(pc, "XDP byte helper context"));
    }
    scalar_argument(state, 2, profile)?;
    let size = size_argument(state, 4, false)?;
    if ordinal == 189 {
        write_memory(state, state.regs[3], size, profile, maps, depths)?;
    } else {
        super::ring::read_memory(
            state,
            state.regs[3],
            size.hi as usize,
            profile,
            maps,
            depths,
        )?;
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn skb_control(
    state: &mut State,
    ordinal: i32,
    profile: Profile,
    identity: usize,
) -> Result<(), Decision> {
    let pc = state.pc;
    let allowed = match ordinal {
        34 => matches!(profile.program_type, 3 | 4 | 10..=12),
        38 | 43 => matches!(profile.program_type, 3 | 4 | 12 | 14),
        39 => matches!(profile.program_type, 3 | 4 | 10..=12 | 14),
        40 => matches!(profile.program_type, 3 | 4 | 12),
        _ => false,
    };
    if !allowed || state.regs[1] != Value::Context(0) {
        return Err(reject(pc, "skb control context"));
    }
    if ordinal != 34 {
        scalar_argument(state, 2, profile)?;
    }
    if matches!(ordinal, 38 | 43) {
        scalar_argument(state, 3, profile)?;
    }
    if matches!(ordinal, 38 | 39 | 43) {
        invalidate_packet(state, profile, identity);
    } else {
        state.regs[1..6].fill(Value::Unset);
        state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    }
    Ok(())
}

pub(super) fn route(
    state: &mut State,
    ordinal: i32,
    profile: Profile,
    access: HelperAccess,
    maps: &[MapInfo],
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Decision> {
    let pc = state.pc;
    if !matches!(profile.program_type, 3 | 4 | 6)
        || state.regs[1] != Value::Context(0)
    {
        return Err(reject(pc, "routing helper context"));
    }
    match access.gpl_compatible {
        Some(true) => {}
        Some(false) => return Err(reject(pc, "routing helper license")),
        None => return Err(unsupported(pc, "routing helper license")),
    }
    scalar_argument(state, 4, profile)?;
    let (pointer, size) = if ordinal == 163 {
        scalar_argument(state, 2, profile)?;
        scalar_argument(state, 5, profile)?;
        let pointer = state.regs[3];
        let aligned = |fixed, offset: Number| {
            let address = offset.displaced(fixed);
            (address.value | address.mask) & 3 == 0
        };
        let aligned = if let Some((_, fixed, offset)) = pointer.stack_address()
        {
            aligned(fixed, offset)
        } else if let Some((_, fixed, offset)) = pointer.map_address() {
            aligned(fixed, offset)
        } else if let Value::Ring(allocation) = pointer {
            aligned(allocation.fixed, allocation.offset)
        } else if let Value::Memory(region) = pointer {
            aligned(region.bounds.fixed, region.bounds.offset)
        } else {
            return Err(unsupported(pc, "routing memory pointer alignment"));
        };
        if !aligned {
            return Err(reject(pc, "routing memory pointer alignment"));
        }
        (pointer, Number::constant(4))
    } else {
        (state.regs[2], size_argument(state, 3, false)?)
    };
    if pointer.stack_address().is_some() {
        super::ring::read_memory(
            state,
            pointer,
            size.hi as usize,
            profile,
            maps,
            depths,
        )?;
    }
    write_memory(state, pointer, size, profile, maps, depths)?;
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn print(
    state: &mut State,
    profile: Profile,
    access: HelperAccess,
    maps: &[MapInfo],
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Decision> {
    let pc = state.pc;
    if !profile.privileged {
        return Err(reject(pc, "trace print capability"));
    }
    match access.gpl_compatible {
        Some(true) => {}
        Some(false) => return Err(reject(pc, "trace print license")),
        None => return Err(unsupported(pc, "trace print license")),
    }
    let size = size_argument(state, 2, false)?;
    super::ring::read_memory(
        state,
        state.regs[1],
        size.hi as usize,
        profile,
        maps,
        depths,
    )?;
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn socket_map(
    state: &mut State,
    ordinal: i32,
    profile: Profile,
    maps: &[MapInfo],
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Decision> {
    let pc = state.pc;
    if profile.program_type != if ordinal == 82 { 21 } else { 13 }
        || state.regs[1] != Value::Context(0)
    {
        return Err(reject(pc, "socket map helper context"));
    }
    let Value::Map(map) = state.regs[2] else {
        return Err(reject(pc, "socket map helper descriptor"));
    };
    let info = &maps[map];
    let allowed = match ordinal {
        53 => info.map_type == 15,
        70 => info.map_type == 18,
        82 => matches!(info.map_type, 15 | 18 | 20),
        _ => false,
    };
    if !allowed || ordinal != 82 && info.flags & (1 << 7) != 0 {
        return Err(reject(pc, "socket map helper map operation"));
    }
    super::map_key_access(
        state,
        state.regs[3],
        info.key_size as usize,
        profile,
        depths,
        maps,
    )?;
    scalar_argument(state, 4, profile)?;
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn write_memory(
    state: &mut State,
    pointer: Value,
    size: Number,
    profile: Profile,
    maps: &[MapInfo],
    stack_depths: &mut [usize],
) -> Result<(), Decision> {
    let pc = state.pc;
    let length = size.hi as usize;
    if let Some((frame, fixed, offset)) = pointer.stack_address() {
        let (lo, hi) = offset.displaced(fixed).signed_bounds();
        if lo < -512 || hi >= 0 || length > 512 || hi > -(length as i64) {
            return Err(reject(pc, "helper stack memory bounds"));
        }
        if offset.exact().is_none() && !profile.privileged {
            return Err(reject(pc, "variable helper stack offset privilege"));
        }
        let raw = offset.exact().is_some() && size.exact().is_some();
        if length != 0 {
            super::dynptr::overwrite(
                state,
                frame,
                (512 + lo) as usize,
                (512 + hi) as usize + length,
                profile.privileged,
            )?;
        }
        let frame = &mut state.frames[frame];
        frame.allocated_stack =
            frame.allocated_stack.max((-lo) as usize).div_ceil(8) * 8;
        stack_depths[frame.function] =
            stack_depths[frame.function].max((-lo) as usize);
        if length == 0 {
            return Ok(());
        }
        let start = (512 + lo) as usize;
        let end = (512 + hi) as usize + length;
        if !profile.privileged
            && (!raw && frame.stack[start..end].contains(&257)
                || frame.spills.iter().any(|(&at, value)| {
                    at < end && at + 8 > start && value.scalar().is_none()
                }))
        {
            return Err(reject(pc, "helper stack initialization"));
        }
        // A helper write destroys the type and value of every overlapping
        // spill.
        for (&at, _) in frame.spills.range(..end) {
            if at + 8 > start {
                frame.stack[at..at + 8].fill(256);
                frame.zero_bytes[at..at + 8].fill(false);
            }
        }
        frame.spills.retain(|&at, _| at >= end || at + 8 <= start);
        frame
            .scalar_slots
            .retain(|&at, slot| at >= end || at + slot.0 <= start);
        frame.stack[start..end].fill(256);
        frame.zero_bytes[start..end].fill(false);
        return Ok(());
    }
    if let Some((map, fixed, offset)) = pointer.map_address() {
        let mut byte_profile = profile;
        byte_profile.flags &= !1;
        return super::map_range_access(
            pc,
            &maps[map],
            fixed,
            offset,
            length,
            true,
            byte_profile,
            None,
        )
        .map(|_| ());
    }
    match pointer {
        Value::Memory(region) if !region.untrusted => {
            region.access(pc, 0, length, true, false)
        }
        Value::Ring(allocation) => allocation.access(pc, 0, length, false),
        _ => Err(reject(pc, "kernel read destination memory")),
    }
}
