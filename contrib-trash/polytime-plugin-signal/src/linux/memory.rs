// SPDX-License-Identifier: GPL-2.0-or-later

use super::{
    Allocation, Box, Decision, HelperAccess, Inputs, MapInfo, Number, Profile,
    State, Value, reject, unsupported,
};
use wasm_direct_core::primitive::{
    ShortPrimitive, SplitPrimitive, U64Primitive,
};

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Buffer {
    pub identity: usize,
    pub nullable: bool,
    pub read_only: bool,
    pub fixed: i64,
    pub offset: Number,
}

impl Buffer {
    pub fn access(
        self,
        state: &mut State,
        immediate: i64,
        size: usize,
        write: bool,
        aligned: bool,
    ) -> Result<(), Box<Decision>> {
        let pc = state.pc;
        if self.nullable || self.offset.exact() != Some(0) {
            return Err(reject(pc, "buffer pointer attributes"));
        }
        if write && self.read_only {
            return Err(reject(pc, "read-only buffer write"));
        }
        let start = self
            .fixed
            .checked_add(immediate)
            .filter(|start| *start >= 0)
            .ok_or_else(|| reject(pc, "buffer negative offset"))?;
        let length = i64::try_from(size)
            .map_err(|_| reject(pc, "buffer access extent"))?;
        let end = start
            .checked_add(length)
            .filter(|end| *end <= i64::from(i32::MAX))
            .ok_or_else(|| reject(pc, "buffer access extent"))?;
        if aligned && size != 0 && !start.to_usize().is_multiple_of(size) {
            return Err(reject(pc, "buffer alignment"));
        }
        let kind = usize::from(!self.read_only);
        state.buffer_access[kind] =
            state.buffer_access[kind].max(end.cast_unsigned().low_half());
        Ok(())
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct LocalType {
    pub id: u32,
    pub rcu: bool,
    pub non_owning: bool,
    pub per_cpu: bool,
}

impl LocalType {
    pub fn owned(id: u32) -> Self {
        Self {
            id,
            rcu: false,
            non_owning: false,
            per_cpu: false,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Region {
    pub bounds: Allocation,
    pub read_only: bool,
    pub untrusted: bool,
    pub rcu: bool,
    pub fixed_only: bool,
    pub reference: Option<usize>,
    pub dynptr: Option<(usize, bool)>,
    pub local_type: Option<LocalType>,
}

impl Region {
    pub fn untrusted_pointer(identity: usize) -> Self {
        Self {
            bounds: Allocation {
                identity,
                nullable: false,
                size: 0,
                fixed: 0,
                offset: Number::constant(0),
            },
            read_only: true,
            untrusted: true,
            rcu: false,
            fixed_only: false,
            reference: None,
            dynptr: None,
            local_type: None,
        }
    }

    pub fn access(
        self,
        state: &State,
        immediate: i64,
        size: usize,
        write: bool,
        aligned: bool,
    ) -> Result<(), Box<Decision>> {
        let pc = state.pc;
        if write && self.read_only {
            return Err(reject(pc, "read-only memory write"));
        }
        if self.untrusted && self.local_type.is_none() {
            if self.bounds.nullable || self.bounds.offset.exact() != Some(0) {
                return Err(reject(pc, "untrusted memory offset"));
            }
            self.bounds.fixed.checked_add(immediate).ok_or_else(|| {
                reject(pc, "untrusted memory address overflow")
            })?;
            return Ok(());
        }
        self.bounds.access(pc, immediate, size, aligned)?;
        if let Some(local) = self.local_type {
            if local.per_cpu {
                return Err(reject(pc, "direct per-CPU object access"));
            }
            if self.bounds.offset.exact() != Some(0) {
                return Err(reject(pc, "allocated object variable offset"));
            }
            let layout = state
                .object_layouts
                .get(&local.id)
                .ok_or_else(|| reject(pc, "allocated object layout"))?;
            let fixed = self
                .bounds
                .fixed
                .checked_add(immediate)
                .ok_or_else(|| reject(pc, "allocated object offset"))?;
            let (lo, hi) = self.bounds.offset.displaced(fixed).signed_bounds();
            if layout.fields.iter().any(|field| {
                lo < (field.offset + field.size()).to_i64()
                    && field.offset.to_i64() < hi.saturating_add(size.to_i64())
            }) {
                return Err(reject(pc, "direct managed object field access"));
            }
        }
        Ok(())
    }
}

pub(super) fn per_cpu(
    state: &mut State,
    ordinal: i32,
    profile: Profile,
    kernel: Option<&super::KernelEnvironment<'_>>,
    identity: usize,
) -> Result<(), Box<Decision>> {
    let pc = state.pc;
    if let Value::PerCpu(target) = state.regs[1] {
        if ordinal == 153 {
            scalar_argument(state, 2, profile)?;
        }
        let types = kernel
            .ok_or_else(|| unsupported(pc, "per-CPU symbol BTF catalog"))?
            .types;
        let result = if types
            .kind(target)
            .map_err(|error| super::btf::type_error(pc, error))?
            .1
            == 4
        {
            Value::Kernel(super::KernelPointer {
                owner: super::KernelOwner::Program,
                target,
                offset: 0,
                variable: Number::constant(0),
                nullable: ordinal == 153,
                borrowed: false,
                trusted: Some(false),
                untrusted: false,
                rcu: false,
                reference: None,
                null_releases: false,
                identity,
            })
        } else {
            Value::Memory(Region {
                bounds: Allocation {
                    identity,
                    nullable: ordinal == 153,
                    size: types
                        .byte_size(target)
                        .map_err(|error| super::btf::type_error(pc, error))?,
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
            })
        };
        state.regs[1..6].fill(Value::Unset);
        state.regs[0] = result;
        return Ok(());
    }
    let Value::Memory(mut region) = state.regs[1] else {
        return Err(reject(pc, "per-CPU helper pointer kind"));
    };
    let local = region
        .local_type
        .as_mut()
        .ok_or_else(|| reject(pc, "per-CPU object type"))?;
    if !local.per_cpu
        || !local.rcu
        || region.reference.is_some()
        || region.untrusted
        || region.bounds.nullable
        || region.bounds.fixed != 0
        || region.bounds.offset.exact() != Some(0)
        || !state.rcu_active(profile)
    {
        return Err(reject(pc, "per-CPU borrowed object argument"));
    }
    if ordinal == 153 {
        scalar_argument(state, 2, profile)?;
    }
    local.per_cpu = false;
    local.non_owning = false;
    region.bounds.identity = identity;
    region.bounds.nullable = ordinal == 153;
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::Memory(region);
    Ok(())
}

pub(super) fn size_argument(
    state: &State,
    register: usize,
    zero: bool,
) -> Result<Number, Box<Decision>> {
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
) -> Result<(), Box<Decision>> {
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
) -> Result<(), Box<Decision>> {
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
                    || offset.cast_unsigned() + size.hi > range.to_u64()
                {
                    return Err(reject(pc, "socket tuple packet bounds"));
                }
            }
            Value::Scalar(Some(0)) if size.hi == 0 => {}
            pointer => super::ring::read_memory(
                state,
                pointer,
                size.hi.to_usize(),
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

pub(super) fn socket_cookie(
    state: &mut State,
    maps: &[MapInfo],
    kernel: Option<&super::KernelEnvironment<'_>>,
    identity: usize,
) -> Result<(), Box<Decision>> {
    socket_value(state.pc, state.regs[1], maps, kernel, true)?;
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn socket_assign(
    state: &mut State,
    profile: Profile,
    maps: &[MapInfo],
    kernel: Option<&super::KernelEnvironment<'_>>,
    identity: usize,
) -> Result<(), Box<Decision>> {
    let pc = state.pc;
    if state.regs[1] != Value::Context(0) {
        return Err(reject(pc, "socket assignment context argument"));
    }
    match profile.program_type {
        3 | 4 => socket_value(pc, state.regs[2], maps, kernel, false)?,
        30 => match state.regs[2] {
            Value::Scalar(Some(0)) | Value::Socket { common: false, .. } => {}
            _ => return Err(reject(pc, "socket lookup assignment argument")),
        },
        _ => return Err(reject(pc, "socket assignment program type")),
    }
    scalar_argument(state, 3, profile)?;
    // Assignment borrows the socket; the program retains its release duty.
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

fn socket_value(
    pc: usize,
    value: Value,
    maps: &[MapInfo],
    kernel: Option<&super::KernelEnvironment<'_>>,
    nullable: bool,
) -> Result<(), Box<Decision>> {
    match value {
        Value::Scalar(Some(0)) if nullable => Ok(()),
        Value::Socket {
            nullable: maybe_null,
            ..
        } if nullable || !maybe_null => Ok(()),
        Value::Kernel(pointer) if !pointer.rcu => {
            object_value(pc, value, b"sock_common", maps, kernel, nullable)
        }
        _ => Err(reject(pc, "socket pointer argument")),
    }
}

fn socket_object(
    state: &State,
    maps: &[MapInfo],
    kernel: Option<&super::KernelEnvironment<'_>>,
) -> Result<Option<usize>, Box<Decision>> {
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
) -> Result<(), Box<Decision>> {
    if !matches!(profile.program_type, 26 | 29)
        && (!profile.privileged
            || !matches!(
                profile.program_type,
                1 | 3 | 4 | 6 | 8..=16 | 18 | 19 | 21 | 22 | 30
            ))
    {
        return Err(reject(state.pc, "socket type helper capability"));
    }
    let reference = if ordinal == 162 {
        if !matches!(profile.program_type, 26 | 29) {
            return Err(reject(state.pc, "file socket helper program type"));
        }
        object_argument(state, 1, b"file", maps, kernel)?;
        match state.regs[1] {
            Value::Kernel(pointer) => pointer.reference,
            _ => return Err(reject(state.pc, "file socket object argument")),
        }
    } else {
        if ordinal == 196 && !matches!(state.regs[1], Value::Socket { .. }) {
            return Err(reject(state.pc, "MPTCP socket argument kind"));
        }
        socket_object(state, maps, kernel)?
    };
    let types = kernel
        .ok_or_else(|| unsupported(state.pc, "socket kernel metadata"))?
        .types;
    let name: &[u8] = match ordinal {
        136 => b"tcp6_sock",
        137 => b"tcp_sock",
        138 => b"tcp_timewait_sock",
        139 => b"tcp_request_sock",
        140 => b"udp6_sock",
        162 => b"socket",
        178 => b"unix_sock",
        196 => b"mptcp_sock",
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
        rcu: false,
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
) -> Result<(), Box<Decision>> {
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
        Number::signed_range(-4095, size.hi.low_half().cast_signed()),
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
) -> Result<(), Box<Decision>> {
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
            size.hi.to_usize(),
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
) -> Result<(), Box<Decision>> {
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
                    || offset.cast_unsigned() + size.hi > range.to_u64()
                {
                    return Err(reject(state.pc, "checksum packet bounds"));
                }
            }
            pointer => super::ring::read_memory(
                state,
                pointer,
                size.hi.to_usize(),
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
) -> Result<(), Box<Decision>> {
    let size = size_argument(state, 2, false)?;
    scalar_argument(state, 3, profile)?;
    super::ring::read_memory(
        state,
        state.regs[1],
        size.hi.to_usize(),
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

pub(super) fn socket_syncookie(
    state: &mut State,
    ordinal: i32,
    inputs: Inputs<'_>,
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let Inputs {
        profile,
        access,
        maps,
        kernel,
        ..
    } = inputs;
    let pc = state.pc;
    if !matches!(profile.program_type, 3 | 4 | 6) {
        return Err(reject(pc, "socket syncookie program type"));
    }
    match access.gpl_compatible {
        Some(true) => {}
        Some(false) => return Err(reject(pc, "socket syncookie license")),
        None => return Err(unsupported(pc, "socket syncookie license")),
    }
    let types = kernel
        .ok_or_else(|| unsupported(pc, "socket syncookie kernel metadata"))?
        .types;
    let name: &[u8] = if ordinal == 100 {
        b"bpf_tcp_check_syncookie"
    } else {
        b"bpf_tcp_gen_syncookie"
    };
    if !types
        .has_vmlinux_function(name)
        .map_err(|error| super::btf::type_error(pc, error))?
    {
        return Err(unsupported(pc, "socket syncookie availability"));
    }
    match state.regs[1] {
        Value::Socket {
            nullable: false, ..
        } => {}
        Value::Kernel(pointer) if !pointer.rcu => {
            object_argument(state, 1, b"sock_common", maps, kernel)?;
        }
        _ => return Err(reject(pc, "socket syncookie object argument")),
    }
    let mut owned = false;
    for register in [1, 2, 4] {
        let reference = match state.regs[register] {
            Value::Socket { reference, .. } => reference,
            Value::Kernel(pointer) => pointer.reference,
            Value::Ring(allocation) => Some(allocation.identity),
            Value::Memory(region) => region.reference,
            _ => None,
        };
        if reference.is_some() {
            if owned {
                return Err(reject(pc, "multiple owned helper arguments"));
            }
            owned = true;
        }
    }
    for register in [2, 4] {
        let size = size_argument(state, register + 1, false)?;
        read_memory(
            state,
            state.regs[register],
            size.hi.to_usize(),
            inputs,
            depths,
        )?;
    }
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
) -> Result<(), Box<Decision>> {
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
        size.hi.to_usize()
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
                || offset.cast_unsigned() + size.to_u64() > range.to_u64()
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
) -> Result<(), Box<Decision>> {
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
) -> Result<(), Box<Decision>> {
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
    ordinal: i32,
    inputs: Inputs<'_>,
    stack_depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let Inputs {
        profile,
        access,
        maps,
        kernel,
        ..
    } = inputs;
    let pc = state.pc;
    match access.gpl_compatible {
        Some(true) => {}
        Some(false) => return Err(reject(pc, "event output helper license")),
        None => return Err(unsupported(pc, "event output helper license")),
    }
    if state.regs[1..6].contains(&Value::Unset) {
        return Err(reject(pc, "uninitialized event output argument"));
    }
    if matches!(ordinal, 111 | 121) {
        if !matches!(profile.program_type, 26 | 29 | 31) {
            return Err(reject(pc, "packet event output program type"));
        }
        object_argument(
            state,
            1,
            if ordinal == 111 {
                b"sk_buff"
            } else {
                b"xdp_buff"
            },
            maps,
            kernel,
        )?;
    } else if state.regs[1] != Value::Context(0) {
        return Err(reject(pc, "event output context argument"));
    }
    let Some((map, _)) = state.regs[2].map_handle() else {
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
    if matches!(ordinal, 111 | 121) {
        if state.regs[4].packet_address().is_some() {
            return Err(reject(pc, "packet event output memory kind"));
        }
        if state.regs[4] != Value::Scalar(Some(0)) || size.hi != 0 {
            read_memory(
                state,
                state.regs[4],
                size.hi.to_usize(),
                inputs,
                stack_depths,
            )?;
        }
    } else {
        super::ring::read_memory(
            state,
            state.regs[4],
            size.hi.to_usize(),
            profile,
            maps,
            stack_depths,
        )?;
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn syscall(
    state: &mut State,
    ordinal: i32,
    inputs: Inputs<'_>,
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let Inputs { profile, .. } = inputs;
    let pc = state.pc;
    if profile.program_type != 31 {
        return Err(reject(pc, "system helper program type"));
    }
    let buffer = match ordinal {
        166 => {
            if !profile.privileged {
                return Err(reject(pc, "system BPF helper capability"));
            }
            scalar_argument(state, 1, profile)?;
            Some((state.regs[2], size_argument(state, 3, false)?))
        }
        167 => {
            scalar_argument(state, 3, profile)?;
            scalar_argument(state, 4, profile)?;
            Some((state.regs[1], size_argument(state, 2, false)?))
        }
        168 => {
            scalar_argument(state, 1, profile)?;
            None
        }
        179 => {
            scalar_argument(state, 3, profile)?;
            Some((state.regs[1], size_argument(state, 2, true)?))
        }
        _ => return Err(unsupported(pc, "system helper effect")),
    };
    if let Some((pointer, size)) = buffer {
        if let Value::Context(offset) = pointer {
            let end = offset
                .checked_add(size.hi.cast_signed())
                .ok_or_else(|| reject(pc, "system helper context extent"))?;
            if offset < 0 || end > i64::from(u16::MAX) {
                return Err(reject(pc, "system helper context bounds"));
            }
            syscall_context(state, end.to_usize())?;
        } else {
            if pointer.packet_address().is_some() {
                return Err(reject(pc, "system helper packet argument"));
            }
            read_memory(state, pointer, size.hi.to_usize(), inputs, depths)?;
        }
    }
    if ordinal == 179 {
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
                Value::Memory(region) => {
                    Some(region.bounds.offset.displaced(region.bounds.fixed))
                }
                Value::Buffer(buffer) => {
                    Some(buffer.offset.displaced(buffer.fixed))
                }
                Value::Context(0) => Some(Number::constant(0)),
                _ => None,
            });
        if address.is_none_or(|number| (number.value | number.mask) & 7 != 0) {
            return Err(reject(pc, "symbol lookup result alignment"));
        }
        write_memory(
            state,
            pointer,
            Number::constant(8),
            profile,
            inputs.maps,
            depths,
        )?;
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn override_return(
    state: &mut State,
    profile: Profile,
    access: HelperAccess,
    kernel: Option<&super::KernelEnvironment<'_>>,
    identity: usize,
) -> Result<(), Box<Decision>> {
    let pc = state.pc;
    if profile.program_type != 2 || state.regs[1] != Value::Context(0) {
        return Err(reject(pc, "return override kprobe context"));
    }
    match access.gpl_compatible {
        Some(true) => {}
        Some(false) => {
            return Err(reject(pc, "return override helper license"));
        }
        None => return Err(unsupported(pc, "return override helper license")),
    }
    let types = kernel
        .ok_or_else(|| unsupported(pc, "return override kernel metadata"))?
        .types;
    if !types
        .has_vmlinux_function(b"bpf_override_return")
        .map_err(|error| super::btf::type_error(pc, error))?
    {
        return Err(unsupported(pc, "return override helper availability"));
    }
    scalar_argument(state, 2, profile)?;
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn lsm_object(
    state: &mut State,
    ordinal: i32,
    profile: Profile,
    maps: &[MapInfo],
    kernel: Option<&super::KernelEnvironment<'_>>,
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let pc = state.pc;
    if profile.program_type != 29 {
        return Err(reject(pc, "LSM object helper program type"));
    }
    let object: &[u8] = match ordinal {
        159 => b"linux_binprm",
        161 => b"inode",
        193 => b"file",
        _ => return Err(unsupported(pc, "LSM object helper effect")),
    };
    object_argument(state, 1, object, maps, kernel)?;
    if ordinal == 159 {
        scalar_argument(state, 2, profile)?;
    } else {
        if profile.flags & 16 == 0 {
            return Err(reject(pc, "IMA helper sleepable program"));
        }
        if state.irq_disabled()
            || state.explicit_rcu()
            || state.preempt_disabled()
        {
            return Err(reject(pc, "IMA helper critical region"));
        }
        match kernel
            .and_then(|environment| environment.attachment)
            .and_then(|target| target.sleepable)
        {
            Some(true) => {}
            Some(false) => return Err(reject(pc, "IMA helper sleepable hook")),
            None => return Err(unsupported(pc, "IMA helper hook policy")),
        }
        let size = size_argument(state, 3, false)?;
        write_memory(state, state.regs[2], size, profile, maps, depths)?;
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn task_output(
    state: &mut State,
    ordinal: i32,
    profile: Profile,
    maps: &[MapInfo],
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let (pointer, size) = if ordinal == 16 {
        if !profile.bpf_capable || !profile.privileged {
            return Err(reject(state.pc, "task name helper capability"));
        }
        (state.regs[1], size_argument(state, 2, false)?)
    } else {
        scalar_argument(state, 1, profile)?;
        scalar_argument(state, 2, profile)?;
        (state.regs[3], size_argument(state, 4, false)?)
    };
    write_memory(state, pointer, size, profile, maps, depths)?;
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn perf_value(
    state: &mut State,
    ordinal: i32,
    profile: Profile,
    access: HelperAccess,
    maps: &[MapInfo],
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let pc = state.pc;
    match access.gpl_compatible {
        Some(true) => {}
        Some(false) => {
            return Err(reject(pc, "performance value helper license"));
        }
        None => {
            return Err(unsupported(pc, "performance value helper license"));
        }
    }
    let (pointer, size) = if ordinal == 55 {
        if !profile.bpf_capable || !profile.privileged {
            return Err(reject(pc, "performance value helper capability"));
        }
        let Some((map, _)) = state.regs[1].map_handle() else {
            return Err(reject(pc, "performance value map argument"));
        };
        if maps.get(map).is_none_or(|map| map.map_type != 4) {
            return Err(reject(pc, "performance value map kind"));
        }
        scalar_argument(state, 2, profile)?;
        (state.regs[3], size_argument(state, 4, false)?)
    } else {
        if profile.program_type != 7 || state.regs[1] != Value::Context(0) {
            return Err(reject(pc, "performance value context argument"));
        }
        if ordinal == 119 {
            scalar_argument(state, 4, profile)?;
        }
        (state.regs[2], size_argument(state, 3, ordinal == 119)?)
    };
    if pointer != Value::Scalar(Some(0)) || size.hi != 0 {
        if ordinal == 119 {
            super::ring::read_memory(
                state,
                pointer,
                size.hi.to_usize(),
                profile,
                maps,
                depths,
            )?;
        }
        write_memory(state, pointer, size, profile, maps, depths)?;
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn probe_write(
    state: &mut State,
    inputs: Inputs<'_>,
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let Inputs {
        profile, access, ..
    } = inputs;
    let pc = state.pc;
    if !matches!(profile.program_type, 2 | 5 | 7 | 17 | 24 | 26 | 29 | 31) {
        return Err(reject(pc, "user write helper program type"));
    }
    for (allowed, reason) in [
        (access.gpl_compatible, "user write helper license"),
        (access.user_write, "user write helper access policy"),
    ] {
        match allowed {
            Some(true) => {}
            Some(false) => return Err(reject(pc, reason)),
            None => return Err(unsupported(pc, reason)),
        }
    }
    scalar_argument(state, 1, profile)?;
    let size = size_argument(state, 3, false)?;
    if state.regs[2].packet_address().is_some() {
        return Err(reject(pc, "user write helper packet source"));
    }
    read_memory(state, state.regs[2], size.hi.to_usize(), inputs, depths)?;
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn probe_read(
    state: &mut State,
    ordinal: i32,
    inputs: Inputs<'_>,
    stack_depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let Inputs {
        profile,
        access,
        maps,
        kernel,
        ..
    } = inputs;
    let pc = state.pc;
    if !profile.bpf_capable || !profile.privileged {
        return Err(reject(pc, "kernel read helper capability"));
    }
    if matches!(ordinal, 4 | 45) {
        if !matches!(profile.program_type, 2 | 5 | 7 | 17 | 24 | 26 | 29) {
            return Err(reject(pc, "legacy probe read program type"));
        }
        let name: &[u8] = if ordinal == 4 {
            b"bpf_probe_read_compat"
        } else {
            b"bpf_probe_read_compat_str"
        };
        let environment = kernel
            .ok_or_else(|| unsupported(pc, "legacy probe read metadata"))?;
        if !environment
            .types
            .has_vmlinux_function(name)
            .map_err(|error| super::btf::type_error(pc, error))?
        {
            return Err(reject(pc, "legacy probe read availability"));
        }
    }
    for (allowed, reason) in [
        (access.gpl_compatible, "kernel read helper license"),
        (
            if matches!(ordinal, 112 | 114) {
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

pub(super) fn send_signal(
    state: &mut State,
    profile: Profile,
    access: HelperAccess,
    identity: usize,
) -> Result<(), Box<Decision>> {
    if !profile.bpf_capable || !profile.privileged {
        return Err(reject(state.pc, "signal helper capability"));
    }
    match access.user_read {
        Some(true) => {}
        Some(false) => {
            return Err(reject(state.pc, "signal helper availability"));
        }
        None => {
            return Err(unsupported(state.pc, "signal helper availability"));
        }
    }
    scalar_argument(state, 1, profile)?;
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

fn read_memory(
    state: &mut State,
    pointer: Value,
    size: usize,
    inputs: Inputs<'_>,
    depths: &mut [usize],
) -> Result<(), Box<Decision>> {
    let Inputs {
        profile,
        access,
        maps,
        kernel,
        ..
    } = inputs;
    let pc = state.pc;
    if let Value::Kernel(pointer) = pointer {
        if !profile.privileged
            || pointer.untrusted
            || pointer.nullable
            || pointer.variable.exact() != Some(0)
        {
            return Err(reject(pc, "string kernel memory attributes"));
        }
        match pointer.trusted {
            Some(true) => {}
            Some(false) => {
                return Err(reject(pc, "string kernel memory trust"));
            }
            None => return Err(unsupported(pc, "string kernel memory trust")),
        }
        match access.gpl_compatible {
            Some(true) => {}
            Some(false) => {
                return Err(reject(pc, "string kernel memory license"));
            }
            None => {
                return Err(unsupported(pc, "string kernel memory license"));
            }
        }
        pointer
            .owner
            .catalog(pc, maps, kernel)?
            .access(pointer.target, pointer.offset, size)
            .map_err(|error| super::btf::type_error(pc, error))?;
    } else if let Some((_, fixed, range, variable, _)) =
        pointer.packet_address()
    {
        if variable.signed_bounds().0 < 0
            || fixed < 0
            || range < 0
            || fixed.cast_unsigned() + size.to_u64() > range.to_u64()
        {
            return Err(reject(pc, "string packet memory bounds"));
        }
    } else {
        super::ring::read_memory(state, pointer, size, profile, maps, depths)?;
    }
    Ok(())
}

pub(super) fn string_compare(
    state: &mut State,
    inputs: Inputs<'_>,
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let Inputs { maps, .. } = inputs;
    let pc = state.pc;
    let size = size_argument(state, 2, false)?;
    read_memory(state, state.regs[1], size.hi.to_usize(), inputs, depths)?;
    constant_string(pc, state.regs[3], maps)?;
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn formatted_output(
    state: &mut State,
    ordinal: i32,
    inputs: Inputs<'_>,
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let Inputs {
        profile,
        access,
        maps,
        ..
    } = inputs;
    let pc = state.pc;
    if !profile.bpf_capable || !profile.privileged {
        return Err(reject(pc, "formatted output helper capability"));
    }
    let (source, size) = if ordinal == 165 {
        match access.gpl_compatible {
            Some(true) => {}
            Some(false) => {
                return Err(reject(pc, "formatted output helper license"));
            }
            None => {
                return Err(unsupported(pc, "formatted output helper license"));
            }
        }
        let size = size_argument(state, 5, true)?;
        if size.value & 7 != 0 {
            return Err(reject(pc, "formatted argument array alignment"));
        }
        let format = constant_string_bytes(pc, state.regs[3], maps)?;
        format_arguments(pc, format, size.value / 8)?;
        (state.regs[4], size)
    } else {
        scalar_argument(state, 5, profile)?;
        (state.regs[3], size_argument(state, 4, false)?)
    };
    if source.packet_address().is_some() {
        return Err(reject(pc, "formatted output packet source"));
    }
    if source != Value::Scalar(Some(0)) || size.hi != 0 {
        read_memory(state, source, size.hi.to_usize(), inputs, depths)?;
    }
    let size = size_argument(state, 2, ordinal == 165)?;
    if state.regs[1] != Value::Scalar(Some(0)) || size.hi != 0 {
        super::ring::read_memory(
            state,
            state.regs[1],
            size.hi.to_usize(),
            profile,
            maps,
            depths,
        )?;
        write_memory(state, state.regs[1], size, profile, maps, depths)?;
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn constant_string(
    pc: usize,
    pointer: Value,
    maps: &[MapInfo],
) -> Result<(), Box<Decision>> {
    constant_string_bytes(pc, pointer, maps).map(|_| ())
}

fn constant_string_bytes(
    pc: usize,
    pointer: Value,
    maps: &[MapInfo],
) -> Result<&[u8], Box<Decision>> {
    let (map, fixed, variable) = pointer
        .map_address()
        .ok_or_else(|| reject(pc, "constant string map pointer"))?;
    let offset = variable
        .displaced(fixed)
        .exact()
        .ok_or_else(|| reject(pc, "constant string offset"))?;
    let info = &maps[map];
    if info.map_type != 2
        || info.max_entries != 1
        || info.flags & (1 << 7) == 0
        || offset >= u64::from(info.value_size)
    {
        return Err(reject(pc, "constant string map properties"));
    }
    match info.frozen {
        Some(true) => {}
        Some(false) => return Err(reject(pc, "constant string map freeze")),
        None => return Err(unsupported(pc, "constant string map freeze")),
    }
    let bytes = info
        .contents
        .as_ref()
        .and_then(|bytes| {
            bytes.get(offset.to_usize()..info.value_size.to_usize())
        })
        .ok_or_else(|| unsupported(pc, "constant string map bytes"))?;
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .ok_or_else(|| reject(pc, "constant string termination"))?;
    Ok(&bytes[..end])
}

fn format_arguments(
    pc: usize,
    format: &[u8],
    arguments: u64,
) -> Result<(), Box<Decision>> {
    let space = |byte: u8| matches!(byte, b' ' | b'\t'..=b'\r');
    let delimiter =
        |byte: u8| byte == 0 || space(byte) || byte.is_ascii_punctuation();
    let at = |index: usize| format.get(index).copied().unwrap_or(0);
    let mut index = 0;
    let mut consumed = 0;
    while index < format.len() {
        let byte = at(index);
        if byte.is_ascii() && !matches!(byte, b' '..=b'~') && !space(byte) {
            return Err(reject(pc, "formatted string character"));
        }
        index += 1;
        if byte != b'%' {
            continue;
        }
        if at(index) == b'%' {
            index += 1;
            continue;
        }
        if consumed == arguments {
            return Err(reject(pc, "formatted argument array extent"));
        }
        while matches!(at(index), b'0' | b'+' | b'-' | b' ') {
            index += 1;
        }
        while at(index).is_ascii_digit() {
            index += 1;
        }
        match at(index) {
            b'p' => match at(index + 1) {
                b'k' | b'u' if at(index + 2) == b's' => {
                    index += 2;
                    if !delimiter(at(index + 1)) {
                        return Err(reject(pc, "formatted string suffix"));
                    }
                }
                b'K' | b'x' | b's' | b'S' | b'B' => index += 1,
                b'i' | b'I' if matches!(at(index + 2), b'4' | b'6') => {
                    index += 2;
                }
                byte if delimiter(byte) => {}
                _ => return Err(reject(pc, "formatted pointer kind")),
            },
            b's' => {
                if !delimiter(at(index + 1)) {
                    return Err(reject(pc, "formatted string suffix"));
                }
            }
            b'c' => {}
            _ => {
                for _ in 0..2 {
                    if at(index) == b'l' {
                        index += 1;
                    }
                }
                if !matches!(at(index), b'i' | b'd' | b'u' | b'x' | b'X') {
                    return Err(reject(pc, "formatted scalar kind"));
                }
            }
        }
        index += 1;
        consumed += 1;
    }
    Ok(())
}

pub(super) fn sequence_output(
    state: &mut State,
    ordinal: i32,
    inputs: Inputs<'_>,
    attach: u32,
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let Inputs {
        profile,
        access,
        maps,
        kernel,
        ..
    } = inputs;
    let pc = state.pc;
    if profile.program_type != 26 || attach != 28 {
        return Err(reject(pc, "sequence output program attachment"));
    }
    match access.gpl_compatible {
        Some(true) => {}
        Some(false) => return Err(reject(pc, "sequence output license")),
        None => return Err(unsupported(pc, "sequence output license")),
    }
    object_argument(state, 1, b"seq_file", maps, kernel)?;
    let size = size_argument(state, 3, ordinal != 126)?;
    read_memory(state, state.regs[2], size.hi.to_usize(), inputs, depths)?;
    if ordinal == 126 {
        let size = size_argument(state, 5, true)?;
        if state.regs[4] != Value::Scalar(Some(0)) || size.hi != 0 {
            read_memory(
                state,
                state.regs[4],
                size.hi.to_usize(),
                inputs,
                depths,
            )?;
        }
    } else if ordinal == 150 {
        scalar_argument(state, 4, profile)?;
    }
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
) -> Result<(), Box<Decision>> {
    object_value(state.pc, state.regs[register], name, maps, kernel, false)
}

fn object_value(
    pc: usize,
    value: Value,
    name: &[u8],
    maps: &[MapInfo],
    kernel: Option<&super::KernelEnvironment<'_>>,
    nullable: bool,
) -> Result<(), Box<Decision>> {
    if nullable && value == Value::Scalar(Some(0)) {
        return Ok(());
    }
    let Value::Kernel(pointer) = value else {
        return Err(reject(pc, "kernel object argument"));
    };
    if pointer.nullable && !nullable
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

pub(super) fn function_value(
    state: &mut State,
    ordinal: i32,
    profile: Profile,
    attach: u32,
    maps: &[MapInfo],
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let pc = state.pc;
    let trampoline = profile.program_type == 26
        && matches!(attach, 24..=26 | 58)
        || profile.program_type == 29 && attach == 27;
    if !(trampoline
        || ordinal != 184 && profile.program_type == 26 && attach == 23)
        || state.regs[1] != Value::Context(0)
    {
        return Err(reject(pc, "function value helper attachment"));
    }
    if ordinal == 183 {
        scalar_argument(state, 2, profile)?;
    }
    if ordinal != 185 {
        let pointer = state.regs[if ordinal == 183 { 3 } else { 2 }];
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
                Value::Memory(region) => {
                    Some(region.bounds.offset.displaced(region.bounds.fixed))
                }
                _ => None,
            });
        if address.is_none_or(|number| (number.value | number.mask) & 7 != 0) {
            return Err(reject(pc, "function value result alignment"));
        }
        write_memory(
            state,
            pointer,
            Number::constant(8),
            profile,
            maps,
            depths,
        )?;
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn sysctl(
    state: &mut State,
    ordinal: i32,
    inputs: Inputs<'_>,
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let Inputs { profile, maps, .. } = inputs;
    if profile.program_type != 23 || state.regs[1] != Value::Context(0) {
        return Err(reject(state.pc, "sysctl helper context"));
    }
    let size = size_argument(state, 3, false)?;
    if ordinal == 101 {
        scalar_argument(state, 4, profile)?;
    }
    if matches!(ordinal, 101 | 104) {
        read_memory(state, state.regs[2], size.hi.to_usize(), inputs, depths)?;
    }
    if ordinal != 104 {
        write_memory(state, state.regs[2], size, profile, maps, depths)?;
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn message(
    state: &mut State,
    ordinal: i32,
    profile: Profile,
    identity: usize,
) -> Result<(), Box<Decision>> {
    if profile.program_type != 16 || state.regs[1] != Value::Context(0) {
        return Err(reject(state.pc, "stream message helper context"));
    }
    let mutation = matches!(ordinal, 63 | 90 | 91);
    for register in 2..=if mutation { 4 } else { 2 } {
        scalar_argument(state, register, profile)?;
    }
    if mutation {
        invalidate_packet(state, profile, identity);
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn cgroup_identity(
    state: &mut State,
    ordinal: i32,
    profile: Profile,
    maps: &[MapInfo],
    kernel: Option<&super::KernelEnvironment<'_>>,
    identity: usize,
) -> Result<(), Box<Decision>> {
    let pc = state.pc;
    let function: &[u8] = match ordinal {
        83 => {
            if !matches!(profile.program_type, 3 | 4 | 8)
                || state.regs[1] != Value::Context(0)
            {
                return Err(reject(pc, "cgroup ancestor context argument"));
            }
            scalar_argument(state, 2, profile)?;
            b"bpf_skb_ancestor_cgroup_id"
        }
        123 => {
            if !profile.bpf_capable {
                return Err(reject(pc, "cgroup ancestor helper capability"));
            }
            scalar_argument(state, 1, profile)?;
            b"bpf_get_current_ancestor_cgroup_id"
        }
        128 | 129 => {
            if profile.program_type != 8 {
                return Err(reject(pc, "socket cgroup helper program type"));
            }
            socket_object(state, maps, kernel)?;
            if ordinal == 129 {
                scalar_argument(state, 2, profile)?;
                b"bpf_sk_ancestor_cgroup_id"
            } else {
                b"bpf_sk_cgroup_id"
            }
        }
        _ => return Err(unsupported(pc, "cgroup identity helper effect")),
    };
    let types = kernel
        .ok_or_else(|| unsupported(pc, "cgroup identity kernel metadata"))?
        .types;
    if !types
        .has_vmlinux_function(function)
        .map_err(|error| super::btf::type_error(pc, error))?
    {
        return Err(unsupported(pc, "cgroup identity helper availability"));
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn cgroup_return(
    state: &mut State,
    ordinal: i32,
    profile: Profile,
    attach: u32,
    kernel: Option<&super::KernelEnvironment<'_>>,
    identity: usize,
) -> Result<(), Box<Decision>> {
    if !matches!(profile.program_type, 8 | 9 | 13 | 15 | 18 | 23 | 25)
        && !(profile.program_type == 29 && attach == 43)
        || matches!(attach, 0 | 1 | 3 | 19 | 20 | 29..=32 | 51..=53)
    {
        return Err(reject(state.pc, "cgroup return helper attachment"));
    }
    if ordinal == 187 {
        if profile.program_type == 29 {
            let environment = kernel.ok_or_else(|| {
                unsupported(state.pc, "LSM cgroup attachment metadata")
            })?;
            let target = environment.attachment.ok_or_else(|| {
                unsupported(state.pc, "LSM cgroup attachment target")
            })?;
            let prototype = environment
                .types
                .prototype(target.target)
                .map_err(|error| super::btf::type_error(state.pc, error))?;
            if prototype.result.id == 0 {
                return Err(reject(state.pc, "LSM void hook return override"));
            }
        }
        scalar_argument(state, 1, profile)?;
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn local_storage(
    state: &mut State,
    ordinal: i32,
    inputs: Inputs<'_>,
    attach: u32,
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let Inputs {
        profile,
        maps,
        kernel,
        ..
    } = inputs;
    let pc = state.pc;
    if !profile.bpf_capable {
        return Err(reject(pc, "local storage loading capability"));
    }
    let Some((map, _)) = state.regs[1].map_handle() else {
        return Err(reject(pc, "local storage map argument"));
    };
    let info = &maps[map];
    let (map_type, name): (u32, &[u8]) = match ordinal {
        107 | 108 => (24, b"sock_common"),
        145 | 146 => (28, b"inode"),
        156 | 157 => (29, b"task_struct"),
        210 | 211 => (32, b"cgroup"),
        _ => return Err(reject(pc, "local storage operation")),
    };
    let get = matches!(ordinal, 107 | 145 | 156 | 210);
    if info.map_type != map_type {
        return Err(reject(pc, "local storage map kind"));
    }
    if map_type == 24 {
        match profile.program_type {
            9 if get => {
                if state.regs[2] != Value::Context(0) {
                    return Err(reject(pc, "socket storage context argument"));
                }
            }
            3 | 4 | 8 | 13 | 16 | 18 | 25 | 29 => {
                socket_value(pc, state.regs[2], maps, kernel, false)?;
            }
            27 => {
                tcp_operator(pc, attach, kernel, true)?;
                socket_value(pc, state.regs[2], maps, kernel, false)?;
            }
            26 => {
                let environment = kernel.ok_or_else(|| {
                    unsupported(pc, "socket storage attachment")
                })?;
                if environment.program_attachment.is_some() {
                    return Err(reject(
                        pc,
                        "socket storage program attachment",
                    ));
                }
                match attach {
                    23 | 28 => {}
                    24 | 25 | 58 => {
                        let attachment =
                            environment.attachment.ok_or_else(|| {
                                unsupported(pc, "socket storage attachment")
                            })?;
                        let name = environment
                            .types
                            .type_name(attachment.target)
                            .map_err(|error| {
                                super::btf::type_error(pc, error)
                            })?;
                        if attachment.program_descriptor != 0
                            || name.starts_with(b"bpf_sk_storage")
                        {
                            return Err(reject(
                                pc,
                                "recursive socket storage attachment",
                            ));
                        }
                    }
                    _ => {
                        return Err(reject(
                            pc,
                            "socket storage attachment kind",
                        ));
                    }
                }
                object_value(pc, state.regs[2], name, maps, kernel, true)?;
            }
            _ => return Err(reject(pc, "socket storage program type")),
        }
    } else {
        if map_type == 28 && profile.program_type != 29 {
            return Err(reject(pc, "inode storage program type"));
        }
        object_value(pc, state.regs[2], name, maps, kernel, true)?;
    }
    if get {
        if state.regs[3] != Value::Scalar(Some(0)) {
            super::map_key_access(
                state,
                state.regs[3],
                info.value_size.to_usize(),
                profile,
                depths,
                maps,
            )?;
        }
        scalar_argument(state, 4, profile)?;
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = if get {
        Value::MapElementOrNull { map, identity }
    } else {
        Value::numeric(Number::unknown(), identity << 4)
    };
    Ok(())
}

pub(super) fn tcp_operator(
    pc: usize,
    attach: u32,
    kernel: Option<&super::KernelEnvironment<'_>>,
    allow_release: bool,
) -> Result<(), Box<Decision>> {
    let environment =
        kernel.ok_or_else(|| unsupported(pc, "TCP operator metadata"))?;
    let target = environment
        .attachment
        .ok_or_else(|| unsupported(pc, "TCP operator attachment"))?;
    if target.target.object != 0
        || environment
            .types
            .type_name(target.target)
            .map_err(|error| super::btf::type_error(pc, error))?
            != b"tcp_congestion_ops"
    {
        return Err(unsupported(pc, "operator socket helper policy"));
    }
    let members = environment
        .types
        .members(target.target)
        .map_err(|error| super::btf::type_error(pc, error))?;
    let (name, _, _) = members
        .get(attach.to_usize())
        .ok_or_else(|| reject(pc, "TCP operator member"))?;
    if !allow_release && name == b"release" {
        return Err(reject(pc, "TCP release socket option helper"));
    }
    Ok(())
}

pub(super) fn tcp_ack(
    state: &mut State,
    profile: Profile,
    attach: u32,
    maps: &[MapInfo],
    kernel: Option<&super::KernelEnvironment<'_>>,
    identity: usize,
) -> Result<(), Box<Decision>> {
    if profile.program_type != 27 {
        return Err(reject(state.pc, "TCP acknowledgement program type"));
    }
    tcp_operator(state.pc, attach, kernel, true)?;
    if !matches!(
        state.regs[1],
        Value::Socket {
            nullable: false,
            tcp: true,
            ..
        }
    ) {
        object_argument(state, 1, b"tcp_sock", maps, kernel)?;
    }
    scalar_argument(state, 2, profile)?;
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn map_sequence(
    state: &mut State,
    ordinal: i32,
    inputs: Inputs<'_>,
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let Inputs { profile, maps, .. } = inputs;
    let pc = state.pc;
    let Some((map, _)) = state.regs[1].map_handle() else {
        return Err(reject(pc, "sequence map argument"));
    };
    let info = maps
        .get(map)
        .ok_or_else(|| reject(pc, "sequence map metadata"))?;
    if !matches!(info.map_type, 22 | 23 | 30)
        || ordinal == 88 && info.map_type == 30
    {
        return Err(reject(pc, "sequence map kind"));
    }
    if ordinal != 89 && info.flags & (1 << 7) != 0 {
        return Err(reject(pc, "sequence map write permission"));
    }
    if matches!(state.regs[2], Value::Kernel(_)) {
        return Err(reject(pc, "sequence value kernel memory argument"));
    }
    if matches!(state.regs[2], Value::Memory(region)
        if region.read_only || region.local_type.is_some()
            || region.dynptr.is_some_and(|(_, packet)| packet))
    {
        return Err(reject(pc, "sequence value memory attributes"));
    }
    if ordinal == 87 {
        scalar_argument(state, 3, profile)?;
        read_memory(
            state,
            state.regs[2],
            info.value_size.to_usize(),
            inputs,
            depths,
        )?;
    } else if info.map_type == 30 {
        super::ring::read_memory(
            state,
            state.regs[2],
            info.value_size.to_usize(),
            profile,
            maps,
            depths,
        )?;
    } else {
        write_memory(
            state,
            state.regs[2],
            Number::constant(u64::from(info.value_size)),
            profile,
            maps,
            depths,
        )?;
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn socket_control(
    state: &mut State,
    ordinal: i32,
    inputs: Inputs<'_>,
    attach: u32,
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let Inputs { profile, .. } = inputs;
    let pc = state.pc;
    let allowed = match ordinal {
        59 => profile.program_type == 13,
        64 => profile.program_type == 18 && matches!(attach, 10 | 11),
        _ => return Err(unsupported(pc, "socket control helper effect")),
    };
    if !allowed {
        return Err(reject(pc, "socket control program attachment"));
    }
    if state.regs[1] != Value::Context(0) {
        return Err(reject(pc, "socket control context argument"));
    }
    if ordinal == 59 {
        scalar_argument(state, 2, profile)?;
    } else {
        let size = size_argument(state, 3, false)?;
        read_memory(state, state.regs[2], size.hi.to_usize(), inputs, depths)?;
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn socket_option(
    state: &mut State,
    ordinal: i32,
    inputs: Inputs<'_>,
    attach: u32,
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let Inputs {
        profile,
        maps,
        kernel,
        ..
    } = inputs;
    let pc = state.pc;
    let context = match profile.program_type {
        9 if attach == 2 => true,
        13 => true,
        18 if matches!(attach, 8..=11 | 14 | 15 | 19 | 20 | 29..=32 | 49..=53) => {
            true
        }
        25 if attach == 22 => false,
        26 if attach == 28 => {
            let environment = kernel.ok_or_else(|| {
                unsupported(pc, "socket option iterator metadata")
            })?;
            let target = environment.attachment.ok_or_else(|| {
                unsupported(pc, "socket option iterator attachment")
            })?;
            let name = environment
                .types
                .type_name(target.target)
                .map_err(|error| super::btf::type_error(pc, error))?;
            if target.target.object != 0
                || !matches!(name, b"bpf_iter_tcp" | b"bpf_iter_unix")
            {
                return Err(reject(pc, "socket option iterator target"));
            }
            false
        }
        27 => {
            tcp_operator(pc, attach, kernel, false)?;
            false
        }
        29 => {
            if attach != 43 {
                return Err(reject(pc, "socket option LSM attachment kind"));
            }
            match kernel
                .and_then(|environment| environment.attachment)
                .and_then(|target| target.socket_options)
            {
                Some(true) => {}
                Some(false) => {
                    return Err(reject(pc, "socket option LSM hook"));
                }
                None => {
                    return Err(unsupported(
                        pc,
                        "socket option LSM attachment policy",
                    ));
                }
            }
            false
        }
        _ => return Err(reject(pc, "socket option program attachment")),
    };
    if context {
        if state.regs[1] != Value::Context(0) {
            return Err(reject(pc, "socket option context argument"));
        }
    } else {
        socket_value(pc, state.regs[1], maps, kernel, false)?;
    }
    scalar_argument(state, 2, profile)?;
    scalar_argument(state, 3, profile)?;
    let size = size_argument(state, 5, false)?;
    if ordinal == 49 {
        read_memory(state, state.regs[4], size.hi.to_usize(), inputs, depths)?;
    } else {
        write_memory(state, state.regs[4], size, profile, maps, depths)?;
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn copy_user(
    state: &mut State,
    ordinal: i32,
    inputs: Inputs<'_>,
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let Inputs {
        profile,
        access,
        maps,
        kernel,
        ..
    } = inputs;
    let pc = state.pc;
    if !profile.privileged || profile.flags & 16 == 0 {
        return Err(reject(pc, "user copy helper sleepable capability"));
    }
    if state.irq_disabled() {
        return Err(reject(pc, "user copy with active IRQ state"));
    }
    if state.explicit_rcu() {
        return Err(reject(pc, "user copy with active RCU region"));
    }
    if state.preempt_disabled() {
        return Err(reject(pc, "user copy with active preemption region"));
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
    inputs: Inputs<'_>,
    attach: u32,
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let Inputs {
        profile,
        access,
        maps,
        kernel,
        ..
    } = inputs;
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
            size.hi.to_usize(),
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
) -> Result<(), Box<Decision>> {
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
        Number::signed_range(-4095, size.hi.low_half().cast_signed()),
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
) -> Result<(), Box<Decision>> {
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
            size.hi.to_usize(),
            profile,
            maps,
            depths,
        )?;
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn packet_options(
    state: &mut State,
    ordinal: i32,
    inputs: Inputs<'_>,
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let Inputs { profile, maps, .. } = inputs;
    let pc = state.pc;
    let socket = matches!(ordinal, 142..=144);
    if !(if socket {
        profile.program_type == 13
    } else {
        matches!(profile.program_type, 3 | 4 | 12)
    }) || state.regs[1] != Value::Context(0)
    {
        return Err(reject(pc, "packet option context argument"));
    }
    if ordinal == 144 {
        scalar_argument(state, 2, profile)?;
        scalar_argument(state, 3, profile)?;
    } else {
        let size = size_argument(state, 3, false)?;
        if matches!(ordinal, 21 | 142 | 143) {
            scalar_argument(state, 4, profile)?;
        }
        if state.regs[2].packet_address().is_some() {
            return Err(reject(pc, "packet option buffer argument"));
        }
        read_memory(state, state.regs[2], size.hi.to_usize(), inputs, depths)?;
        if ordinal == 142 {
            write_memory(state, state.regs[2], size, profile, maps, depths)?;
        }
    }
    if ordinal == 143 {
        invalidate_packet(state, profile, identity);
    } else {
        state.regs[1..6].fill(Value::Unset);
        state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    }
    Ok(())
}

pub(super) fn skb_control(
    state: &mut State,
    ordinal: i32,
    profile: Profile,
    identity: usize,
) -> Result<(), Box<Decision>> {
    let pc = state.pc;
    let allowed = match ordinal {
        31 | 32 => matches!(profile.program_type, 3 | 4),
        34 => matches!(profile.program_type, 3 | 4 | 10..=12),
        38 | 43 => matches!(profile.program_type, 3 | 4 | 12 | 14),
        39 => matches!(profile.program_type, 3 | 4 | 10..=12 | 14),
        10 | 11 | 40 | 135 => matches!(profile.program_type, 3 | 4 | 12),
        50 => matches!(profile.program_type, 3 | 4 | 14),
        97 => matches!(profile.program_type, 3 | 4 | 8),
        _ => false,
    };
    if !allowed || state.regs[1] != Value::Context(0) {
        return Err(reject(pc, "skb control context"));
    }
    if !matches!(ordinal, 34 | 97) {
        scalar_argument(state, 2, profile)?;
    }
    if matches!(ordinal, 10 | 11 | 31 | 38 | 43 | 50) {
        scalar_argument(state, 3, profile)?;
    }
    if matches!(ordinal, 10 | 11 | 50) {
        scalar_argument(state, 4, profile)?;
    }
    if matches!(ordinal, 10 | 11) {
        scalar_argument(state, 5, profile)?;
    }
    if matches!(ordinal, 10 | 11 | 31 | 38 | 39 | 43 | 50) {
        invalidate_packet(state, profile, identity);
    } else {
        state.regs[1..6].fill(Value::Unset);
        state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    }
    Ok(())
}

pub(super) fn redirect(
    state: &mut State,
    profile: Profile,
    identity: usize,
) -> Result<(), Box<Decision>> {
    if !matches!(profile.program_type, 3 | 4 | 6 | 12) {
        return Err(reject(state.pc, "interface redirect program type"));
    }
    scalar_argument(state, 1, profile)?;
    scalar_argument(state, 2, profile)?;
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn redirect_map(
    state: &mut State,
    profile: Profile,
    maps: &[MapInfo],
    identity: usize,
) -> Result<(), Box<Decision>> {
    if profile.program_type != 6 {
        return Err(reject(state.pc, "map redirect program type"));
    }
    let Some((map, _)) = state.regs[1].map_handle() else {
        return Err(reject(state.pc, "map redirect descriptor"));
    };
    if !matches!(maps[map].map_type, 14 | 16 | 17 | 25) {
        return Err(reject(state.pc, "map redirect map type"));
    }
    scalar_argument(state, 2, profile)?;
    scalar_argument(state, 3, profile)?;
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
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
) -> Result<(), Box<Decision>> {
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
            size.hi.to_usize(),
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
    ordinal: i32,
    profile: Profile,
    access: HelperAccess,
    maps: &[MapInfo],
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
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
        size.hi.to_usize(),
        profile,
        maps,
        depths,
    )?;
    if ordinal == 177 {
        let size = size_argument(state, 4, true)?;
        if state.regs[3] != Value::Scalar(Some(0)) || size.hi != 0 {
            super::ring::read_memory(
                state,
                state.regs[3],
                size.hi.to_usize(),
                profile,
                maps,
                depths,
            )?;
        }
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn socket_redirect(
    state: &mut State,
    ordinal: i32,
    profile: Profile,
    maps: &[MapInfo],
    depths: &mut [usize],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let pc = state.pc;
    let kind = if matches!(ordinal, 52 | 72) { 14 } else { 16 };
    if profile.program_type != kind || state.regs[1] != Value::Context(0) {
        return Err(reject(pc, "socket redirect context"));
    }
    let Some((map, _)) = state.regs[2].map_handle() else {
        return Err(reject(pc, "socket redirect map descriptor"));
    };
    let info = &maps[map];
    let indirect = matches!(ordinal, 71 | 72);
    if info.map_type != if indirect { 18 } else { 15 } {
        return Err(reject(pc, "socket redirect map type"));
    }
    if indirect {
        super::map_key_access(
            state,
            state.regs[3],
            info.key_size.to_usize(),
            profile,
            depths,
            maps,
        )?;
    } else {
        scalar_argument(state, 3, profile)?;
    }
    scalar_argument(state, 4, profile)?;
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
) -> Result<(), Box<Decision>> {
    let pc = state.pc;
    if profile.program_type != if ordinal == 82 { 21 } else { 13 }
        || state.regs[1] != Value::Context(0)
    {
        return Err(reject(pc, "socket map helper context"));
    }
    let Some((map, _)) = state.regs[2].map_handle() else {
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
        info.key_size.to_usize(),
        profile,
        depths,
        maps,
    )?;
    scalar_argument(state, 4, profile)?;
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn syscall_context(
    state: &mut State,
    size: usize,
) -> Result<(), Box<Decision>> {
    if size > u16::MAX.to_usize() {
        return Err(reject(state.pc, "syscall helper context bounds"));
    }
    state.syscall_access = state.syscall_access.max(size.to_u64().low_half());
    Ok(())
}

pub(super) fn write_memory(
    state: &mut State,
    pointer: Value,
    size: Number,
    profile: Profile,
    maps: &[MapInfo],
    stack_depths: &mut [usize],
) -> Result<(), Box<Decision>> {
    let pc = state.pc;
    let length = size.hi.to_usize();
    if let Some((frame, fixed, offset)) = pointer.stack_address() {
        let (lo, hi) = offset.displaced(fixed).signed_bounds();
        if lo < -512 || hi >= 0 || length > 512 || hi > -length.to_i64() {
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
                (512 + lo).to_usize(),
                (512 + hi).to_usize() + length,
                profile.privileged,
            )?;
        }
        let frame = &mut state.frames[frame];
        frame.allocated_stack =
            frame.allocated_stack.max((-lo).to_usize()).div_ceil(8) * 8;
        stack_depths[frame.function] =
            stack_depths[frame.function].max((-lo).to_usize());
        if length == 0 {
            return Ok(());
        }
        let start = (512 + lo).to_usize();
        let end = (512 + hi).to_usize() + length;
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
            (&maps[map], fixed, offset),
            length,
            true,
            byte_profile,
            None,
        )
        .map(|_| ());
    }
    match pointer {
        Value::Memory(region) if !region.untrusted => {
            region.access(state, 0, length, true, false)
        }
        Value::Buffer(buffer) => buffer.access(state, 0, length, true, false),
        Value::Ring(allocation) => allocation.access(pc, 0, length, false),
        Value::Context(0) if profile.program_type == 31 => {
            syscall_context(state, length)
        }
        _ => Err(reject(pc, "kernel read destination memory")),
    }
}
