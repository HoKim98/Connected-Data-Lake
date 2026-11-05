// SPDX-License-Identifier: GPL-2.0-or-later

use super::{
    Box, Decision, HelperAccess, Inputs, Instruction, KernelEnvironment,
    KernelOwner, KernelPointer, KernelType, KernelTypes, MapInfo, Number,
    Profile, ProgramBtf, StackMode, State, Value, btf, memory, reject,
    unsupported,
};
use ::wasm_direct_core::primitive::{ShortPrimitive, U64Primitive};

pub(super) fn extension(
    profile: Profile,
    attach: u32,
    stack_mode: StackMode,
    btf: Option<ProgramBtf<'_>>,
    kernel: Option<&KernelEnvironment<'_>>,
) -> Result<(u32, u32, bool), Box<Decision>> {
    if attach != 0
        || profile.flags & 16 != 0
        || matches!(stack_mode, StackMode::Interpreter)
    {
        return Err(reject(0, "extension loading policy"));
    }
    let kernel =
        kernel.ok_or_else(|| unsupported(0, "extension target metadata"))?;
    let target = kernel
        .attachment
        .ok_or_else(|| unsupported(0, "extension target attachment"))?;
    if target.program_descriptor == 0 || target.target.id == 0 {
        return Err(reject(0, "extension program attachment"));
    }
    let program = kernel
        .program_attachment
        .ok_or_else(|| unsupported(0, "extension target program"))?;
    let original = program
        .original_type
        .ok_or_else(|| unsupported(0, "extension target original type"))?;
    let attach = program
        .expected_attach_type
        .ok_or_else(|| unsupported(0, "extension target attachment kind"))?;
    if original == 28
        || !program.jited
        || !program.function_present
        || program.exception_callback
        || program.unreliable
        || original == 26 && matches!(attach, 24 | 25 | 58)
    {
        return Err(reject(0, "extension target eligibility"));
    }
    if matches!(program.program_type, 26 | 27 | 29) {
        return Err(unsupported(0, "extension target nested context metadata"));
    }
    let btf = btf.ok_or_else(|| reject(0, "extension function BTF"))?;
    let id = btf
        .functions
        .get(4..8)
        .ok_or_else(|| reject(0, "extension function record"))?;
    let types = KernelTypes::new(alloc::vec![btf.bytes.to_vec()])
        .map_err(|error| btf::type_error(0, error))?;
    let source = KernelType {
        object: 0,
        id: u32::from_le_bytes(id.try_into().unwrap()),
    };
    if !types
        .extension_signature(source, &program.types, target.target)
        .map_err(|error| btf::type_error(0, error))?
    {
        return Err(reject(0, "extension function signature"));
    }
    let changes = program
        .changes_packet
        .ok_or_else(|| unsupported(0, "extension target packet effects"))?;
    Ok((program.program_type, attach, changes))
}

pub(super) fn cookie(
    state: &mut State,
    profile: Profile,
    attach: u32,
    identity: usize,
) -> Result<(), Box<Decision>> {
    let allowed = match profile.program_type {
        2 | 5 | 7 | 17 | 24 => true,
        26 => matches!(attach, 23..=26 | 58),
        29 => attach == 27,
        _ => false,
    };
    if !allowed || state.regs[1] != Value::Context(0) {
        return Err(reject(state.pc, "attachment cookie context"));
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn stack_id(
    state: &mut State,
    profile: Profile,
    access: HelperAccess,
    maps: &[MapInfo],
    identity: usize,
) -> Result<(), Box<Decision>> {
    let pc = state.pc;
    if !matches!(profile.program_type, 2 | 5 | 7 | 17 | 24 | 26 | 29)
        || state.regs[1] != Value::Context(0)
    {
        return Err(reject(pc, "stack ID helper context"));
    }
    match access.gpl_compatible {
        Some(true) => {}
        Some(false) => return Err(reject(pc, "stack ID helper license")),
        None => return Err(unsupported(pc, "stack ID helper license")),
    }
    let Some((map, _)) = state.regs[2].map_handle() else {
        return Err(reject(pc, "stack ID map descriptor"));
    };
    if maps[map].map_type != 7 {
        return Err(reject(pc, "stack ID map type"));
    }
    if state.regs[3] == Value::Unset
        || !profile.privileged && state.regs[3].scalar().is_none()
    {
        return Err(reject(pc, "stack ID flags argument"));
    }
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = Value::numeric(Number::unknown(), identity << 4);
    Ok(())
}

pub(super) fn attachment(
    profile: Profile,
    attach: u32,
    access: HelperAccess,
    kernel: Option<&KernelEnvironment<'_>>,
) -> Result<(), Box<Decision>> {
    let kernel =
        kernel.ok_or_else(|| unsupported(0, "tracing kernel metadata"))?;
    let target = kernel
        .attachment
        .ok_or_else(|| unsupported(0, "tracing attachment metadata"))?;
    if target.target.id == 0 {
        return Err(reject(0, "tracing attachment type ID"));
    }
    if profile.program_type == 28 {
        if target.program_descriptor == 0 {
            return Err(reject(0, "extension program attachment"));
        }
        return Err(unsupported(0, "extension target program policy"));
    }
    if profile.program_type == 27
        && kernel.context_arguments.is_none_or(|arguments| {
            arguments.iter().any(|argument| !argument.supported)
        })
    {
        return Err(unsupported(0, "operator context argument policy"));
    }
    if target.program_descriptor != 0 {
        let program = kernel.program_attachment.ok_or_else(|| {
            unsupported(0, "external tracing attachment metadata")
        })?;
        if profile.program_type != 26 {
            return Err(unsupported(0, "external attachment program kind"));
        }
        if !matches!(attach, 24 | 25 | 58)
            || !program.jited
            || !program.function_present
            || program.exception_callback
            || program.nested_tracing
        {
            return Err(reject(0, "external tracing target eligibility"));
        }
    }
    if profile.program_type == 26 && !matches!(attach, 23..=26 | 28 | 58)
        || profile.program_type == 29 && !matches!(attach, 27 | 43)
    {
        return Err(unsupported(0, "tracing attachment kind"));
    }
    let types = kernel
        .program_attachment
        .map_or(kernel.types, |program| &program.types);
    let prototype = if profile.program_type == 27 {
        types.member_prototype(target.target, attach)
    } else if attach == 23 {
        kernel
            .types
            .tracepoint_prototype(target.target, target.tracepoint_template)
    } else {
        types.prototype(target.target)
    }
    .map_err(|error| btf::type_error(0, error))?;
    for parameter in &prototype.parameters {
        if kernel
            .program_attachment
            .is_some_and(|program| program.unreliable)
        {
            break;
        }
        let (_, kind, size) = types
            .kind(parameter.target)
            .map_err(|error| btf::type_error(0, error))?;
        if !matches!(kind, 1 | 2 | 4 | 5 | 6 | 19)
            || kind != 2
                && (size == 0
                    || size > if matches!(kind, 4 | 5) { 16 } else { 8 })
        {
            return Err(unsupported(0, "tracing aggregate argument model"));
        }
    }
    if matches!(profile.program_type, 27 | 29) {
        match access.gpl_compatible {
            Some(true) => {}
            Some(false) => return Err(reject(0, "attached program license")),
            None => return Err(unsupported(0, "attached program license")),
        }
    }
    match target.available {
        Some(true) => {}
        Some(false) => return Err(reject(0, "tracing target registration")),
        None => return Err(unsupported(0, "tracing target registration")),
    }
    if profile.flags & 16 != 0 {
        match target.sleepable {
            Some(true) => {}
            Some(false) => {
                return Err(reject(0, "tracing target sleep policy"));
            }
            None => return Err(unsupported(0, "tracing target sleep policy")),
        }
    }
    Ok(())
}

pub(super) fn context(
    pc: usize,
    base: Value,
    operation: (Instruction, usize, Option<Value>),
    inputs: Inputs<'_>,
    attach: u32,
    identity: usize,
    references: &alloc::collections::BTreeMap<u32, usize>,
) -> Result<Value, Box<Decision>> {
    let (instruction, width, stored) = operation;
    let Inputs {
        profile, kernel, ..
    } = inputs;
    if base != Value::Context(0)
        || instruction.off < 0
        || !instruction.off.to_usize().is_multiple_of(8)
        || stored.is_some() && profile.program_type != 29
    {
        return Err(reject(pc, "tracing context access"));
    }
    if stored.is_some_and(|value| value.scalar().is_none()) {
        return Err(unsupported(pc, "tracing context pointer store"));
    }
    let kernel =
        kernel.ok_or_else(|| unsupported(pc, "tracing kernel metadata"))?;
    if (profile.program_type == 27 || attach == 28)
        && kernel.context_arguments.is_none()
    {
        return Err(unsupported(pc, "iterator context argument policy"));
    }
    let target = kernel
        .attachment
        .ok_or_else(|| unsupported(pc, "tracing attachment metadata"))?;
    if kernel
        .program_attachment
        .is_some_and(|program| program.unreliable)
    {
        let arguments = 5 + usize::from(matches!(attach, 25 | 58));
        if instruction.off.to_usize() / 8 >= arguments {
            return Err(reject(pc, "tracing argument index"));
        }
        return Ok(Value::numeric(
            Number::loaded(width, instruction.code & 0xe0 == 0x80),
            identity,
        ));
    }
    let types = kernel
        .program_attachment
        .map_or(kernel.types, |program| &program.types);
    let registered = kernel.context_arguments.and_then(|arguments| {
        arguments.iter().find(|argument| {
            argument.offset == i32::from(instruction.off).cast_unsigned()
        })
    });
    if registered.is_some_and(|argument| !argument.supported) {
        return Err(unsupported(pc, "registered context argument semantics"));
    }
    let prototype = if profile.program_type == 27 {
        types.member_prototype(target.target, attach)
    } else if attach == 23 {
        kernel
            .types
            .tracepoint_prototype(target.target, target.tracepoint_template)
    } else {
        types.prototype(target.target)
    }
    .map_err(|error| btf::type_error(pc, error))?;
    let mut argument = prototype.parameters.len() + 1;
    let mut end = 0usize;
    for (index, ty) in prototype
        .parameters
        .iter()
        .map(|p| p.target)
        .chain(core::iter::once(prototype.result))
        .enumerate()
    {
        let (_, kind, size) =
            types.kind(ty).map_err(|error| btf::type_error(pc, error))?;
        end = end
            .checked_add(if kind == 2 {
                8
            } else {
                size.to_usize().next_multiple_of(8)
            })
            .ok_or_else(|| reject(pc, "tracing argument layout overflow"))?;
        if instruction.off.to_usize() < end {
            argument = index;
            break;
        }
    }
    let (ty, nullable) =
        if let Some(parameter) = prototype.parameters.get(argument) {
            (parameter.target, parameter.name.ends_with(b"__nullable"))
        } else if argument == prototype.parameters.len()
            && (profile.program_type == 26 && matches!(attach, 25 | 26 | 58)
                || profile.program_type == 29)
        {
            (prototype.result, false)
        } else {
            return Err(reject(pc, "tracing argument index"));
        };
    let (ty, kind, size) =
        types.kind(ty).map_err(|error| btf::type_error(pc, error))?;
    if profile.program_type == 26
        && attach == 26
        && argument == prototype.parameters.len()
        && (kind != 1 || size > 8)
    {
        return Err(reject(pc, "tracing modify-return scalar type"));
    }
    match kind {
        1 | 4 | 5 | 6 | 19 => {
            let mut number =
                Number::loaded(width, instruction.code & 0xe0 == 0x80);
            if profile.program_type == 29
                && attach == 27
                && argument == prototype.parameters.len()
            {
                let (minimum, maximum) = if target.boolean_return {
                    (0, 1)
                } else {
                    (-4095, 0)
                };
                number = number
                    .intersect(Number::signed_range(minimum, maximum), true)
                    .ok_or_else(|| reject(pc, "LSM return field range"))?;
            }
            Ok(Value::numeric(number, identity))
        }
        2 => {
            if width != 8 {
                return Err(reject(pc, "tracing pointer argument width"));
            }
            if let Some(argument) = registered
                && let Some(read_only) = argument.buffer_read_only
            {
                return Ok(Value::Buffer(memory::Buffer {
                    identity,
                    nullable: argument.nullable,
                    read_only,
                    fixed: 0,
                    offset: Number::constant(0),
                }));
            }
            let pointee = registered.map_or(
                KernelType {
                    object: ty.object,
                    id: size,
                },
                |argument| argument.target,
            );
            let (mut target, kind, _) = types
                .kind(pointee)
                .map_err(|error| btf::type_error(pc, error))?;
            if matches!(kind, 0 | 1) {
                return Ok(Value::numeric(Number::unknown(), identity));
            }
            if !matches!(kind, 4 | 5) {
                return Err(unsupported(pc, "tracing memory argument type"));
            }
            if registered.is_none() && kernel.program_attachment.is_none() {
                match types
                    .address_space(pointee)
                    .map_err(|error| btf::type_error(pc, error))?
                {
                    1 => return Ok(Value::User(target)),
                    2 => return Ok(Value::PerCpu(target)),
                    _ => {}
                }
            }
            if let Some(program) = kernel.program_attachment {
                let expected = kernel
                    .types
                    .context_user_type(program.program_type)
                    .map_err(|error| btf::type_error(pc, error))?;
                let actual_name = types
                    .type_name(target)
                    .map_err(|error| btf::type_error(pc, error))?;
                let expected_name = kernel
                    .types
                    .type_name(expected)
                    .map_err(|error| btf::type_error(pc, error))?;
                if actual_name != expected_name {
                    return Err(unsupported(
                        pc,
                        "external tracing context translation",
                    ));
                }
                target = kernel
                    .types
                    .context_type(program.program_type)
                    .map_err(|error| btf::type_error(pc, error))?;
            }
            let mut nullable = nullable;
            let mut trusted = target_trust(kernel, profile, attach);
            if profile.program_type == 26 && attach == 23 {
                let mask = kernel
                    .attachment
                    .unwrap()
                    .tracepoint_argument_mask
                    .ok_or_else(|| {
                        unsupported(pc, "tracepoint argument attributes")
                    })?;
                if argument >= 16 {
                    return Err(unsupported(
                        pc,
                        "tracepoint argument mask extent",
                    ));
                }
                let flags = (mask >> (argument * 4)) & 15;
                if flags & 2 != 0 {
                    return Ok(Value::numeric(Number::unknown(), identity));
                }
                nullable |= flags & 1 != 0;
            }
            if let Some(argument) = registered {
                nullable = argument.nullable;
                trusted = argument.trusted;
                let (resolved, kind, _) = kernel
                    .types
                    .kind(argument.target)
                    .map_err(|error| btf::type_error(pc, error))?;
                target = resolved;
                if !matches!(kind, 4 | 5) {
                    return Err(unsupported(
                        pc,
                        "tracing registered argument type",
                    ));
                }
            }
            if profile.program_type == 27
                && !nullable
                && target.object == 0
                && kernel
                    .types
                    .type_name(target)
                    .map_err(|error| btf::type_error(pc, error))?
                    == b"sock"
                && kernel.attachment.is_some_and(|attachment| {
                    attachment.target.object == 0
                        && kernel.types.type_name(attachment.target).ok()
                            == Some(b"tcp_congestion_ops".as_slice())
                })
            {
                target = kernel
                    .types
                    .resolve_struct(b"tcp_sock")
                    .map_err(|error| btf::type_error(pc, error))?;
            }
            let reference =
                if registered.is_some_and(|argument| argument.refcounted) {
                    Some(
                        *references
                            .get(&i32::from(instruction.off).cast_unsigned())
                            .ok_or_else(|| {
                                reject(
                                    pc,
                                    "referenced context outside owning entry",
                                )
                            })?,
                    )
                } else {
                    None
                };
            Ok(Value::Kernel(KernelPointer {
                owner: KernelOwner::Program,
                target,
                offset: 0,
                variable: Number::constant(0),
                nullable,
                borrowed: true,
                trusted,
                untrusted: false,
                rcu: false,
                reference,
                null_releases: reference.is_some() && nullable,
                identity: reference.unwrap_or(identity),
            }))
        }
        _ => Err(reject(pc, "tracing context argument kind")),
    }
}

pub(super) fn write(
    pc: usize,
    pointer: KernelPointer,
    offset: i64,
    width: usize,
    inputs: Inputs<'_>,
    attach: u32,
) -> Result<(), Box<Decision>> {
    let Inputs {
        profile,
        access,
        maps,
        kernel,
        ..
    } = inputs;
    if !profile.privileged || profile.program_type != 27 {
        return Err(reject(pc, "kernel pointer write capability"));
    }
    match access.gpl_compatible {
        Some(true) => {}
        Some(false) => return Err(reject(pc, "kernel pointer write license")),
        None => return Err(unsupported(pc, "kernel pointer write license")),
    }
    if pointer.nullable || pointer.variable.exact() != Some(0) || offset < 0 {
        return Err(reject(pc, "kernel pointer write address"));
    }
    let types = pointer.owner.catalog(pc, maps, kernel)?;
    let environment = kernel
        .ok_or_else(|| unsupported(pc, "operator attachment metadata"))?;
    let attachment = environment
        .attachment
        .ok_or_else(|| unsupported(pc, "operator attachment target"))?;
    let operator = environment
        .types
        .type_name(attachment.target)
        .map_err(|error| btf::type_error(pc, error))?;
    let end = offset
        .checked_add(width.to_i64())
        .ok_or_else(|| reject(pc, "operator field write extent"))?;
    if let Some(extent) = access.operator_write_extent {
        return if end <= i64::from(extent) {
            Ok(())
        } else {
            Err(reject(pc, "operator writable field range"))
        };
    }
    if operator != b"tcp_congestion_ops" {
        let object = types
            .type_name(pointer.target)
            .map_err(|error| btf::type_error(pc, error))?;
        let field_range = |path: &[&[u8]], trim: i64, exact: bool| {
            let mut target = pointer.target;
            let mut start = 0i64;
            for (index, field) in path.iter().enumerate() {
                let (at, size) = types
                    .field_extent(target, field)
                    .map_err(|error| btf::type_error(pc, error))?;
                start += i64::from(at);
                if index + 1 == path.len() {
                    return Ok::<_, Box<Decision>>(
                        (offset == start || !exact && offset >= start)
                            && end <= start + i64::from(size) - trim,
                    );
                }
                target = types
                    .field(target, field)
                    .map_err(|error| btf::type_error(pc, error))?
                    .1;
            }
            Ok(false)
        };
        let permitted = match (operator, object) {
            (b"bpf_dummy_ops", b"bpf_dummy_ops_state") => {
                end <= i64::from(
                    types
                        .byte_size(pointer.target)
                        .map_err(|error| btf::type_error(pc, error))?,
                )
            }
            (b"sched_ext_ops", b"task_struct") => {
                field_range(&[b"scx", b"slice"], 0, false)?
                    || field_range(&[b"scx", b"dsq_vtime"], 0, false)?
                    || field_range(&[b"scx", b"disallow"], 0, false)?
            }
            (b"hid_bpf_ops", b"hid_bpf_ctx") => {
                field_range(&[b"retval"], 0, false)?
            }
            (b"hid_bpf_ops", b"hid_device") => {
                field_range(&[b"name"], 1, false)?
                    || field_range(&[b"uniq"], 1, false)?
                    || field_range(&[b"phys"], 1, false)?
            }
            (b"Qdisc_ops", b"Qdisc") => {
                field_range(&[b"limit"], 0, true)?
                    || field_range(&[b"q", b"qlen"], 0, true)?
                    || field_range(&[b"qstats"], 0, false)?
            }
            (b"Qdisc_ops", b"sk_buff") => {
                let (cb, _) = types
                    .field_extent(pointer.target, b"cb")
                    .map_err(|error| btf::type_error(pc, error))?;
                let control = types
                    .resolve_struct(b"qdisc_skb_cb")
                    .map_err(|error| btf::type_error(pc, error))?;
                let (data, size) = types
                    .field_extent(control, b"data")
                    .map_err(|error| btf::type_error(pc, error))?;
                field_range(&[b"tstamp"], 0, true)?
                    || offset >= i64::from(cb) + i64::from(data)
                        && end
                            <= i64::from(cb) + i64::from(data) + i64::from(size)
            }
            (
                b"bpf_dummy_ops" | b"sched_ext_ops" | b"hid_bpf_ops"
                | b"Qdisc_ops",
                _,
            ) => false,
            _ => {
                return Err(unsupported(pc, "operator writable object policy"));
            }
        };
        return if permitted {
            Ok(())
        } else {
            Err(reject(pc, "operator writable field range"))
        };
    }
    memory::tcp_operator(pc, attach, kernel, true)?;
    let tcp = types
        .resolve_struct(b"tcp_sock")
        .map_err(|error| btf::type_error(pc, error))?;
    if pointer.target != tcp {
        return Err(reject(pc, "TCP operator writable object type"));
    }
    for (aggregate, fields, ranged) in [
        (
            b"sock".as_slice(),
            &[b"sk_pacing_rate".as_slice(), b"sk_pacing_status"][..],
            false,
        ),
        (
            b"inet_connection_sock",
            &[b"icsk_ca_priv".as_slice()][..],
            true,
        ),
        (
            b"tcp_sock",
            &[
                b"snd_cwnd".as_slice(),
                b"snd_cwnd_cnt",
                b"snd_cwnd_stamp",
                b"snd_ssthresh",
                b"ecn_flags",
                b"app_limited",
            ][..],
            false,
        ),
    ] {
        let target = types
            .resolve_struct(aggregate)
            .map_err(|error| btf::type_error(pc, error))?;
        for field in fields {
            let (start, size) = types
                .field_extent(target, field)
                .map_err(|error| btf::type_error(pc, error))?;
            if (offset == i64::from(start)
                || ranged && offset >= i64::from(start))
                && end <= i64::from(start) + i64::from(size)
            {
                return Ok(());
            }
        }
    }
    let connection = types
        .resolve_struct(b"inet_connection_sock")
        .map_err(|error| btf::type_error(pc, error))?;
    let (ack_offset, ack) = types
        .field(connection, b"icsk_ack")
        .map_err(|error| btf::type_error(pc, error))?;
    let (pending, size) = types
        .field_extent(ack, b"pending")
        .map_err(|error| btf::type_error(pc, error))?;
    let start = i64::from(ack_offset) + i64::from(pending);
    if offset == start && end <= start + i64::from(size) {
        Ok(())
    } else {
        Err(reject(pc, "TCP operator writable field range"))
    }
}

fn target_trust(
    kernel: &KernelEnvironment<'_>,
    profile: Profile,
    attach: u32,
) -> Option<bool> {
    match profile.program_type {
        26 => Some(matches!(attach, 23 | 28)),
        29 => kernel
            .attachment
            .and_then(|target| target.trusted_arguments),
        27 => Some(true),
        _ => Some(false),
    }
}

pub(super) fn returned(
    pc: usize,
    value: Value,
    profile: Profile,
    attach: u32,
    kernel: Option<&KernelEnvironment<'_>>,
) -> Result<(), Box<Decision>> {
    let kernel =
        kernel.ok_or_else(|| unsupported(pc, "tracing kernel metadata"))?;
    let target = kernel
        .attachment
        .ok_or_else(|| unsupported(pc, "tracing attachment metadata"))?;
    if profile.program_type == 27 {
        let prototype = kernel
            .types
            .member_prototype(target.target, attach)
            .map_err(|error| btf::type_error(pc, error))?;
        if prototype.result.id == 0 {
            return Ok(());
        }
        if value == Value::Unset {
            return Err(reject(pc, "operator uninitialized return"));
        }
        let (result, kind, pointee) = kernel
            .types
            .kind(prototype.result)
            .map_err(|error| btf::type_error(pc, error))?;
        if kind == 2 {
            let expected = kernel
                .types
                .kind(KernelType {
                    object: result.object,
                    id: pointee,
                })
                .map_err(|error| btf::type_error(pc, error))?
                .0;
            let owned = matches!(value, Value::Kernel(pointer)
                if pointer.reference.is_some()
                    && pointer.owner == KernelOwner::Program
                    && pointer.target == expected
                    && pointer.offset == 0
                    && pointer.variable.exact() == Some(0)
                    && !pointer.nullable);
            if !owned && value.number().and_then(Number::exact) != Some(0) {
                return Err(reject(pc, "operator pointer return ownership"));
            }
        } else if !profile.privileged && value.scalar().is_none() {
            return Err(reject(pc, "operator pointer return leakage"));
        }
        return Ok(());
    }
    if profile.program_type == 29 {
        let prototype = kernel
            .types
            .prototype(target.target)
            .map_err(|error| btf::type_error(pc, error))?;
        if attach == 43 {
            let number = value
                .number()
                .ok_or_else(|| reject(pc, "LSM cgroup scalar return"))?;
            let minimum = u64::from(prototype.result.id == 0);
            if number.lo < minimum || number.hi > 1 {
                return Err(reject(pc, "LSM cgroup return range"));
            }
            return Ok(());
        }
        if prototype.result.id == 0 {
            return Ok(());
        }
        let number = value
            .number()
            .ok_or_else(|| reject(pc, "LSM scalar return"))?;
        let (lo, hi) = number.signed_bounds32();
        let (min, max) = if target.boolean_return {
            (0, 1)
        } else {
            (-4095, 0)
        };
        if lo < min || hi > max {
            return Err(reject(pc, "LSM return range"));
        }
        return Ok(());
    }
    let number = value
        .number()
        .ok_or_else(|| reject(pc, "tracing scalar return"))?;
    let range = match attach {
        24 | 25 | 58 => Some(0),
        28 => Some(1),
        23 | 26 => None,
        _ => return Err(unsupported(pc, "tracing return policy")),
    };
    if range.is_some_and(|max| number.hi > max) {
        return Err(reject(pc, "tracing return range"));
    }
    Ok(())
}
