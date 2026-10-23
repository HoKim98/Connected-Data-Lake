// SPDX-License-Identifier: GPL-2.0-or-later

use super::{
    Decision, HelperAccess, Instruction, KernelEnvironment, KernelOwner,
    KernelPointer, KernelType, Number, Profile, Value, btf, reject,
    unsupported,
};

pub(super) fn attachment(
    profile: Profile,
    attach: u32,
    access: HelperAccess,
    kernel: Option<&KernelEnvironment<'_>>,
) -> Result<(), Decision> {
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
        return Err(unsupported(0, "external tracing attachment descriptor"));
    }
    if profile.program_type == 26 && !matches!(attach, 23..=26 | 28 | 58)
        || profile.program_type == 29 && attach != 27
    {
        return Err(unsupported(0, "tracing attachment kind"));
    }
    let prototype = if profile.program_type == 27 {
        kernel.types.member_prototype(target.target, attach)
    } else if attach == 23 {
        kernel
            .types
            .tracepoint_prototype(target.target, target.tracepoint_template)
    } else {
        kernel.types.prototype(target.target)
    }
    .map_err(|error| btf::type_error(0, error))?;
    for parameter in &prototype.parameters {
        let (_, kind, size) = kernel
            .types
            .kind(parameter.target)
            .map_err(|error| btf::type_error(0, error))?;
        if !matches!(kind, 1 | 2 | 6 | 19) || kind != 2 && size > 8 {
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
    instruction: Instruction,
    width: usize,
    stored: Option<Value>,
    profile: Profile,
    attach: u32,
    kernel: Option<&KernelEnvironment<'_>>,
    identity: usize,
) -> Result<Value, Decision> {
    if base != Value::Context(0)
        || instruction.off < 0
        || instruction.off as usize % 8 != 0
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
    let registered = kernel.context_arguments.and_then(|arguments| {
        arguments
            .iter()
            .find(|argument| argument.offset == instruction.off as u32)
    });
    if registered.is_some_and(|argument| !argument.supported) {
        return Err(unsupported(pc, "registered context argument semantics"));
    }
    let prototype = if profile.program_type == 27 {
        kernel.types.member_prototype(target.target, attach)
    } else if attach == 23 {
        kernel
            .types
            .tracepoint_prototype(target.target, target.tracepoint_template)
    } else {
        kernel.types.prototype(target.target)
    }
    .map_err(|error| btf::type_error(pc, error))?;
    let argument = instruction.off as usize / 8;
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
    let (ty, kind, size) = kernel
        .types
        .kind(ty)
        .map_err(|error| btf::type_error(pc, error))?;
    if profile.program_type == 26
        && attach == 26
        && argument == prototype.parameters.len()
        && (kind != 1 || size > 8)
    {
        return Err(reject(pc, "tracing modify-return scalar type"));
    }
    match kind {
        1 | 6 | 19 => {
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
            let pointee = registered.map_or(
                KernelType {
                    object: ty.object,
                    id: size,
                },
                |argument| argument.target,
            );
            let (mut target, kind, _) = kernel
                .types
                .kind(pointee)
                .map_err(|error| btf::type_error(pc, error))?;
            if matches!(kind, 0 | 1) {
                return Ok(Value::numeric(Number::unknown(), identity));
            }
            if !matches!(kind, 4 | 5) {
                return Err(unsupported(pc, "tracing memory argument type"));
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
                target = argument.target;
                nullable = argument.nullable;
                trusted = argument.trusted;
                let (_, kind, _) = kernel
                    .types
                    .kind(target)
                    .map_err(|error| btf::type_error(pc, error))?;
                if !matches!(kind, 4 | 5) {
                    return Err(unsupported(
                        pc,
                        "tracing registered argument type",
                    ));
                }
            }
            Ok(Value::Kernel(KernelPointer {
                owner: KernelOwner::Program,
                target,
                offset: 0,
                variable: Number::constant(0),
                nullable,
                borrowed: true,
                trusted,
                untrusted: false,
                reference: None,
                null_releases: false,
                identity,
            }))
        }
        _ => Err(reject(pc, "tracing context argument kind")),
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
) -> Result<(), Decision> {
    let kernel =
        kernel.ok_or_else(|| unsupported(pc, "tracing kernel metadata"))?;
    let target = kernel
        .attachment
        .ok_or_else(|| unsupported(pc, "tracing attachment metadata"))?;
    if profile.program_type == 29 {
        let prototype = kernel
            .types
            .prototype(target.target)
            .map_err(|error| btf::type_error(pc, error))?;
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
