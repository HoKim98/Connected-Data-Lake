//! The canonical semantic-graph records a `POBJ` object carries.

use alloc::{borrow::ToOwned, format, string::String, vec::Vec};
use polyasm_format::{
    ir::Request,
    record::{NO_RESULT_TYPE, NO_SCOPE_SITE},
};

use super::io::{Reader, Writer};
use crate::{
    consts::object::{
        CALL_REQUEST_VERSION,
        domain::{
            FUNCTION_FLAG_CLOSURE_ENV_ELIDED,
            FUNCTION_FLAG_CLOSURE_ENV_RETAINED, FUNCTION_FLAGS,
        },
    },
    object::domain::{
        AlwaysScope, AlwaysScopeKind, CallRequest, ClosureEnvironment,
        DebugLocation, DebugProjection, DebugRange, DebugScope, DebugVariable,
        Fragment, Function, Hint, HintKind, Instruction, Opcode, Register,
        Source, SourceLanguage, ValueType,
    },
};

pub(super) fn encode_domain(
    writer: &mut Writer,
    fragment: &Fragment,
) -> Result<(), String> {
    writer.count(fragment.index_names.len())?;
    for name in &fragment.index_names {
        writer.string(name)?;
    }
    writer.count(fragment.sources.len())?;
    for source in &fragment.sources {
        writer.string(&source.path)?;
        writer.blob(&source.contents)?;
    }
    writer.count(fragment.call_requests.len())?;
    for call in &fragment.call_requests {
        writer.string(&call.caller)?;
        writer.string(&call.callee)?;
        writer.u32(call.offset);
        let [property, architecture] = call.request.to_requested_bytes();
        writer.byte(property);
        writer.byte(architecture);
    }
    writer.count(fragment.functions.len())?;
    for function in &fragment.functions {
        writer.string(&function.name)?;
        writer.optional_u32(function.source);
        writer.u16(match function.closure_environment {
            ClosureEnvironment::None => 0,
            ClosureEnvironment::Elided => FUNCTION_FLAG_CLOSURE_ENV_ELIDED,
            ClosureEnvironment::Retained => FUNCTION_FLAG_CLOSURE_ENV_RETAINED,
        });
        encode_domain_types(writer, &function.params)?;
        encode_domain_types(writer, &function.registers)?;
        writer.byte(function.result.map_or(NO_RESULT_TYPE, ValueType::to_byte));
        writer.count(function.code.len())?;
        for instruction in &function.code {
            writer.byte(instruction.opcode.to_byte());
            writer.byte(instruction.ty.to_byte());
            writer.u16(Register::spelling(instruction.dst));
            writer.u16(Register::spelling(instruction.src0));
            writer.u16(Register::spelling(instruction.src1));
            writer.i64(instruction.immediate);
        }
        writer.count(function.always_scopes.len())?;
        for scope in &function.always_scopes {
            writer.byte(scope.kind.to_byte());
            writer.bytes(&[0; 3]);
            writer.u32(scope.block.unwrap_or(NO_SCOPE_SITE));
            writer.u32(scope.instruction.unwrap_or(NO_SCOPE_SITE));
            writer.u32(scope.capabilities);
        }
        writer.count(function.hints.len())?;
        for hint in &function.hints {
            writer.byte(hint.kind.to_byte());
            writer.bytes(&[0; 3]);
            writer.u32(hint.start);
            writer.u32(hint.end);
            writer.u64(hint.value);
        }
        writer.count(function.locations.len())?;
        for location in &function.locations {
            writer.u32(location.pc);
            writer.u32(location.source);
            writer.u32(location.line);
            writer.u32(location.column);
        }
        writer.count(function.debug_scopes.len())?;
        for scope in &function.debug_scopes {
            writer.optional_u32(scope.parent);
        }
        writer.count(function.debug_variables.len())?;
        for variable in &function.debug_variables {
            writer.string(&variable.name)?;
            writer.u32(variable.scope);
            writer.u32(variable.local);
            writer.optional_u16(variable.register.map(Register::number));
            writer.count(variable.projections.len())?;
            for projection in &variable.projections {
                encode_debug_projection(writer, projection);
            }
            writer.count(variable.ranges.len())?;
            for range in &variable.ranges {
                writer.u32(range.start);
                writer.u32(range.end);
            }
        }
    }
    Ok(())
}

pub(super) fn decode_domain(
    reader: &mut Reader<'_>,
    version: u16,
) -> Result<Fragment, String> {
    let mut index_names = Vec::new();
    for _ in 0..reader.count()? {
        index_names.push(reader.string()?);
    }
    let mut sources = Vec::new();
    for _ in 0..reader.count()? {
        sources.push(Source {
            path: reader.string()?,
            contents: reader.blob()?,
            language: SourceLanguage::Rust,
        });
    }
    let mut call_requests = Vec::new();
    let call_request_count = if version >= CALL_REQUEST_VERSION {
        reader.count()?
    } else {
        0
    };
    for _ in 0..call_request_count {
        let caller = reader.string()?;
        let callee = reader.string()?;
        let offset = reader.u32()?;
        if version == CALL_REQUEST_VERSION {
            let _legacy_total = reader.u32()?;
            return Err(
                "rebuild legacy PolyASM objects with call-site requests"
                    .to_owned(),
            );
        }
        let request =
            Request::from_requested_bytes([reader.byte()?, reader.byte()?])
                .ok_or_else(|| {
                    format!("invalid call-site request in `{caller}`")
                })?;
        if request.is_none() {
            return Err(format!("invalid call-site request in `{caller}`"));
        }
        call_requests.push(CallRequest {
            caller,
            callee,
            offset,
            request,
        });
    }
    let mut functions = Vec::new();
    for _ in 0..reader.count()? {
        functions.push(decode_function(reader, version)?);
    }
    Ok(Fragment {
        call_requests,
        functions,
        index_names,
        sources,
    })
}

fn decode_function(
    reader: &mut Reader<'_>,
    version: u16,
) -> Result<Function, String> {
    let name = reader.string()?;
    let source = reader.optional_u32()?;
    let flags = reader.u16()?;
    if flags & !FUNCTION_FLAGS != 0 {
        return Err(format!("unknown semantic function flags for `{name}`"));
    }
    let closure_environment = match flags & FUNCTION_FLAGS {
        0 => ClosureEnvironment::None,
        FUNCTION_FLAG_CLOSURE_ENV_ELIDED => ClosureEnvironment::Elided,
        FUNCTION_FLAG_CLOSURE_ENV_RETAINED => ClosureEnvironment::Retained,
        _ => {
            return Err(format!(
                "conflicting semantic closure-environment flags for `{name}`"
            ));
        }
    };
    let params = decode_domain_types(reader)?;
    let registers = decode_domain_types(reader)?;
    let result = match reader.byte()? {
        NO_RESULT_TYPE => None,
        byte => Some(domain_type(byte)?),
    };
    let mut code = Vec::new();
    for _ in 0..reader.count()? {
        code.push(Instruction {
            opcode: opcode(reader.byte()?)?,
            ty: domain_type(reader.byte()?)?,
            dst: Register::named(reader.u16()?),
            src0: Register::named(reader.u16()?),
            src1: Register::named(reader.u16()?),
            immediate: reader.i64()?,
        });
    }
    let mut always_scopes = Vec::new();
    for _ in 0..reader.count()? {
        let kind = AlwaysScopeKind::from_byte(reader.byte()?)
            .ok_or_else(|| "invalid Always-scope kind".to_owned())?;
        if reader.bytes(3)? != [0; 3] {
            return Err("nonzero reserved Always-scope field".to_owned());
        }
        always_scopes.push(AlwaysScope {
            kind,
            block: site(reader.u32()?),
            instruction: site(reader.u32()?),
            capabilities: reader.u32()?,
        });
    }
    let mut hints = Vec::new();
    let hint_count = if version >= CALL_REQUEST_VERSION {
        reader.count()?
    } else {
        0
    };
    for _ in 0..hint_count {
        let kind = HintKind::from_byte(reader.byte()?)
            .ok_or_else(|| "invalid semantic hint kind".to_owned())?;
        if reader.bytes(3)? != [0; 3] {
            return Err("nonzero reserved semantic hint field".to_owned());
        }
        hints.push(Hint {
            kind,
            start: reader.u32()?,
            end: reader.u32()?,
            value: reader.u64()?,
        });
    }
    let mut locations = Vec::new();
    for _ in 0..reader.count()? {
        locations.push(DebugLocation {
            pc: reader.u32()?,
            source: reader.u32()?,
            line: reader.u32()?,
            column: reader.u32()?,
        });
    }
    let mut debug_scopes = Vec::new();
    for _ in 0..reader.count()? {
        debug_scopes.push(DebugScope {
            parent: reader.optional_u32()?,
        });
    }
    let mut debug_variables = Vec::new();
    for _ in 0..reader.count()? {
        let name = reader.string()?;
        let scope = reader.u32()?;
        let local = reader.u32()?;
        let register = reader.optional_u16()?.and_then(Register::named);
        let mut projections = Vec::new();
        for _ in 0..reader.count()? {
            projections.push(decode_debug_projection(reader)?);
        }
        let mut ranges = Vec::new();
        for _ in 0..reader.count()? {
            ranges.push(DebugRange {
                start: reader.u32()?,
                end: reader.u32()?,
            });
        }
        debug_variables.push(DebugVariable {
            local,
            name,
            projections,
            ranges,
            register,
            scope,
        });
    }
    Ok(Function {
        always_scopes,
        code,
        hints,
        debug_scopes,
        debug_variables,
        locations,
        name,
        params,
        registers,
        result,
        source,
        closure_environment,
    })
}

/// Reads one scope site, where the reserved spelling stands for an absent site.
fn site(spelled: u32) -> Option<u32> {
    (spelled != NO_SCOPE_SITE).then_some(spelled)
}

fn encode_debug_projection(writer: &mut Writer, projection: &DebugProjection) {
    match projection {
        DebugProjection::Deref => writer.byte(0),
        DebugProjection::Field(field) => {
            writer.byte(1);
            writer.u32(*field);
        }
        DebugProjection::Index(local) => {
            writer.byte(2);
            writer.u32(*local);
        }
        DebugProjection::ConstantIndex {
            from_end,
            min_length,
            offset,
        } => {
            writer.byte(3);
            writer.u32(*offset);
            writer.u32(*min_length);
            writer.byte(u8::from(*from_end));
        }
        DebugProjection::Subslice { from, from_end, to } => {
            writer.byte(4);
            writer.u32(*from);
            writer.u32(*to);
            writer.byte(u8::from(*from_end));
        }
        DebugProjection::Downcast(variant) => {
            writer.byte(5);
            writer.u32(*variant);
        }
        DebugProjection::OpaqueCast => writer.byte(6),
        DebugProjection::UnwrapUnsafeBinder => writer.byte(7),
    }
}

fn decode_debug_projection(
    reader: &mut Reader<'_>,
) -> Result<DebugProjection, String> {
    Ok(match reader.byte()? {
        0 => DebugProjection::Deref,
        1 => DebugProjection::Field(reader.u32()?),
        2 => DebugProjection::Index(reader.u32()?),
        3 => {
            let offset = reader.u32()?;
            let min_length = reader.u32()?;
            let from_end = reader.boolean()?;
            DebugProjection::ConstantIndex {
                from_end,
                min_length,
                offset,
            }
        }
        4 => {
            let from = reader.u32()?;
            let to = reader.u32()?;
            let from_end = reader.boolean()?;
            DebugProjection::Subslice { from, from_end, to }
        }
        5 => DebugProjection::Downcast(reader.u32()?),
        6 => DebugProjection::OpaqueCast,
        7 => DebugProjection::UnwrapUnsafeBinder,
        _ => return Err("invalid semantic debug projection".to_owned()),
    })
}

fn encode_domain_types(
    writer: &mut Writer,
    values: &[ValueType],
) -> Result<(), String> {
    writer.count(values.len())?;
    for &value in values {
        writer.byte(value.to_byte());
    }
    Ok(())
}

fn decode_domain_types(
    reader: &mut Reader<'_>,
) -> Result<Vec<ValueType>, String> {
    let mut values = Vec::new();
    for _ in 0..reader.count()? {
        values.push(domain_type(reader.byte()?)?);
    }
    Ok(values)
}

fn domain_type(byte: u8) -> Result<ValueType, String> {
    ValueType::from_byte(byte)
        .ok_or_else(|| "invalid semantic value type".to_owned())
}

fn opcode(byte: u8) -> Result<Opcode, String> {
    Opcode::from_byte(byte).ok_or_else(|| "invalid semantic opcode".to_owned())
}
