use alloc::{string::String, vec::Vec};

use polyasm::{Opcode, ValueType};

use crate::{
    error::{Error, Result},
    rust_mir::model::{
        BinaryOperation, Constant, LocalType, Operand, Place, Rvalue,
    },
};

pub(super) fn local_type(source: &str) -> Result<Option<LocalType>> {
    let ty = match source {
        "!" => LocalType::Never,
        "()" => LocalType::Unit,
        "bool" => LocalType::Scalar(ValueType::U32),
        "f32" => LocalType::Scalar(ValueType::F32),
        "f64" => LocalType::Scalar(ValueType::F64),
        "i32" => LocalType::Scalar(ValueType::I32),
        "i64" => LocalType::Scalar(ValueType::I64),
        "u32" => LocalType::Scalar(ValueType::U32),
        "u64" => LocalType::Scalar(ValueType::U64),
        source if outer_parenthesized(source) => {
            let mut fields = Vec::new();
            for field in split_top_level(&source[1..source.len() - 1], ',')? {
                if field.trim().is_empty() {
                    continue;
                }
                let Some(LocalType::Scalar(ty)) = local_type(field.trim())?
                else {
                    return Ok(None);
                };
                fields.push(ty);
            }
            LocalType::Tuple(fields)
        }
        _ => return Ok(None),
    };
    Ok(Some(ty))
}

pub(super) fn parse_operand(source: &str) -> Result<Operand> {
    let source = source.trim();
    if let Some(source) = source.strip_prefix("const ") {
        return Ok(Operand::Constant(parse_constant(source)?));
    }
    let source = source
        .strip_prefix("copy ")
        .or_else(|| source.strip_prefix("move "))
        .unwrap_or(source);
    Ok(Operand::Place(parse_place(source)?))
}

pub(super) fn parse_place(source: &str) -> Result<Place> {
    let mut source = source.trim();
    if outer_parenthesized(source) {
        source = &source[1..source.len() - 1];
        if let Some((place, _)) = split_type_ascription(source) {
            source = place.trim();
        }
    }
    let source = source
        .strip_prefix('_')
        .ok_or_else(|| Error::message("unsupported rustc MIR place"))?;
    let (local, field) = source
        .split_once('.')
        .map_or((source, None), |(local, field)| (local, Some(field)));
    let local = local
        .parse::<usize>()
        .map_err(|_| Error::message("invalid rustc MIR local"))?;
    let field = field
        .map(|field| {
            field
                .parse::<usize>()
                .map_err(|_| Error::message("invalid rustc MIR projection"))
        })
        .transpose()?;
    Ok(Place { field, local })
}

pub(super) fn parse_rvalue(source: &str) -> Result<Rvalue> {
    if let Some((operand, cast)) = source.split_once(" as ") {
        let ty = cast
            .split_whitespace()
            .next()
            .ok_or_else(|| Error::message("invalid rustc MIR cast"))?;
        let Some(LocalType::Scalar(ty)) = local_type(ty)? else {
            return invalid("unsupported rustc MIR cast type");
        };
        return Ok(Rvalue::Cast(parse_operand(operand)?, ty));
    }
    if source.starts_with("const ")
        || source.starts_with("copy ")
        || source.starts_with("move ")
        || source.starts_with('_')
    {
        return Ok(Rvalue::Use(parse_operand(source)?));
    }
    if let Some(open) = source.find('(') {
        let close = matching(source, open, '(', ')')?;
        if close + 1 != source.len() {
            return invalid("unsupported rustc MIR rvalue suffix");
        }
        let operation = &source[..open];
        if operation.is_empty() && outer_parenthesized(source) {
            let mut operands = Vec::new();
            for operand in split_top_level(&source[1..source.len() - 1], ',')? {
                if !operand.trim().is_empty() {
                    operands.push(parse_operand(operand)?);
                }
            }
            return Ok(Rvalue::Tuple(operands));
        }
        let arguments = split_top_level(&source[open + 1..close], ',')?;
        if operation == "Not" || operation == "Neg" {
            if arguments.len() != 1 {
                return invalid("invalid rustc MIR unary operation");
            }
            return Ok(Rvalue::Unary(
                if operation == "Not" {
                    Opcode::Not
                } else {
                    Opcode::Neg
                },
                parse_operand(arguments[0])?,
            ));
        }
        let (operation, checked) = operation
            .strip_suffix("WithOverflow")
            .map_or((operation, false), |operation| (operation, true));
        let operation = BinaryOperation::parse(operation)
            .ok_or_else(|| Error::message("unsupported rustc MIR operation"))?;
        if arguments.len() != 2 {
            return invalid("invalid rustc MIR binary operation");
        }
        let lhs = parse_operand(arguments[0])?;
        let rhs = parse_operand(arguments[1])?;
        return Ok(if checked {
            Rvalue::CheckedBinary(operation, lhs, rhs)
        } else {
            Rvalue::Binary(operation, lhs, rhs)
        });
    }
    Ok(Rvalue::Use(parse_operand(source)?))
}

pub(super) fn split_top_level(
    source: &str,
    delimiter: char,
) -> Result<Vec<&str>> {
    let mut depth = 0_i32;
    let mut quoted = false;
    let mut escaped = false;
    let mut start = 0;
    let mut output = Vec::new();
    for (index, character) in source.char_indices() {
        if quoted {
            escaped = character == '\\' && !escaped;
            if character == '"' && !escaped {
                quoted = false;
            }
            if character != '\\' {
                escaped = false;
            }
            continue;
        }
        match character {
            '"' => quoted = true,
            '(' | '[' | '<' => depth += 1,
            ')' | ']' | '>' => depth -= 1,
            character if character == delimiter && depth == 0 => {
                output.push(source[start..index].trim());
                start = index + character.len_utf8();
            }
            _ => {}
        }
        if depth < 0 {
            return invalid("unbalanced rustc MIR delimiter");
        }
    }
    if depth != 0 || quoted {
        return invalid("unbalanced rustc MIR expression");
    }
    output.push(source[start..].trim());
    Ok(output)
}

pub(super) fn matching(
    source: &str,
    open: usize,
    opening: char,
    closing: char,
) -> Result<usize> {
    let mut depth = 0_u32;
    for (offset, character) in source[open..].char_indices() {
        if character == opening {
            depth += 1;
        } else if character == closing {
            depth = depth.checked_sub(1).ok_or_else(|| {
                Error::message("unbalanced rustc MIR delimiter")
            })?;
            if depth == 0 {
                return Ok(open + offset);
            }
        }
    }
    invalid("unbalanced rustc MIR delimiter")
}

fn outer_parenthesized(source: &str) -> bool {
    source.starts_with('(')
        && matching(source, 0, '(', ')')
            .is_ok_and(|close| close + 1 == source.len())
}

fn split_type_ascription(source: &str) -> Option<(&str, &str)> {
    let mut depth = 0_u32;
    for (index, byte) in source.bytes().enumerate() {
        match byte {
            b'(' | b'[' | b'<' => depth += 1,
            b')' | b']' | b'>' => depth = depth.saturating_sub(1),
            b':' if depth == 0 => {
                return Some((&source[..index], &source[index + 1..]));
            }
            _ => {}
        }
    }
    None
}

fn parse_constant(source: &str) -> Result<Constant> {
    let source = source.trim();
    if source == "true" || source == "false" {
        return Ok(Constant {
            bits: u64::from(source == "true"),
            ty: ValueType::U32,
        });
    }
    let (number, ty) = scalar_literal(source)?;
    let bits = match ty {
        ValueType::F32 => number
            .parse::<f32>()
            .map(|value| u64::from(value.to_bits()))
            .map_err(|_| Error::message("invalid rustc MIR f32 constant"))?,
        ValueType::F64 => number
            .parse::<f64>()
            .map(f64::to_bits)
            .map_err(|_| Error::message("invalid rustc MIR f64 constant"))?,
        ValueType::I32 | ValueType::I64 => parse_signed_bits(&number, ty)?,
        ValueType::U32 | ValueType::U64 => parse_unsigned_bits(&number, ty)?,
    };
    Ok(Constant { bits, ty })
}

fn scalar_literal(source: &str) -> Result<(String, ValueType)> {
    macro_rules! suffixes {
        ($($suffix:literal => $ty:ident),+ $(,)?) => {
            $(
                if let Some(number) = source
                    .strip_suffix(concat!("_", $suffix))
                    .or_else(|| source.strip_suffix($suffix))
                {
                    return Ok((number.replace('_', ""), ValueType::$ty));
                }
            )+
        };
    }
    suffixes!(
        "f32" => F32,
        "f64" => F64,
        "i32" => I32,
        "i64" => I64,
        "u32" => U32,
        "u64" => U64,
    );
    invalid("rustc MIR scalar constant has no supported type suffix")
}

fn parse_signed_bits(source: &str, ty: ValueType) -> Result<u64> {
    let value = source
        .parse::<i128>()
        .map_err(|_| Error::message("invalid rustc MIR signed constant"))?;
    match ty {
        ValueType::I32 => i32::try_from(value)
            .map(|value| value as u32 as u64)
            .map_err(|_| Error::message("rustc MIR i32 constant overflows")),
        ValueType::I64 => i64::try_from(value)
            .map(|value| value as u64)
            .map_err(|_| Error::message("rustc MIR i64 constant overflows")),
        _ => invalid("invalid signed constant type"),
    }
}

fn parse_unsigned_bits(source: &str, ty: ValueType) -> Result<u64> {
    let value = if let Some(source) = source.strip_prefix("0x") {
        u128::from_str_radix(source, 16)
    } else {
        source.parse::<u128>()
    }
    .map_err(|_| Error::message("invalid rustc MIR unsigned constant"))?;
    match ty {
        ValueType::U32 => u32::try_from(value)
            .map(u64::from)
            .map_err(|_| Error::message("rustc MIR u32 constant overflows")),
        ValueType::U64 => u64::try_from(value)
            .map_err(|_| Error::message("rustc MIR u64 constant overflows")),
        _ => invalid("invalid unsigned constant type"),
    }
}

fn invalid<T>(message: &str) -> Result<T> {
    Err(Error::message(message))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_typed_places_literals_and_checked_operations() {
        assert!(parse_place("move (_17.1: bool)").is_err());
        assert_eq!(
            parse_operand("move (_17.1: bool)").unwrap(),
            Operand::Place(Place {
                field: Some(1),
                local: 17,
            })
        );
        assert!(matches!(
            parse_rvalue("AddWithOverflow(copy _1, const 2_u32)").unwrap(),
            Rvalue::CheckedBinary(BinaryOperation::Add, _, _)
        ));
    }
}
