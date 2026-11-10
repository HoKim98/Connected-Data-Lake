use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::cmp::Ordering;

use wasm_direct_core::primitive::{Primitive, ShortPrimitive, U64Primitive};

use crate::{
    model::{
        Catalog, ResultSet, SqlError, SqlResult, Value, encode_name,
        name_parts, relation_key,
    },
    syntax::*,
};

mod count;
mod graph;
mod plan;
mod scalar;
pub mod scan;
mod stream;
mod window;

fn err(code: &str, message: impl Into<String>) -> SqlError {
    SqlError::new(code, message)
}

fn overflow() -> SqlError {
    err("22003", "Numeric value exceeds the supported exact range")
}

fn power10(scale: u32) -> SqlResult<i128> {
    if scale > 38 {
        return Err(overflow());
    }
    10_i128.checked_pow(scale).ok_or_else(overflow)
}

fn exact(value: &Value) -> SqlResult<(i128, u32)> {
    match value {
        Value::Int(value) => Ok((i128::from(*value), 0)),
        Value::Decimal { coefficient, scale } => {
            power10(*scale)?;
            Ok((*coefficient, *scale))
        }
        _ => Err(err("42804", "An exact numeric value is required")),
    }
}

fn real(value: &Value) -> SqlResult<f64> {
    let number = match value {
        Value::Int(value) => value.to_f64_rounded(),
        Value::Decimal { coefficient, scale } => {
            let (coefficient, scale) = canonical_decimal(*coefficient, *scale)?;
            coefficient.to_f64_rounded() / power10(scale)?.to_f64_rounded()
        }
        Value::Real(value) => *value,
        _ => return Err(err("42804", "A numeric value is required")),
    };
    if number.is_finite() {
        Ok(number)
    } else {
        Err(overflow())
    }
}

fn numeric(value: &Value) -> bool {
    matches!(
        value,
        Value::Int(_) | Value::Decimal { .. } | Value::Real(_)
    )
}

fn canonical_decimal(
    mut coefficient: i128,
    mut scale: u32,
) -> SqlResult<(i128, u32)> {
    power10(scale)?;
    if coefficient == 0 {
        return Ok((0, 0));
    }
    while scale > 0 && coefficient % 10 == 0 {
        coefficient /= 10;
        scale -= 1;
    }
    Ok((coefficient, scale))
}

fn decimal_cmp(a: i128, sa: u32, b: i128, sb: u32) -> SqlResult<Ordering> {
    power10(sa)?;
    power10(sb)?;
    if sa == sb {
        return Ok(a.cmp(&b));
    }
    if a == 0 {
        return Ok(0.cmp(&b));
    }
    if b == 0 {
        return Ok(a.cmp(&0));
    }
    if (a < 0) != (b < 0) {
        return Ok(a.cmp(&0));
    }
    let scale = sa.max(sb);
    let mut left = a.unsigned_abs().to_string();
    let mut right = b.unsigned_abs().to_string();
    left.extend(core::iter::repeat_n('0', (scale - sa).to_usize()));
    right.extend(core::iter::repeat_n('0', (scale - sb).to_usize()));
    let order = left.len().cmp(&right.len()).then_with(|| left.cmp(&right));
    Ok(if a < 0 { order.reverse() } else { order })
}

pub fn compare_values(
    left: &Value,
    right: &Value,
) -> SqlResult<Option<Ordering>> {
    if left.is_null() || right.is_null() {
        return Ok(None);
    }
    if let (Value::Int(a), Value::Int(b)) = (left, right) {
        return Ok(Some(a.cmp(b)));
    }
    if numeric(left) && numeric(right) {
        if matches!(left, Value::Real(_)) || matches!(right, Value::Real(_)) {
            return real(left)?
                .partial_cmp(&real(right)?)
                .map(Some)
                .ok_or_else(overflow);
        }
        let (a, sa) = exact(left)?;
        let (b, sb) = exact(right)?;
        return decimal_cmp(a, sa, b, sb).map(Some);
    }
    match (left, right) {
        (Value::Bool(a), Value::Bool(b)) => Ok(Some(a.cmp(b))),
        (Value::Text(a), Value::Text(b)) => Ok(Some(a.cmp(b))),
        (Value::Bytes(a), Value::Bytes(b)) => Ok(Some(a.cmp(b))),
        _ => Err(err("42804", "Comparison requires compatible SQL types")),
    }
}

fn same(left: &Value, right: &Value) -> SqlResult<bool> {
    if left.is_null() || right.is_null() {
        return Ok(left.is_null() && right.is_null());
    }
    Ok(compare_values(left, right)? == Some(Ordering::Equal))
}

fn same_row(left: &[Value], right: &[Value]) -> SqlResult<bool> {
    if left.len() != right.len() {
        return Ok(false);
    }
    for (a, b) in left.iter().zip(right) {
        if !same(a, b)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn truth(value: &Value) -> SqlResult<Option<bool>> {
    match value {
        Value::Null => Ok(None),
        Value::Bool(value) => Ok(Some(*value)),
        _ => Err(err("42804", "A Boolean predicate is required")),
    }
}

fn truth_value(value: Option<bool>) -> Value {
    value.map(Value::Bool).unwrap_or(Value::Null)
}

fn decimal_text(coefficient: i128, scale: u32) -> String {
    let digits = coefficient.unsigned_abs().to_string();
    if scale == 0 {
        return coefficient.to_string();
    }
    let mut output = String::new();
    if coefficient < 0 {
        output.push('-');
    }
    if digits.len() <= scale.to_usize() {
        output.push_str("0.");
        output
            .extend(core::iter::repeat_n('0', scale.to_usize() - digits.len()));
        output.push_str(&digits);
    } else {
        let split = digits.len() - scale.to_usize();
        output.push_str(&digits[..split]);
        output.push('.');
        output.push_str(&digits[split..]);
    }
    output
}

pub fn value_text(value: &Value) -> SqlResult<String> {
    match value {
        Value::Null => Ok(String::new()),
        Value::Bool(value) => Ok(if *value { "true" } else { "false" }.into()),
        Value::Int(value) => Ok(value.to_string()),
        Value::Decimal { coefficient, scale } => {
            power10(*scale)?;
            Ok(decimal_text(*coefficient, *scale))
        }
        Value::Real(value) if value.is_finite() => Ok(value.to_string()),
        Value::Real(_) => Err(overflow()),
        Value::Text(value) => Ok(value.clone()),
        Value::Bytes(value) => {
            let mut output = String::with_capacity(value.len() * 2);
            use crate::consts::HEX;

            for byte in value {
                output.push(char::from(HEX[usize::from(byte >> 4)]));
                output.push(char::from(HEX[usize::from(byte & 15)]));
            }
            Ok(output)
        }
    }
}

fn parse_decimal(input: &str) -> SqlResult<(i128, u32)> {
    let input = input.trim();
    let (negative, body) = match input.as_bytes().first() {
        Some(b'-') => (true, &input[1..]),
        Some(b'+') => (false, &input[1..]),
        _ => (false, input),
    };
    let mut coefficient = 0_i128;
    let mut scale = 0_u32;
    let mut fraction = false;
    let mut digits = 0_usize;
    let (mantissa, exponent) = match body.find(['e', 'E']) {
        Some(index) => {
            let exponent = body[index + 1..].parse::<i32>().map_err(|_| {
                err("22P02", "The numeric exponent requires an integer")
            })?;
            (&body[..index], exponent)
        }
        None => (body, 0),
    };
    for byte in mantissa.bytes() {
        if byte == b'.' && !fraction {
            fraction = true;
            continue;
        }
        if !byte.is_ascii_digit() {
            return Err(err(
                "22P02",
                "The numeric literal requires decimal digits",
            ));
        }
        coefficient = coefficient.checked_mul(10).ok_or_else(overflow)?;
        coefficient = if negative {
            coefficient.checked_sub(i128::from(byte - b'0'))
        } else {
            coefficient.checked_add(i128::from(byte - b'0'))
        }
        .ok_or_else(overflow)?;
        digits += 1;
        if fraction {
            scale = scale.checked_add(1).ok_or_else(overflow)?;
        }
    }
    if digits == 0 {
        return Err(err(
            "22P02",
            "The numeric literal requires decimal digits",
        ));
    }
    let adjusted = i64::from(scale) - i64::from(exponent);
    if adjusted < 0 {
        let shift = u32::try_from(-adjusted).map_err(|_| overflow())?;
        coefficient = coefficient
            .checked_mul(power10(shift)?)
            .ok_or_else(overflow)?;
        scale = 0;
    } else {
        scale = u32::try_from(adjusted).map_err(|_| overflow())?;
        power10(scale)?;
    }
    Ok((coefficient, scale))
}

fn rescale(coefficient: i128, from: u32, to: u32) -> SqlResult<i128> {
    power10(from)?;
    power10(to)?;
    if to >= from {
        return coefficient
            .checked_mul(power10(to - from)?)
            .ok_or_else(overflow);
    }
    let divisor = power10(from - to)?;
    let quotient = coefficient / divisor;
    let remainder = coefficient % divisor;
    if remainder.unsigned_abs() >= divisor.unsigned_abs().div_ceil(2) {
        quotient
            .checked_add(if coefficient < 0 { -1 } else { 1 })
            .ok_or_else(overflow)
    } else {
        Ok(quotient)
    }
}

fn decimal_divide(
    a: i128,
    sa: u32,
    b: i128,
    sb: u32,
    scale: u32,
) -> SqlResult<Value> {
    if b == 0 {
        return Err(err("22012", "Division requires a nonzero divisor"));
    }
    power10(scale)?;
    let shift = i64::from(scale) + i64::from(sb) - i64::from(sa);
    let mut numerator = a;
    let mut denominator = b;
    let mut remaining = shift.unsigned_abs();
    while remaining > 0 {
        if shift >= 0 {
            if denominator % 10 == 0 {
                denominator /= 10;
            } else {
                numerator = numerator.checked_mul(10).ok_or_else(overflow)?;
            }
        } else if numerator % 10 == 0 {
            numerator /= 10;
        } else {
            denominator = denominator.checked_mul(10).ok_or_else(overflow)?;
        }
        remaining -= 1;
    }
    let coefficient =
        numerator.checked_div(denominator).ok_or_else(overflow)?;
    Ok(Value::Decimal { coefficient, scale })
}

fn arithmetic(left: &Value, right: &Value, op: char) -> SqlResult<Value> {
    if left.is_null() || right.is_null() {
        return Ok(Value::Null);
    }
    if matches!(left, Value::Real(_)) || matches!(right, Value::Real(_)) {
        let a = real(left)?;
        let b = real(right)?;
        if (op == '/' || op == '%') && b == 0.0 {
            return Err(err("22012", "Division requires a nonzero divisor"));
        }
        let value = match op {
            '+' => a + b,
            '-' => a - b,
            '*' => a * b,
            '/' => a / b,
            '%' => a % b,
            _ => {
                return Err(err(
                    "42883",
                    "The numeric operator requires a supported operation",
                ));
            }
        };
        return if value.is_finite() {
            Ok(Value::Real(value))
        } else {
            Err(overflow())
        };
    }
    if let (Value::Int(a), Value::Int(b)) = (left, right) {
        if (op == '/' || op == '%') && *b == 0 {
            return Err(err("22012", "Division requires a nonzero divisor"));
        }
        let value = match op {
            '+' => a.checked_add(*b),
            '-' => a.checked_sub(*b),
            '*' => a.checked_mul(*b),
            '/' => a.checked_div(*b),
            '%' => a.checked_rem(*b),
            _ => {
                return Err(err(
                    "42883",
                    "The numeric operator requires a supported operation",
                ));
            }
        };
        return value.map(Value::Int).ok_or_else(overflow);
    }
    let (a, sa) = exact(left)?;
    let (b, sb) = exact(right)?;
    if op == '*' {
        let scale = sa.checked_add(sb).ok_or_else(overflow)?;
        power10(scale)?;
        return Ok(Value::Decimal {
            coefficient: a.checked_mul(b).ok_or_else(overflow)?,
            scale,
        });
    }
    if op == '/' {
        return decimal_divide(a, sa, b, sb, sa.max(sb).max(6));
    }
    let scale = sa.max(sb);
    let a = a.checked_mul(power10(scale - sa)?).ok_or_else(overflow)?;
    let b = b.checked_mul(power10(scale - sb)?).ok_or_else(overflow)?;
    if op == '%' && b == 0 {
        return Err(err("22012", "Division requires a nonzero divisor"));
    }
    let coefficient = match op {
        '+' => a.checked_add(b),
        '-' => a.checked_sub(b),
        '%' => a.checked_rem(b),
        _ => {
            return Err(err(
                "42883",
                "The numeric operator requires a supported operation",
            ));
        }
    }
    .ok_or_else(overflow)?;
    Ok(Value::Decimal { coefficient, scale })
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum CellKey {
    Null,
    Bool(bool),
    Number(u64),
    Exact(i128, u32),
    Text(String),
    Bytes(Vec<u8>),
}

fn cell_key(value: &Value) -> SqlResult<CellKey> {
    match value {
        Value::Null => Ok(CellKey::Null),
        Value::Bool(value) => Ok(CellKey::Bool(*value)),
        Value::Text(value) => Ok(CellKey::Text(value.clone())),
        Value::Bytes(value) => Ok(CellKey::Bytes(value.clone())),
        _ => {
            let number = real(value)?;
            Ok(CellKey::Number(if number == 0.0 {
                0
            } else {
                number.to_bits()
            }))
        }
    }
}

fn row_key(row: &[Value]) -> SqlResult<Vec<CellKey>> {
    row.iter().map(cell_key).collect()
}

fn unique_rows(rows: Vec<Vec<Value>>) -> SqlResult<Vec<Vec<Value>>> {
    let mut buckets: BTreeMap<Vec<CellKey>, Vec<usize>> = BTreeMap::new();
    let mut output: Vec<Vec<Value>> = Vec::new();
    for row in rows {
        let key = row_key(&row)?;
        let candidates = buckets.entry(key).or_default();
        let mut found = false;
        for index in candidates.iter() {
            if same_row(&output[*index], &row)? {
                found = true;
                break;
            }
        }
        if !found {
            candidates.push(output.len());
            output.push(row);
        }
    }
    Ok(output)
}

pub fn coerce(value: &Value, data_type: &DataType) -> SqlResult<Value> {
    if value.is_null() {
        return Ok(Value::Null);
    }
    match data_type {
        DataType::Boolean => match value {
            Value::Bool(_) => Ok(value.clone()),
            Value::Text(value)
                if value.eq_ignore_ascii_case("true") || value == "1" =>
            {
                Ok(Value::Bool(true))
            }
            Value::Text(value)
                if value.eq_ignore_ascii_case("false") || value == "0" =>
            {
                Ok(Value::Bool(false))
            }
            _ => Err(err("42804", "Boolean conversion requires TRUE or FALSE")),
        },
        DataType::Integer => {
            let integer = match value {
                Value::Int(value) => return Ok(Value::Int(*value)),
                Value::Decimal { coefficient, scale } => {
                    rescale(*coefficient, *scale, 0)?
                }
                Value::Real(value) => {
                    if !value.is_finite()
                        || *value < -9_223_372_036_854_775_808.0
                        || *value >= 9_223_372_036_854_775_808.0
                    {
                        return Err(overflow());
                    }
                    let rounded = if *value < 0.0 {
                        *value - 0.5
                    } else {
                        *value + 0.5
                    };
                    if rounded < -9_223_372_036_854_775_808.0
                        || rounded >= 9_223_372_036_854_775_808.0
                    {
                        return Err(overflow());
                    }
                    // SAFETY: `rounded` is finite and lies in `[-2^63, 2^63)`,
                    // so its value truncated toward zero fits `i64`.
                    return Ok(Value::Int(unsafe {
                        rounded.to_int_unchecked::<i64>()
                    }));
                }
                Value::Text(value) => {
                    let (coefficient, scale) = parse_decimal(value)?;
                    rescale(coefficient, scale, 0)?
                }
                _ => {
                    return Err(err(
                        "42804",
                        "Integer conversion requires numeric input",
                    ));
                }
            };
            i64::try_from(integer)
                .map(Value::Int)
                .map_err(|_| overflow())
        }
        DataType::Real => {
            let number = if let Value::Text(value) = value {
                value.trim().parse::<f64>().map_err(|_| {
                    err("22P02", "Real conversion requires numeric input")
                })?
            } else {
                real(value)?
            };
            if number.is_finite() {
                Ok(Value::Real(number))
            } else {
                Err(overflow())
            }
        }
        DataType::Decimal { precision, scale } => {
            let (coefficient, from_scale) = match value {
                Value::Text(value) => parse_decimal(value)?,
                Value::Real(value) if value.is_finite() => {
                    parse_decimal(&value.to_string())?
                }
                _ => exact(value)?,
            };
            let coefficient = rescale(coefficient, from_scale, *scale)?;
            let precision = precision.unwrap_or(38);
            if precision == 0 || precision > 38 || *scale > precision {
                return Err(err(
                    "22003",
                    "Decimal precision must cover its scale within 1 through 38 digits",
                ));
            }
            if coefficient.unsigned_abs().to_string().len()
                > precision.to_usize()
            {
                return Err(overflow());
            }
            Ok(Value::Decimal {
                coefficient,
                scale: *scale,
            })
        }
        DataType::Text => value_text(value).map(Value::Text),
        DataType::Char(limit) | DataType::VarChar(limit) => {
            let mut output = value_text(value)?;
            if let Some(limit) = limit {
                let count = output.chars().count();
                if count > limit.to_usize() {
                    let remainder: String =
                        output.chars().skip(limit.to_usize()).collect();
                    if remainder.chars().any(|ch| ch != ' ') {
                        return Err(err(
                            "22001",
                            "Character value exceeds its declared length",
                        ));
                    }
                    output = output.chars().take(limit.to_usize()).collect();
                }
                if matches!(data_type, DataType::Char(_))
                    && count < limit.to_usize()
                {
                    output.extend(core::iter::repeat_n(
                        ' ',
                        limit.to_usize() - count,
                    ));
                }
            }
            Ok(Value::Text(output))
        }
        DataType::Blob => match value {
            Value::Bytes(_) => Ok(value.clone()),
            Value::Text(value) => Ok(Value::Bytes(value.as_bytes().to_vec())),
            _ => Err(err(
                "42804",
                "Binary conversion requires character or binary input",
            )),
        },
        DataType::Date | DataType::Time | DataType::Timestamp => {
            let text = match value {
                Value::Text(value) => value.trim(),
                _ => {
                    return Err(err(
                        "42804",
                        "Calendar conversion requires a character value",
                    ));
                }
            };
            let accepted = match data_type {
                DataType::Date => calendar_date(text),
                DataType::Time => calendar_time(text),
                DataType::Timestamp => text
                    .char_indices()
                    .find(|(_, ch)| *ch == ' ' || *ch == 'T')
                    .map(|(i, _)| {
                        calendar_date(&text[..i])
                            && calendar_time(&text[i + 1..])
                    })
                    .unwrap_or(false),
                _ => false,
            };
            if !accepted {
                return Err(err(
                    "22007",
                    "Calendar value requires a valid ISO representation",
                ));
            }
            match data_type {
                DataType::Time => Ok(Value::Text(canonical_time(text))),
                DataType::Timestamp => {
                    let separator =
                        text.find([' ', 'T']).expect("timestamp separator");
                    Ok(Value::Text(format!(
                        "{} {}",
                        &text[..separator],
                        canonical_time(&text[separator + 1..])
                    )))
                }
                _ => Ok(Value::Text(text.into())),
            }
        }
    }
}

fn calendar_date(text: &str) -> bool {
    let parts: Vec<&str> = text.split('-').collect();
    if parts.len() != 3
        || parts[0].len() != 4
        || parts[1].len() != 2
        || parts[2].len() != 2
    {
        return false;
    }
    let (Ok(year), Ok(month), Ok(day)) = (
        parts[0].parse::<u32>(),
        parts[1].parse::<u32>(),
        parts[2].parse::<u32>(),
    ) else {
        return false;
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    year > 0 && day > 0 && day <= days
}

fn calendar_time(text: &str) -> bool {
    let parts: Vec<&str> = text.split(':').collect();
    if parts.len() != 3 || parts[0].len() != 2 || parts[1].len() != 2 {
        return false;
    }
    let (seconds, fraction) =
        parts[2].split_once('.').unwrap_or((parts[2], ""));
    if seconds.len() != 2
        || fraction.len() > 9
        || !seconds
            .bytes()
            .chain(fraction.bytes())
            .all(|byte| byte.is_ascii_digit())
    {
        return false;
    }
    let (Ok(hour), Ok(minute), Ok(second)) = (
        parts[0].parse::<u32>(),
        parts[1].parse::<u32>(),
        seconds.parse::<u32>(),
    ) else {
        return false;
    };
    hour < 24 && minute < 60 && second < 60
}

fn canonical_time(text: &str) -> String {
    let (clock, fraction) = text.split_once('.').unwrap_or((text, ""));
    let mut value = format!("{clock}.{fraction}");
    value.extend(core::iter::repeat_n('0', 9 - fraction.len()));
    value
}

#[derive(Clone, Debug)]
struct Field {
    qualifier: Option<String>,
    name: String,
    hidden: bool,
}

#[derive(Clone, Debug)]
struct Relation {
    fields: Vec<Field>,
    rows: Vec<Vec<Value>>,
}

#[derive(Clone)]
struct OuterRow {
    fields: Vec<Field>,
    row: Vec<Value>,
}

#[derive(Clone)]
struct Executor<'a> {
    catalog: &'a Catalog,
    params: &'a [Value],
    ctes: BTreeMap<String, Relation>,
    outer: Vec<OuterRow>,
    depth: usize,
    rings: Option<&'a RingContext<'a>>,
}

/// Storage selected by the caller for SQL operator sub-rings.
pub struct RingContext<'a> {
    pub arena: &'a crate::subring::Arena,
    pub ring: u64,
    pub capacity: usize,
    pub comparison: Option<&'a crate::subring_device::ComparisonDevice>,
}

struct RowScope<'a> {
    fields: &'a [Field],
    row: &'a [Value],
    group: Option<&'a [Vec<Value>]>,
    grouped_by: &'a [Expr],
}

impl Relation {
    fn singleton() -> Self {
        Self {
            fields: Vec::new(),
            rows: vec![Vec::new()],
        }
    }

    fn result(self) -> ResultSet {
        ResultSet {
            columns: self.fields.into_iter().map(|field| field.name).collect(),
            rows: self.rows,
        }
    }
}

fn input_fields(columns: &[String]) -> SqlResult<Vec<Field>> {
    columns
        .iter()
        .map(|column| {
            let parts = name_parts(column)?;
            let name = parts.last().cloned().ok_or_else(|| {
                err("42703", "Column reference requires a name")
            })?;
            let qualifier = if parts.len() > 1 {
                Some(encode_name(&parts[..parts.len() - 1]))
            } else {
                None
            };
            Ok(Field {
                qualifier,
                name,
                hidden: false,
            })
        })
        .collect()
}

fn qualifier_matches(encoded: &str, parts: &[String]) -> SqlResult<bool> {
    let available = name_parts(encoded)?;
    Ok(available == parts
        || (available.len() == 2
            && available[0] == "public"
            && parts.len() == 1
            && available[1] == parts[0]))
}

fn resolve(fields: &[Field], names: &[String]) -> SqlResult<Option<usize>> {
    let Some(name) = names.last() else {
        return Err(err("42703", "Column reference requires a name"));
    };
    let qualifier = if names.len() > 1 {
        Some(&names[..names.len() - 1])
    } else {
        None
    };
    let mut found = None;
    for (index, field) in fields.iter().enumerate() {
        if field.name != *name {
            continue;
        }
        let matches = match &qualifier {
            Some(qualifier) => match &field.qualifier {
                Some(encoded) => qualifier_matches(encoded, qualifier)?,
                None => false,
            },
            None => !field.hidden,
        };
        if matches {
            if found.is_some() {
                return Err(err(
                    "42702",
                    format!(
                        "Column {} requires an unambiguous qualifier",
                        names.join(".")
                    ),
                ));
            }
            found = Some(index);
        }
    }
    Ok(found)
}

fn column_value(
    executor: &Executor<'_>,
    scope: &RowScope<'_>,
    names: &[String],
) -> SqlResult<Value> {
    if let Some(index) = resolve(scope.fields, names)? {
        return Ok(scope.row.get(index).cloned().unwrap_or(Value::Null));
    }
    for outer in executor.outer.iter().rev() {
        if let Some(index) = resolve(&outer.fields, names)? {
            return Ok(outer.row.get(index).cloned().unwrap_or(Value::Null));
        }
    }
    Err(err(
        "42703",
        format!("Column {} requires a visible source", names.join(".")),
    ))
}

pub fn run(
    catalog: &Catalog,
    query: &Query,
    params: &[Value],
) -> SqlResult<ResultSet> {
    let executor = Executor {
        catalog,
        params,
        ctes: BTreeMap::new(),
        outer: Vec::new(),
        depth: 0,
        rings: None,
    };
    execute(query, &executor).map(Relation::result)
}

pub fn run_with_rings(
    catalog: &Catalog,
    query: &Query,
    params: &[Value],
    rings: &RingContext<'_>,
) -> SqlResult<ResultSet> {
    let executor = Executor {
        catalog,
        params,
        ctes: BTreeMap::new(),
        outer: Vec::new(),
        depth: 0,
        rings: Some(rings),
    };
    execute(query, &executor).map(Relation::result)
}

pub fn execute_query(
    catalog: &Catalog,
    query: &Query,
    params: &[Value],
) -> SqlResult<ResultSet> {
    run(catalog, query, params)
}

pub fn evaluate(
    catalog: &Catalog,
    expr: &Expr,
    columns: &[String],
    row: &[Value],
    params: &[Value],
) -> SqlResult<Value> {
    if columns.len() != row.len() {
        return Err(err(
            "21000",
            "Expression input requires one value per column",
        ));
    }
    let executor = Executor {
        catalog,
        params,
        ctes: BTreeMap::new(),
        outer: Vec::new(),
        depth: 0,
        rings: None,
    };
    let fields = input_fields(columns)?;
    bind(expr, &executor, &fields, false, false)?;
    eval(
        expr,
        &executor,
        &RowScope {
            fields: &fields,
            row,
            group: None,
            grouped_by: &[],
        },
    )
}

pub fn predicate(
    catalog: &Catalog,
    expr: &Expr,
    columns: &[String],
    row: &[Value],
    params: &[Value],
) -> SqlResult<bool> {
    Ok(truth(&evaluate(catalog, expr, columns, row, params)?)? == Some(true))
}

pub fn conflict_expression(
    catalog: &Catalog,
    expr: &Expr,
    columns: &[String],
    row: Option<&[Value]>,
    params: &[Value],
) -> SqlResult<Value> {
    let executor = Executor {
        catalog,
        params,
        ctes: BTreeMap::new(),
        outer: Vec::new(),
        depth: 0,
        rings: None,
    };
    let mut fields = input_fields(columns)?;
    for field in &mut fields {
        if field.qualifier.as_deref() == Some("excluded") {
            field.hidden = true;
        }
    }
    bind(expr, &executor, &fields, false, false)?;
    match row {
        Some(row) => eval(
            expr,
            &executor,
            &RowScope {
                fields: &fields,
                row,
                group: None,
                grouped_by: &[],
            },
        ),
        None => Ok(Value::Null),
    }
}

pub fn bind_expression(
    catalog: &Catalog,
    expr: &Expr,
    columns: &[String],
    params: &[Value],
) -> SqlResult<()> {
    let executor = Executor {
        catalog,
        params,
        ctes: BTreeMap::new(),
        outer: Vec::new(),
        depth: 0,
        rings: None,
    };
    bind(expr, &executor, &input_fields(columns)?, false, false)
}

pub(crate) struct MutationInput {
    fields: Vec<Field>,
    pub rows: Vec<Vec<Value>>,
}

impl MutationInput {
    pub fn source_width(&self, target_width: usize) -> usize {
        self.fields.len() - target_width
    }

    pub fn bind(
        &self,
        catalog: &Catalog,
        expr: &Expr,
        params: &[Value],
    ) -> SqlResult<()> {
        let executor = Executor {
            catalog,
            params,
            ctes: BTreeMap::new(),
            outer: Vec::new(),
            depth: 0,
            rings: None,
        };
        bind(expr, &executor, &self.fields, false, false)
    }

    pub fn value(
        &self,
        catalog: &Catalog,
        expr: &Expr,
        row: &[Value],
        params: &[Value],
    ) -> SqlResult<Value> {
        let executor = Executor {
            catalog,
            params,
            ctes: BTreeMap::new(),
            outer: Vec::new(),
            depth: 0,
            rings: None,
        };
        eval(
            expr,
            &executor,
            &RowScope {
                fields: &self.fields,
                row,
                group: None,
                grouped_by: &[],
            },
        )
    }

    pub fn predicate(
        &self,
        catalog: &Catalog,
        expr: &Expr,
        row: &[Value],
        params: &[Value],
    ) -> SqlResult<bool> {
        Ok(truth(&self.value(catalog, expr, row, params)?)? == Some(true))
    }

    pub fn returning(
        &self,
        catalog: &Catalog,
        items: &[SelectItem],
        rows: &[Vec<Value>],
        params: &[Value],
    ) -> SqlResult<Option<ResultSet>> {
        if items.is_empty() {
            return Ok(None);
        }
        let target = self
            .fields
            .first()
            .and_then(|field| field.qualifier.as_ref());
        let mut items = items.to_vec();
        for item in &mut items {
            if item.expr == Expr::Wildcard
                && let Some(target) = target
            {
                item.expr = Expr::QualifiedWildcard(name_parts(target)?);
            }
        }
        let select = Select {
            distinct: false,
            projection: items,
            from: Vec::new(),
            selection: None,
            group_by: Vec::new(),
            having: None,
        };
        let (fields, expressions) = projection(&select, &self.fields)?;
        for expression in &expressions {
            if let Projection::Expression(expr) = expression {
                self.bind(catalog, expr, params)?;
            }
        }
        let mut output = Vec::with_capacity(rows.len());
        for row in rows {
            output.push(
                expressions
                    .iter()
                    .map(|item| match item {
                        Projection::Column(column) => Ok(row[*column].clone()),
                        Projection::Expression(expr) => {
                            self.value(catalog, expr, row, params)
                        }
                    })
                    .collect::<SqlResult<Vec<_>>>()?,
            );
        }
        Ok(Some(ResultSet {
            columns: fields.into_iter().map(|field| field.name).collect(),
            rows: output,
        }))
    }
}

pub(crate) fn mutation_input(
    catalog: &Catalog,
    sources: &[TableWithJoins],
    columns: &[String],
    params: &[Value],
) -> SqlResult<MutationInput> {
    let executor = Executor {
        catalog,
        params,
        ctes: BTreeMap::new(),
        outer: Vec::new(),
        depth: 0,
        rings: None,
    };
    let mut relation = Relation::singleton();
    for table in sources {
        relation = join_rows(
            relation,
            joined_source(table, &executor)?,
            JoinKind::Cross,
            &JoinConstraint::None,
            &executor,
        )?;
    }
    let mut fields = input_fields(columns)?;
    fields.extend(relation.fields);
    Ok(MutationInput {
        fields,
        rows: relation.rows,
    })
}

fn nested_query(
    query: &Query,
    executor: &Executor<'_>,
    scope: &RowScope<'_>,
) -> SqlResult<Relation> {
    let mut nested = executor.clone();
    let outer = if scope.group.is_some() {
        let mut fields = Vec::new();
        let mut row = Vec::new();
        for (index, field) in scope.fields.iter().enumerate() {
            let grouped = scope.grouped_by.iter().any(|expr| {
                if let Expr::Identifier(names) = expr {
                    resolve(scope.fields, names).ok().flatten() == Some(index)
                } else {
                    false
                }
            });
            if grouped {
                fields.push(field.clone());
                row.push(scope.row[index].clone());
            }
        }
        OuterRow { fields, row }
    } else {
        OuterRow {
            fields: scope.fields.to_vec(),
            row: scope.row.to_vec(),
        }
    };
    nested.outer.push(outer);
    execute(query, &nested)
}

fn number_literal(text: &str) -> SqlResult<Value> {
    if !text.contains(['.', 'e', 'E'])
        && let Ok(value) = text.parse::<i64>()
    {
        return Ok(Value::Int(value));
    }
    let (coefficient, scale) = parse_decimal(text)?;
    Ok(Value::Decimal { coefficient, scale })
}

fn aggregate_name(name: &str) -> bool {
    matches!(
        name.to_ascii_uppercase().as_str(),
        "COUNT"
            | "SUM"
            | "AVG"
            | "MIN"
            | "MAX"
            | "EVERY"
            | "BOOL_AND"
            | "BOOL_OR"
            | "STRING_AGG"
            | "LISTAGG"
            | "BIT_AND"
            | "BIT_OR"
            | "VAR_POP"
            | "VAR_SAMP"
            | "VARIANCE"
            | "STDDEV_POP"
            | "STDDEV_SAMP"
            | "STDDEV"
    )
}

fn scalar_name(name: &str) -> bool {
    matches!(
        name.to_ascii_uppercase().as_str(),
        "COALESCE"
            | "NULLIF"
            | "ABS"
            | "SIGN"
            | "MOD"
            | "POWER"
            | "SQRT"
            | "FLOOR"
            | "CEIL"
            | "CEILING"
            | "ROUND"
            | "TRUNC"
            | "LOWER"
            | "UPPER"
            | "LENGTH"
            | "CHAR_LENGTH"
            | "CHARACTER_LENGTH"
            | "OCTET_LENGTH"
            | "SUBSTRING"
            | "SUBSTR"
            | "TRIM"
            | "LTRIM"
            | "RTRIM"
            | "REPLACE"
            | "CONCAT"
            | "CONCAT_WS"
            | "POSITION"
            | "STRPOS"
            | "LEFT"
            | "RIGHT"
            | "REPEAT"
            | "REVERSE"
            | "GREATEST"
            | "LEAST"
            | "CAST_DATE"
            | "CAST_TIME"
            | "CAST_TIMESTAMP"
            | "EXTRACT"
            | "CURRENT_DATE"
            | "CURRENT_TIME"
            | "CURRENT_TIMESTAMP"
            | "CURRENT_USER"
            | "SESSION_USER"
            | "SYSTEM_USER"
            | "USER"
            | "CURRENT_CATALOG"
            | "CURRENT_SCHEMA"
    )
}

fn bind(
    expr: &Expr,
    executor: &Executor<'_>,
    fields: &[Field],
    aggregates: bool,
    within_aggregate: bool,
) -> SqlResult<()> {
    match expr {
        Expr::Identifier(names) => {
            if resolve(fields, names)?.is_some() {
                return Ok(());
            }
            for outer in executor.outer.iter().rev() {
                if resolve(&outer.fields, names)?.is_some() {
                    return Ok(());
                }
            }
            Err(err(
                "42703",
                format!("Column {} requires a visible source", names.join(".")),
            ))
        }
        Expr::Parameter(index) => {
            if *index > 0 && *index <= executor.params.len() {
                Ok(())
            } else {
                Err(err(
                    "42P02",
                    format!("Parameter {index} requires a bound value"),
                ))
            }
        }
        Expr::Function {
            name,
            args,
            filter,
            distinct,
        } => {
            let aggregate = aggregate_name(name);
            if aggregate && (!aggregates || within_aggregate) {
                return Err(err(
                    "42803",
                    "Aggregate requires a query grouping scope",
                ));
            }
            if !aggregate && !scalar_name(name) {
                return Err(err(
                    "42883",
                    format!(
                        "Function {name} requires a registered implementation"
                    ),
                ));
            }
            if filter.is_some() && !aggregate {
                return Err(err(
                    "42809",
                    "FILTER requires an aggregate function",
                ));
            }
            if *distinct && !aggregate {
                return Err(err(
                    "42809",
                    "DISTINCT requires an aggregate function",
                ));
            }
            function_arity(name, args.len())?;
            if *distinct
                && args.iter().any(|expr| matches!(expr, Expr::Wildcard))
            {
                return Err(err(
                    "42601",
                    "DISTINCT aggregate requires a scalar argument",
                ));
            }
            for arg in args {
                if matches!(arg, Expr::Wildcard)
                    && name.eq_ignore_ascii_case("count")
                {
                    continue;
                }
                bind(
                    arg,
                    executor,
                    fields,
                    aggregates,
                    within_aggregate || aggregate,
                )?;
            }
            if let Some(filter) = filter {
                bind(filter, executor, fields, false, true)?;
            }
            Ok(())
        }
        Expr::Window {
            function,
            specification,
        } => {
            if !aggregates || within_aggregate {
                return Err(err(
                    "42P20",
                    "Window function requires a SELECT or ORDER BY scope",
                ));
            }
            window::bind(function, specification, executor, fields)
        }
        Expr::Unary { expr, .. }
        | Expr::IsNull { expr, .. }
        | Expr::IsTruth { expr, .. }
        | Expr::Cast { expr, .. } => {
            bind(expr, executor, fields, aggregates, within_aggregate)
        }
        Expr::Binary { left, right, .. }
        | Expr::IsDistinct { left, right, .. } => {
            bind(left, executor, fields, aggregates, within_aggregate)?;
            bind(right, executor, fields, aggregates, within_aggregate)
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            bind(expr, executor, fields, aggregates, within_aggregate)?;
            bind(low, executor, fields, aggregates, within_aggregate)?;
            bind(high, executor, fields, aggregates, within_aggregate)
        }
        Expr::InList { expr, list, .. } => {
            bind(expr, executor, fields, aggregates, within_aggregate)?;
            for item in list {
                bind(item, executor, fields, aggregates, within_aggregate)?;
            }
            Ok(())
        }
        Expr::InSubquery { expr, .. } => {
            bind(expr, executor, fields, aggregates, within_aggregate)
        }
        Expr::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            bind(expr, executor, fields, aggregates, within_aggregate)?;
            bind(pattern, executor, fields, aggregates, within_aggregate)?;
            if let Some(escape) = escape {
                bind(escape, executor, fields, aggregates, within_aggregate)?;
            }
            Ok(())
        }
        Expr::Case {
            operand,
            conditions,
            results,
            else_result,
        } => {
            if let Some(expr) = operand {
                bind(expr, executor, fields, aggregates, within_aggregate)?;
            }
            for expr in conditions.iter().chain(results) {
                bind(expr, executor, fields, aggregates, within_aggregate)?;
            }
            if let Some(expr) = else_result {
                bind(expr, executor, fields, aggregates, within_aggregate)?;
            }
            Ok(())
        }
        Expr::Tuple(items) => {
            for expr in items {
                bind(expr, executor, fields, aggregates, within_aggregate)?;
            }
            Ok(())
        }
        Expr::Wildcard | Expr::QualifiedWildcard(_) => Err(err(
            "42601",
            "Wildcard requires a SELECT projection or COUNT argument",
        )),
        Expr::Default => {
            Err(err("42601", "DEFAULT requires a mutation value context"))
        }
        _ => Ok(()),
    }
}

fn contains_aggregate(expr: &Expr) -> bool {
    match expr {
        Expr::Window {
            function,
            specification,
        } => {
            let nested = match function.as_ref() {
                Expr::Function { args, .. } => {
                    args.iter().any(contains_aggregate)
                }
                _ => false,
            };
            nested
                || specification.partition_by.iter().any(contains_aggregate)
                || specification
                    .order_by
                    .iter()
                    .any(|item| contains_aggregate(&item.expr))
        }
        Expr::Function { name, args, .. } => {
            aggregate_name(name) || args.iter().any(contains_aggregate)
        }
        Expr::Unary { expr, .. }
        | Expr::IsNull { expr, .. }
        | Expr::IsTruth { expr, .. }
        | Expr::Cast { expr, .. } => contains_aggregate(expr),
        Expr::Binary { left, right, .. }
        | Expr::IsDistinct { left, right, .. } => {
            contains_aggregate(left) || contains_aggregate(right)
        }
        Expr::Between {
            expr, low, high, ..
        } => [expr, low, high]
            .iter()
            .any(|expr| contains_aggregate(expr)),
        Expr::InList { expr, list, .. } => {
            contains_aggregate(expr) || list.iter().any(contains_aggregate)
        }
        Expr::InSubquery { expr, .. } => contains_aggregate(expr),
        Expr::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            contains_aggregate(expr)
                || contains_aggregate(pattern)
                || escape
                    .as_ref()
                    .map(|expr| contains_aggregate(expr))
                    .unwrap_or(false)
        }
        Expr::Case {
            operand,
            conditions,
            results,
            else_result,
        } => {
            operand
                .as_ref()
                .map(|expr| contains_aggregate(expr))
                .unwrap_or(false)
                || conditions.iter().chain(results).any(contains_aggregate)
                || else_result
                    .as_ref()
                    .map(|expr| contains_aggregate(expr))
                    .unwrap_or(false)
        }
        Expr::Tuple(items) => items.iter().any(contains_aggregate),
        _ => false,
    }
}

fn execute(query: &Query, executor: &Executor<'_>) -> SqlResult<Relation> {
    if executor.depth >= 128 {
        return Err(err(
            "54001",
            "Query nesting exceeds the execution depth budget",
        ));
    }
    let mut local = executor.clone();
    local.depth += 1;
    let mut names = BTreeSet::new();
    for cte in &query.with {
        if !names.insert(cte.name.clone()) {
            return Err(err(
                "42712",
                format!("CTE {} requires a unique name", cte.name),
            ));
        }
        let mut references = BTreeSet::new();
        collect_query(&cte.query, &BTreeSet::new(), &mut references);
        let self_reference = references.iter().any(|name| {
            name_parts(name)
                .map(|parts| parts.len() == 1 && parts[0] == cte.name)
                .unwrap_or(false)
        });
        let mut relation = if query.recursive && self_reference {
            recursive_cte(cte, &local)?
        } else {
            execute(&cte.query, &local)?
        };
        rename_columns(&mut relation, &cte.columns)?;
        local.ctes.insert(cte.name.clone(), relation);
    }
    let mut result = match &query.body {
        SetExpr::Select(select) => {
            if let Some(relation) = count::run(select, &query.order_by, &local)?
            {
                relation
            } else if let Some(relation) =
                aggregate_select(select, &query.order_by, &local)?
            {
                relation
            } else if let Some(relation) = scan_select(
                select,
                &query.order_by,
                query.limit.as_ref(),
                query.offset.as_ref(),
                &local,
            )? {
                relation
            } else {
                select_rows(select, &query.order_by, &local)?
            }
        }
        body => {
            let mut relation = execute_set(body, &local)?;
            sort_relation(&mut relation, &query.order_by, &local)?;
            relation
        }
    };
    slice_relation(
        &mut result,
        query.limit.as_ref(),
        query.offset.as_ref(),
        &local,
    )?;
    Ok(result)
}

fn recursive_cte(cte: &Cte, executor: &Executor<'_>) -> SqlResult<Relation> {
    let SetExpr::SetOperation {
        left,
        op: SetOperator::Union,
        all,
        right,
    } = &cte.query.body
    else {
        return Err(err(
            "42601",
            "Recursive CTE requires anchor UNION recursive term",
        ));
    };
    let mut local = executor.clone();
    for inner in &cte.query.with {
        let mut relation = execute(&inner.query, &local)?;
        rename_columns(&mut relation, &inner.columns)?;
        local.ctes.insert(inner.name.clone(), relation);
    }
    let mut output = execute_set(left, &local)?;
    rename_columns(&mut output, &cte.columns)?;
    if !all {
        output.rows = unique_rows(output.rows)?;
    }
    let mut delta = output.clone();
    let mut seen: BTreeMap<Vec<CellKey>, Vec<usize>> = BTreeMap::new();
    if !all {
        for (index, row) in output.rows.iter().enumerate() {
            seen.entry(row_key(row)?).or_default().push(index);
        }
    }
    let mut iterations = 0_usize;
    while !delta.rows.is_empty() {
        if iterations >= 10_000 {
            return Err(err(
                "54001",
                "Recursive CTE exceeds the iteration budget",
            ));
        }
        iterations += 1;
        local.ctes.insert(cte.name.clone(), delta);
        let next = execute_set(right, &local)?;
        if next.fields.len() != output.fields.len() {
            return Err(err(
                "42601",
                "Recursive terms require the same column count",
            ));
        }
        let mut accepted = Vec::new();
        for row in next.rows {
            if !all {
                let indexes = seen.entry(row_key(&row)?).or_default();
                let mut present = false;
                for index in indexes.iter() {
                    if same_row(&output.rows[*index], &row)? {
                        present = true;
                        break;
                    }
                }
                if present {
                    continue;
                }
                indexes.push(output.rows.len());
            }
            output.rows.push(row.clone());
            accepted.push(row);
        }
        delta = Relation {
            fields: output.fields.clone(),
            rows: accepted,
        };
    }
    unify_rows(&mut output.rows)?;
    sort_relation(&mut output, &cte.query.order_by, &local)?;
    slice_relation(
        &mut output,
        cte.query.limit.as_ref(),
        cte.query.offset.as_ref(),
        &local,
    )?;
    Ok(output)
}

fn rename_columns(
    relation: &mut Relation,
    columns: &[String],
) -> SqlResult<()> {
    if columns.len() > relation.fields.len() {
        return Err(err(
            "42601",
            "Column alias count exceeds the relation width",
        ));
    }
    for (field, name) in relation.fields.iter_mut().zip(columns) {
        field.name = name.clone();
    }
    Ok(())
}

fn execute_set(body: &SetExpr, executor: &Executor<'_>) -> SqlResult<Relation> {
    match body {
        SetExpr::Select(select) => select_rows(select, &[], executor),
        SetExpr::Query(query) => execute(query, executor),
        SetExpr::Values(expressions) => {
            let width = expressions.first().map(Vec::len).unwrap_or(0);
            let mut rows = Vec::with_capacity(expressions.len());
            let scope = RowScope {
                fields: &[],
                row: &[],
                group: None,
                grouped_by: &[],
            };
            for expressions in expressions {
                if expressions.len() != width {
                    return Err(err(
                        "42601",
                        "VALUES rows require the same column count",
                    ));
                }
                let mut row = Vec::with_capacity(width);
                for expression in expressions {
                    bind(expression, executor, &[], false, false)?;
                    row.push(eval(expression, executor, &scope)?);
                }
                rows.push(row);
            }
            unify_rows(&mut rows)?;
            Ok(Relation {
                fields: (1..=width)
                    .map(|index| Field {
                        qualifier: None,
                        name: format!("column{index}"),
                        hidden: false,
                    })
                    .collect(),
                rows,
            })
        }
        SetExpr::SetOperation {
            left,
            op,
            all,
            right,
        } => {
            let mut left = execute_set(left, executor)?;
            let right = execute_set(right, executor)?;
            if left.fields.len() != right.fields.len() {
                return Err(err(
                    "42601",
                    "Set operands require the same column count",
                ));
            }
            let left_count = left.rows.len();
            left.rows.extend(right.rows);
            unify_rows(&mut left.rows)?;
            let right_rows = left.rows.split_off(left_count);
            if matches!(op, SetOperator::Union) {
                left.rows.extend(right_rows);
                if !all {
                    left.rows = unique_rows(left.rows)?;
                }
                return Ok(left);
            }
            let left_rows = if *all {
                left.rows
            } else {
                unique_rows(left.rows)?
            };
            let right_rows = if *all {
                right_rows
            } else {
                unique_rows(right_rows)?
            };
            let mut buckets: BTreeMap<Vec<CellKey>, Vec<usize>> =
                BTreeMap::new();
            for (index, row) in right_rows.iter().enumerate() {
                buckets.entry(row_key(row)?).or_default().push(index);
            }
            let mut consumed = vec![false; right_rows.len()];
            let mut rows = Vec::new();
            for row in left_rows {
                let mut matched = None;
                if let Some(indexes) = buckets.get(&row_key(&row)?) {
                    for index in indexes {
                        if !consumed[*index]
                            && same_row(&row, &right_rows[*index])?
                        {
                            matched = Some(*index);
                            break;
                        }
                    }
                }
                if let Some(index) = matched {
                    consumed[index] = true;
                }
                if (matches!(op, SetOperator::Intersect) && matched.is_some())
                    || (matches!(op, SetOperator::Except) && matched.is_none())
                {
                    rows.push(row);
                }
            }
            Ok(Relation {
                fields: left.fields,
                rows,
            })
        }
    }
}

fn unify_rows(rows: &mut [Vec<Value>]) -> SqlResult<()> {
    let Some(first) = rows.first() else {
        return Ok(());
    };
    let width = first.len();
    for column in 0..width {
        let mut kind = 0_u8;
        let mut scale = 0_u32;
        for row in rows.iter() {
            if row.len() != width {
                return Err(err(
                    "21000",
                    "Relation rows require a fixed width",
                ));
            }
            let incoming = match &row[column] {
                Value::Null => 0,
                Value::Int(_) => 1,
                Value::Decimal {
                    scale: input_scale, ..
                } => {
                    scale = scale.max(*input_scale);
                    2
                }
                Value::Real(_) => 3,
                Value::Bool(_) => 4,
                Value::Text(_) => 5,
                Value::Bytes(_) => 6,
            };
            if incoming == 0 {
                continue;
            }
            if kind == 0 || (kind <= 3 && incoming <= 3) {
                kind = kind.max(incoming);
            } else if kind != incoming {
                return Err(err(
                    "42804",
                    "Result column requires compatible SQL types",
                ));
            }
        }
        if kind == 2 {
            for row in rows.iter_mut() {
                if row[column].is_null() {
                    continue;
                }
                let (coefficient, from) = exact(&row[column])?;
                row[column] = Value::Decimal {
                    coefficient: rescale(coefficient, from, scale)?,
                    scale,
                };
            }
        } else if kind == 3 {
            for row in rows.iter_mut() {
                if !row[column].is_null() {
                    row[column] = Value::Real(real(&row[column])?);
                }
            }
        }
    }
    Ok(())
}

fn source(
    factor: &TableFactor,
    executor: &Executor<'_>,
) -> SqlResult<Relation> {
    let (mut relation, alias, default_name) = match factor {
        TableFactor::Table { name, alias } => {
            let parts = name_parts(name)?;
            let cte_name = if parts.len() == 1 {
                parts.first()
            } else {
                None
            };
            let cte = cte_name.and_then(|name| executor.ctes.get(name));
            let key = relation_key(name)?;
            let relation = if let Some(relation) = cte {
                relation.clone()
            } else if let Some(table) = executor.catalog.tables.get(&key) {
                Relation {
                    fields: table
                        .columns
                        .iter()
                        .map(|column| Field {
                            qualifier: None,
                            name: column.name.clone(),
                            hidden: false,
                        })
                        .collect(),
                    rows: table.rows.clone(),
                }
            } else if let Some(query) = executor.catalog.views.get(&key) {
                let mut view_executor = executor.clone();
                view_executor.outer.clear();
                view_executor.ctes.clear();
                execute(query, &view_executor)?
            } else if let Some(table) =
                crate::catalog::relation(executor.catalog, &key)
            {
                Relation {
                    fields: table
                        .columns
                        .iter()
                        .map(|column| Field {
                            qualifier: None,
                            name: column.name.clone(),
                            hidden: false,
                        })
                        .collect(),
                    rows: table.rows,
                }
            } else {
                return Err(err(
                    "42P01",
                    format!("Relation {name} requires a catalog entry"),
                ));
            };
            (
                relation,
                alias.as_ref(),
                Some(if cte.is_some() {
                    encode_name(&parts)
                } else {
                    key
                }),
            )
        }
        TableFactor::Derived { subquery, alias } => {
            (execute(subquery, executor)?, alias.as_ref(), None)
        }
        TableFactor::NestedJoin { table, alias } => {
            (joined_source(table, executor)?, alias.as_ref(), None)
        }
    };
    if alias.is_some() {
        let visible: Vec<usize> = relation
            .fields
            .iter()
            .enumerate()
            .filter_map(
                |(index, field)| if field.hidden { None } else { Some(index) },
            )
            .collect();
        relation.fields = visible
            .iter()
            .map(|index| relation.fields[*index].clone())
            .collect();
        relation.rows = relation
            .rows
            .into_iter()
            .map(|row| {
                visible.iter().map(|index| row[*index].clone()).collect()
            })
            .collect();
    }
    if let Some(alias) = alias {
        rename_columns(&mut relation, &alias.columns)?;
    }
    if let Some(name) = alias
        .map(|alias| encode_name(core::slice::from_ref(&alias.name)))
        .or(default_name)
    {
        for field in &mut relation.fields {
            field.qualifier = Some(name.clone());
            field.hidden = false;
        }
    }
    Ok(relation)
}

fn joined_source(
    table: &TableWithJoins,
    executor: &Executor<'_>,
) -> SqlResult<Relation> {
    let mut relation = source(&table.relation, executor)?;
    for join in &table.joins {
        let right = source(&join.relation, executor)?;
        relation =
            join_rows(relation, right, join.kind, &join.constraint, executor)?;
    }
    Ok(relation)
}

fn equality_keys(
    expr: &Expr,
    fields: &[Field],
    left_width: usize,
    keys: &mut Vec<(usize, usize)>,
) -> SqlResult<()> {
    match expr {
        Expr::Binary {
            left,
            op: BinaryOp::And,
            right,
        } => {
            equality_keys(left, fields, left_width, keys)?;
            equality_keys(right, fields, left_width, keys)?;
        }
        Expr::Binary {
            left,
            op: BinaryOp::Eq,
            right,
        } => {
            if let (Expr::Identifier(left), Expr::Identifier(right)) =
                (left.as_ref(), right.as_ref())
                && let (Some(a), Some(b)) =
                    (resolve(fields, left)?, resolve(fields, right)?)
            {
                let key = if a < left_width && b >= left_width {
                    Some((a, b - left_width))
                } else if b < left_width && a >= left_width {
                    Some((b, a - left_width))
                } else {
                    None
                };
                if let Some(key) = key
                    && !keys.contains(&key)
                {
                    keys.push(key);
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn join_key(
    row: &[Value],
    keys: &[(usize, usize)],
    left_side: bool,
    approximate: &[bool],
) -> SqlResult<Option<Vec<CellKey>>> {
    join_key_with(keys, left_side, approximate, |column| &row[column])
}

fn join_key_with<'a>(
    keys: &[(usize, usize)],
    left_side: bool,
    approximate: &[bool],
    mut cell: impl FnMut(usize) -> &'a Value,
) -> SqlResult<Option<Vec<CellKey>>> {
    let mut output = Vec::with_capacity(keys.len());
    for (position, (left, right)) in keys.iter().enumerate() {
        let value = cell(if left_side { *left } else { *right });
        let key = match value {
            Value::Null => return Ok(None),
            Value::Bool(value) => CellKey::Bool(*value),
            Value::Text(value) => CellKey::Text(value.clone()),
            Value::Bytes(value) => CellKey::Bytes(value.clone()),
            _ if approximate[position] => {
                let number = real(value)?;
                CellKey::Number(if number == 0.0 {
                    0
                } else {
                    number.to_bits()
                })
            }
            _ => {
                let (coefficient, scale) = exact(value)?;
                let (coefficient, scale) =
                    canonical_decimal(coefficient, scale)?;
                CellKey::Exact(coefficient, scale)
            }
        };
        output.push(key);
    }
    Ok(Some(output))
}

fn join_rows(
    left: Relation,
    right: Relation,
    kind: JoinKind,
    constraint: &JoinConstraint,
    executor: &Executor<'_>,
) -> SqlResult<Relation> {
    let left_width = left.fields.len();
    let right_width = right.fields.len();
    let mut fields = left.fields.clone();
    fields.extend(right.fields.clone());
    let using: Vec<String> = match constraint {
        JoinConstraint::Using(columns) => columns.clone(),
        JoinConstraint::Natural => {
            left.fields
                .iter()
                .filter(|field| {
                    !field.hidden
                        && right.fields.iter().any(|other| {
                            !other.hidden && other.name == field.name
                        })
                })
                .map(|field| field.name.clone())
                .collect()
        }
        _ => Vec::new(),
    };
    let mut common = Vec::new();
    for name in &using {
        if common
            .iter()
            .any(|(existing, _, _): &(String, usize, usize)| existing == name)
        {
            return Err(err(
                "42701",
                "JOIN USING requires unique column names",
            ));
        }
        let names = vec![name.clone()];
        let a = resolve(&left.fields, &names)?.ok_or_else(|| {
            err("42703", format!("Left JOIN input requires {name}"))
        })?;
        let b = resolve(&right.fields, &names)?.ok_or_else(|| {
            err("42703", format!("Right JOIN input requires {name}"))
        })?;
        common.push((name.clone(), a, b));
    }
    let mut keys: Vec<(usize, usize)> =
        common.iter().map(|(_, a, b)| (*a, *b)).collect();
    if let JoinConstraint::On(expr) = constraint {
        bind(expr, executor, &fields, false, false)?;
        equality_keys(expr, &fields, left_width, &mut keys)?;
    }
    let condition = match constraint {
        JoinConstraint::On(expr) => {
            Some(scalar::compile(expr, &fields, executor)?)
        }
        _ => None,
    };
    let approximate: Vec<bool> = keys
        .iter()
        .map(|(a, b)| {
            left.rows
                .iter()
                .any(|row| matches!(row[*a], Value::Real(_)))
                || right
                    .rows
                    .iter()
                    .any(|row| matches!(row[*b], Value::Real(_)))
        })
        .collect();
    let mut indexed: BTreeMap<Vec<CellKey>, Vec<usize>> = BTreeMap::new();
    if !keys.is_empty() {
        for (index, row) in right.rows.iter().enumerate() {
            if let Some(key) = join_key(row, &keys, false, &approximate)? {
                indexed.entry(key).or_default().push(index);
            }
        }
    }
    let scan: Vec<usize> = if keys.is_empty() {
        (0..right.rows.len()).collect()
    } else {
        Vec::new()
    };
    let mut right_matched = vec![false; right.rows.len()];
    let mut rows = Vec::new();
    for left_row in &left.rows {
        let key = if keys.is_empty() {
            None
        } else {
            join_key(left_row, &keys, true, &approximate)?
        };
        let candidates: &[usize] = if keys.is_empty() {
            &scan
        } else {
            key.as_ref()
                .and_then(|key| indexed.get(key))
                .map(Vec::as_slice)
                .unwrap_or(&[])
        };
        let mut matched = false;
        for &index in candidates {
            let right_row = &right.rows[index];
            if !matches!(constraint, JoinConstraint::On(_)) {
                let mut equal = true;
                for (a, b) in &keys {
                    if compare_values(&left_row[*a], &right_row[*b])?
                        != Some(Ordering::Equal)
                    {
                        equal = false;
                        break;
                    }
                }
                if !equal {
                    continue;
                }
            }
            let mut row = left_row.clone();
            row.extend(right_row.clone());
            if let Some(condition) = &condition {
                let scope = RowScope {
                    fields: &fields,
                    row: &row,
                    group: None,
                    grouped_by: &[],
                };
                if truth(&condition.value(executor, &scope)?)? != Some(true) {
                    continue;
                }
            }
            matched = true;
            right_matched[index] = true;
            rows.push(row);
        }
        if !matched && matches!(kind, JoinKind::Left | JoinKind::Full) {
            let mut row = left_row.clone();
            row.extend(core::iter::repeat_n(Value::Null, right_width));
            rows.push(row);
        }
    }
    if matches!(kind, JoinKind::Right | JoinKind::Full) {
        for (index, right_row) in right.rows.iter().enumerate() {
            if !right_matched[index] {
                let mut row = vec![Value::Null; left_width];
                row.extend(right_row.clone());
                rows.push(row);
            }
        }
    }
    if !common.is_empty() {
        for (_, a, b) in &common {
            fields[*a].hidden = true;
            fields[left_width + *b].hidden = true;
        }
        let mut merged_fields: Vec<Field> = common
            .iter()
            .map(|(name, _, _)| Field {
                qualifier: None,
                name: name.clone(),
                hidden: false,
            })
            .collect();
        merged_fields.extend(fields);
        for row in &mut rows {
            let mut merged: Vec<Value> = common
                .iter()
                .map(|(_, a, b)| {
                    if row[*a].is_null() {
                        row[left_width + *b].clone()
                    } else {
                        row[*a].clone()
                    }
                })
                .collect();
            merged.append(row);
            *row = merged;
        }
        fields = merged_fields;
    }
    Ok(Relation { fields, rows })
}

#[derive(Clone)]
enum Projection {
    Column(usize),
    Expression(Expr),
}

fn projection(
    select: &Select,
    fields: &[Field],
) -> SqlResult<(Vec<Field>, Vec<Projection>)> {
    let mut output = Vec::new();
    let mut expressions = Vec::new();
    for item in &select.projection {
        match &item.expr {
            Expr::Wildcard | Expr::QualifiedWildcard(_) => {
                let qualifier = match &item.expr {
                    Expr::QualifiedWildcard(parts) => Some(parts.as_slice()),
                    _ => None,
                };
                let begin = output.len();
                for (index, field) in fields.iter().enumerate() {
                    let selected = match qualifier {
                        Some(parts) => match &field.qualifier {
                            Some(encoded) => qualifier_matches(encoded, parts)?,
                            None => false,
                        },
                        None => !field.hidden,
                    };
                    if selected {
                        output.push(Field {
                            qualifier: None,
                            name: field.name.clone(),
                            hidden: false,
                        });
                        expressions.push(Projection::Column(index));
                    }
                }
                if output.len() == begin {
                    return Err(err(
                        "42P01",
                        "Wildcard requires a visible source relation",
                    ));
                }
            }
            expr => {
                let name = item.alias.clone().unwrap_or_else(|| match expr {
                    Expr::Identifier(names) => {
                        names.last().cloned().unwrap_or_default()
                    }
                    Expr::Function { name, .. } => name.to_ascii_lowercase(),
                    _ => format!("column{}", output.len() + 1),
                });
                output.push(Field {
                    qualifier: None,
                    name,
                    hidden: false,
                });
                expressions.push(Projection::Expression(expr.clone()));
            }
        }
    }
    if output.is_empty() {
        return Err(err("42601", "SELECT requires a projection"));
    }
    Ok((output, expressions))
}

fn group_expression(
    expr: &Expr,
    select: &Select,
    fields: &[Field],
) -> SqlResult<Expr> {
    if let Expr::Number(number) = expr
        && let Ok(index) = number.parse::<usize>()
    {
        return select
            .projection
            .get(index.wrapping_sub(1))
            .filter(|_| index > 0)
            .map(|item| item.expr.clone())
            .ok_or_else(|| {
                err("42P10", "GROUP BY ordinal requires a projection position")
            });
    }
    if let Expr::Identifier(names) = expr
        && names.len() == 1
        && resolve(fields, names)?.is_none()
    {
        let aliases: Vec<&SelectItem> = select
            .projection
            .iter()
            .filter(|item| item.alias.as_ref() == names.first())
            .collect();
        if aliases.len() > 1 {
            return Err(err(
                "42702",
                "GROUP BY alias requires a unique projection name",
            ));
        }
        if let Some(item) = aliases.first() {
            return Ok(item.expr.clone());
        }
    }
    Ok(expr.clone())
}

fn group_matches(
    expr: &Expr,
    grouped: &Expr,
    fields: &[Field],
) -> SqlResult<bool> {
    if expr == grouped {
        return Ok(true);
    }
    match (expr, grouped) {
        (Expr::Identifier(a), Expr::Identifier(b)) => {
            let a = resolve(fields, a)?;
            let b = resolve(fields, b)?;
            Ok(a.is_some() && a == b)
        }
        _ => Ok(false),
    }
}

fn grouping(expr: &Expr, grouped: &[Expr], fields: &[Field]) -> SqlResult<()> {
    for group in grouped {
        if group_matches(expr, group, fields)? {
            return Ok(());
        }
    }
    match expr {
        Expr::Identifier(names) => {
            if resolve(fields, names)?.is_some() {
                Err(err(
                    "42803",
                    format!(
                        "Column {} requires GROUP BY or an aggregate",
                        names.join(".")
                    ),
                ))
            } else {
                Ok(())
            }
        }
        Expr::Function { name, args, .. } if !aggregate_name(name) => {
            for expr in args {
                grouping(expr, grouped, fields)?;
            }
            Ok(())
        }
        Expr::Window {
            function,
            specification,
        } => {
            if let Expr::Function { args, filter, .. } = function.as_ref() {
                for expr in args {
                    if !matches!(expr, Expr::Wildcard) {
                        grouping(expr, grouped, fields)?;
                    }
                }
                if let Some(filter) = filter {
                    grouping(filter, grouped, fields)?;
                }
            }
            for expr in &specification.partition_by {
                grouping(expr, grouped, fields)?;
            }
            for item in &specification.order_by {
                grouping(&item.expr, grouped, fields)?;
            }
            Ok(())
        }
        Expr::Unary { expr, .. }
        | Expr::IsNull { expr, .. }
        | Expr::IsTruth { expr, .. }
        | Expr::Cast { expr, .. } => grouping(expr, grouped, fields),
        Expr::Binary { left, right, .. }
        | Expr::IsDistinct { left, right, .. } => {
            grouping(left, grouped, fields)?;
            grouping(right, grouped, fields)
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            grouping(expr, grouped, fields)?;
            grouping(low, grouped, fields)?;
            grouping(high, grouped, fields)
        }
        Expr::InList { expr, list, .. } => {
            grouping(expr, grouped, fields)?;
            for expr in list {
                grouping(expr, grouped, fields)?;
            }
            Ok(())
        }
        Expr::InSubquery { expr, .. } => grouping(expr, grouped, fields),
        Expr::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            grouping(expr, grouped, fields)?;
            grouping(pattern, grouped, fields)?;
            if let Some(expr) = escape {
                grouping(expr, grouped, fields)?;
            }
            Ok(())
        }
        Expr::Case {
            operand,
            conditions,
            results,
            else_result,
        } => {
            if let Some(expr) = operand {
                grouping(expr, grouped, fields)?;
            }
            for expr in conditions.iter().chain(results) {
                grouping(expr, grouped, fields)?;
            }
            if let Some(expr) = else_result {
                grouping(expr, grouped, fields)?;
            }
            Ok(())
        }
        Expr::Tuple(expressions) => {
            for expr in expressions {
                grouping(expr, grouped, fields)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[derive(Clone)]
enum SortExpression {
    Output(usize),
    Input(Expr),
}

fn sort_expressions(
    order: &[OrderBy],
    output: &[Field],
    projection: &[Projection],
    input: &[Field],
    distinct: bool,
    executor: &Executor<'_>,
) -> SqlResult<Vec<SortExpression>> {
    let mut expressions = Vec::new();
    for item in order {
        if let Expr::Number(number) = &item.expr
            && let Ok(index) = number.parse::<usize>()
        {
            if index == 0 || index > output.len() {
                return Err(err(
                    "42P10",
                    "ORDER BY ordinal requires a projection position",
                ));
            }
            expressions.push(SortExpression::Output(index - 1));
            continue;
        }
        if let Expr::Identifier(names) = &item.expr
            && names.len() == 1
            && let Some(index) = resolve(output, names)?
        {
            expressions.push(SortExpression::Output(index));
            continue;
        }
        let mut selected = None;
        for (index, expression) in projection.iter().enumerate() {
            let matches = match expression {
                Projection::Expression(expr) => *expr == item.expr,
                Projection::Column(column) => {
                    if let Expr::Identifier(names) = &item.expr {
                        resolve(input, names)? == Some(*column)
                    } else {
                        false
                    }
                }
            };
            if matches {
                selected = Some(index);
                break;
            }
        }
        if let Some(index) = selected {
            expressions.push(SortExpression::Output(index));
        } else {
            if distinct {
                return Err(err(
                    "42P10",
                    "DISTINCT ordering requires a projected expression",
                ));
            }
            bind(&item.expr, executor, input, true, false)?;
            expressions.push(SortExpression::Input(item.expr.clone()));
        }
    }
    Ok(expressions)
}

fn select_rows(
    select: &Select,
    order: &[OrderBy],
    executor: &Executor<'_>,
) -> SqlResult<Relation> {
    let mut input = plan::input(select, executor)?;
    if let Some(selection) = &select.selection {
        bind(selection, executor, &input.fields, false, false)?;
        let mut rows = Vec::new();
        for row in input.rows {
            let scope = RowScope {
                fields: &input.fields,
                row: &row,
                group: None,
                grouped_by: &[],
            };
            if truth(&eval(selection, executor, &scope)?)? == Some(true) {
                rows.push(row);
            }
        }
        input.rows = rows;
    }
    let (fields, mut projection) = projection(select, &input.fields)?;
    for expr in &projection {
        if let Projection::Expression(expr) = expr {
            bind(expr, executor, &input.fields, true, false)?;
        }
    }
    let grouped_by: Vec<Expr> = select
        .group_by
        .iter()
        .map(|expr| group_expression(expr, select, &input.fields))
        .collect::<SqlResult<_>>()?;
    for expr in &grouped_by {
        bind(expr, executor, &input.fields, false, false)?;
    }
    if let Some(having) = &select.having {
        bind(having, executor, &input.fields, true, false)?;
    }
    let mut sorted_by = sort_expressions(
        order,
        &fields,
        &projection,
        &input.fields,
        select.distinct,
        executor,
    )?;
    let aggregate = !grouped_by.is_empty()
        || select.having.is_some()
        || select
            .projection
            .iter()
            .any(|item| contains_aggregate(&item.expr))
        || order.iter().any(|item| contains_aggregate(&item.expr));
    if aggregate {
        for expr in &projection {
            match expr {
                Projection::Expression(expr) => {
                    grouping(expr, &grouped_by, &input.fields)?
                }
                Projection::Column(index) => {
                    let allowed = grouped_by.iter().any(|expr| {
                        if let Expr::Identifier(names) = expr {
                            resolve(&input.fields, names).ok().flatten()
                                == Some(*index)
                        } else {
                            false
                        }
                    });
                    if !allowed {
                        return Err(err(
                            "42803",
                            "Projected column requires GROUP BY or an aggregate",
                        ));
                    }
                }
            }
        }
        if let Some(having) = &select.having {
            grouping(having, &grouped_by, &input.fields)?;
        }
        for expr in &sorted_by {
            if let SortExpression::Input(expr) = expr {
                grouping(expr, &grouped_by, &input.fields)?;
            }
        }
    }
    let mut groups: Vec<Vec<Vec<Value>>> = if aggregate {
        if grouped_by.is_empty() {
            vec![input.rows]
        } else {
            let mut groups: Vec<Vec<Vec<Value>>> = Vec::new();
            let mut values: Vec<Vec<Value>> = Vec::new();
            let mut buckets: BTreeMap<Vec<CellKey>, Vec<usize>> =
                BTreeMap::new();
            for row in input.rows {
                let scope = RowScope {
                    fields: &input.fields,
                    row: &row,
                    group: None,
                    grouped_by: &[],
                };
                let key_values = grouped_by
                    .iter()
                    .map(|expr| eval(expr, executor, &scope))
                    .collect::<SqlResult<Vec<_>>>()?;
                let candidates =
                    buckets.entry(row_key(&key_values)?).or_default();
                let mut found = None;
                for index in candidates.iter() {
                    if same_row(&values[*index], &key_values)? {
                        found = Some(*index);
                        break;
                    }
                }
                if let Some(index) = found {
                    groups[index].push(row);
                } else {
                    candidates.push(groups.len());
                    values.push(key_values);
                    groups.push(vec![row]);
                }
            }
            groups
        }
    } else {
        input.rows.into_iter().map(|row| vec![row]).collect()
    };
    let empty_row = vec![Value::Null; input.fields.len()];
    if let Some(having) = &select.having {
        let mut retained = Vec::new();
        for group in groups {
            let row = group.first().unwrap_or(&empty_row);
            let scope = RowScope {
                fields: &input.fields,
                row,
                group: if aggregate { Some(&group) } else { None },
                grouped_by: &grouped_by,
            };
            if truth(&eval(having, executor, &scope)?)? == Some(true) {
                retained.push(group);
            }
        }
        groups = retained;
    }
    let window_rows = window::expand(
        &mut projection,
        &mut sorted_by,
        &mut input.fields,
        &groups,
        aggregate,
        &grouped_by,
        executor,
    )?;
    let mut records = Vec::new();
    for (position, group) in groups.iter().enumerate() {
        let row = window_rows
            .as_ref()
            .map(|rows| rows[position].as_slice())
            .unwrap_or_else(|| {
                group.first().map(Vec::as_slice).unwrap_or(&empty_row)
            });
        let scope = RowScope {
            fields: &input.fields,
            row,
            group: if aggregate { Some(group) } else { None },
            grouped_by: &grouped_by,
        };
        let output = projection
            .iter()
            .map(|expr| match expr {
                Projection::Column(index) => Ok(row[*index].clone()),
                Projection::Expression(expr) => eval(expr, executor, &scope),
            })
            .collect::<SqlResult<Vec<_>>>()?;
        let keys = sorted_by
            .iter()
            .map(|expr| match expr {
                SortExpression::Output(index) => Ok(output[*index].clone()),
                SortExpression::Input(expr) => eval(expr, executor, &scope),
            })
            .collect::<SqlResult<Vec<_>>>()?;
        records.push((output, keys));
    }
    sort_records(&mut records, order)?;
    let mut rows: Vec<Vec<Value>> =
        records.into_iter().map(|(row, _)| row).collect();
    unify_rows(&mut rows)?;
    if select.distinct {
        rows = unique_rows(rows)?;
    }
    Ok(Relation { fields, rows })
}

fn scan_select(
    select: &Select,
    order: &[OrderBy],
    limit: Option<&Expr>,
    offset: Option<&Expr>,
    executor: &Executor<'_>,
) -> SqlResult<Option<Relation>> {
    if select.from.len() != 1
        || !select.from[0].joins.is_empty()
        || !select.group_by.is_empty()
        || select.having.is_some()
        || select.distinct
    {
        return Ok(None);
    }
    if select
        .projection
        .iter()
        .any(|item| window::contains(&item.expr))
        || order.iter().any(|item| window::contains(&item.expr))
    {
        return Ok(None);
    }
    let TableFactor::Table { name, alias } = &select.from[0].relation else {
        return Ok(None);
    };
    let parts = name_parts(name)?;
    if parts.len() == 1 && executor.ctes.contains_key(&parts[0]) {
        return Ok(None);
    }
    let key = relation_key(name)?;
    let Some(table) = executor.catalog.tables.get(&key) else {
        return Ok(None);
    };
    let qualifier = alias
        .as_ref()
        .map(|alias| encode_name(core::slice::from_ref(&alias.name)))
        .unwrap_or_else(|| key.clone());
    let mut input = Relation {
        fields: table
            .columns
            .iter()
            .map(|column| Field {
                qualifier: Some(qualifier.clone()),
                name: column.name.clone(),
                hidden: false,
            })
            .collect(),
        rows: Vec::new(),
    };
    if let Some(alias) = alias {
        rename_columns(&mut input, &alias.columns)?;
    }
    if let Some(selection) = &select.selection {
        bind(selection, executor, &input.fields, false, false)?;
    }
    let (fields, projection) = projection(select, &input.fields)?;
    for item in &projection {
        if let Projection::Expression(expr) = item {
            bind(expr, executor, &input.fields, true, false)?;
        }
    }
    let sorted_by = sort_expressions(
        order,
        &fields,
        &projection,
        &input.fields,
        false,
        executor,
    )?;
    let grouped = select
        .projection
        .iter()
        .any(|item| contains_aggregate(&item.expr))
        || order.iter().any(|item| contains_aggregate(&item.expr));
    if grouped {
        for item in &sorted_by {
            if let SortExpression::Input(expr) = item {
                grouping(expr, &[], &input.fields)?;
            }
        }
        if select.selection.is_none() && projection.iter().all(|item| matches!(item, Projection::Expression(Expr::Function { name, args, distinct: false, filter: None }) if name.eq_ignore_ascii_case("count") && args.as_slice() == [Expr::Wildcard])) {
            let count = i64::try_from(table.rows.len()).map_err(|_| overflow())?;
            return Ok(Some(Relation { fields, rows: vec![vec![Value::Int(count); projection.len()]] }));
        }
        return Ok(None);
    }
    let selected = select
        .selection
        .as_ref()
        .map(|expr| index_candidates(expr, &key, &input.fields, executor))
        .transpose()?
        .flatten();
    let predicate = select
        .selection
        .as_ref()
        .map(|expr| scalar::compile(expr, &input.fields, executor))
        .transpose()?;
    let programs = projection
        .iter()
        .map(|item| match item {
            Projection::Expression(expr) => {
                scalar::compile(expr, &input.fields, executor).map(Some)
            }
            _ => Ok(None),
        })
        .collect::<SqlResult<Vec<_>>>()?;
    let sorted_programs = sorted_by
        .iter()
        .map(|item| match item {
            SortExpression::Input(expr) => {
                scalar::compile(expr, &input.fields, executor).map(Some)
            }
            _ => Ok(None),
        })
        .collect::<SqlResult<Vec<_>>>()?;
    let candidates: Box<dyn Iterator<Item = usize> + '_> = match &selected {
        Some(selected) => Box::new(
            selected.rows[selected.start..selected.end].iter().copied(),
        ),
        None => Box::new(0..table.rows.len()),
    };
    let empty = RowScope {
        fields: &[],
        row: &[],
        group: None,
        grouped_by: &[],
    };
    let take = if order.is_empty() {
        match limit {
            Some(limit) => {
                let value = eval(limit, executor, &empty)?;
                if value.is_null() {
                    usize::MAX
                } else {
                    let offset = offset
                        .map(|expr| {
                            eval(expr, executor, &empty).and_then(|value| {
                                if value.is_null() {
                                    Ok(0)
                                } else {
                                    nonnegative_integer(&value)
                                }
                            })
                        })
                        .transpose()?
                        .unwrap_or(0);
                    nonnegative_integer(&value)?.saturating_add(offset)
                }
            }
            None => usize::MAX,
        }
    } else {
        usize::MAX
    };
    let mut records = Vec::new();
    for position in candidates {
        if records.len() >= take {
            break;
        }
        let row = &table.rows[position];
        let scope = RowScope {
            fields: &input.fields,
            row,
            group: None,
            grouped_by: &[],
        };
        if let Some(predicate) = &predicate
            && truth(&predicate.value(executor, &scope)?)? != Some(true)
        {
            continue;
        }
        let output = projection
            .iter()
            .zip(&programs)
            .map(|(expr, program)| match expr {
                Projection::Column(column) => Ok(row[*column].clone()),
                Projection::Expression(_) => program
                    .as_ref()
                    .expect("expression program")
                    .value(executor, &scope),
            })
            .collect::<SqlResult<Vec<_>>>()?;
        let keys = sorted_by
            .iter()
            .zip(&sorted_programs)
            .map(|(expr, program)| match expr {
                SortExpression::Output(column) => Ok(output[*column].clone()),
                SortExpression::Input(_) => program
                    .as_ref()
                    .expect("sort program")
                    .value(executor, &scope),
            })
            .collect::<SqlResult<Vec<_>>>()?;
        records.push((output, keys));
    }
    sort_records(&mut records, order)?;
    let mut rows = records.into_iter().map(|(row, _)| row).collect::<Vec<_>>();
    unify_rows(&mut rows)?;
    Ok(Some(Relation { fields, rows }))
}

enum AggregateProjection<'a> {
    Key(usize),
    Aggregate {
        name: String,
        argument: Option<scalar::Program<'a>>,
    },
}

struct AggregateGroup {
    values: Vec<Value>,
    states: Vec<window::Running>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum AggregateKey {
    Single(CellKey),
    Multiple(Vec<CellKey>),
}

fn write_group_key(key: &mut CellKey, value: &Value) -> SqlResult<()> {
    match (key, value) {
        (CellKey::Text(target), Value::Text(value)) => target.clone_from(value),
        (CellKey::Bytes(target), Value::Bytes(value)) => {
            target.clone_from(value)
        }
        (target, value) => *target = cell_key(value)?,
    }
    Ok(())
}

struct AggregateState {
    groups: Vec<AggregateGroup>,
    buckets: BTreeMap<AggregateKey, Vec<usize>>,
    probe: Option<AggregateKey>,
    aggregates: usize,
    unit: Value,
}

impl AggregateState {
    fn new(aggregates: usize, grouped: bool) -> Self {
        let groups = if grouped {
            Vec::new()
        } else {
            vec![AggregateGroup {
                values: Vec::new(),
                states: (0..aggregates)
                    .map(|_| window::Running::default())
                    .collect(),
            }]
        };
        Self {
            groups,
            buckets: BTreeMap::new(),
            probe: None,
            aggregates,
            unit: Value::Int(1),
        }
    }

    fn select_group(
        &mut self,
        scope: &impl scalar::Input,
        columns: &[usize],
    ) -> SqlResult<usize> {
        let value_at = |column| scope.cell(column).unwrap_or(&Value::Null);
        let key = self.probe.get_or_insert_with(|| match columns {
            [_] => AggregateKey::Single(CellKey::Null),
            columns => {
                AggregateKey::Multiple(vec![CellKey::Null; columns.len()])
            }
        });
        match (&mut *key, columns) {
            (AggregateKey::Single(key), [column]) => {
                write_group_key(key, value_at(*column))?
            }
            (AggregateKey::Multiple(keys), columns) => {
                for (key, column) in keys.iter_mut().zip(columns) {
                    write_group_key(key, value_at(*column))?;
                }
            }
            _ => unreachable!(),
        }
        if let Some(candidates) = self.buckets.get(key) {
            'candidate: for &index in candidates {
                for (stored, column) in
                    self.groups[index].values.iter().zip(columns)
                {
                    if !same(stored, value_at(*column))? {
                        continue 'candidate;
                    }
                }
                return Ok(index);
            }
        }
        let values = columns
            .iter()
            .map(|column| value_at(*column).clone())
            .collect();
        let index = self.groups.len();
        if let Some(candidates) = self.buckets.get_mut(key) {
            candidates.push(index);
        } else {
            let key = self.probe.take().expect("populated group probe");
            self.buckets.insert(key, vec![index]);
        }
        self.groups.push(AggregateGroup {
            values,
            states: (0..self.aggregates)
                .map(|_| window::Running::default())
                .collect(),
        });
        Ok(index)
    }

    fn consume(
        &mut self,
        scope: &impl scalar::Input,
        executor: &Executor<'_>,
        predicate: &Option<scalar::Program<'_>>,
        grouped_columns: &[usize],
        projection: &[AggregateProjection<'_>],
    ) -> SqlResult<()> {
        if let Some(predicate) = predicate
            && truth(&predicate.value(executor, scope)?)? != Some(true)
        {
            return Ok(());
        }
        let index = if grouped_columns.is_empty() {
            0
        } else {
            self.select_group(scope, grouped_columns)?
        };
        let mut state = 0;
        for item in projection {
            if let AggregateProjection::Aggregate { name, argument } = item {
                let value = match argument {
                    Some(argument) => argument.borrowed(executor, scope)?,
                    None => alloc::borrow::Cow::Borrowed(&self.unit),
                };
                self.groups[index].states[state].push(&value, name)?;
                state += 1;
            }
        }
        Ok(())
    }
}

fn aggregate_select(
    select: &Select,
    order: &[OrderBy],
    executor: &Executor<'_>,
) -> SqlResult<Option<Relation>> {
    match aggregate_select_inner(select, order, executor, true) {
        Err(error)
            if error.code.starts_with("22") || error.code.starts_with("42") =>
        {
            aggregate_select_inner(select, order, executor, false)
        }
        result => result,
    }
}

fn aggregate_select_inner(
    select: &Select,
    order: &[OrderBy],
    executor: &Executor<'_>,
    streaming: bool,
) -> SqlResult<Option<Relation>> {
    if select.having.is_some() || select.distinct {
        return Ok(None);
    }
    if select.group_by.is_empty()
        && !select
            .projection
            .iter()
            .any(|item| contains_aggregate(&item.expr))
    {
        return Ok(None);
    }
    if select.projection.iter().any(|item| !matches!(&item.expr, Expr::Identifier(_)) && !matches!(&item.expr, Expr::Function { name, distinct: false, filter: None, .. } if matches!(name.to_ascii_uppercase().as_str(), "COUNT" | "SUM" | "AVG" | "MIN" | "MAX"))) { return Ok(None); }
    if select
        .projection
        .iter()
        .any(|item| window::contains(&item.expr))
        || order.iter().any(|item| window::contains(&item.expr))
    {
        return Ok(None);
    }
    let stored = if select.from.len() == 1 && select.from[0].joins.is_empty() {
        if let TableFactor::Table { name, alias } = &select.from[0].relation {
            let parts = name_parts(name)?;
            let key = relation_key(name)?;
            if parts.len() == 1 && executor.ctes.contains_key(&parts[0]) {
                None
            } else {
                executor
                    .catalog
                    .tables
                    .get(&key)
                    .map(|table| (key, alias, table.as_ref()))
            }
        } else {
            None
        }
    } else {
        None
    };
    let streamed = if streaming && stored.is_none() {
        stream::Input::prepare(select, executor)?
    } else {
        None
    };
    let graphed = if streaming && stored.is_none() && streamed.is_none() {
        graph::Input::prepare(select, executor)?
    } else {
        None
    };
    let materialized;
    let (input, rows, key) = if let Some((key, alias, table)) = stored {
        let qualifier = alias
            .as_ref()
            .map(|alias| encode_name(core::slice::from_ref(&alias.name)))
            .unwrap_or_else(|| key.clone());
        let mut input = Relation {
            fields: table
                .columns
                .iter()
                .map(|column| Field {
                    qualifier: Some(qualifier.clone()),
                    name: column.name.clone(),
                    hidden: false,
                })
                .collect(),
            rows: Vec::new(),
        };
        if let Some(alias) = alias {
            rename_columns(&mut input, &alias.columns)?;
        }
        (input, table.rows.as_slice(), Some(key))
    } else if let Some(streamed) = &streamed {
        (
            Relation {
                fields: streamed.fields.clone(),
                rows: Vec::new(),
            },
            <&[Vec<Value>]>::default(),
            None,
        )
    } else if let Some(graphed) = &graphed {
        (
            Relation {
                fields: graphed.fields.clone(),
                rows: Vec::new(),
            },
            <&[Vec<Value>]>::default(),
            None,
        )
    } else {
        materialized = plan::input(select, executor)?;
        (
            Relation {
                fields: materialized.fields.clone(),
                rows: Vec::new(),
            },
            materialized.rows.as_slice(),
            None,
        )
    };
    let mut grouped_columns = Vec::new();
    for expression in &select.group_by {
        let expression = group_expression(expression, select, &input.fields)?;
        let Expr::Identifier(names) = expression else {
            return Ok(None);
        };
        let Some(column) = resolve(&input.fields, &names)? else {
            return Ok(None);
        };
        grouped_columns.push(column);
    }
    let (fields, expressions) = projection(select, &input.fields)?;
    let mut projection = Vec::new();
    let mut aggregates = 0;
    for expression in &expressions {
        match expression {
            Projection::Expression(Expr::Identifier(names)) => {
                let Some(column) = resolve(&input.fields, names)? else {
                    return Ok(None);
                };
                let Some(position) = grouped_columns
                    .iter()
                    .position(|grouped| *grouped == column)
                else {
                    return Ok(None);
                };
                projection.push(AggregateProjection::Key(position));
            }
            Projection::Column(column) => {
                let Some(position) = grouped_columns
                    .iter()
                    .position(|grouped| grouped == column)
                else {
                    return Ok(None);
                };
                projection.push(AggregateProjection::Key(position));
            }
            Projection::Expression(Expr::Function {
                name,
                args,
                distinct: false,
                filter: None,
            }) => {
                let name = name.to_ascii_uppercase();
                if !matches!(
                    Function::of(&name),
                    Some(
                        Function::Count
                            | Function::Sum
                            | Function::Avg
                            | Function::Min
                            | Function::Max
                    )
                ) || args.len() != 1
                {
                    return Ok(None);
                }
                let argument = match &args[0] {
                    Expr::Wildcard if name == Function::Count.name() => None,
                    Expr::Wildcard | Expr::QualifiedWildcard(_) => {
                        return Ok(None);
                    }
                    expression => Some(scalar::compile(
                        expression,
                        &input.fields,
                        executor,
                    )?),
                };
                projection
                    .push(AggregateProjection::Aggregate { name, argument });
                aggregates += 1;
            }
            _ => return Ok(None),
        }
    }
    if aggregates == 0 && grouped_columns.is_empty() {
        return Ok(None);
    }
    if streamed.is_none() && graphed.is_none() && grouped_columns.is_empty() && select.selection.is_none() && projection.iter().all(|item| matches!(item, AggregateProjection::Aggregate { name, argument: None } if name == Function::Count.name())) {
        let count = i64::try_from(rows.len()).map_err(|_| overflow())?;
        return Ok(Some(Relation { fields, rows: vec![vec![Value::Int(count); projection.len()]] }));
    }
    if let Some(selection) = &select.selection {
        bind(selection, executor, &input.fields, false, false)?;
    }
    for expression in &expressions {
        if let Projection::Expression(expr) = expression {
            bind(expr, executor, &input.fields, true, false)?;
        }
    }
    let sorted_by = sort_expressions(
        order,
        &fields,
        &expressions,
        &input.fields,
        false,
        executor,
    )?;
    if sorted_by
        .iter()
        .any(|item| matches!(item, SortExpression::Input(_)))
    {
        return Ok(None);
    }
    let selected = match (&select.selection, &key) {
        (Some(expr), Some(key)) => {
            index_candidates(expr, key, &input.fields, executor)?
        }
        _ => None,
    };
    let predicate = if streamed
        .as_ref()
        .is_some_and(|source| source.selection_applied)
        || graphed
            .as_ref()
            .is_some_and(|source| source.selection_applied)
    {
        None
    } else {
        select
            .selection
            .as_ref()
            .map(|expr| scalar::compile(expr, &input.fields, executor))
            .transpose()?
    };
    let candidates: Box<dyn Iterator<Item = usize> + '_> = match &selected {
        Some(selected) => Box::new(
            selected.rows[selected.start..selected.end].iter().copied(),
        ),
        None => Box::new(0..rows.len()),
    };
    let mut state =
        AggregateState::new(aggregates, !grouped_columns.is_empty());
    if let Some(graphed) = &graphed {
        graphed.for_each(executor, |scope| {
            state.consume(
                scope,
                executor,
                &predicate,
                &grouped_columns,
                &projection,
            )
        })?;
    } else {
        let mut consume = |left: &[Value], right: &[Value]| {
            let scope = scalar::PairScope {
                fields: &input.fields,
                left,
                right,
            };
            state.consume(
                &scope,
                executor,
                &predicate,
                &grouped_columns,
                &projection,
            )
        };
        if let Some(streamed) = &streamed {
            streamed.for_each(executor, &mut consume)?;
        } else {
            for position in candidates {
                consume(&rows[position], &[])?;
            }
        }
    }
    let mut records = Vec::new();
    for group in state.groups {
        let mut state = 0;
        let mut row = Vec::with_capacity(projection.len());
        for item in &projection {
            row.push(match item {
                AggregateProjection::Key(position) => {
                    group.values[*position].clone()
                }
                AggregateProjection::Aggregate { name, .. } => {
                    let value = group.states[state].answer(name)?;
                    state += 1;
                    value
                }
            });
        }
        let keys = sorted_by
            .iter()
            .map(|item| match item {
                SortExpression::Output(column) => row[*column].clone(),
                SortExpression::Input(_) => Value::Null,
            })
            .collect();
        records.push((row, keys));
    }
    sort_records(&mut records, order)?;
    let mut rows = records.into_iter().map(|(row, _)| row).collect::<Vec<_>>();
    unify_rows(&mut rows)?;
    Ok(Some(Relation { fields, rows }))
}

struct CandidateRows {
    rows: alloc::sync::Arc<Vec<usize>>,
    start: usize,
    end: usize,
}

fn index_candidates(
    expr: &Expr,
    table_name: &str,
    fields: &[Field],
    executor: &Executor<'_>,
) -> SqlResult<Option<CandidateRows>> {
    if let Expr::Between {
        expr,
        low,
        high,
        negated: false,
    } = expr
    {
        let bounds = Expr::Binary {
            left: Box::new(Expr::Binary {
                left: expr.clone(),
                op: BinaryOp::GtEq,
                right: low.clone(),
            }),
            op: BinaryOp::And,
            right: Box::new(Expr::Binary {
                left: expr.clone(),
                op: BinaryOp::LtEq,
                right: high.clone(),
            }),
        };
        return index_candidates(&bounds, table_name, fields, executor);
    }
    if let Expr::Binary {
        left,
        op: BinaryOp::And,
        right,
    } = expr
    {
        let left = index_candidates(left, table_name, fields, executor)?;
        let right = index_candidates(right, table_name, fields, executor)?;
        return Ok(match (left, right) {
            (Some(left), Some(right))
                if alloc::sync::Arc::ptr_eq(&left.rows, &right.rows) =>
            {
                let start = left.start.max(right.start);
                Some(CandidateRows {
                    rows: left.rows,
                    start,
                    end: left.end.min(right.end).max(start),
                })
            }
            (Some(left), Some(right)) => {
                Some(if left.end - left.start <= right.end - right.start {
                    left
                } else {
                    right
                })
            }
            (left, right) => left.or(right),
        });
    }
    let Expr::Binary { left, op, right } = expr else {
        return Ok(None);
    };
    if !matches!(
        op,
        BinaryOp::Eq
            | BinaryOp::Lt
            | BinaryOp::LtEq
            | BinaryOp::Gt
            | BinaryOp::GtEq
    ) {
        return Ok(None);
    }
    let (names, value, op) = match (left.as_ref(), right.as_ref()) {
        (Expr::Identifier(names), value) => (names, value, *op),
        (value, Expr::Identifier(names)) => (
            names,
            value,
            match op {
                BinaryOp::Lt => BinaryOp::Gt,
                BinaryOp::LtEq => BinaryOp::GtEq,
                BinaryOp::Gt => BinaryOp::Lt,
                BinaryOp::GtEq => BinaryOp::LtEq,
                _ => *op,
            },
        ),
        _ => return Ok(None),
    };
    if !constant_expression(value) {
        return Ok(None);
    }
    let Some(column) = resolve(fields, names)? else {
        return Ok(None);
    };
    let Some(index) = executor.catalog.indexes.values().find(|index| {
        index.table == table_name
            && index.columns.first() == Some(&fields[column].name)
    }) else {
        return Ok(None);
    };
    let value = eval(
        value,
        executor,
        &RowScope {
            fields: &[],
            row: &[],
            group: None,
            grouped_by: &[],
        },
    )?;
    if value.is_null() {
        return Ok(Some(CandidateRows {
            rows: index.rows.clone(),
            start: 0,
            end: 0,
        }));
    }
    let table = &executor.catalog.tables[table_name];
    let bound = |upper: bool| -> SqlResult<usize> {
        let mut low = 0;
        let mut high = index.rows.len();
        while low < high {
            let middle = low + (high - low) / 2;
            let stored = &table.rows[index.rows[middle]][column];
            let compared = if stored.is_null() {
                Ordering::Greater
            } else {
                compare_values(stored, &value)?.unwrap_or(Ordering::Equal)
            };
            if compared.is_lt() || (upper && compared.is_eq()) {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        Ok(low)
    };
    let (start, end) = match op {
        BinaryOp::Eq => (bound(false)?, bound(true)?),
        BinaryOp::Lt => (0, bound(false)?),
        BinaryOp::LtEq => (0, bound(true)?),
        BinaryOp::Gt => (bound(true)?, index.rows.len()),
        BinaryOp::GtEq => (bound(false)?, index.rows.len()),
        _ => return Ok(None),
    };
    Ok(Some(CandidateRows {
        rows: index.rows.clone(),
        start,
        end,
    }))
}

fn constant_expression(expr: &Expr) -> bool {
    match expr {
        Expr::Number(_)
        | Expr::String(_)
        | Expr::Bytes(_)
        | Expr::Bool(_)
        | Expr::Null
        | Expr::Parameter(_) => true,
        Expr::Unary { expr, .. } | Expr::Cast { expr, .. } => {
            constant_expression(expr)
        }
        Expr::Binary { left, right, .. } => {
            constant_expression(left) && constant_expression(right)
        }
        _ => false,
    }
}

pub fn explain(catalog: &Catalog, query: &Query) -> SqlResult<Vec<Vec<Value>>> {
    let mut rows = Vec::new();
    for name in referenced_relations(query) {
        if let Some(table) = catalog.tables.get(&name) {
            let indexes = catalog
                .indexes
                .iter()
                .filter(|(_, index)| index.table == name)
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>();
            rows.push(vec![Value::Text(format!(
                "Relation {name} (rows={}; indexes={})",
                table.rows.len(),
                indexes.join(", ")
            ))]);
        } else if catalog.views.contains_key(&name) {
            rows.push(vec![Value::Text(format!("View {name}"))]);
        } else if crate::catalog::relation(catalog, &name).is_none() {
            return Err(err(
                "42P01",
                format!("Relation {name} requires a catalog entry"),
            ));
        }
    }
    rows.push(vec![Value::Text(format!(
        "Query: {}",
        crate::syntax::render_query(query)
    ))]);
    Ok(rows)
}

fn sort_records(
    records: &mut [(Vec<Value>, Vec<Value>)],
    order: &[OrderBy],
) -> SqlResult<()> {
    let mut failure = None;
    records.sort_by(|a, b| {
        for (index, item) in order.iter().enumerate() {
            let left = &a.1[index];
            let right = &b.1[index];
            let nulls_first = item.nulls_first.unwrap_or(!item.ascending);
            let compared = match (left.is_null(), right.is_null()) {
                (true, true) => Ordering::Equal,
                (true, false) => {
                    if nulls_first {
                        Ordering::Less
                    } else {
                        Ordering::Greater
                    }
                }
                (false, true) => {
                    if nulls_first {
                        Ordering::Greater
                    } else {
                        Ordering::Less
                    }
                }
                (false, false) => match compare_values(left, right) {
                    Ok(Some(value)) => {
                        if item.ascending {
                            value
                        } else {
                            value.reverse()
                        }
                    }
                    Ok(None) => Ordering::Equal,
                    Err(error) => {
                        if failure.is_none() {
                            failure = Some(error);
                        }
                        Ordering::Equal
                    }
                },
            };
            if compared != Ordering::Equal {
                return compared;
            }
        }
        Ordering::Equal
    });
    if let Some(error) = failure {
        Err(error)
    } else {
        Ok(())
    }
}

fn sort_relation(
    relation: &mut Relation,
    order: &[OrderBy],
    executor: &Executor<'_>,
) -> SqlResult<()> {
    if order.is_empty() {
        return Ok(());
    }
    let projection: Vec<Projection> =
        (0..relation.fields.len()).map(Projection::Column).collect();
    let expressions = sort_expressions(
        order,
        &relation.fields,
        &projection,
        &relation.fields,
        true,
        executor,
    )?;
    let mut records = Vec::with_capacity(relation.rows.len());
    for row in core::mem::take(&mut relation.rows) {
        let scope = RowScope {
            fields: &relation.fields,
            row: &row,
            group: None,
            grouped_by: &[],
        };
        let keys = expressions
            .iter()
            .map(|expr| match expr {
                SortExpression::Output(index) => Ok(row[*index].clone()),
                SortExpression::Input(expr) => eval(expr, executor, &scope),
            })
            .collect::<SqlResult<Vec<_>>>()?;
        records.push((row, keys));
    }
    sort_records(&mut records, order)?;
    relation.rows = records.into_iter().map(|(row, _)| row).collect();
    Ok(())
}

fn nonnegative_integer(value: &Value) -> SqlResult<usize> {
    let integer = match value {
        Value::Int(value) => i128::from(*value),
        Value::Decimal { coefficient, scale } if *scale == 0 => *coefficient,
        _ => {
            return Err(err(
                "22023",
                "Row count requires a nonnegative integer",
            ));
        }
    };
    usize::try_from(integer)
        .map_err(|_| err("22023", "Row count requires a nonnegative integer"))
}

fn slice_relation(
    relation: &mut Relation,
    limit: Option<&Expr>,
    offset: Option<&Expr>,
    executor: &Executor<'_>,
) -> SqlResult<()> {
    let scope = RowScope {
        fields: &[],
        row: &[],
        group: None,
        grouped_by: &[],
    };
    let offset = if let Some(expr) = offset {
        bind(expr, executor, &[], false, false)?;
        let value = eval(expr, executor, &scope)?;
        if value.is_null() {
            0
        } else {
            nonnegative_integer(&value)?
        }
    } else {
        0
    };
    let limit = if let Some(expr) = limit {
        bind(expr, executor, &[], false, false)?;
        let value = eval(expr, executor, &scope)?;
        if value.is_null() {
            usize::MAX
        } else {
            nonnegative_integer(&value)?
        }
    } else {
        usize::MAX
    };
    relation.rows = core::mem::take(&mut relation.rows)
        .into_iter()
        .skip(offset)
        .take(limit)
        .collect();
    Ok(())
}

fn function_arity(name: &str, count: usize) -> SqlResult<()> {
    let name = name.to_ascii_uppercase();
    let valid = match Function::of(&name) {
        Some(
            Function::CurrentDate
            | Function::CurrentTime
            | Function::CurrentTimestamp
            | Function::CurrentUser
            | Function::SessionUser
            | Function::SystemUser
            | Function::User
            | Function::CurrentCatalog
            | Function::CurrentSchema,
        ) => count == 0,
        Some(
            Function::Coalesce
            | Function::Greatest
            | Function::Least
            | Function::Concat,
        ) => count >= 1,
        Some(Function::ConcatWs) => count >= 2,
        Some(
            Function::Nullif
            | Function::Mod
            | Function::Power
            | Function::Position
            | Function::Strpos
            | Function::Left
            | Function::Right
            | Function::Repeat
            | Function::Extract
            | Function::StringAgg
            | Function::Listagg,
        ) => count == 2,
        Some(Function::Substring | Function::Substr) => {
            count == 2 || count == 3
        }
        Some(
            Function::Round
            | Function::Trunc
            | Function::Trim
            | Function::Ltrim
            | Function::Rtrim,
        ) => count == 1 || count == 2,
        Some(Function::Replace) => count == 3,
        _ => count == 1,
    };
    if valid {
        Ok(())
    } else {
        Err(err(
            "42883",
            format!("Function {name} requires its declared argument count"),
        ))
    }
}

fn eval(
    expr: &Expr,
    executor: &Executor<'_>,
    scope: &RowScope<'_>,
) -> SqlResult<Value> {
    if scope.group.is_some() {
        for grouped in scope.grouped_by {
            if group_matches(expr, grouped, scope.fields)? {
                return eval(
                    expr,
                    executor,
                    &RowScope {
                        fields: scope.fields,
                        row: scope.row,
                        group: None,
                        grouped_by: &[],
                    },
                );
            }
        }
    }
    match expr {
        Expr::Identifier(names) => column_value(executor, scope, names),
        Expr::Number(text) => number_literal(text),
        Expr::String(text) => Ok(Value::Text(text.clone())),
        Expr::Bool(value) => Ok(Value::Bool(*value)),
        Expr::Null => Ok(Value::Null),
        Expr::Bytes(bytes) => Ok(Value::Bytes(bytes.clone())),
        Expr::Parameter(index) => index
            .checked_sub(1)
            .and_then(|index| executor.params.get(index))
            .cloned()
            .ok_or_else(|| {
                err(
                    "42P02",
                    format!("Parameter {index} requires a bound value"),
                )
            }),
        Expr::Unary { op, expr } => {
            let value = eval(expr, executor, scope)?;
            if value.is_null() {
                return Ok(Value::Null);
            }
            match op {
                UnaryOp::Not => {
                    Ok(truth_value(truth(&value)?.map(|value| !value)))
                }
                UnaryOp::Plus if numeric(&value) => Ok(value),
                UnaryOp::Minus => match value {
                    Value::Int(value) => {
                        value.checked_neg().map(Value::Int).ok_or_else(overflow)
                    }
                    Value::Decimal { coefficient, scale } => {
                        Ok(Value::Decimal {
                            coefficient: coefficient
                                .checked_neg()
                                .ok_or_else(overflow)?,
                            scale,
                        })
                    }
                    Value::Real(value) if value.is_finite() => {
                        Ok(Value::Real(-value))
                    }
                    _ => Err(err(
                        "42804",
                        "Unary minus requires a numeric value",
                    )),
                },
                UnaryOp::BitNot => {
                    if let Value::Int(value) = value {
                        Ok(Value::Int(!value))
                    } else {
                        Err(err(
                            "42804",
                            "Bitwise complement requires an integer",
                        ))
                    }
                }
                _ => Err(err("42804", "Unary plus requires a numeric value")),
            }
        }
        Expr::Binary {
            left,
            op: BinaryOp::And,
            right,
        } => {
            let a = truth(&eval(left, executor, scope)?)?;
            if a == Some(false) {
                return Ok(Value::Bool(false));
            }
            let b = truth(&eval(right, executor, scope)?)?;
            Ok(truth_value(if b == Some(false) {
                Some(false)
            } else if a == Some(true) && b == Some(true) {
                Some(true)
            } else {
                None
            }))
        }
        Expr::Binary {
            left,
            op: BinaryOp::Or,
            right,
        } => {
            let a = truth(&eval(left, executor, scope)?)?;
            if a == Some(true) {
                return Ok(Value::Bool(true));
            }
            let b = truth(&eval(right, executor, scope)?)?;
            Ok(truth_value(if b == Some(true) {
                Some(true)
            } else if a == Some(false) && b == Some(false) {
                Some(false)
            } else {
                None
            }))
        }
        Expr::Binary { left, op, right } => {
            if matches!(
                op,
                BinaryOp::Eq
                    | BinaryOp::NotEq
                    | BinaryOp::Lt
                    | BinaryOp::LtEq
                    | BinaryOp::Gt
                    | BinaryOp::GtEq
            ) {
                let left = eval_row_expr(left, executor, scope)?;
                let right = eval_row_expr(right, executor, scope)?;
                return Ok(truth_value(compare_rows(
                    &left, &right, *op, executor,
                )?));
            }
            let a = eval(left, executor, scope)?;
            let b = eval(right, executor, scope)?;
            if a.is_null() || b.is_null() {
                return Ok(Value::Null);
            }
            match op {
                BinaryOp::Add => arithmetic(&a, &b, '+'),
                BinaryOp::Subtract => arithmetic(&a, &b, '-'),
                BinaryOp::Multiply => arithmetic(&a, &b, '*'),
                BinaryOp::Divide => arithmetic(&a, &b, '/'),
                BinaryOp::Modulo => arithmetic(&a, &b, '%'),
                BinaryOp::Concat => match (&a, &b) {
                    (Value::Text(a), Value::Text(b)) => {
                        Ok(Value::Text(format!("{a}{b}")))
                    }
                    (Value::Bytes(a), Value::Bytes(b)) => {
                        let mut bytes = a.clone();
                        bytes.extend_from_slice(b);
                        Ok(Value::Bytes(bytes))
                    }
                    _ => Err(err(
                        "42804",
                        "Concatenation requires character or binary operands",
                    )),
                },
                BinaryOp::BitAnd
                | BinaryOp::BitOr
                | BinaryOp::BitXor
                | BinaryOp::ShiftLeft
                | BinaryOp::ShiftRight => {
                    let (Value::Int(a), Value::Int(b)) = (a, b) else {
                        return Err(err(
                            "42804",
                            "Bitwise operation requires integers",
                        ));
                    };
                    let value = match op {
                        BinaryOp::BitAnd => a & b,
                        BinaryOp::BitOr => a | b,
                        BinaryOp::BitXor => a ^ b,
                        BinaryOp::ShiftLeft | BinaryOp::ShiftRight => {
                            let shift = u32::try_from(b).map_err(|_| err("22023", "Shift count must be within zero through 63"))?;
                            if shift >= 64 {
                                return Err(err(
                                    "22023",
                                    "Shift count must be within zero through 63",
                                ));
                            }
                            if matches!(op, BinaryOp::ShiftLeft) {
                                let exact = i128::from(a)
                                    .checked_mul(1_i128 << shift)
                                    .ok_or_else(overflow)?;
                                i64::try_from(exact).map_err(|_| overflow())?
                            } else {
                                a >> shift
                            }
                        }
                        _ => {
                            return Err(err(
                                "42883",
                                "Bitwise operation requires a supported operator",
                            ));
                        }
                    };
                    Ok(Value::Int(value))
                }
                _ => Err(err(
                    "42883",
                    "Expression requires a supported binary operator",
                )),
            }
        }
        Expr::IsNull { expr, negated } => {
            let values = eval_row_expr(expr, executor, scope)?;
            Ok(Value::Bool(if *negated {
                values.iter().all(|value| !value.is_null())
            } else {
                values.iter().all(Value::is_null)
            }))
        }
        Expr::IsTruth {
            expr,
            truth: expected,
            negated,
        } => {
            let value = truth(&eval(expr, executor, scope)?)?;
            Ok(Value::Bool((value == *expected) != *negated))
        }
        Expr::IsDistinct {
            left,
            right,
            negated,
        } => {
            let a = eval_row_expr(left, executor, scope)?;
            let b = eval_row_expr(right, executor, scope)?;
            if a.len() != b.len() {
                return Err(err(
                    "21000",
                    "Row comparison requires equal widths",
                ));
            }
            let equal = same_row(&a, &b)?;
            Ok(Value::Bool(if *negated { equal } else { !equal }))
        }
        Expr::Between {
            expr,
            low,
            high,
            negated,
        } => {
            let value = eval_row_expr(expr, executor, scope)?;
            let low = eval_row_expr(low, executor, scope)?;
            let high = eval_row_expr(high, executor, scope)?;
            let a = compare_rows(&value, &low, BinaryOp::GtEq, executor)?;
            let b = compare_rows(&value, &high, BinaryOp::LtEq, executor)?;
            let result = if a == Some(false) || b == Some(false) {
                Some(false)
            } else if a == Some(true) && b == Some(true) {
                Some(true)
            } else {
                None
            };
            Ok(truth_value(result.map(|value| value != *negated)))
        }
        Expr::InList {
            expr,
            list,
            negated,
        } => {
            let value = eval_row_expr(expr, executor, scope)?;
            let mut unknown = false;
            for candidate in list {
                match compare_rows(
                    &value,
                    &eval_row_expr(candidate, executor, scope)?,
                    BinaryOp::Eq,
                    executor,
                )? {
                    Some(true) => return Ok(Value::Bool(!negated)),
                    None => unknown = true,
                    Some(false) => {}
                }
            }
            Ok(if unknown {
                Value::Null
            } else {
                Value::Bool(*negated)
            })
        }
        Expr::InSubquery {
            expr,
            query,
            negated,
        } => {
            let value = eval_row_expr(expr, executor, scope)?;
            let relation = nested_query(query, executor, scope)?;
            if relation.fields.len() != value.len() {
                return Err(err(
                    "21000",
                    "IN subquery requires the left operand width",
                ));
            }
            let mut unknown = false;
            for candidate in &relation.rows {
                match compare_rows(&value, candidate, BinaryOp::Eq, executor)? {
                    Some(true) => return Ok(Value::Bool(!negated)),
                    None => unknown = true,
                    Some(false) => {}
                }
            }
            Ok(if unknown {
                Value::Null
            } else {
                Value::Bool(*negated)
            })
        }
        Expr::Like {
            expr,
            pattern,
            escape,
            negated,
            case_insensitive,
        } => {
            let value = eval(expr, executor, scope)?;
            let pattern = eval(pattern, executor, scope)?;
            let escape = match escape {
                Some(expr) => {
                    let value = eval(expr, executor, scope)?;
                    if value.is_null() {
                        return Ok(Value::Null);
                    }
                    let text = character(&value)?;
                    let mut characters = text.chars();
                    let first = characters.next();
                    if characters.next().is_some() {
                        return Err(err(
                            "22019",
                            "LIKE escape requires at most one character",
                        ));
                    }
                    first
                }
                None => None,
            };
            if value.is_null() || pattern.is_null() {
                return Ok(Value::Null);
            }
            let input = character(&value)?;
            let pattern = character(&pattern)?;
            let matched = if *case_insensitive {
                like(
                    &input.to_lowercase(),
                    &pattern.to_lowercase(),
                    escape.map(|ch| ch.to_lowercase().next().unwrap_or(ch)),
                )?
            } else {
                like(input, pattern, escape)?
            };
            Ok(Value::Bool(matched != *negated))
        }
        Expr::Case {
            operand,
            conditions,
            results,
            else_result,
        } => {
            if conditions.len() != results.len() {
                return Err(err(
                    "42601",
                    "CASE requires one result per condition",
                ));
            }
            let operand = operand
                .as_ref()
                .map(|expr| eval_row_expr(expr, executor, scope))
                .transpose()?;
            for (condition, result) in conditions.iter().zip(results) {
                let matched = if let Some(operand) = &operand {
                    compare_rows(
                        operand,
                        &eval_row_expr(condition, executor, scope)?,
                        BinaryOp::Eq,
                        executor,
                    )? == Some(true)
                } else {
                    truth(&eval(condition, executor, scope)?)? == Some(true)
                };
                if matched {
                    return eval(result, executor, scope);
                }
            }
            if let Some(expr) = else_result {
                eval(expr, executor, scope)
            } else {
                Ok(Value::Null)
            }
        }
        Expr::Cast { expr, data_type } => {
            coerce(&eval(expr, executor, scope)?, data_type)
        }
        Expr::Function {
            name,
            args,
            distinct,
            filter,
        } => {
            function_arity(name, args.len())?;
            if aggregate_name(name) {
                aggregate(
                    name,
                    args,
                    *distinct,
                    filter.as_deref(),
                    executor,
                    scope,
                )
            } else {
                scalar(name, args, executor, scope)
            }
        }
        Expr::Exists { query, negated } => Ok(Value::Bool(
            nested_query(query, executor, scope)?.rows.is_empty() == *negated,
        )),
        Expr::Subquery(query) => {
            let relation = nested_query(query, executor, scope)?;
            if relation.fields.len() != 1 {
                return Err(err(
                    "21000",
                    "Scalar subquery requires one column",
                ));
            }
            if relation.rows.len() > 1 {
                return Err(err(
                    "21000",
                    "Scalar subquery requires at most one row",
                ));
            }
            Ok(relation
                .rows
                .first()
                .and_then(|row| row.first())
                .cloned()
                .unwrap_or(Value::Null))
        }
        Expr::Tuple(_) => Err(err(
            "42804",
            "Row expression requires a row comparison context",
        )),
        Expr::Wildcard | Expr::QualifiedWildcard(_) => Err(err(
            "42601",
            "Wildcard requires a projection or COUNT context",
        )),
        Expr::Default => {
            Err(err("42601", "DEFAULT requires a mutation value context"))
        }
        Expr::Window { .. } => {
            Err(err("42P20", "Window function requires its query row scope"))
        }
    }
}

fn eval_row_expr(
    expr: &Expr,
    executor: &Executor<'_>,
    scope: &RowScope<'_>,
) -> SqlResult<Vec<Value>> {
    if let Expr::Tuple(items) = expr {
        items
            .iter()
            .map(|expr| eval(expr, executor, scope))
            .collect()
    } else if let Expr::Subquery(query) = expr {
        let relation = nested_query(query, executor, scope)?;
        if relation.rows.len() > 1 {
            return Err(err("21000", "Row subquery requires at most one row"));
        }
        Ok(relation
            .rows
            .into_iter()
            .next()
            .unwrap_or_else(|| vec![Value::Null; relation.fields.len()]))
    } else {
        Ok(vec![eval(expr, executor, scope)?])
    }
}

fn compare_rows(
    left: &[Value],
    right: &[Value],
    op: BinaryOp,
    executor: &Executor<'_>,
) -> SqlResult<Option<bool>> {
    if left.len() != right.len() {
        return Err(err("21000", "Row comparison requires equal widths"));
    }
    if matches!(op, BinaryOp::Eq | BinaryOp::NotEq) {
        let mut unknown = false;
        for (a, b) in left.iter().zip(right) {
            match scalar::compare(a, b, BinaryOp::Eq, executor)? {
                Some(true) => {}
                Some(false) => return Ok(Some(matches!(op, BinaryOp::NotEq))),
                None => unknown = true,
            }
        }
        return Ok(if unknown {
            None
        } else {
            Some(matches!(op, BinaryOp::Eq))
        });
    }
    let mut ordering = Ordering::Equal;
    for (a, b) in left.iter().zip(right) {
        match compare_values(a, b)? {
            None => return Ok(None),
            Some(Ordering::Equal) => {}
            Some(value) => {
                ordering = value;
                break;
            }
        }
    }
    Ok(Some(match op {
        BinaryOp::Lt => ordering.is_lt(),
        BinaryOp::LtEq => !ordering.is_gt(),
        BinaryOp::Gt => ordering.is_gt(),
        BinaryOp::GtEq => !ordering.is_lt(),
        _ => false,
    }))
}

fn character(value: &Value) -> SqlResult<&str> {
    if let Value::Text(value) = value {
        Ok(value)
    } else {
        Err(err("42804", "Character function requires character input"))
    }
}

fn integer(value: &Value) -> SqlResult<i64> {
    match value {
        Value::Int(value) => Ok(*value),
        Value::Decimal { coefficient, scale } => {
            let unit = power10(*scale)?;
            if coefficient % unit != 0 {
                return Err(err(
                    "22023",
                    "Function argument requires an integer",
                ));
            }
            i64::try_from(coefficient / unit).map_err(|_| overflow())
        }
        _ => Err(err("42804", "Function argument requires an integer")),
    }
}

fn like(input: &str, pattern: &str, escape: Option<char>) -> SqlResult<bool> {
    let text: Vec<char> = input.chars().collect();
    let mut states = vec![false; text.len() + 1];
    states[0] = true;
    let mut chars = pattern.chars();
    while let Some(mut ch) = chars.next() {
        let escaped = escape == Some(ch);
        if escaped {
            ch = chars.next().ok_or_else(|| {
                err("22025", "LIKE escape requires a following character")
            })?;
        }
        if !escaped && ch == '%' {
            for index in 1..states.len() {
                states[index] = states[index] || states[index - 1];
            }
        } else {
            for index in (1..states.len()).rev() {
                states[index] = states[index - 1]
                    && ((!escaped && ch == '_') || text[index - 1] == ch);
            }
            states[0] = false;
        }
    }
    Ok(states[text.len()])
}

fn aggregate(
    name: &str,
    args: &[Expr],
    distinct: bool,
    filter: Option<&Expr>,
    executor: &Executor<'_>,
    scope: &RowScope<'_>,
) -> SqlResult<Value> {
    let rows = scope.group.ok_or_else(|| {
        err("42803", "Aggregate requires a query grouping scope")
    })?;
    let name = name.to_ascii_uppercase();
    let star = args.len() == 1 && matches!(args[0], Expr::Wildcard);
    if star && (name != Function::Count.name() || distinct) {
        return Err(err("42601", "Wildcard aggregate requires COUNT(*)"));
    }
    let mut values = Vec::new();
    for row in rows {
        let row_scope = RowScope {
            fields: scope.fields,
            row,
            group: None,
            grouped_by: &[],
        };
        if let Some(filter) = filter
            && truth(&eval(filter, executor, &row_scope)?)? != Some(true)
        {
            continue;
        }
        if star {
            values.push(Vec::new());
        } else {
            let row = args
                .iter()
                .map(|expr| eval(expr, executor, &row_scope))
                .collect::<SqlResult<Vec<_>>>()?;
            if row.first().map(Value::is_null).unwrap_or(true) {
                continue;
            }
            values.push(row);
        }
    }
    if distinct {
        values = unique_rows(values)?;
    }
    if name == Function::Count.name() {
        return i64::try_from(values.len())
            .map(Value::Int)
            .map_err(|_| overflow());
    }
    if values.is_empty() {
        return Ok(Value::Null);
    }
    match Function::of(&name) {
        Some(Function::Sum | Function::Avg) => {
            let average = name == Function::Avg.name();
            let mut total = if average && matches!(values[0][0], Value::Int(_))
            {
                Value::Decimal {
                    coefficient: i128::from(integer(&values[0][0])?),
                    scale: 0,
                }
            } else {
                values[0][0].clone()
            };
            if !numeric(&total) {
                return Err(err(
                    "42804",
                    "Numeric aggregate requires numeric input",
                ));
            }
            for row in values.iter().skip(1) {
                total = arithmetic(&total, &row[0], '+')?;
            }
            if !average {
                return Ok(total);
            }
            match total {
                Value::Real(value) => {
                    Ok(Value::Real(value / values.len().to_f64_rounded()))
                }
                _ => {
                    let (coefficient, scale) = exact(&total)?;
                    decimal_divide(
                        coefficient,
                        scale,
                        i128::from(values.len().to_u64()),
                        0,
                        scale.max(6),
                    )
                }
            }
        }
        Some(Function::Min | Function::Max) => {
            let mut chosen = values[0][0].clone();
            for row in values.iter().skip(1) {
                let ordering = compare_values(&row[0], &chosen)?
                    .unwrap_or(Ordering::Equal);
                if (name == Function::Min.name() && ordering.is_lt())
                    || (name == Function::Max.name() && ordering.is_gt())
                {
                    chosen = row[0].clone();
                }
            }
            Ok(chosen)
        }
        Some(Function::Every | Function::BoolAnd | Function::BoolOr) => {
            let any = name == Function::BoolOr.name();
            let mut result = !any;
            for row in &values {
                let value = truth(&row[0])?.ok_or_else(|| {
                    err("42804", "Boolean aggregate requires Boolean input")
                })?;
                if any {
                    result |= value;
                } else {
                    result &= value;
                }
            }
            Ok(Value::Bool(result))
        }
        Some(Function::BitAnd | Function::BitOr) => {
            let mut result = integer(&values[0][0])?;
            for row in values.iter().skip(1) {
                if name == Function::BitAnd.name() {
                    result &= integer(&row[0])?;
                } else {
                    result |= integer(&row[0])?;
                }
            }
            Ok(Value::Int(result))
        }
        Some(Function::StringAgg | Function::Listagg) => {
            let mut text = String::new();
            for (index, row) in values.iter().enumerate() {
                if index > 0 && !row[1].is_null() {
                    text.push_str(character(&row[1])?);
                }
                text.push_str(character(&row[0])?);
            }
            Ok(Value::Text(text))
        }
        Some(
            Function::VarPop
            | Function::VarSamp
            | Function::Variance
            | Function::StddevPop
            | Function::StddevSamp
            | Function::Stddev,
        ) => {
            let sample = matches!(
                name.as_str(),
                "VAR_SAMP" | "VARIANCE" | "STDDEV_SAMP" | "STDDEV"
            );
            if sample && values.len() < 2 {
                return Ok(Value::Null);
            }
            let mut mean = 0.0_f64;
            let mut square = 0.0_f64;
            for (index, row) in values.iter().enumerate() {
                let value = real(&row[0])?;
                let delta = value - mean;
                mean += delta / (index + 1).to_f64_rounded();
                square += delta * (value - mean);
            }
            let variance =
                square / (values.len() - usize::from(sample)).to_f64_rounded();
            let value = if name.starts_with("STDDEV") {
                square_root(variance.max(0.0))?
            } else {
                variance
            };
            if value.is_finite() {
                Ok(Value::Real(value))
            } else {
                Err(overflow())
            }
        }
        _ => Err(err(
            "42883",
            format!("Aggregate {name} requires a registered implementation"),
        )),
    }
}

fn scalar(
    name: &str,
    args: &[Expr],
    executor: &Executor<'_>,
    scope: &RowScope<'_>,
) -> SqlResult<Value> {
    let name = name.to_ascii_uppercase();
    if name == Function::Coalesce.name() {
        for expr in args {
            let value = eval(expr, executor, scope)?;
            if !value.is_null() {
                return Ok(value);
            }
        }
        return Ok(Value::Null);
    }
    if name == Function::Nullif.name() {
        let a = eval(&args[0], executor, scope)?;
        let b = eval(&args[1], executor, scope)?;
        return Ok(if compare_values(&a, &b)? == Some(Ordering::Equal) {
            Value::Null
        } else {
            a
        });
    }
    let context = &executor.catalog.context;
    let contextual = match Function::of(&name) {
        Some(Function::CurrentDate) => Some(&context.date),
        Some(Function::CurrentTime) => Some(&context.time),
        Some(Function::CurrentTimestamp) => Some(&context.timestamp),
        Some(
            Function::CurrentUser
            | Function::SessionUser
            | Function::SystemUser
            | Function::User,
        ) => Some(&context.user),
        Some(Function::CurrentCatalog) => Some(&executor.catalog.name),
        Some(Function::CurrentSchema) => {
            return Ok(Value::Text("public".into()));
        }
        _ => None,
    };
    if let Some(value) = contextual {
        if value.is_empty() {
            return Err(err(
                "55000",
                format!("Function {name} requires execution context"),
            ));
        }
        return match Function::of(&name) {
            Some(Function::CurrentTime) => {
                coerce(&Value::Text(value.clone()), &DataType::Time)
            }
            Some(Function::CurrentTimestamp) => {
                coerce(&Value::Text(value.clone()), &DataType::Timestamp)
            }
            _ => Ok(Value::Text(value.clone())),
        };
    }
    let values = args
        .iter()
        .map(|expr| eval(expr, executor, scope))
        .collect::<SqlResult<Vec<_>>>()?;
    match Function::of(&name) {
        Some(Function::Concat) => {
            let mut text = String::new();
            for value in &values {
                if !value.is_null() {
                    text.push_str(&value_text(value)?);
                }
            }
            return Ok(Value::Text(text));
        }
        Some(Function::ConcatWs) => {
            if values[0].is_null() {
                return Ok(Value::Null);
            }
            let separator = character(&values[0])?;
            let mut parts = Vec::new();
            for value in &values[1..] {
                if !value.is_null() {
                    parts.push(value_text(value)?);
                }
            }
            return Ok(Value::Text(parts.join(separator)));
        }
        Some(Function::Greatest | Function::Least) => {
            let mut selected = Value::Null;
            for value in &values {
                if value.is_null() {
                    continue;
                }
                if selected.is_null() {
                    selected = value.clone();
                    continue;
                }
                let ordering = compare_values(value, &selected)?
                    .unwrap_or(Ordering::Equal);
                if (name == Function::Greatest.name() && ordering.is_gt())
                    || (name == Function::Least.name() && ordering.is_lt())
                {
                    selected = value.clone();
                }
            }
            return Ok(selected);
        }
        _ => {}
    }
    if values.iter().any(Value::is_null) {
        return Ok(Value::Null);
    }
    let Some(value) = values.first() else {
        return Err(err(
            "42883",
            format!("Function {name} requires a registered implementation"),
        ));
    };
    match Function::of(&name) {
        Some(Function::Abs) => match value {
            Value::Int(value) => {
                value.checked_abs().map(Value::Int).ok_or_else(overflow)
            }
            Value::Decimal { coefficient, scale } => Ok(Value::Decimal {
                coefficient: coefficient.checked_abs().ok_or_else(overflow)?,
                scale: *scale,
            }),
            Value::Real(value) if value.is_finite() => {
                Ok(Value::Real(if *value < 0.0 { -*value } else { *value }))
            }
            _ => Err(err("42804", "ABS requires a numeric value")),
        },
        Some(Function::Sign) => {
            let order = compare_values(value, &Value::Int(0))?
                .ok_or_else(|| err("42804", "SIGN requires numeric input"))?;
            Ok(Value::Int(match order {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            }))
        }
        Some(Function::Mod) => arithmetic(value, &values[1], '%'),
        Some(Function::Power) => {
            let exponent = integer(&values[1])?;
            let mut base = real(value)?;
            if exponent < 0 && base == 0.0 {
                return Err(err(
                    "22012",
                    "Negative exponent requires a nonzero base",
                ));
            }
            let mut power = exponent.unsigned_abs();
            let mut result = 1.0_f64;
            if exponent < 0 {
                base = 1.0 / base;
            }
            while power > 0 {
                if power & 1 == 1 {
                    result *= base;
                }
                power >>= 1;
                if power > 0 {
                    base *= base;
                }
            }
            if result.is_finite() {
                Ok(Value::Real(result))
            } else {
                Err(overflow())
            }
        }
        Some(Function::Sqrt) => square_root(real(value)?).map(Value::Real),
        Some(Function::Floor | Function::Ceil | Function::Ceiling) => {
            let ceil = name != Function::Floor.name();
            match value {
                Value::Int(_) => Ok(value.clone()),
                Value::Decimal { coefficient, scale } => {
                    let unit = power10(*scale)?;
                    let whole = coefficient / unit;
                    let remainder = coefficient % unit;
                    let result = if ceil && remainder > 0 {
                        whole.checked_add(1).ok_or_else(overflow)?
                    } else if !ceil && remainder < 0 {
                        whole.checked_sub(1).ok_or_else(overflow)?
                    } else {
                        whole
                    };
                    Ok(Value::Decimal {
                        coefficient: result,
                        scale: 0,
                    })
                }
                Value::Real(value) if value.is_finite() => {
                    if *value <= -4_503_599_627_370_496.0
                        || *value >= 4_503_599_627_370_496.0
                    {
                        return Ok(Value::Real(*value));
                    }
                    let whole = core::f64::math::trunc(*value);
                    Ok(Value::Real(if ceil && *value > whole {
                        whole + 1.0
                    } else if !ceil && *value < whole {
                        whole - 1.0
                    } else {
                        whole
                    }))
                }
                _ => Err(err("42804", "Rounding requires numeric input")),
            }
        }
        Some(Function::Round | Function::Trunc) => {
            let scale = if values.len() > 1 {
                integer(&values[1])?
            } else {
                0
            };
            numeric_round(value, scale, name == Function::Round.name())
        }
        Some(Function::Lower) => {
            Ok(Value::Text(character(value)?.to_lowercase()))
        }
        Some(Function::Upper) => {
            Ok(Value::Text(character(value)?.to_uppercase()))
        }
        Some(
            Function::Length
            | Function::CharLength
            | Function::CharacterLength
            | Function::OctetLength,
        ) => {
            let count = match value {
                Value::Text(text) => {
                    if name == Function::OctetLength.name() {
                        text.len()
                    } else {
                        text.chars().count()
                    }
                }
                Value::Bytes(bytes)
                    if name == Function::Length.name()
                        || name == Function::OctetLength.name() =>
                {
                    bytes.len()
                }
                _ => {
                    return Err(err(
                        "42804",
                        "Length requires character or binary input",
                    ));
                }
            };
            i64::try_from(count).map(Value::Int).map_err(|_| overflow())
        }
        Some(Function::Substring | Function::Substr) => {
            let text = character(value)?;
            let start = integer(&values[1])?;
            let length = if values.len() > 2 {
                Some(integer(&values[2])?)
            } else {
                None
            };
            if length.map(|length| length < 0).unwrap_or(false) {
                return Err(err(
                    "22011",
                    "Substring length requires a nonnegative integer",
                ));
            }
            let start_index = if start <= 1 {
                0
            } else {
                usize::try_from(start - 1).map_err(|_| overflow())?
            };
            let take = match length {
                None => usize::MAX,
                Some(length) => {
                    let end = i128::from(start) + i128::from(length);
                    usize::try_from((end - i128::from(start.max(1))).max(0))
                        .map_err(|_| overflow())?
                }
            };
            Ok(Value::Text(
                text.chars().skip(start_index).take(take).collect(),
            ))
        }
        Some(Function::Trim | Function::Ltrim | Function::Rtrim) => {
            let text = character(value)?;
            let trim = if values.len() > 1 {
                character(&values[1])?
            } else {
                " "
            };
            let predicate = |ch: char| trim.contains(ch);
            Ok(Value::Text(
                match Function::of(&name) {
                    Some(Function::Ltrim) => text.trim_start_matches(predicate),
                    Some(Function::Rtrim) => text.trim_end_matches(predicate),
                    _ => text.trim_matches(predicate),
                }
                .into(),
            ))
        }
        Some(Function::Replace) => Ok(Value::Text(
            character(value)?
                .replace(character(&values[1])?, character(&values[2])?),
        )),
        Some(Function::Position | Function::Strpos) => {
            let (needle, haystack) = if name == Function::Position.name() {
                (character(value)?, character(&values[1])?)
            } else {
                (character(&values[1])?, character(value)?)
            };
            let index = haystack
                .find(needle)
                .map(|byte| haystack[..byte].chars().count() + 1)
                .unwrap_or(0);
            i64::try_from(index).map(Value::Int).map_err(|_| overflow())
        }
        Some(Function::Left | Function::Right) => {
            let text: Vec<char> = character(value)?.chars().collect();
            let count = integer(&values[1])?;
            let amount = if count < 0 {
                text.len().saturating_sub(
                    usize::try_from(count.unsigned_abs())
                        .map_err(|_| overflow())?,
                )
            } else {
                usize::try_from(count)
                    .map_err(|_| overflow())?
                    .min(text.len())
            };
            Ok(Value::Text(if name == Function::Left.name() {
                text[..amount].iter().collect()
            } else {
                text[text.len() - amount..].iter().collect()
            }))
        }
        Some(Function::Repeat) => {
            let text = character(value)?;
            let count = nonnegative_integer(&values[1])?;
            let capacity =
                text.len().checked_mul(count).ok_or_else(overflow)?;
            let mut output = String::new();
            output.try_reserve(capacity).map_err(|_| {
                err(
                    "53200",
                    "Repeated text exceeds available allocation capacity",
                )
            })?;
            for _ in 0..count {
                output.push_str(text);
            }
            Ok(Value::Text(output))
        }
        Some(Function::Reverse) => {
            Ok(Value::Text(character(value)?.chars().rev().collect()))
        }
        Some(Function::CastDate) => coerce(value, &DataType::Date),
        Some(Function::CastTime) => coerce(value, &DataType::Time),
        Some(Function::CastTimestamp) => coerce(value, &DataType::Timestamp),
        Some(Function::Extract) => {
            extract(character(value)?, character(&values[1])?)
        }
        _ => Err(err(
            "42883",
            format!("Function {name} requires a registered implementation"),
        )),
    }
}

fn numeric_round(
    value: &Value,
    target: i64,
    rounded: bool,
) -> SqlResult<Value> {
    if !(-38..=38).contains(&target) {
        return Err(overflow());
    }
    if let Value::Real(number) = value {
        if !number.is_finite() {
            return Err(overflow());
        }
        let factor = power10(
            u32::try_from(target.unsigned_abs()).map_err(|_| overflow())?,
        )?
        .to_f64_rounded();
        let shifted = if target < 0 {
            *number / factor
        } else {
            *number * factor
        };
        if shifted <= -4_503_599_627_370_496.0
            || shifted >= 4_503_599_627_370_496.0
        {
            return Ok(Value::Real(*number));
        }
        let whole = if rounded {
            core::f64::math::trunc(
                shifted + if shifted < 0.0 { -0.5 } else { 0.5 },
            )
        } else {
            core::f64::math::trunc(shifted)
        };
        let result = if target < 0 {
            whole * factor
        } else {
            whole / factor
        };
        return if result.is_finite() {
            Ok(Value::Real(result))
        } else {
            Err(overflow())
        };
    }
    let (coefficient, scale) = exact(value)?;
    if target >= 0 {
        let to = u32::try_from(target).map_err(|_| overflow())?;
        let coefficient = if rounded {
            rescale(coefficient, scale, to)?
        } else if to >= scale {
            coefficient
                .checked_mul(power10(to - scale)?)
                .ok_or_else(overflow)?
        } else {
            coefficient / power10(scale - to)?
        };
        if matches!(value, Value::Int(_)) && target == 0 {
            return i64::try_from(coefficient)
                .map(Value::Int)
                .map_err(|_| overflow());
        }
        return Ok(Value::Decimal {
            coefficient,
            scale: to,
        });
    }
    let places =
        u32::try_from(target.unsigned_abs()).map_err(|_| overflow())?;
    let divisor = power10(scale.checked_add(places).ok_or_else(overflow)?)?;
    let mut whole = coefficient / divisor;
    if rounded
        && (coefficient % divisor).unsigned_abs()
            >= divisor.unsigned_abs().div_ceil(2)
    {
        whole = whole
            .checked_add(if coefficient < 0 { -1 } else { 1 })
            .ok_or_else(overflow)?;
    }
    let coefficient =
        whole.checked_mul(power10(places)?).ok_or_else(overflow)?;
    if matches!(value, Value::Int(_)) {
        i64::try_from(coefficient)
            .map(Value::Int)
            .map_err(|_| overflow())
    } else {
        Ok(Value::Decimal {
            coefficient,
            scale: 0,
        })
    }
}

fn square_root(value: f64) -> SqlResult<f64> {
    if value < 0.0 {
        return Err(err("2201F", "Square root requires a nonnegative value"));
    }
    if !value.is_finite() {
        return Err(overflow());
    }
    if value == 0.0 {
        return Ok(value);
    }
    if value < 1.0e-300 {
        return Ok(square_root(value * 1.0e300)? * 1.0e-150);
    }
    let mut estimate =
        f64::from_bits((value.to_bits() >> 1) + (1023_u64 << 51));
    for _ in 0..8 {
        estimate = (estimate + value / estimate) * 0.5;
    }
    Ok(estimate)
}

fn extract(field: &str, input: &str) -> SqlResult<Value> {
    let field = field.to_ascii_uppercase();
    let split = input.find([' ', 'T']);
    let (date, time) = if let Some(index) = split {
        (Some(&input[..index]), Some(&input[index + 1..]))
    } else if input.contains('-') {
        (Some(input), None)
    } else {
        (None, Some(input))
    };
    match DatePart::of(&field) {
        Some(
            DatePart::Year
            | DatePart::Month
            | DatePart::Day
            | DatePart::Quarter,
        ) => {
            let date =
                date.filter(|date| calendar_date(date)).ok_or_else(|| {
                    err("22007", "EXTRACT calendar field requires an ISO date")
                })?;
            let parts: Vec<&str> = date.split('-').collect();
            let index = match DatePart::of(&field) {
                Some(DatePart::Year) => 0,
                Some(DatePart::Month | DatePart::Quarter) => 1,
                _ => 2,
            };
            let value = parts[index].parse::<i64>().map_err(|_| {
                err("22007", "EXTRACT requires decimal date components")
            })?;
            Ok(Value::Int(if field == DatePart::Quarter.name() {
                (value - 1) / 3 + 1
            } else {
                value
            }))
        }
        Some(DatePart::Hour | DatePart::Minute | DatePart::Second) => {
            let time =
                time.filter(|time| calendar_time(time)).ok_or_else(|| {
                    err(
                        "22007",
                        "EXTRACT clock field requires an ISO clock value",
                    )
                })?;
            let parts: Vec<&str> = time.split(':').collect();
            let index = match DatePart::of(&field) {
                Some(DatePart::Hour) => 0,
                Some(DatePart::Minute) => 1,
                _ => 2,
            };
            number_literal(parts[index])
        }
        _ => Err(err(
            "22023",
            "EXTRACT field supports YEAR, MONTH, DAY, QUARTER, HOUR, MINUTE, SECOND",
        )),
    }
}

pub fn referenced_relations(query: &Query) -> Vec<String> {
    let mut names = BTreeSet::new();
    collect_query(query, &BTreeSet::new(), &mut names);
    names
        .into_iter()
        .map(|name| relation_key(&name).unwrap_or(name))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn collect_query(
    query: &Query,
    inherited: &BTreeSet<String>,
    names: &mut BTreeSet<String>,
) {
    let mut local = inherited.clone();
    if query.recursive {
        local.extend(query.with.iter().map(|cte| cte.name.clone()));
    }
    for cte in &query.with {
        collect_query(&cte.query, &local, names);
        local.insert(cte.name.clone());
    }
    collect_set(&query.body, &local, names);
    for order in &query.order_by {
        collect_expr(&order.expr, &local, names);
    }
    if let Some(expr) = &query.limit {
        collect_expr(expr, &local, names);
    }
    if let Some(expr) = &query.offset {
        collect_expr(expr, &local, names);
    }
}

fn collect_set(
    body: &SetExpr,
    local: &BTreeSet<String>,
    names: &mut BTreeSet<String>,
) {
    match body {
        SetExpr::Select(select) => {
            for item in &select.projection {
                collect_expr(&item.expr, local, names);
            }
            for table in &select.from {
                collect_joined(table, local, names);
            }
            if let Some(expr) = &select.selection {
                collect_expr(expr, local, names);
            }
            for expr in &select.group_by {
                collect_expr(expr, local, names);
            }
            if let Some(expr) = &select.having {
                collect_expr(expr, local, names);
            }
        }
        SetExpr::Values(rows) => {
            for row in rows {
                for expr in row {
                    collect_expr(expr, local, names);
                }
            }
        }
        SetExpr::Query(query) => collect_query(query, local, names),
        SetExpr::SetOperation { left, right, .. } => {
            collect_set(left, local, names);
            collect_set(right, local, names);
        }
    }
}

fn collect_joined(
    table: &TableWithJoins,
    local: &BTreeSet<String>,
    names: &mut BTreeSet<String>,
) {
    collect_factor(&table.relation, local, names);
    for join in &table.joins {
        collect_factor(&join.relation, local, names);
        if let JoinConstraint::On(expr) = &join.constraint {
            collect_expr(expr, local, names);
        }
    }
}

fn collect_factor(
    table: &TableFactor,
    local: &BTreeSet<String>,
    names: &mut BTreeSet<String>,
) {
    match table {
        TableFactor::Table { name, .. } => {
            let parts = name_parts(name).ok();
            let is_cte = parts
                .as_ref()
                .map(|parts| parts.len() == 1 && local.contains(&parts[0]))
                .unwrap_or(false);
            if !is_cte {
                names.insert(name.clone());
            }
        }
        TableFactor::Derived { subquery, .. } => {
            collect_query(subquery, local, names)
        }
        TableFactor::NestedJoin { table, .. } => {
            collect_joined(table, local, names)
        }
    }
}

fn collect_expr(
    expr: &Expr,
    local: &BTreeSet<String>,
    names: &mut BTreeSet<String>,
) {
    match expr {
        Expr::Window {
            function,
            specification,
        } => {
            collect_expr(function, local, names);
            for expr in &specification.partition_by {
                collect_expr(expr, local, names);
            }
            for item in &specification.order_by {
                collect_expr(&item.expr, local, names);
            }
        }
        Expr::Unary { expr, .. }
        | Expr::IsNull { expr, .. }
        | Expr::IsTruth { expr, .. }
        | Expr::Cast { expr, .. } => collect_expr(expr, local, names),
        Expr::Binary { left, right, .. }
        | Expr::IsDistinct { left, right, .. } => {
            collect_expr(left, local, names);
            collect_expr(right, local, names);
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            collect_expr(expr, local, names);
            collect_expr(low, local, names);
            collect_expr(high, local, names);
        }
        Expr::InList { expr, list, .. } => {
            collect_expr(expr, local, names);
            for expr in list {
                collect_expr(expr, local, names);
            }
        }
        Expr::InSubquery { expr, query, .. } => {
            collect_expr(expr, local, names);
            collect_query(query, local, names);
        }
        Expr::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            collect_expr(expr, local, names);
            collect_expr(pattern, local, names);
            if let Some(expr) = escape {
                collect_expr(expr, local, names);
            }
        }
        Expr::Case {
            operand,
            conditions,
            results,
            else_result,
        } => {
            if let Some(expr) = operand {
                collect_expr(expr, local, names);
            }
            for expr in conditions.iter().chain(results) {
                collect_expr(expr, local, names);
            }
            if let Some(expr) = else_result {
                collect_expr(expr, local, names);
            }
        }
        Expr::Function { args, filter, .. } => {
            for expr in args {
                collect_expr(expr, local, names);
            }
            if let Some(expr) = filter {
                collect_expr(expr, local, names);
            }
        }
        Expr::Exists { query, .. } | Expr::Subquery(query) => {
            collect_query(query, local, names)
        }
        Expr::Tuple(items) => {
            for expr in items {
                collect_expr(expr, local, names);
            }
        }
        _ => {}
    }
}

/// A function the engine evaluates.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Function {
    Abs,
    Avg,
    BitAnd,
    BitOr,
    BoolAnd,
    BoolOr,
    CastDate,
    CastTime,
    CastTimestamp,
    Ceil,
    Ceiling,
    CharacterLength,
    CharLength,
    Coalesce,
    Concat,
    ConcatWs,
    Count,
    CumeDist,
    CurrentCatalog,
    CurrentDate,
    CurrentSchema,
    CurrentTime,
    CurrentTimestamp,
    CurrentUser,
    DenseRank,
    Every,
    Extract,
    FirstValue,
    Floor,
    Greatest,
    Lag,
    LastValue,
    Lead,
    Least,
    Left,
    Length,
    Listagg,
    Lower,
    Ltrim,
    Max,
    Min,
    Mod,
    NthValue,
    Ntile,
    Nullif,
    OctetLength,
    PercentRank,
    Position,
    Power,
    Rank,
    Repeat,
    Replace,
    Reverse,
    Right,
    Round,
    RowNumber,
    Rtrim,
    SessionUser,
    Sign,
    Sqrt,
    Stddev,
    StddevPop,
    StddevSamp,
    StringAgg,
    Strpos,
    Substr,
    Substring,
    Sum,
    SystemUser,
    Trim,
    Trunc,
    Upper,
    User,
    Variance,
    VarPop,
    VarSamp,
}

impl Function {
    /// The function an uppercase `text` names.
    pub(crate) fn of(text: &str) -> Option<Self> {
        match text {
            "ABS" => Some(Self::Abs),
            "AVG" => Some(Self::Avg),
            "BIT_AND" => Some(Self::BitAnd),
            "BIT_OR" => Some(Self::BitOr),
            "BOOL_AND" => Some(Self::BoolAnd),
            "BOOL_OR" => Some(Self::BoolOr),
            "CAST_DATE" => Some(Self::CastDate),
            "CAST_TIME" => Some(Self::CastTime),
            "CAST_TIMESTAMP" => Some(Self::CastTimestamp),
            "CEIL" => Some(Self::Ceil),
            "CEILING" => Some(Self::Ceiling),
            "CHARACTER_LENGTH" => Some(Self::CharacterLength),
            "CHAR_LENGTH" => Some(Self::CharLength),
            "COALESCE" => Some(Self::Coalesce),
            "CONCAT" => Some(Self::Concat),
            "CONCAT_WS" => Some(Self::ConcatWs),
            "COUNT" => Some(Self::Count),
            "CUME_DIST" => Some(Self::CumeDist),
            "CURRENT_CATALOG" => Some(Self::CurrentCatalog),
            "CURRENT_DATE" => Some(Self::CurrentDate),
            "CURRENT_SCHEMA" => Some(Self::CurrentSchema),
            "CURRENT_TIME" => Some(Self::CurrentTime),
            "CURRENT_TIMESTAMP" => Some(Self::CurrentTimestamp),
            "CURRENT_USER" => Some(Self::CurrentUser),
            "DENSE_RANK" => Some(Self::DenseRank),
            "EVERY" => Some(Self::Every),
            "EXTRACT" => Some(Self::Extract),
            "FIRST_VALUE" => Some(Self::FirstValue),
            "FLOOR" => Some(Self::Floor),
            "GREATEST" => Some(Self::Greatest),
            "LAG" => Some(Self::Lag),
            "LAST_VALUE" => Some(Self::LastValue),
            "LEAD" => Some(Self::Lead),
            "LEAST" => Some(Self::Least),
            "LEFT" => Some(Self::Left),
            "LENGTH" => Some(Self::Length),
            "LISTAGG" => Some(Self::Listagg),
            "LOWER" => Some(Self::Lower),
            "LTRIM" => Some(Self::Ltrim),
            "MAX" => Some(Self::Max),
            "MIN" => Some(Self::Min),
            "MOD" => Some(Self::Mod),
            "NTH_VALUE" => Some(Self::NthValue),
            "NTILE" => Some(Self::Ntile),
            "NULLIF" => Some(Self::Nullif),
            "OCTET_LENGTH" => Some(Self::OctetLength),
            "PERCENT_RANK" => Some(Self::PercentRank),
            "POSITION" => Some(Self::Position),
            "POWER" => Some(Self::Power),
            "RANK" => Some(Self::Rank),
            "REPEAT" => Some(Self::Repeat),
            "REPLACE" => Some(Self::Replace),
            "REVERSE" => Some(Self::Reverse),
            "RIGHT" => Some(Self::Right),
            "ROUND" => Some(Self::Round),
            "ROW_NUMBER" => Some(Self::RowNumber),
            "RTRIM" => Some(Self::Rtrim),
            "SESSION_USER" => Some(Self::SessionUser),
            "SIGN" => Some(Self::Sign),
            "SQRT" => Some(Self::Sqrt),
            "STDDEV" => Some(Self::Stddev),
            "STDDEV_POP" => Some(Self::StddevPop),
            "STDDEV_SAMP" => Some(Self::StddevSamp),
            "STRING_AGG" => Some(Self::StringAgg),
            "STRPOS" => Some(Self::Strpos),
            "SUBSTR" => Some(Self::Substr),
            "SUBSTRING" => Some(Self::Substring),
            "SUM" => Some(Self::Sum),
            "SYSTEM_USER" => Some(Self::SystemUser),
            "TRIM" => Some(Self::Trim),
            "TRUNC" => Some(Self::Trunc),
            "UPPER" => Some(Self::Upper),
            "USER" => Some(Self::User),
            "VARIANCE" => Some(Self::Variance),
            "VAR_POP" => Some(Self::VarPop),
            "VAR_SAMP" => Some(Self::VarSamp),
            _ => None,
        }
    }

    /// The uppercase text of the function.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Abs => "ABS",
            Self::Avg => "AVG",
            Self::BitAnd => "BIT_AND",
            Self::BitOr => "BIT_OR",
            Self::BoolAnd => "BOOL_AND",
            Self::BoolOr => "BOOL_OR",
            Self::CastDate => "CAST_DATE",
            Self::CastTime => "CAST_TIME",
            Self::CastTimestamp => "CAST_TIMESTAMP",
            Self::Ceil => "CEIL",
            Self::Ceiling => "CEILING",
            Self::CharacterLength => "CHARACTER_LENGTH",
            Self::CharLength => "CHAR_LENGTH",
            Self::Coalesce => "COALESCE",
            Self::Concat => "CONCAT",
            Self::ConcatWs => "CONCAT_WS",
            Self::Count => "COUNT",
            Self::CumeDist => "CUME_DIST",
            Self::CurrentCatalog => "CURRENT_CATALOG",
            Self::CurrentDate => "CURRENT_DATE",
            Self::CurrentSchema => "CURRENT_SCHEMA",
            Self::CurrentTime => "CURRENT_TIME",
            Self::CurrentTimestamp => "CURRENT_TIMESTAMP",
            Self::CurrentUser => "CURRENT_USER",
            Self::DenseRank => "DENSE_RANK",
            Self::Every => "EVERY",
            Self::Extract => "EXTRACT",
            Self::FirstValue => "FIRST_VALUE",
            Self::Floor => "FLOOR",
            Self::Greatest => "GREATEST",
            Self::Lag => "LAG",
            Self::LastValue => "LAST_VALUE",
            Self::Lead => "LEAD",
            Self::Least => "LEAST",
            Self::Left => "LEFT",
            Self::Length => "LENGTH",
            Self::Listagg => "LISTAGG",
            Self::Lower => "LOWER",
            Self::Ltrim => "LTRIM",
            Self::Max => "MAX",
            Self::Min => "MIN",
            Self::Mod => "MOD",
            Self::NthValue => "NTH_VALUE",
            Self::Ntile => "NTILE",
            Self::Nullif => "NULLIF",
            Self::OctetLength => "OCTET_LENGTH",
            Self::PercentRank => "PERCENT_RANK",
            Self::Position => "POSITION",
            Self::Power => "POWER",
            Self::Rank => "RANK",
            Self::Repeat => "REPEAT",
            Self::Replace => "REPLACE",
            Self::Reverse => "REVERSE",
            Self::Right => "RIGHT",
            Self::Round => "ROUND",
            Self::RowNumber => "ROW_NUMBER",
            Self::Rtrim => "RTRIM",
            Self::SessionUser => "SESSION_USER",
            Self::Sign => "SIGN",
            Self::Sqrt => "SQRT",
            Self::Stddev => "STDDEV",
            Self::StddevPop => "STDDEV_POP",
            Self::StddevSamp => "STDDEV_SAMP",
            Self::StringAgg => "STRING_AGG",
            Self::Strpos => "STRPOS",
            Self::Substr => "SUBSTR",
            Self::Substring => "SUBSTRING",
            Self::Sum => "SUM",
            Self::SystemUser => "SYSTEM_USER",
            Self::Trim => "TRIM",
            Self::Trunc => "TRUNC",
            Self::Upper => "UPPER",
            Self::User => "USER",
            Self::Variance => "VARIANCE",
            Self::VarPop => "VAR_POP",
            Self::VarSamp => "VAR_SAMP",
        }
    }
}

/// A field `EXTRACT` reads.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum DatePart {
    Year,
    Quarter,
    Month,
    Day,
    Hour,
    Minute,
    Second,
}

impl DatePart {
    /// The datepart an uppercase `text` names.
    fn of(text: &str) -> Option<Self> {
        match text {
            "YEAR" => Some(Self::Year),
            "QUARTER" => Some(Self::Quarter),
            "MONTH" => Some(Self::Month),
            "DAY" => Some(Self::Day),
            "HOUR" => Some(Self::Hour),
            "MINUTE" => Some(Self::Minute),
            "SECOND" => Some(Self::Second),
            _ => None,
        }
    }

    /// The uppercase text of the datepart.
    const fn name(self) -> &'static str {
        match self {
            Self::Year => "YEAR",
            Self::Quarter => "QUARTER",
            Self::Month => "MONTH",
            Self::Day => "DAY",
            Self::Hour => "HOUR",
            Self::Minute => "MINUTE",
            Self::Second => "SECOND",
        }
    }
}
