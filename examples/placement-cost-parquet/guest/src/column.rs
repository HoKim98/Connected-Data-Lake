//! One Arrow column read as signed 64-bit integers.

use alloc::vec::Vec;
use core::fmt::Display;

use arrow_array::{
    Array,
    cast::AsArray,
    types::{Decimal128Type, Int32Type, Int64Type, UInt32Type, UInt64Type},
};
use arrow_schema::DataType;
use wasm_direct_core::{error::bail, result::Result};

/// Answers the decimal scale of a column of `data_type`; an integer column
/// carries scale zero.
pub(crate) fn scale(data_type: &DataType) -> Result<i8> {
    match *data_type {
        DataType::Int32
        | DataType::Int64
        | DataType::UInt32
        | DataType::UInt64 => Ok(0),
        DataType::Decimal128(_, scale) => Ok(scale),
        ref other => bail!(
            InvalidData,
            "column type {other}: an integer or a 128-bit decimal",
        ),
    }
}

/// Answers `value` as a signed 64-bit integer.
fn narrow<T: Copy + Display + TryInto<i64>>(value: T) -> Result<i64> {
    match value.try_into() {
        Ok(narrowed) => Ok(narrowed),
        Err(_) => bail!(InvalidData, "{value} spans more than 64 signed bits"),
    }
}

/// Fills `values` with the entries of `array`, NULL as `None`.
pub(crate) fn widen(
    array: &dyn Array,
    values: &mut Vec<Option<i64>>,
) -> Result<()> {
    values.clear();
    match array.data_type() {
        DataType::Int32 => values.extend(
            array
                .as_primitive::<Int32Type>()
                .iter()
                .map(|value| value.map(i64::from)),
        ),
        DataType::Int64 => {
            values.extend(array.as_primitive::<Int64Type>().iter());
        }
        DataType::UInt32 => values.extend(
            array
                .as_primitive::<UInt32Type>()
                .iter()
                .map(|value| value.map(i64::from)),
        ),
        DataType::UInt64 => {
            for value in array.as_primitive::<UInt64Type>().iter() {
                values.push(value.map(narrow).transpose()?);
            }
        }
        DataType::Decimal128(..) => {
            for value in array.as_primitive::<Decimal128Type>().iter() {
                values.push(value.map(narrow).transpose()?);
            }
        }
        other => bail!(
            InvalidData,
            "column type {other}: an integer or a 128-bit decimal",
        ),
    }
    Ok(())
}
