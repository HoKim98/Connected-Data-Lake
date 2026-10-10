//! The relations placement-cost generates, written as Parquet bytes.
//!
//! Left row `i` carries key `i % keys`, NULL on every 97th row, and value
//! `i % 1000`; right row `i` carries key `i % keys` and value `1 + i % 7`.
//! Each file holds a nullable `Int64` key column and a `Decimal128(15, 2)`
//! value column, the column types of TPC-H's `l_orderkey` and
//! `l_extendedprice`; a row's value is the unscaled coefficient, so the file
//! carries the generated integers unchanged.

use std::{fmt::Display, sync::Arc};

use arrow_array::{ArrayRef, Decimal128Array, Int64Array, RecordBatch};
use arrow_schema::{DataType, Field, Schema};
use parquet::arrow::ArrowWriter;
use wasm_direct_core::{error::error, result::Result};

use crate::consts::{
    NULL_EVERY, PRECISION, RIGHT_VALUE_MODULUS, SCALE, VALUE_MODULUS,
};

/// One generated relation, column by column.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Relation {
    /// The keys; `None` is NULL.
    keys: Vec<Option<i64>>,
    /// The unscaled values.
    values: Vec<i128>,
}

/// Answers `value` as a signed 64-bit integer.
fn signed(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// Answers the result of one Arrow or Parquet call.
fn columnar<T, E: Display>(result: core::result::Result<T, E>) -> Result<T> {
    result.map_err(|failure| error!(InvalidData, "{failure}"))
}

/// Answers the left relation of `rows` rows over `keys` keys.
pub(crate) fn left(rows: u64, keys: u64) -> Relation {
    let keys = keys.max(1);
    Relation {
        keys: (0..rows)
            .map(|id| {
                (!(id + 1).is_multiple_of(NULL_EVERY))
                    .then_some(signed(id % keys))
            })
            .collect(),
        values: (0..rows).map(|id| i128::from(id % VALUE_MODULUS)).collect(),
    }
}

/// Answers the right relation of `rows` rows over `keys` keys.
pub(crate) fn right(rows: u64, keys: u64) -> Relation {
    let keys = keys.max(1);
    Relation {
        keys: (0..rows).map(|id| Some(signed(id % keys))).collect(),
        values: (0..rows)
            .map(|id| i128::from(1 + id % RIGHT_VALUE_MODULUS))
            .collect(),
    }
}

impl Relation {
    /// Answers the Parquet file of this relation with the columns `key` and
    /// `value`.
    pub(crate) fn parquet(&self, key: &str, value: &str) -> Result<Vec<u8>> {
        let schema = Arc::new(Schema::new(Vec::from([
            Field::new(key, DataType::Int64, true),
            Field::new(value, DataType::Decimal128(PRECISION, SCALE), false),
        ])));
        let keys: ArrayRef =
            Arc::new(self.keys.iter().copied().collect::<Int64Array>());
        let values: ArrayRef = Arc::new(columnar(
            Decimal128Array::from_iter_values(self.values.iter().copied())
                .with_precision_and_scale(PRECISION, SCALE),
        )?);
        let batch = columnar(RecordBatch::try_new(
            Arc::clone(&schema),
            Vec::from([keys, values]),
        ))?;
        let mut writer =
            columnar(ArrowWriter::try_new(Vec::new(), schema, None))?;
        columnar(writer.write(&batch))?;
        columnar(writer.into_inner())
    }
}
