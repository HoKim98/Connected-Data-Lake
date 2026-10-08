//! The generated relations of placement-cost written as Parquet files.
//!
//! Each file holds a nullable `Int64` key column and a `Decimal128(15, 2)`
//! value column, the column types of TPC-H's `l_orderkey` and
//! `l_extendedprice`. A row's value is the unscaled coefficient, so the file
//! carries the generated integers unchanged and the rows follow the
//! relation's identity order.

use std::{fmt::Display, path::Path, sync::Arc};

use ::arrow_array::{ArrayRef, Decimal128Array, Int64Array, RecordBatch};
use ::arrow_schema::{DataType, Field, Schema, SchemaRef};
use ::parquet::arrow::ArrowWriter;
use ::wasm_direct_core::{error::error, result::Result};
use ::wasm_direct_example_placement_cost_guest::{
    engine::{Row, Table},
    files,
};

use crate::consts::{BATCH_ROWS, PRECISION, SCALE};

/// Answers the result of one Arrow or Parquet call.
fn columnar<T, E: Display>(result: ::core::result::Result<T, E>) -> Result<T> {
    result.map_err(|failure| error!(InvalidData, "{failure}"))
}

/// The record batch of the buffered rows; the buffers keep their capacity.
fn batch(
    schema: &SchemaRef,
    keys: &mut Vec<Option<i64>>,
    values: &mut Vec<i128>,
) -> Result<RecordBatch> {
    let keys: Int64Array = keys.drain(..).collect();
    let values = columnar(
        Decimal128Array::from_iter_values(values.drain(..))
            .with_precision_and_scale(PRECISION, SCALE),
    )?;
    let columns: Vec<ArrayRef> = vec![Arc::new(keys), Arc::new(values)];
    columnar(RecordBatch::try_new(Arc::clone(schema), columns))
}

/// Publishes the rows of `table` as a new Parquet file at `path` with the
/// columns `key` and `value`.
pub(crate) fn write(
    path: &Path,
    table: &Table,
    key: &str,
    value: &str,
) -> Result<()> {
    let schema = Arc::new(Schema::new(vec![
        Field::new(key, DataType::Int64, true),
        Field::new(value, DataType::Decimal128(PRECISION, SCALE), false),
    ]));
    files::publish(path, |out| {
        let mut writer =
            columnar(ArrowWriter::try_new(out, Arc::clone(&schema), None))?;
        let mut keys = Vec::with_capacity(BATCH_ROWS);
        let mut values = Vec::with_capacity(BATCH_ROWS);
        for &Row { key, value, .. } in table.rows() {
            keys.push(key.map(u64::cast_signed));
            values.push(i128::from(value));
            if keys.len() == BATCH_ROWS {
                columnar(writer.write(&batch(
                    &schema,
                    &mut keys,
                    &mut values,
                )?))?;
            }
        }
        if !keys.is_empty() {
            columnar(writer.write(&batch(&schema, &mut keys, &mut values)?))?;
        }
        columnar(writer.close()).map(drop)
    })
}
