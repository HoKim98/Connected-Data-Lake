//! Parquet relations streamed into one snapshot.

use std::{
    fmt::Display,
    fs::File,
    path::{Path, PathBuf},
};

use ::parquet::arrow::{
    ProjectionMask, arrow_reader::ParquetRecordBatchReaderBuilder,
};
use ::serde::{Deserialize, Serialize};
use ::wasm_direct_core::{
    error::{bail, error},
    result::Result,
};
use ::wasm_direct_example_placement_cost_guest::{
    engine::{Header, Row, Side},
    files, snapshot,
};

use crate::{column, consts::BATCH_ROWS};

/// One relation of an import: its Parquet files and the two columns it
/// projects.
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
pub struct Projection {
    /// The Parquet files, in the order their rows take identities.
    pub files: Vec<PathBuf>,
    /// The join key column.
    pub key: String,
    /// The value column.
    pub value: String,
}

/// What one relation imported.
#[derive(
    Copy,
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
pub struct Projected {
    /// Rows the relation holds.
    pub rows: u64,
    /// The decimal scale of its values.
    pub scale: i8,
}

/// What one import wrote.
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
pub struct Imported {
    /// The snapshot file.
    pub output: PathBuf,
    /// The left relation.
    pub left: Projected,
    /// The right relation.
    pub right: Projected,
    /// The decimal scale of one joined value.
    pub product_scale: i16,
    /// Bytes of the snapshot.
    pub bytes: u64,
}

/// Answers the result of one Arrow or Parquet call.
fn columnar<T, E: Display>(result: ::core::result::Result<T, E>) -> Result<T> {
    result.map_err(|failure| error!(InvalidData, "{failure}"))
}

/// Streams every row of `projection` to `emit` and answers its count and
/// scale.
pub fn rows(
    projection: &Projection,
    mut emit: impl FnMut(Row) -> Result<()>,
) -> Result<Projected> {
    let mut projected = Projected::default();
    let mut scale = None;
    let mut keys = Vec::with_capacity(BATCH_ROWS);
    let mut values = Vec::with_capacity(BATCH_ROWS);
    for path in &projection.files {
        let builder = columnar(ParquetRecordBatchReaderBuilder::try_new(
            File::open(path)?,
        ))?;
        let schema = builder.schema();
        let key = columnar(schema.index_of(&projection.key))?;
        let value = columnar(schema.index_of(&projection.value))?;
        if column::scale(schema.field(key).data_type())? != 0 {
            bail!(
                InvalidData,
                "{}: key column {} carries a fraction",
                path.display(),
                projection.key,
            )
        }
        let file_scale = column::scale(schema.field(value).data_type())?;
        if scale.is_some_and(|scale| scale != file_scale) {
            bail!(
                InvalidData,
                "{}: value scale {file_scale} after {scale:?}",
                path.display(),
            )
        }
        scale = Some(file_scale);

        let mask =
            ProjectionMask::roots(builder.parquet_schema(), [key, value]);
        let reader = columnar(
            builder
                .with_projection(mask)
                .with_batch_size(BATCH_ROWS)
                .build(),
        )?;
        for batch in reader {
            let batch = columnar(batch)?;
            let (Some(key_column), Some(value_column)) = (
                batch.column_by_name(&projection.key),
                batch.column_by_name(&projection.value),
            ) else {
                bail!(InvalidData, "{}: projected columns", path.display())
            };
            column::widen(key_column.as_ref(), &mut keys)?;
            column::widen(value_column.as_ref(), &mut values)?;
            for (&key, &value) in keys.iter().zip(&values) {
                let Some(value) = value else {
                    bail!(
                        InvalidData,
                        "{}: NULL in value column {}",
                        path.display(),
                        projection.value,
                    )
                };
                emit(Row {
                    id: projected.rows,
                    key: key.map(i64::cast_unsigned),
                    value,
                })?;
                projected.rows = projected.rows.saturating_add(1);
            }
        }
        ::wasm_direct_core::tracing::debug!(
            path = %path.display(),
            rows = projected.rows,
            "projected one Parquet file",
        );
    }
    projected.scale = scale.unwrap_or_default();
    Ok(projected)
}

/// Publishes the snapshot of `left` and `right` as a new file at `output`.
pub fn import(
    output: &Path,
    left: &Projection,
    right: &Projection,
) -> Result<Imported> {
    let (left, right, metadata) = files::publish(output, |out| {
        let mut writer = snapshot::Writer::new(out, Header::INITIAL)?;
        let left = rows(left, |row| writer.row(Side::Left, &row))?;
        let right = rows(right, |row| writer.row(Side::Right, &row))?;
        Ok((left, right, writer.finish()?))
    })?;
    Ok(Imported {
        output: output.to_path_buf(),
        left,
        right,
        product_scale: i16::from(left.scale) + i16::from(right.scale),
        bytes: metadata.bytes(),
    })
}
