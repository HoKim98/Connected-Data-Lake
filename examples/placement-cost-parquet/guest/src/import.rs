//! The import request and its answer, and with `works` the import itself.
//!
//! Row identities count from zero within each relation and continue across
//! its files. A key column is `Int32`, `Int64`, `UInt32`, `UInt64` or a
//! `Decimal128` of scale zero; a NULL key stays NULL and pairs with zero
//! rows, and a signed key maps onto the unsigned engine key one to one. A
//! value column is one of those integers or a `Decimal128` of any scale,
//! whose unscaled coefficient becomes the row value; every file of one
//! relation shares that scale. A joined value carries the sum of both
//! scales.

use alloc::{string::String, vec::Vec};

use serde::{Deserialize, Serialize};

/// One relation of an import: its stored Parquet files and the two columns
/// it projects.
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
)]
pub struct Projection {
    /// The stored Parquet files under the root, in the order their rows
    /// take identities.
    pub files: Vec<String>,
    /// The join key column.
    pub key: String,
    /// The value column.
    pub value: String,
}

/// One import, as a runner hands it over standard input.
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
)]
pub struct Request {
    /// The wasm-direct-fs root of every file.
    pub root: String,
    /// The left relation.
    pub left: Projection,
    /// The right relation.
    pub right: Projection,
    /// The stored snapshot the import writes, under the root.
    pub output: String,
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
    Serialize,
    Deserialize,
)]
pub struct Imported {
    /// The stored snapshot.
    pub output: String,
    /// The left relation.
    pub left: Projected,
    /// The right relation.
    pub right: Projected,
    /// The decimal scale of one joined value.
    pub product_scale: i16,
    /// Bytes of the snapshot.
    pub bytes: u64,
}

#[cfg(feature = "works")]
pub use self::run::import;

/// The import over wasm-direct-fs.
#[cfg(feature = "works")]
mod run {
    use alloc::{string::String, vec::Vec};
    use core::fmt::Display;

    use bytes::Bytes;
    use parquet::arrow::{
        ProjectionMask, arrow_reader::ParquetRecordBatchReaderBuilder,
    };
    use wasm_direct_core::{
        error::{bail, error},
        result::Result,
    };
    use wasm_direct_example_placement_cost_guest::{
        engine::{Row, Side},
        snapshot::Writer,
    };
    use wasm_direct_fs::Filesystem;

    use crate::{
        column,
        consts::{BATCH_ROWS, IMPORT_MINIMUM, IMPORT_SEQUENCE},
    };

    use super::{Imported, Projected, Projection, Request};

    /// Answers the result of one Arrow or Parquet call.
    fn columnar<T, E: Display>(
        result: core::result::Result<T, E>,
    ) -> Result<T> {
        result.map_err(|failure| error!(InvalidData, "{failure}"))
    }

    /// Writes every row of `projection` into `writer` as rows of `side`
    /// and answers their count and scale.
    async fn project(
        filesystem: &Filesystem,
        projection: &Projection,
        side: Side,
        writer: &mut Writer,
    ) -> Result<Projected> {
        let mut projected = Projected::default();
        let mut scale = None;
        let mut keys = Vec::with_capacity(BATCH_ROWS);
        let mut values = Vec::with_capacity(BATCH_ROWS);
        for name in &projection.files {
            let bytes = Bytes::from(filesystem.read(name).await?);
            let builder =
                columnar(ParquetRecordBatchReaderBuilder::try_new(bytes))?;
            let schema = builder.schema();
            let key = columnar(schema.index_of(&projection.key))?;
            let value = columnar(schema.index_of(&projection.value))?;
            if column::scale(schema.field(key).data_type())? != 0 {
                bail!(
                    InvalidData,
                    "{name}: the key column {} holds whole numbers",
                    projection.key,
                )
            }
            let file_scale = column::scale(schema.field(value).data_type())?;
            if scale.is_some_and(|scale| scale != file_scale) {
                bail!(
                    InvalidData,
                    "{name}: every file of one relation shares one value \
                     scale",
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
                    bail!(InvalidData, "{name}: the projected columns")
                };
                column::widen(key_column.as_ref(), &mut keys)?;
                column::widen(value_column.as_ref(), &mut values)?;
                for (&key, &value) in keys.iter().zip(&values) {
                    let value = value.ok_or_else(|| {
                        error!(
                            InvalidData,
                            "{name}: the value column {} holds a value in \
                             every row",
                            projection.value,
                        )
                    })?;
                    writer.row(
                        side,
                        &Row {
                            id: projected.rows,
                            key: key.map(i64::cast_unsigned),
                            value,
                        },
                    );
                    projected.rows = projected.rows.saturating_add(1);
                }
            }
        }
        projected.scale = scale.unwrap_or_default();
        Ok(projected)
    }

    /// Imports both relations of `request` into its stored snapshot.
    pub async fn import(request: &Request) -> Result<Imported> {
        let filesystem = Filesystem::new(String::from(&*request.root).leak());
        let mut writer = Writer::new(IMPORT_SEQUENCE, IMPORT_MINIMUM);
        let left = project(&filesystem, &request.left, Side::Left, &mut writer)
            .await?;
        let right =
            project(&filesystem, &request.right, Side::Right, &mut writer)
                .await?;
        let bytes = writer.finish();
        filesystem.write(&request.output, &bytes).await?;
        ::wasm_direct_core::tracing::info!(
            output = %request.output,
            left = left.rows,
            right = right.rows,
            "imported both relations"
        );
        Ok(Imported {
            output: request.output.clone(),
            left,
            right,
            product_scale: i16::from(left.scale) + i16::from(right.scale),
            bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        })
    }
}
