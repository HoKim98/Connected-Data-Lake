//! Row files: what a runtime records beside the stats of the filesystem
//! (`telemetry/`, `usage/`), one immutable Parquet file per publish under
//! `<area>/date=YYYY-MM-DD/<HHMMSS>-<micros>-<token>.parquet`, and the same
//! Parquet layout for a caller that stores the file under its own name.

use alloc::{format, string::String, vec::Vec};

use wasm_direct_core::{error::bail, result::Result};

use crate::{
    Filesystem, clock,
    parquet::{self, Column, Kind},
};

/// The values of one column of a row file, one per row.
#[derive(Clone, Debug)]
pub enum Values {
    /// UTF-8 texts.
    Text(Vec<String>),
    /// Signed 64-bit integers.
    Integer(Vec<i64>),
    /// Instants in microseconds since the epoch (UTC).
    Micros(Vec<i64>),
    /// Days since the epoch (UTC), a `DATE` column.
    Date(Vec<i32>),
    /// Fixed-point numbers of `precision` digits, `scale` of them
    /// fractional, a `DECIMAL` column of unscaled values.
    Decimal {
        values: Vec<i64>,
        scale: i32,
        precision: i32,
    },
}

impl Values {
    /// The number of rows the column holds.
    pub fn len(&self) -> usize {
        match self {
            Self::Text(values) => values.len(),
            Self::Integer(values)
            | Self::Micros(values)
            | Self::Decimal { values, .. } => values.len(),
            Self::Date(values) => values.len(),
        }
    }

    /// Whether the column holds zero rows.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    const fn kind(&self) -> Kind {
        match self {
            Self::Text(_) => Kind::Text,
            Self::Integer(_) => Kind::Integer,
            Self::Micros(_) => Kind::Micros,
            Self::Date(_) => Kind::Date,
            &Self::Decimal {
                scale, precision, ..
            } => Kind::Decimal { scale, precision },
        }
    }

    fn column(&self) -> Column<'_> {
        match self {
            Self::Text(values) => Column::Text(values),
            Self::Integer(values)
            | Self::Micros(values)
            | Self::Decimal { values, .. } => Column::Numbers(values),
            Self::Date(values) => Column::Words(values),
        }
    }
}

/// Encodes `columns` as one Parquet file: one row group, required columns,
/// PLAIN pages and the UNCOMPRESSED codec, the layout `columns` and
/// `read_column` serve. Every column holds the same nonzero number of rows.
pub fn encode_rows(columns: &[(impl AsRef<str>, Values)]) -> Result<Vec<u8>> {
    let rows = columns.first().map_or(0, |(_, values)| values.len());
    if rows == 0 || columns.iter().any(|(_, values)| values.len() != rows) {
        bail!(InvalidInput, "row columns of unequal or zero length");
    }
    let schema: Vec<(&str, Kind)> = columns
        .iter()
        .map(|(column, values)| (column.as_ref(), values.kind()))
        .collect();
    let encoded: Vec<Column<'_>> =
        columns.iter().map(|(_, values)| values.column()).collect();
    Ok(parquet::encode(&schema, &encoded, rows))
}

impl Filesystem {
    /// Publishes `columns` as one row file under `area` and answers its
    /// name. Every column holds the same number of rows, and the file is a
    /// plain fs file, so `list`, `columns` and `read_column` serve it.
    pub async fn publish_rows(
        &self,
        area: &str,
        columns: &[(impl AsRef<str>, Values)],
    ) -> Result<String> {
        let bytes = encode_rows(columns)?;
        let at = clock::micros().await?;
        let (date, time) = clock::civil(at);
        let token = clock::token().await?;
        let name = format!(
            "{area}/date={date}/{time}-{:06}-{token}.parquet",
            at.rem_euclid(1_000_000)
        );
        self.write_if(&name, &bytes, None).await?;
        Ok(name)
    }
}
