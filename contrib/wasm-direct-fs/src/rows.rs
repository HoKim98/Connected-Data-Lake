//! Row files: what a runtime records beside the stats of the filesystem
//! (`telemetry/`, `usage/`), one immutable Parquet file per publish under
//! `<area>/date=YYYY-MM-DD/<HHMMSS>-<micros>-<token>.parquet`.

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
}

impl Values {
    /// The number of rows the column holds.
    pub fn len(&self) -> usize {
        match self {
            Self::Text(values) => values.len(),
            Self::Integer(values) | Self::Micros(values) => values.len(),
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
        }
    }

    fn column(&self) -> Column<'_> {
        match self {
            Self::Text(values) => Column::Text(values.clone()),
            Self::Integer(values) | Self::Micros(values) => {
                Column::Numbers(values)
            }
        }
    }
}

impl Filesystem {
    /// Publishes `columns` as one row file under `area` and answers its
    /// name. Every column holds the same number of rows, and the file is a
    /// plain fs file, so `list`, `columns` and `read_column` serve it.
    pub async fn publish_rows(
        &self,
        area: &str,
        columns: &[(&str, Values)],
    ) -> Result<String> {
        let rows = columns.first().map_or(0, |(_, values)| values.len());
        if rows == 0 || columns.iter().any(|(_, values)| values.len() != rows) {
            bail!(InvalidInput, "row columns of unequal or zero length");
        }
        let at = clock::micros().await?;
        let (date, time) = clock::civil(at);
        let token = clock::token().await?;
        let name = format!(
            "{area}/date={date}/{time}-{:06}-{token}.parquet",
            at.rem_euclid(1_000_000)
        );
        let schema: Vec<(&str, Kind)> = columns
            .iter()
            .map(|(column, values)| (*column, values.kind()))
            .collect();
        let encoded: Vec<Column<'_>> =
            columns.iter().map(|(_, values)| values.column()).collect();
        let bytes = parquet::encode(&schema, &encoded, rows);
        self.write_if(&name, &bytes, None).await?;
        Ok(name)
    }
}
