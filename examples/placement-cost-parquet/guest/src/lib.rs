//! Parquet input of the placement-cost example: two columns of each relation
//! projected into one PCD1 snapshot.
//!
//! A [`Projection`] names the Parquet files of one relation, its key column
//! and its value column. [`rows`] streams the projected rows of one relation
//! in file order, one record batch at a time, and [`import`] writes the left
//! relation and then the right one into a snapshot at
//! [`Header::INITIAL`](wasm_direct_example_placement_cost_guest::engine::Header::INITIAL),
//! so a relation larger than memory passes through one batch.
//!
//! Row identities count from zero within each relation and continue across
//! its files. A key column is `Int32`, `Int64`, `UInt32`, `UInt64` or a
//! `Decimal128` of scale zero; a NULL key stays NULL and matches zero rows,
//! and a signed key maps onto the engine's unsigned label bijectively. A
//! value column is one of those integers or a `Decimal128` of any scale,
//! whose unscaled coefficient becomes the row value; every file of one
//! relation shares that scale, a NULL value is an error and so is a value
//! beyond 64 bits. A joined value carries the sum of both scales.

mod column;
mod consts;
mod import;

pub use self::import::{Imported, Projected, Projection, import, rows};
