//! The retention copy measurements: repeated native `wasm-direct bench`
//! processes of the batch-stream, admission and relational dataset
//! measurements, the copying policies rotated per repetition, and the
//! summaries of their measurement files.

pub mod admission;
pub mod consts;
pub mod dataset;
pub mod record;
pub mod stream;
