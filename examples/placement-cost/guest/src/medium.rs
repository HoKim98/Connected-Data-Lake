//! What carries one framed payload from its sender to its receiver.

use serde::{Deserialize, Serialize};

/// The medium of every movement of one measurement.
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
#[cfg_attr(feature = "clap", derive(::clap::ValueEnum))]
#[serde(rename_all = "snake_case")]
pub enum Medium {
    /// The receiver copies the payload out of the sender's memory.
    #[default]
    Memory,
    /// The sender writes the payload as one wasm-direct-fs file and the
    /// receiver reads it back.
    Store,
}
