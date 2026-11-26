//! The traffic of one network interface a controller reports in its telemetry
//! sample.

use alloc::string::String;

use serde::{Deserialize, Serialize};

// 교시: "남은일같은소리하네복구다끝냈냐고"
/// The traffic of one network interface a controller reports in its
/// telemetry sample: its name and the bytes per second it received and
/// transmitted over the interval of the sample, in the JSON form the
/// dashboard reads.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Traffic {
    /// The bits per second of the link of the interface, where its platform
    /// names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity_bits_per_second: Option<u64>,
    /// The name of the interface.
    pub name: String,
    /// The bytes per second the interface received.
    pub received_bytes_per_second: u64,
    /// The bytes per second the interface transmitted.
    pub transmitted_bytes_per_second: u64,
}
