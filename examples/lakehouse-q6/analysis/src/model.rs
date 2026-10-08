use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub fn client_node() -> &'static str {
    static VALUE: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| wasm_direct_example_base::setting("Q6_CLIENT_NODE").expect("configure Q6_CLIENT_NODE in .env"));
    VALUE.as_str()
}
pub fn storage_node() -> &'static str {
    static VALUE: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| wasm_direct_example_base::setting("Q6_STORAGE_NODE").expect("configure Q6_STORAGE_NODE in .env"));
    VALUE.as_str()
}
pub const BIN_NS: u64 = 100_000_000;
pub const MAX_SAMPLE_GAP_NS: u64 = 250_000_000;
pub const T_975_DF5: f64 = 2.570_581_835_636_314;
pub const GIB: f64 = 1_073_741_824.0;
pub const NSEC_PER_SEC: f64 = 1_000_000_000.0;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunRow {
    pub global_order: u32,
    pub record_id: String,
    pub experiment: String,
    pub cycle: u32,
    pub position: u32,
    pub path: String,
    #[serde(deserialize_with = "empty_u32")]
    pub max_in_flight_depth: Option<u32>,
    pub warmup_id: String,
}

fn empty_u32<'de, D>(deserializer: D) -> Result<Option<u32>, D::Error>
where
    D: ::serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    if value.is_empty() {
        Ok(None)
    } else {
        value.parse().map(Some).map_err(::serde::de::Error::custom)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sample {
    pub sequence: u64,
    pub monotonic_ns: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct AdmittedRecord {
    pub row: RunRow,
    pub warmup_completed_ns: u64,
    pub timed_process_started_ns: u64,
    pub measurement_start_ns: u64,
    pub measurement_end_ns: u64,
    pub elapsed_ns: u64,
    pub traffic_bytes: u64,
    pub samples: Vec<Sample>,
    pub scalar: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Estimate {
    pub n: usize,
    pub mean: f64,
    pub sample_sd_ddof1: f64,
    pub ci95_low: f64,
    pub ci95_high: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Condition {
    pub experiment: String,
    pub path: String,
    pub traffic_bytes: Estimate,
    pub elapsed_ns: Estimate,
}

#[derive(Clone, Debug, Serialize)]
pub struct ExactSignFlip {
    pub alternative: &'static str,
    pub ties_included: bool,
    pub numerator: u32,
    pub denominator: u32,
    pub probability: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct PairedContrast {
    pub name: String,
    pub unit: String,
    pub cycle_order: Vec<u32>,
    pub differences: Vec<String>,
    pub estimate: Estimate,
    pub exact_one_sided_sign_flip: Option<ExactSignFlip>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Reductions {
    pub complete_traffic_fraction: f64,
    pub complete_elapsed_fraction: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_offloading_traffic_fraction: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_scheduling_elapsed_fraction: Option<f64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Gates {
    pub all_scalars_equal: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bc_operation_identity: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offload_operation_identity: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub core_traffic_ratio_c_over_b: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub core_traffic_guard_at_most_1_01: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub core_elapsed_probability_below_0_05: Option<bool>,
    pub practical_traffic_probability_below_0_025: bool,
    pub practical_elapsed_probability_below_0_025: bool,
    pub complete_acceleration_admitted: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct TracePoint {
    pub bin_index: usize,
    pub start_ns: u64,
    pub end_ns: u64,
    pub mean_gbps: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Trace {
    pub bin_width_ns: u64,
    pub longest_practical_elapsed_ns: u64,
    pub zero_padded_through_ns: u64,
    pub paths: BTreeMap<String, Vec<TracePoint>>,
}

#[derive(Debug, Serialize)]
pub struct RecordSummary {
    pub global_order: u32,
    pub record_id: String,
    pub experiment: String,
    pub cycle: u32,
    pub position: u32,
    pub path: String,
    pub elapsed_ns: u64,
    pub traffic_bytes: u64,
}

#[derive(Debug, Serialize)]
pub struct Analysis {
    pub schema_version: &'static str,
    pub source_capture_schema_version: &'static str,
    pub source_capture_created_at_utc: String,
    pub source_capture_admitted: bool,
    pub run_sheet_row_count: usize,
    pub records: Vec<RecordSummary>,
    pub conditions: Vec<Condition>,
    pub paired_contrasts: Vec<PairedContrast>,
    pub reductions: Reductions,
    pub gates: Gates,
    pub practical_bandwidth: Trace,
}

#[derive(Debug)]
pub struct CaptureInfo {
    pub created_at_utc: String,
    pub rounds: BTreeMap<String, CaptureRound>,
    pub resource_final_observed_monotonic_ns: u64,
    pub environment_final_observed_monotonic_ns: u64,
}

#[derive(Clone, Debug)]
pub struct CaptureRound {
    pub phase: String,
    pub ledger_path: String,
    pub start_monotonic_seconds: f64,
    pub end_monotonic_seconds: f64,
    pub coding_charge_seconds: f64,
    pub exempt_experiment_runtime_seconds: f64,
}

#[derive(Clone, Debug)]
pub struct FrozenOracle {
    pub scalar: String,
    pub engine: Value,
    pub plan: Value,
    pub common_operation: Value,
    pub route: Value,
    pub published_monotonic_ns: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangeEntry {
    pub ordinal: u64,
    pub file: String,
    pub offset_bytes: u64,
    pub length_bytes: u64,
}
