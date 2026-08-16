use alloc::{format, string::String};

use polyasm_compiler::RegionTelemetryIdentity;

pub fn host_identity(
    identity: Option<polyasm_compiler::ModuleDigest>,
) -> String {
    identity
        .map(|identity| format!("{identity}"))
        .unwrap_or_else(|| String::from("None"))
}

pub struct RegionTelemetryFields {
    pub artifact: String,
    pub block: String,
    pub function: String,
    pub host: String,
    pub input_bytes_per_query: String,
    pub output_bytes_per_query: String,
    pub queries: String,
}

pub fn region_telemetry_fields(
    region: Option<&RegionTelemetryIdentity>,
) -> RegionTelemetryFields {
    match region {
        Some(region) => RegionTelemetryFields {
            artifact: format!("{}", region.artifact),
            block: format!("{}", region.block),
            function: format!("{}", region.function),
            host: format!("{}", region.host),
            input_bytes_per_query: format!(
                "{}",
                region.workload.input_bytes_per_query
            ),
            output_bytes_per_query: format!(
                "{}",
                region.workload.output_bytes_per_query
            ),
            queries: format!("{}", region.workload.queries),
        },
        None => RegionTelemetryFields {
            artifact: String::from("None"),
            block: String::from("None"),
            function: String::from("None"),
            host: String::from("None"),
            input_bytes_per_query: String::from("None"),
            output_bytes_per_query: String::from("None"),
            queries: String::from("None"),
        },
    }
}
