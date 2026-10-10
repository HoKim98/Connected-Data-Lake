//! Every constant this crate defines.

/// The width of one throughput bin, in nanoseconds.
pub(crate) const BIN_NS: u64 = 100_000_000;

/// The seconds one capture-round ledger charges: zero up to the length of
/// one round.
pub(crate) const CODING_SECONDS: ::core::ops::RangeInclusive<f64> =
    0.0..=::lakehouse_q6_dossier::consts::ROUND_SECONDS;

/// Bytes in one gibibyte.
pub(crate) const GIB: f64 = 1_073_741_824.0;

/// Bytes in one kibibyte.
pub(crate) const KIB: f64 = 1024.0;

/// Nanoseconds in one second.
pub(crate) const NSEC_PER_SEC: f64 =
    ::lakehouse_q6_dossier::consts::NSEC_PER_SEC as f64;

/// The two-sided 95% Student t quantile at five degrees of freedom.
pub(crate) const T_975_DF5: f64 = 2.570_581_835_636_314;

/// Constants of [`crate::multi_cell`].
pub(crate) mod multi_cell {
    /// The cells of the bandwidth sweep and the records each one holds.
    pub(crate) const CELLS: [(&str, usize); 5] = [
        ("fabric", 15),
        ("loaded", 12),
        ("1g", 15),
        ("250m", 15),
        ("100m", 15),
    ];

    /// The registered throughput ceiling, in bits per second.
    pub(crate) const CEILING_BPS: f64 = 6_300_000_000.0;

    /// The canonical Q6 revenue every record answers.
    pub(crate) const EXPECTED_SCALAR: &str = "123304268884637";

    /// The fabric gate: 80% of the ceiling, in bits per second.
    pub(crate) const FABRIC_GATE_BPS: f64 = CEILING_BPS * 0.80;

    /// The line-rate gate of the core scenario, in bits per second.
    pub(crate) const LINE_RATE_GATE_BPS: f64 = 11_250_000_000.0;

    /// The schema the published analysis names.
    pub(crate) const SCHEMA: &str = "lakehouse.r11-analysis.v1";

    /// The service-share gate: 85% of the ceiling, in bits per second.
    pub(crate) const SERVICE_SHARE_GATE_BPS: f64 = CEILING_BPS * 0.85;

    /// The storage gate: 85% of the ceiling, in bits per second.
    pub(crate) const STORAGE_GATE_BPS: f64 = CEILING_BPS * 0.85;
}

/// Constants of [`crate::vet`].
pub(crate) mod vet {
    /// The isolation flags of the network, each one false: a Service, SNAT
    /// and DNAT on the measured path.
    pub(crate) const ISOLATION_FLAGS: [&str; 3] =
        ["service_used", "snat_observed", "dnat_observed"];

    /// The network fields the frozen config, the admitted opening gate and
    /// the opening-gate dossier carry alike.
    pub(crate) const NETWORK_FIELDS: [&str; 9] = [
        "client_pod_ip",
        "storage_pod_ip",
        "s3_endpoint",
        "result_return_endpoint",
        "counter_interface",
        "counter_ifindex",
        "host_route_output_interface",
        "host_master_interface",
        "host_master_link_speed_bps",
    ];

    /// The pointers of the logical operation every path shares.
    pub(crate) const OPERATION_FIELDS: [&str; 6] = [
        "/operation/logical_operation_id",
        "/operation/query_parameters",
        "/operation/projection",
        "/operation/predicate",
        "/operation/aggregate",
        "/operation/result_type",
    ];

    /// The pointers of the fixed scan plan.
    pub(crate) const PLAN_FIELDS: [&str; 7] = [
        "/plan/snapshot_id",
        "/plan/schema_id",
        "/plan/partition_spec_id",
        "/plan/planned_files",
        "/plan/projected_columns",
        "/plan/query_parameters",
        "/plan/expected_storage_input_sequence",
    ];
}
