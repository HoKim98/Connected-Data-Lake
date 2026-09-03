use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::BufReader,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use chrono::{DateTime, Utc};
use indis26_lakehouse_q6_evidence::FROZEN_ENVIRONMENT_IDENTITIES;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::model::{
    AdmittedRecord, BIN_NS, CLIENT_NODE, CaptureInfo, CaptureRound,
    FrozenOracle, MAX_SAMPLE_GAP_NS, RangeEntry, RunRow, STORAGE_NODE, Sample,
};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum CaptureDesign {
    LegacyR09,
    OffloadR10,
}

#[derive(Copy, Clone)]
struct DesignSpec {
    namespace: &'static str,
    pvc: &'static str,
    rejected_prior_resources: &'static [&'static str],
    oracle_result_return_depth: u64,
    unique_records_check: &'static str,
    operation_identity_check: &'static str,
}

fn capture_design(row_count: usize) -> Result<CaptureDesign> {
    match row_count {
        30 => Ok(CaptureDesign::LegacyR09),
        12 => Ok(CaptureDesign::OffloadR10),
        _ => bail!("run sheet must contain exactly 30 legacy or 12 r10 rows"),
    }
}

fn design_spec(design: CaptureDesign) -> DesignSpec {
    match design {
        CaptureDesign::LegacyR09 => DesignSpec {
            namespace: "indis26-lakehouse-q6-20260724-r09",
            pvc: "iceberg-q6-sf100-r09",
            rejected_prior_resources: &[
                "iceberg-q6-sf100-r03",
                "iceberg-q6-sf100-r05",
                "iceberg-q6-sf100-r08",
            ],
            oracle_result_return_depth: 1,
            unique_records_check: "thirty_unique_records",
            operation_identity_check: "bc_operation_identity",
        },
        CaptureDesign::OffloadR10 => DesignSpec {
            namespace: "indis26-lakehouse-q6-20260725-r10",
            pvc: "iceberg-q6-sf100-r10",
            rejected_prior_resources: &[
                "iceberg-q6-sf100-r03",
                "iceberg-q6-sf100-r05",
                "iceberg-q6-sf100-r08",
                "iceberg-q6-sf100-r09",
            ],
            oracle_result_return_depth: 8,
            unique_records_check: "twelve_unique_records",
            operation_identity_check: "offload_operation_identity",
        },
    }
}

pub fn read_run_sheet(path: &Path) -> Result<Vec<RunRow>> {
    let mut reader = ::csv::ReaderBuilder::new()
        .flexible(false)
        .from_path(path)
        .with_context(|| format!("open run sheet {}", path.display()))?;
    Ok(reader
        .deserialize()
        .collect::<::std::result::Result<Vec<RunRow>, ::csv::Error>>()?)
}

pub fn input_layout(
    run_sheet: &Path,
    evidence_root: &Path,
    ledger_root: &Path,
    capture_admission: &Path,
    frozen_config: &Path,
) -> Result<()> {
    let ledger = ledger_root.canonicalize()?;
    let evidence = evidence_root.canonicalize()?;
    ensure!(
        evidence == ledger.join("evidence/final").canonicalize()?,
        "evidence-root is not the capture's fixed evidence/final directory"
    );
    ensure!(
        run_sheet.canonicalize()?
            == ledger.join("RUN-SHEET.csv").canonicalize()?,
        "run sheet is not the capture's authoritative RUN-SHEET.csv"
    );
    exact_regular_file(capture_admission, &evidence, "CAPTURE-ADMISSION.json")?;
    exact_regular_file(frozen_config, &evidence, "FROZEN-CONFIG.json")?;
    Ok(())
}

fn exact_regular_file(path: &Path, parent: &Path, name: &str) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.file_type().is_file() && !metadata.file_type().is_symlink(),
        "fixed input is not a direct regular file"
    );
    ensure!(
        path.file_name().and_then(|value| value.to_str()) == Some(name)
            && path
                .parent()
                .ok_or_else(|| anyhow!("fixed input has no parent"))?
                .canonicalize()?
                == parent,
        "fixed input is outside the evidence root or has the wrong name"
    );
    Ok(())
}

pub fn registered_schedule(rows: &[RunRow]) -> Result<()> {
    match capture_design(rows.len())? {
        CaptureDesign::LegacyR09 => registered_schedule_r09(rows),
        CaptureDesign::OffloadR10 => registered_schedule_r10(rows),
    }
}

fn registered_schedule_r09(rows: &[RunRow]) -> Result<()> {
    ensure!(rows.len() == 30, "run sheet must contain exactly 30 rows");
    let core = [
        ["B-wasm-serial", "C-wasm-batch"],
        ["C-wasm-batch", "B-wasm-serial"],
        ["B-wasm-serial", "C-wasm-batch"],
        ["C-wasm-batch", "B-wasm-serial"],
        ["B-wasm-serial", "C-wasm-batch"],
        ["C-wasm-batch", "B-wasm-serial"],
    ];
    let practical = [
        ["A-compute-pulls-data", "B-wasm-serial", "C-wasm-batch"],
        ["B-wasm-serial", "C-wasm-batch", "A-compute-pulls-data"],
        ["C-wasm-batch", "A-compute-pulls-data", "B-wasm-serial"],
        ["C-wasm-batch", "B-wasm-serial", "A-compute-pulls-data"],
        ["A-compute-pulls-data", "C-wasm-batch", "B-wasm-serial"],
        ["B-wasm-serial", "A-compute-pulls-data", "C-wasm-batch"],
    ];
    let mut ids = BTreeSet::new();
    let mut warmups = BTreeSet::new();
    for (index, row) in rows.iter().enumerate() {
        ensure!(
            row.global_order == (index + 1) as u32,
            "global_order is not contiguous"
        );
        ensure!(ids.insert(&row.record_id), "duplicate record_id");
        ensure!(warmups.insert(&row.warmup_id), "duplicate warmup_id");
        let expected = if index < 12 {
            let cycle = index / 2;
            let position = index % 2;
            ensure!(row.experiment == "core", "first 12 rows must be core");
            ensure!(
                row.cycle == (cycle + 1) as u32
                    && row.position == (position + 1) as u32,
                "invalid core cycle/position"
            );
            core[cycle][position]
        } else {
            let local = index - 12;
            let cycle = local / 3;
            let position = local % 3;
            ensure!(
                row.experiment == "practical",
                "last 18 rows must be practical"
            );
            ensure!(
                row.cycle == (cycle + 1) as u32
                    && row.position == (position + 1) as u32,
                "invalid practical cycle/position"
            );
            practical[cycle][position]
        };
        ensure!(row.path == expected, "registered path order changed");
        let suffix = match row.path.as_str() {
            "A-compute-pulls-data" => "A",
            "B-wasm-serial" => "B",
            "C-wasm-batch" => "C",
            _ => bail!("unknown path {}", row.path),
        };
        let identity_tail = format!(
            "{}-c{:02}-p{}-{}",
            row.experiment, row.cycle, row.position, suffix
        );
        ensure!(
            row.record_id
                == format!("R{:03}-{identity_tail}", row.global_order)
                && row.warmup_id
                    == format!("W{:03}-{identity_tail}", row.global_order),
            "registered immutable identifier changed"
        );
        let depth = match row.path.as_str() {
            "A-compute-pulls-data" => None,
            "B-wasm-serial" => Some(1),
            "C-wasm-batch" => Some(8),
            _ => bail!("unknown path {}", row.path),
        };
        ensure!(
            row.max_in_flight_depth == depth,
            "run-sheet depth does not match path"
        );
    }
    Ok(())
}

fn registered_schedule_r10(rows: &[RunRow]) -> Result<()> {
    ensure!(
        rows.len() == 12,
        "r10 run sheet must contain exactly 12 rows"
    );
    let schedule = [
        ["A-compute-pulls-data", "C-wasm-edma"],
        ["C-wasm-edma", "A-compute-pulls-data"],
        ["A-compute-pulls-data", "C-wasm-edma"],
        ["C-wasm-edma", "A-compute-pulls-data"],
        ["A-compute-pulls-data", "C-wasm-edma"],
        ["C-wasm-edma", "A-compute-pulls-data"],
    ];
    let mut ids = BTreeSet::new();
    let mut warmups = BTreeSet::new();
    for (index, row) in rows.iter().enumerate() {
        let cycle = index / 2;
        let position = index % 2;
        ensure!(
            row.global_order == (index + 1) as u32,
            "r10 global_order is not contiguous"
        );
        ensure!(ids.insert(&row.record_id), "duplicate r10 record_id");
        ensure!(warmups.insert(&row.warmup_id), "duplicate r10 warmup_id");
        ensure!(row.experiment == "practical", "r10 experiment changed");
        ensure!(
            row.cycle == (cycle + 1) as u32
                && row.position == (position + 1) as u32,
            "invalid r10 cycle/position"
        );
        ensure!(
            row.path == schedule[cycle][position],
            "registered r10 path order changed"
        );
        let (suffix, depth) = match row.path.as_str() {
            "A-compute-pulls-data" => ("A", None),
            "C-wasm-edma" => ("C", Some(8)),
            _ => bail!("unknown r10 path {}", row.path),
        };
        let identity_tail =
            format!("network-c{:02}-p{}-{suffix}", row.cycle, row.position);
        ensure!(
            row.record_id
                == format!("R{:03}-{identity_tail}", row.global_order)
                && row.warmup_id
                    == format!("W{:03}-{identity_tail}", row.global_order),
            "registered r10 immutable identifier changed"
        );
        ensure!(
            row.max_in_flight_depth == depth,
            "r10 run-sheet depth does not match path"
        );
    }
    Ok(())
}

pub fn read_json(path: &Path) -> Result<Value> {
    let file = File::open(path)
        .with_context(|| format!("open immutable JSON {}", path.display()))?;
    ::serde_json::from_reader(BufReader::new(file))
        .with_context(|| format!("parse JSON {}", path.display()))
}

pub fn frozen_oracle(
    value: &Value,
    config_path: &Path,
    evidence_root: &Path,
    capture: &Value,
) -> Result<FrozenOracle> {
    eq_str(value, "/schema_version", "indis26.evidence-config.v1")?;
    let design = capture_design(
        usize::try_from(req_u64(capture, "/run_sheet_row_count")?)
            .context("capture row count does not fit usize")?,
    )?;
    let spec = design_spec(design);
    is_true(value, "/complete")?;
    is_true(value, "/admitted")?;
    empty_array(value, "/admission_failures")?;
    is_true(value, "/frozen_before_first_warmup")?;
    utc(req_str(value, "/published_at_utc")?)?;
    let published_monotonic_ns = req_u64(value, "/published_monotonic_ns")?;
    ensure!(
        published_monotonic_ns > 0,
        "invalid oracle publication time"
    );
    eq_str(capture, "/frozen_config/file", "FROZEN-CONFIG.json")?;
    is_true(value, "/opening_gate/resolved_before_first_warmup")?;
    let opening_observed_monotonic_ns =
        req_u64(value, "/opening_gate/observed_monotonic_ns")?;
    ensure!(
        opening_observed_monotonic_ns > 0
            && opening_observed_monotonic_ns <= published_monotonic_ns,
        "opening gate was not observed before frozen publication"
    );
    ensure!(
        req_u64(capture, "/frozen_config/published_monotonic_ns")?
            == published_monotonic_ns,
        "capture oracle publication time differs"
    );
    let config_bytes = fs::read(config_path)?;
    let digest = Sha256::digest(&config_bytes);
    let sha256 = digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    eq_str(capture, "/frozen_config/sha256", &sha256)?;
    let scalar =
        req_str(value, "/expected_canonical_scaled_integer")?.to_owned();
    scalar
        .parse::<i64>()
        .context("frozen expected scalar is not a signed integer string")?;
    ensure!(
        req_u64(value, "/engine/datafusion_partitions")? == 16,
        "frozen DataFusion partition count is not 16"
    );
    eq_str(
        value,
        "/engine/iceberg_scan_task_granularity",
        "whole-data-file",
    )?;
    let engine = object_subset(
        value,
        &[
            "/engine/datafusion_partitions",
            "/engine/iceberg_scan_task_granularity",
        ],
    )?;
    let expected_parameters = ::serde_json::json!({
        "shipdate_lower_inclusive": "1994-01-01",
        "shipdate_upper_exclusive": "1995-01-01",
        "discount_lower_inclusive": "0.05",
        "discount_upper_inclusive": "0.07",
        "quantity_upper_exclusive": "24"
    });
    ensure!(
        value_at(value, "/plan/query_parameters")? == &expected_parameters,
        "frozen config is not the registered Q6 parameter set"
    );
    ensure!(
        string_array(value, "/plan/projected_columns")?
            == ["l_shipdate", "l_discount", "l_quantity", "l_extendedprice"],
        "frozen plan projection changed"
    );
    ensure!(
        string_array(value, "/operation/projection")?
            == ["l_extendedprice", "l_discount"],
        "frozen operation projection changed"
    );
    eq_str(value, "/operation/logical_operation_id", "tpch-q6-derived")?;
    eq_str(
        value,
        "/operation/aggregate",
        "sum(l_extendedprice * l_discount)",
    )?;
    eq_str(
        value,
        "/operation/result_type",
        "DECIMAL(38,4) canonical scaled integer",
    )?;
    ensure!(
        value_at(value, "/operation/query_parameters")? == &expected_parameters,
        "frozen operation parameters changed"
    );
    ensure!(
        value_at(value, "/operation/predicate")? == &expected_parameters,
        "frozen predicate is not the registered Q6 predicate"
    );

    let plan = object_subset(
        value,
        &[
            "/plan/snapshot_id",
            "/plan/schema_id",
            "/plan/partition_spec_id",
            "/plan/planned_files",
            "/plan/projected_columns",
            "/plan/query_parameters",
            "/plan/expected_storage_input_sequence",
        ],
    )?;
    ensure!(
        !req_str(value, "/plan/snapshot_id")?.is_empty(),
        "empty snapshot"
    );
    let files = string_array(value, "/plan/planned_files")?;
    ensure!(
        !files.is_empty() && files.windows(2).all(|pair| pair[0] < pair[1]),
        "frozen files are not strictly ordered and unique"
    );
    let ranges = range_sequence(value_at(
        value,
        "/plan/expected_storage_input_sequence",
    )?)?;
    ensure!(!ranges.is_empty(), "empty frozen range sequence");
    let file_set = files.into_iter().collect::<BTreeSet<_>>();
    ensure!(
        ranges
            .iter()
            .all(|range| file_set.contains(range.file.as_str())),
        "frozen range references an unplanned file"
    );
    let common_operation = object_subset(
        value,
        &[
            "/operation/logical_operation_id",
            "/operation/query_parameters",
            "/operation/projection",
            "/operation/predicate",
            "/operation/aggregate",
            "/operation/result_type",
        ],
    )?;
    validate_prefreeze_oracle_binding(
        value,
        evidence_root,
        published_monotonic_ns,
        spec.oracle_result_return_depth,
    )?;
    eq_str(value, "/placement/client_node", CLIENT_NODE)?;
    eq_str(value, "/placement/storage_node", STORAGE_NODE)?;
    let frozen_client_ip = req_str(value, "/network/client_pod_ip")?;
    let frozen_storage_ip = req_str(value, "/network/storage_pod_ip")?;
    ensure!(
        literal_ip(frozen_client_ip)
            && literal_ip(frozen_storage_ip)
            && frozen_client_ip != frozen_storage_ip,
        "frozen PodIP pair is invalid"
    );
    ensure!(
        endpoint_host(req_str(value, "/network/s3_endpoint")?)?
            == frozen_storage_ip
            && endpoint_host(req_str(
                value,
                "/network/result_return_endpoint"
            )?)? == frozen_storage_ip,
        "frozen endpoint is not direct storage PodIP"
    );
    for pointer in [
        "/network/service_used",
        "/network/snat_observed",
        "/network/dnat_observed",
    ] {
        is_false(value, pointer)?;
    }
    ensure!(
        req_u64(value, "/network/host_master_link_speed_bps")?
            == 100_000_000_000,
        "frozen host link is not 100G"
    );
    eq_str(value, "/network/counter_interface", "eth0")?;
    ensure!(
        req_u64(value, "/network/counter_ifindex")? > 0,
        "frozen counter ifindex"
    );
    for field in [
        "client_pod_ip",
        "storage_pod_ip",
        "s3_endpoint",
        "result_return_endpoint",
        "counter_interface",
        "counter_ifindex",
        "host_route_output_interface",
        "host_master_interface",
        "host_master_link_speed_bps",
    ] {
        ensure!(
            value_at(value, &format!("/network/{field}"))?
                == value_at(capture, &format!("/opening_gate/{field}"))?,
            "frozen config and admitted opening gate differ at {field}"
        );
    }
    let route = object_subset(
        value,
        &[
            "/placement/client_node",
            "/placement/storage_node",
            "/placement/client_pod_name",
            "/placement/client_pod_uid",
            "/placement/storage_pod_name",
            "/placement/storage_pod_uid",
            "/network/client_pod_ip",
            "/network/storage_pod_ip",
            "/network/s3_endpoint",
            "/network/result_return_endpoint",
            "/network/counter_interface",
            "/network/counter_ifindex",
            "/network/host_route_output_interface",
            "/network/host_master_interface",
            "/network/host_master_link_speed_bps",
            "/network/route_mapping_evidence",
        ],
    )?;
    let route_path = req_str(value, "/network/route_mapping_evidence")?;
    let route_evidence = confined_evidence_file(evidence_root, route_path)?;
    let route_text =
        fs::read_to_string(&route_evidence).with_context(|| {
            format!("read route evidence {}", route_evidence.display())
        })?;
    for required in [
        req_str(value, "/network/client_pod_ip")?,
        req_str(value, "/network/storage_pod_ip")?,
        req_str(value, "/network/host_route_output_interface")?,
        req_str(value, "/network/host_master_interface")?,
    ] {
        ensure!(
            route_text.contains(required),
            "route evidence omits a frozen route identity"
        );
    }
    ensure!(
        route_text.contains("100000")
            || route_text.contains("100000000000")
            || route_text.contains("100G"),
        "route evidence omits the 100G link rate"
    );
    let opening_path = confined_evidence_file(
        evidence_root,
        req_str(value, "/opening_gate/evidence_file")?,
    )?;
    let opening = read_json(&opening_path)?;
    eq_str(&opening, "/schema_version", "indis26.opening-gate.v1")?;
    is_true(&opening, "/complete")?;
    is_true(&opening, "/admitted")?;
    empty_array(&opening, "/admission_failures")?;
    is_true(&opening, "/resolved_before_first_warmup")?;
    ensure!(
        req_u64(&opening, "/observed_monotonic_ns")?
            == opening_observed_monotonic_ns,
        "opening-gate observation time differs from frozen config"
    );
    for field in [
        "client_pod_ip",
        "storage_pod_ip",
        "s3_endpoint",
        "result_return_endpoint",
        "counter_interface",
        "counter_ifindex",
        "host_route_output_interface",
        "host_master_interface",
        "host_master_link_speed_bps",
        "service_used",
        "snat_observed",
        "dnat_observed",
    ] {
        ensure!(
            value_at(&opening, &format!("/{field}"))?
                == value_at(value, &format!("/network/{field}"))?,
            "opening-gate evidence differs from frozen network at {field}"
        );
    }
    eq_str(value, "/resource_isolation/namespace", spec.namespace)?;
    eq_str(
        value,
        "/resource_isolation/persistent_volume_claim",
        spec.pvc,
    )?;
    eq_str(
        value,
        "/resource_isolation/storage_class",
        "ceph-filesystem",
    )?;
    eq_str(value, "/resource_isolation/access_mode", "ReadWriteMany")?;
    ensure!(
        req_u64(value, "/resource_isolation/requested_capacity_bytes")?
            == 256 * 1024 * 1024 * 1024,
        "frozen PVC capacity changed"
    );
    for pointer in [
        "/resource_isolation/namespace_created_new",
        "/resource_isolation/pvc_created_new",
        "/resource_isolation/secret_created_new",
        "/resource_isolation/only_storage_pod_mounts_pvc",
        "/resource_isolation/client_has_no_volume_mount",
        "/resource_isolation/rejected_prior_resources_not_reused",
        "/environment/frozen_before_first_warmup",
    ] {
        is_true(value, pointer)?;
    }
    ensure!(
        string_array(value, "/resource_isolation/rejected_prior_resources")?
            == spec.rejected_prior_resources,
        "frozen rejected-resource set is not exact"
    );
    for pointer in [
        "/resource_isolation/namespace_uid",
        "/resource_isolation/pvc_uid",
        "/resource_isolation/pv_name",
        "/resource_isolation/pv_uid",
    ] {
        let identity = req_str(value, pointer)?;
        ensure!(
            !identity.is_empty()
                && !identity.contains("PENDING")
                && !identity.contains('<'),
            "frozen resource identity is absent"
        );
    }
    let isolation_path = req_str(value, "/resource_isolation/evidence_file")?;
    let isolation_evidence =
        confined_evidence_file(evidence_root, isolation_path)?;
    let isolation_text = fs::read_to_string(&isolation_evidence)?;
    for required in [spec.namespace, spec.pvc, "ceph-filesystem", STORAGE_NODE]
        .into_iter()
        .chain(spec.rejected_prior_resources.iter().copied())
    {
        ensure!(
            isolation_text.contains(required),
            "resource evidence omits a frozen identity"
        );
    }
    let environment_path = req_str(value, "/environment/evidence_file")?;
    let environment_evidence =
        confined_evidence_file(evidence_root, environment_path)?;
    let environment_text = fs::read_to_string(&environment_evidence)?;
    for (key, expected) in FROZEN_ENVIRONMENT_IDENTITIES.iter().copied() {
        eq_str(value, &format!("/environment/identities/{key}"), expected)?;
        ensure!(
            environment_text.contains(expected),
            "environment evidence omits frozen identity {key}"
        );
    }
    let final_environment_path = confined_evidence_file(
        evidence_root,
        req_str(capture, "/environment/final_evidence_file")?,
    )?;
    let final_environment = read_json(&final_environment_path)?;
    ensure!(
        value_at(&final_environment, "/identities")?
            == value_at(value, "/environment/identities")?,
        "final environment identities differ from the frozen oracle"
    );
    let final_resource_path = confined_evidence_file(
        evidence_root,
        req_str(capture, "/resource_isolation/final_evidence_file")?,
    )?;
    let final_resource = read_json(&final_resource_path)?;
    for (config_pointer, final_pointer) in [
        ("/placement/client_node", "/client_node"),
        ("/placement/storage_node", "/storage_node"),
        ("/placement/client_pod_uid", "/client_pod_uid"),
        ("/placement/storage_pod_uid", "/storage_pod_uid"),
        ("/resource_isolation/namespace", "/namespace"),
        (
            "/resource_isolation/persistent_volume_claim",
            "/persistent_volume_claim",
        ),
        ("/resource_isolation/namespace_uid", "/namespace_uid"),
        ("/resource_isolation/pvc_uid", "/pvc_uid"),
        ("/resource_isolation/pv_name", "/pv_name"),
        ("/resource_isolation/pv_uid", "/pv_uid"),
        ("/resource_isolation/storage_class", "/storage_class"),
        ("/resource_isolation/access_mode", "/access_mode"),
        (
            "/resource_isolation/requested_capacity_bytes",
            "/requested_capacity_bytes",
        ),
    ] {
        ensure!(
            value_at(value, config_pointer)?
                == value_at(&final_resource, final_pointer)?,
            "final resource identity differs from frozen oracle"
        );
    }
    let capture_root = evidence_root
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| anyhow!("evidence root has no capture parent"))?;
    let preregistration =
        fs::read_to_string(capture_root.join("PRE-REGISTRATION.md"))?;
    ensure!(
        !preregistration.contains("<OPENING-GATE:PENDING"),
        "pre-registration still contains an unresolved opening gate"
    );
    for required in [
        frozen_client_ip,
        frozen_storage_ip,
        req_str(value, "/network/s3_endpoint")?,
        req_str(value, "/network/result_return_endpoint")?,
        spec.namespace,
        spec.pvc,
    ] {
        ensure!(
            preregistration.contains(required),
            "pre-registration does not contain a resolved frozen identity"
        );
    }
    Ok(FrozenOracle {
        scalar,
        engine,
        plan,
        common_operation,
        route,
        published_monotonic_ns,
    })
}

fn confined_evidence_file(
    root: &Path,
    relative: &str,
) -> Result<::std::path::PathBuf> {
    ensure!(
        !relative.is_empty()
            && !relative.contains("PENDING")
            && !relative.contains('<'),
        "invalid evidence path"
    );
    let candidate = root.join(relative);
    let canonical_root = root
        .canonicalize()
        .with_context(|| format!("canonicalize {}", root.display()))?;
    let canonical = candidate
        .canonicalize()
        .with_context(|| format!("canonicalize {}", candidate.display()))?;
    ensure!(
        canonical.starts_with(&canonical_root) && canonical.is_file(),
        "evidence path escapes the evidence root or is not a file"
    );
    ensure!(canonical.metadata()?.len() > 0, "empty evidence file");
    Ok(canonical)
}

fn direct_confined_evidence_file(
    root: &Path,
    relative: &str,
    name: &str,
) -> Result<::std::path::PathBuf> {
    ensure!(
        !relative.is_empty()
            && !relative.contains("PENDING")
            && !relative.contains('<'),
        "invalid {name} path"
    );
    let relative_path = Path::new(relative);
    ensure!(
        !relative_path.is_absolute()
            && relative_path.components().all(|component| matches!(
                component,
                ::std::path::Component::Normal(_)
            )),
        "{name} is not evidence-root-relative"
    );
    let candidate = root.join(relative_path);
    let metadata = fs::symlink_metadata(&candidate)
        .with_context(|| format!("inspect {name} {}", candidate.display()))?;
    ensure!(
        metadata.file_type().is_file()
            && !metadata.file_type().is_symlink()
            && metadata.len() > 0,
        "{name} is empty, a symlink, or not a regular file"
    );
    let canonical_root = root.canonicalize()?;
    let canonical = candidate.canonicalize()?;
    ensure!(
        canonical.starts_with(&canonical_root),
        "{name} escapes evidence root"
    );
    Ok(canonical)
}

fn lower_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn endpoint_socket(endpoint: &str) -> Result<SocketAddr> {
    let authority = endpoint
        .split_once("://")
        .map_or(endpoint, |(_, rest)| rest)
        .split('/')
        .next()
        .unwrap_or("");
    authority.parse::<SocketAddr>().with_context(|| {
        format!("endpoint is not a literal socket: {endpoint}")
    })
}

fn validate_prefreeze_oracle_binding(
    frozen: &Value,
    evidence_root: &Path,
    published_monotonic_ns: u64,
    expected_result_return_depth: u64,
) -> Result<()> {
    let relative = req_str(frozen, "/prefreeze_oracle/evidence_file")?;
    let registered_sha = req_str(frozen, "/prefreeze_oracle/sha256")?;
    ensure!(
        lower_hex_sha256(registered_sha),
        "prefreeze-oracle SHA-256 identity is invalid"
    );
    let path = direct_confined_evidence_file(
        evidence_root,
        relative,
        "prefreeze-oracle evidence",
    )?;
    let bytes = fs::read(&path)?;
    ensure!(
        sha256_hex(&bytes) == registered_sha,
        "prefreeze-oracle digest differs from frozen identity"
    );
    let oracle: Value = ::serde_json::from_slice(&bytes)
        .context("parse prefreeze-oracle evidence")?;
    eq_str(&oracle, "/schema_version", "indis26.prefreeze-oracle.v1")?;
    is_true(&oracle, "/complete")?;
    is_true(&oracle, "/admitted")?;
    empty_array(&oracle, "/admission_failures")?;
    eq_str(&oracle, "/phase", "oracle")?;
    let record_id = req_str(frozen, "/prefreeze_oracle/record_id")?;
    ensure!(!record_id.is_empty(), "empty prefreeze-oracle record id");
    eq_str(&oracle, "/record_id", record_id)?;
    let started = req_u64(frozen, "/prefreeze_oracle/started_monotonic_ns")?;
    let completed =
        req_u64(frozen, "/prefreeze_oracle/completed_monotonic_ns")?;
    ensure!(
        started > 0
            && started < completed
            && completed <= published_monotonic_ns,
        "prefreeze-oracle lifecycle is outside frozen publication"
    );
    ensure!(
        req_u64(&oracle, "/started_monotonic_ns")? == started
            && req_u64(&oracle, "/completed_monotonic_ns")? == completed,
        "prefreeze-oracle lifecycle identity differs"
    );
    for (oracle_pointer, frozen_pointer) in [
        ("/client_pod_ip", "/network/client_pod_ip"),
        ("/storage_pod_ip", "/network/storage_pod_ip"),
        ("/s3_endpoint", "/network/s3_endpoint"),
        ("/result_return_endpoint", "/network/result_return_endpoint"),
        ("/counter_interface", "/network/counter_interface"),
        ("/counter_ifindex", "/network/counter_ifindex"),
        ("/datafusion_partitions", "/engine/datafusion_partitions"),
        (
            "/iceberg_scan_task_granularity",
            "/engine/iceberg_scan_task_granularity",
        ),
        (
            "/expected_canonical_scaled_integer",
            "/expected_canonical_scaled_integer",
        ),
        ("/plan", "/plan"),
    ] {
        ensure!(
            value_at(&oracle, oracle_pointer)?
                == value_at(frozen, frozen_pointer)?,
            "prefreeze oracle differs from frozen field {frozen_pointer}"
        );
    }
    req_str(&oracle, "/expected_canonical_scaled_integer")?
        .parse::<i64>()
        .context("prefreeze-oracle scalar is not a signed integer")?;
    ensure!(
        req_u64(&oracle, "/result_return_depth")?
            == expected_result_return_depth,
        "prefreeze-oracle Result Return depth changed"
    );
    for pointer in [
        "/result_return_scalar_only",
        "/trace_collected_out_of_bound",
        "/af_packet_capture_ready",
        "/whole_data_file_plan_verified",
        "/direct_client_peer_verified",
        "/direct_server_peer_verified",
        "/scalar_equality_verified",
    ] {
        is_true(&oracle, pointer)?;
    }
    {
        let flow = oracle
            .pointer("/flow_guard")
            .filter(|value| !value.is_null())
            .context("prefreeze oracle has no strict flow guard")?;
        let flow_start = req_u64(flow, "/start_monotonic_ns")?;
        let flow_end = req_u64(flow, "/end_monotonic_ns")?;
        ensure!(
            started <= flow_start && flow_end <= completed,
            "prefreeze flow guard is outside oracle lifecycle"
        );
        let s3 = endpoint_socket(req_str(frozen, "/network/s3_endpoint")?)?;
        let result_return = endpoint_socket(req_str(
            frozen,
            "/network/result_return_endpoint",
        )?)?;
        let expected = [("s3", s3), ("result-return", result_return)];
        let row = RunRow {
            global_order: 0,
            record_id: record_id.to_owned(),
            experiment: "prefreeze".to_owned(),
            cycle: 0,
            position: 0,
            path: "oracle".to_owned(),
            max_in_flight_depth: None,
            warmup_id: "none".to_owned(),
        };
        validate_one_flow(
            flow,
            &row,
            "oracle",
            flow_start,
            flow_end,
            req_str(frozen, "/network/counter_interface")?,
            req_u64(frozen, "/network/counter_ifindex")?,
            &expected,
        )?;
    }
    Ok(())
}

pub fn capture_admission(
    value: &Value,
    rows: &[RunRow],
    evidence_root: &Path,
    ledger_root: &Path,
) -> Result<CaptureInfo> {
    eq_str(value, "/schema_version", "indis26.capture-admission.v1")?;
    registered_schedule(rows)?;
    let design = capture_design(rows.len())?;
    let spec = design_spec(design);
    is_true(value, "/complete")?;
    is_true(value, "/admitted")?;
    empty_array(value, "/admission_failures")?;
    ensure!(
        req_u64(value, "/run_sheet_row_count")? == rows.len() as u64,
        "capture row count"
    );
    let created = req_str(value, "/created_at_utc")?.to_owned();
    utc(&created)?;

    let ids = req_array(value, "/record_ids")?;
    ensure!(ids.len() == rows.len(), "capture record_ids length");
    for (item, row) in ids.iter().zip(rows) {
        ensure!(item.as_str() == Some(&row.record_id), "capture ID order");
    }
    let records = req_array(value, "/records")?;
    ensure!(records.len() == rows.len(), "capture records length");
    for (item, row) in records.iter().zip(rows) {
        ensure!(
            req_u64(item, "/global_order")? == u64::from(row.global_order),
            "capture global_order"
        );
        eq_str(item, "/record_id", &row.record_id)?;
        eq_str(item, "/raw_file", &format!("raw/{}.json", row.record_id))?;
        is_true(item, "/complete")?;
        is_true(item, "/admitted")?;
    }
    validate_capture_typed_scalars(rows, evidence_root)?;

    validate_capture_admission_checks(value, design)?;
    let rounds = req_array(value, "/capture_rounds")?;
    ensure!(!rounds.is_empty(), "capture admission has no round ledgers");
    let mut round_ids = BTreeSet::new();
    let mut capture_rounds = ::std::collections::BTreeMap::new();
    let mut admitted_ledger_files = BTreeSet::new();
    let mut previous_end = None;
    let mut previous_end_utc = None;
    for round in rounds {
        let id = req_str(round, "/round_id")?;
        ensure!(!id.is_empty() && round_ids.insert(id), "duplicate round_id");
        let phase = req_str(round, "/phase")?;
        ensure!(
            matches!(
                phase,
                "materialization"
                    | "deployment"
                    | "opening"
                    | "freeze"
                    | "measurement"
                    | "final-capture-closure"
            ),
            "capture admission contains a post-capture round"
        );
        ensure!(!req_str(round, "/ledger_path")?.is_empty(), "empty ledger");
        let start_utc = req_str(round, "/start_utc")?;
        let end_utc = req_str(round, "/end_utc")?;
        let start = req_f64(round, "/start_monotonic_seconds")?;
        let end = req_f64(round, "/end_monotonic_seconds")?;
        let (parsed_end_utc, validated_end) = validate_round_interval(
            start_utc,
            end_utc,
            start,
            end,
            previous_end_utc,
            previous_end,
        )?;
        previous_end_utc = Some(parsed_end_utc);
        previous_end = Some(validated_end);
        let coding = req_f64(round, "/coding_charge_seconds")?;
        let experiment = req_f64(round, "/exempt_experiment_runtime_seconds")?;
        ensure!(
            coding.is_finite()
                && experiment.is_finite()
                && coding >= 0.0
                && experiment >= 0.0,
            "negative or non-finite round time"
        );
        ensure!(coding <= 3600.0, "round coding charge exceeds 3600 seconds");
        is_true(round, "/coding_charge_within_3600_seconds")?;
        let handoff = req_bool(round, "/background_handoff")?;
        if handoff {
            is_true(round, "/result_access_deferred")?;
        } else if round.pointer("/result_access_deferred").is_some() {
            req_bool(round, "/result_access_deferred")?;
        }
        capture_rounds.insert(
            id.to_owned(),
            CaptureRound {
                phase: phase.to_owned(),
                ledger_path: req_str(round, "/ledger_path")?.to_owned(),
                start_monotonic_seconds: start,
                end_monotonic_seconds: end,
                coding_charge_seconds: coding,
                exempt_experiment_runtime_seconds: experiment,
            },
        );
        let ledger = confined_evidence_file(
            ledger_root,
            req_str(round, "/ledger_path")?,
        )?;
        ensure!(
            admitted_ledger_files.insert(ledger.clone()),
            "duplicate ledger path"
        );
        validate_ledger_file(
            &ledger,
            &LedgerExpectation {
                start_utc,
                end_utc,
                start,
                end,
                coding,
                experiment,
                handoff,
                deferred: round
                    .pointer("/result_access_deferred")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            },
        )?;
    }
    eq_str(value, "/resource_isolation/namespace", spec.namespace)?;
    eq_str(
        value,
        "/resource_isolation/persistent_volume_claim",
        spec.pvc,
    )?;
    ensure!(
        string_array(value, "/resource_isolation/rejected_prior_resources")?
            == spec.rejected_prior_resources,
        "capture rejected-resource set is not exact"
    );
    for pointer in [
        "/resource_isolation/storage_unchanged_during_capture",
        "/resource_isolation/no_restart",
        "/resource_isolation/no_migration",
        "/resource_isolation/no_remount",
        "/resource_isolation/cleanup_request_recorded",
        "/environment/remained_fixed",
        "/opening_gate/resolved_before_first_warmup",
    ] {
        is_true(value, pointer)?;
    }
    let resource_file = confined_evidence_file(
        evidence_root,
        req_str(value, "/resource_isolation/final_evidence_file")?,
    )?;
    let resource = read_json(&resource_file)?;
    eq_str(&resource, "/schema_version", "indis26.resource-final.v1")?;
    is_true(&resource, "/complete")?;
    is_true(&resource, "/admitted")?;
    empty_array(&resource, "/admission_failures")?;
    eq_str(&resource, "/namespace", spec.namespace)?;
    eq_str(&resource, "/persistent_volume_claim", spec.pvc)?;
    ensure!(
        string_array(&resource, "/rejected_prior_resources")?
            == spec.rejected_prior_resources,
        "final rejected-resource set is not exact"
    );
    eq_str(&resource, "/storage_class", "ceph-filesystem")?;
    eq_str(&resource, "/access_mode", "ReadWriteMany")?;
    ensure!(
        req_u64(&resource, "/requested_capacity_bytes")? == 274_877_906_944,
        "final PVC capacity changed"
    );
    for pointer in [
        "/namespace_uid",
        "/pvc_uid",
        "/pv_name",
        "/pv_uid",
        "/client_pod_uid",
        "/storage_pod_uid",
    ] {
        ensure!(!req_str(&resource, pointer)?.is_empty(), "empty final UID");
    }
    ensure!(
        req_u64(&resource, "/client_pod_restart_count")? == 0
            && req_u64(&resource, "/storage_pod_restart_count")? == 0,
        "experiment pod restarted"
    );
    let mounted = string_array(&resource, "/pvc_mounted_by_pod_uids")?;
    ensure!(
        mounted == [req_str(&resource, "/storage_pod_uid")?],
        "PVC mount set is not exactly the storage pod"
    );
    for pointer in [
        "/storage_unchanged_during_capture",
        "/no_restart",
        "/no_migration",
        "/no_remount",
        "/only_storage_pod_mounted_pvc",
        "/client_had_no_volume_mount",
    ] {
        is_true(&resource, pointer)?;
    }
    let environment_file = confined_evidence_file(
        evidence_root,
        req_str(value, "/environment/final_evidence_file")?,
    )?;
    let environment = read_json(&environment_file)?;
    eq_str(
        &environment,
        "/schema_version",
        "indis26.environment-final.v1",
    )?;
    is_true(&environment, "/complete")?;
    is_true(&environment, "/admitted")?;
    empty_array(&environment, "/admission_failures")?;
    is_true(&environment, "/remained_fixed")?;
    let resource_final_observed_monotonic_ns =
        req_u64(&resource, "/observed_monotonic_ns")?;
    let environment_final_observed_monotonic_ns =
        req_u64(&environment, "/observed_monotonic_ns")?;
    let opening_file = confined_evidence_file(
        evidence_root,
        req_str(value, "/opening_gate/final_evidence_file")?,
    )?;
    let opening = read_json(&opening_file)?;
    eq_str(&opening, "/schema_version", "indis26.opening-gate.v1")?;
    is_true(&opening, "/complete")?;
    is_true(&opening, "/admitted")?;
    empty_array(&opening, "/admission_failures")?;
    is_true(&opening, "/resolved_before_first_warmup")?;
    ensure!(
        req_u64(&opening, "/observed_monotonic_ns")?
            == req_u64(value, "/opening_gate/observed_monotonic_ns")?,
        "capture opening-gate observation time differs"
    );
    eq_str(&opening, "/counter_interface", "eth0")?;
    ensure!(
        req_u64(&opening, "/counter_ifindex")?
            == req_u64(value, "/opening_gate/counter_ifindex")?,
        "capture opening-gate ifindex differs"
    );
    is_false(&opening, "/service_used")?;
    is_false(&opening, "/snat_observed")?;
    is_false(&opening, "/dnat_observed")?;
    for pointer in [
        "/client_pod_ip",
        "/storage_pod_ip",
        "/s3_endpoint",
        "/result_return_endpoint",
        "/host_route_output_interface",
        "/host_master_interface",
        "/host_master_link_speed_bps",
        "/observed_monotonic_ns",
        "/counter_interface",
        "/counter_ifindex",
    ] {
        ensure!(
            value_at(&opening, pointer)?
                == value_at(value, &format!("/opening_gate{pointer}"))?,
            "capture opening gate differs from its evidence"
        );
    }
    Ok(CaptureInfo {
        created_at_utc: created,
        rounds: capture_rounds,
        resource_final_observed_monotonic_ns,
        environment_final_observed_monotonic_ns,
    })
}

fn validate_capture_typed_scalars(
    rows: &[RunRow],
    evidence_root: &Path,
) -> Result<()> {
    let design = capture_design(rows.len())?;
    let expected_paths = match design {
        CaptureDesign::LegacyR09 => [
            "A-compute-pulls-data".to_owned(),
            "B-wasm-serial".to_owned(),
            "C-wasm-batch".to_owned(),
        ]
        .into_iter()
        .collect::<BTreeSet<_>>(),
        CaptureDesign::OffloadR10 => {
            ["A-compute-pulls-data".to_owned(), "C-wasm-edma".to_owned()]
                .into_iter()
                .collect::<BTreeSet<_>>()
        }
    };
    let mut all_scalar: Option<i64> = None;
    let mut practical = ::std::collections::BTreeMap::<
        u32,
        (BTreeSet<String>, BTreeSet<i64>),
    >::new();
    for row in rows {
        let raw = read_json(&confined_evidence_file(
            evidence_root,
            &format!("raw/{}.json", row.record_id),
        )?)?;
        eq_str(&raw, "/schema_version", "indis26.raw-record.v2")?;
        let scalar =
            req_i64(&raw, "/result/canonical_scalar/signed_scale_4_i64")?;
        ensure!(
            req_i64(&raw, "/result/canonical_scalar/scale")? == 4
                && req_str(&raw, "/result/canonical_scaled_integer")?
                    == scalar.to_string(),
            "capture raw scalar type, scale, or string value differs"
        );
        if let Some(expected) = all_scalar {
            ensure!(scalar == expected, "capture has unequal typed scalars");
        } else {
            all_scalar = Some(scalar);
        }
        if row.experiment == "practical" {
            let entry = practical.entry(row.cycle).or_default();
            entry.0.insert(row.path.clone());
            entry.1.insert(scalar);
        }
    }
    ensure!(all_scalar.is_some(), "capture has no typed scalar");
    ensure!(
        practical.len() == 6
            && practical.values().all(|(paths, scalars)| {
                paths == &expected_paths && scalars.len() == 1
            }),
        "six practical cycles do not contain the exact paths and one typed scalar"
    );
    Ok(())
}

fn capture_admission_check_names(design: CaptureDesign) -> Vec<&'static str> {
    let spec = design_spec(design);
    vec![
        spec.unique_records_check,
        "all_records_complete",
        "all_records_admitted",
        "all_round_ledgers_present",
        "all_rounds_within_limit",
        "fixed_route_all_records",
        "scalar_equivalence",
        spec.operation_identity_check,
        "sample_contract_all_records",
        "opening_gate_resolved",
        "resource_isolation",
        "environment_freeze",
        "no_restart_migration_remount",
        "frozen_oracle",
    ]
}

fn validate_capture_admission_checks(
    value: &Value,
    design: CaptureDesign,
) -> Result<()> {
    ensure!(
        value.pointer("/statistical_gates").is_none()
            && value
                .pointer("/admission_checks/statistical_gates")
                .is_none()
            && value.pointer("/traffic_guard").is_none()
            && value.pointer("/admission_checks/traffic_guard").is_none(),
        "capture admission must not predeclare statistical or traffic gates"
    );
    require_all_true(
        req_object(value, "/admission_checks")?,
        &capture_admission_check_names(design),
    )
}

pub fn capture_round_coverage(
    capture: &CaptureInfo,
    used_round_ids: &BTreeSet<String>,
) -> Result<()> {
    let declared = capture
        .rounds
        .iter()
        .filter(|(_, round)| round.phase == "measurement")
        .map(|(id, _)| id.clone())
        .collect::<BTreeSet<_>>();
    ensure!(
        &declared == used_round_ids,
        "capture_rounds do not exactly cover raw.round identities"
    );
    Ok(())
}

/// What a capture round declares about one of its rounds.
///
/// The ledger on disk is checked against these, so every field names the
/// capture's claim and the ledger answers whether it holds.
struct LedgerExpectation<'a> {
    /// The UTC instant the round opens at.
    start_utc: &'a str,
    /// The UTC instant the round closes at.
    end_utc: &'a str,
    /// The monotonic reading the round opens at.
    start: f64,
    /// The monotonic reading the round closes at.
    end: f64,
    /// Seconds charged to coding.
    coding: f64,
    /// Seconds of exempt experiment runtime.
    experiment: f64,
    /// Whether the background workload is handed off.
    handoff: bool,
    /// Whether result access is deferred to a later round.
    deferred: bool,
}

fn validate_ledger_file(
    path: &Path,
    expected: &LedgerExpectation<'_>,
) -> Result<()> {
    /// The seconds a single round may charge to coding.
    ///
    /// The upper bound is one hour, which is the length a round is scheduled
    /// for, so a ledger charging more has counted something outside its own
    /// round.
    const CODING_SECONDS: ::core::ops::RangeInclusive<f64> = 0.0..=3600.0;

    let &LedgerExpectation {
        start_utc,
        end_utc,
        start,
        end,
        coding,
        experiment,
        handoff,
        deferred,
    } = expected;
    let text = fs::read_to_string(path)
        .with_context(|| format!("read ledger {}", path.display()))?;
    ensure!(
        ledger_status_is_closed(ledger_text(&text, "- Status:")?),
        "ledger is not closed"
    );
    let ledger_start_utc = ledger_text(&text, "- Start UTC:")?;
    let ledger_end_utc = ledger_text(&text, "- End UTC:")?;
    ensure!(
        ledger_start_utc == start_utc && ledger_end_utc == end_utc,
        "capture UTC values differ from ledger"
    );
    let observed_start = ledger_number(&text, "- Start monotonic time:")?;
    let observed_end = ledger_number(&text, "- End monotonic time:")?;
    validate_round_interval(
        ledger_start_utc,
        ledger_end_utc,
        observed_start,
        observed_end,
        None,
        None,
    )?;
    ensure!(
        (observed_start - start).abs() <= 1e-6,
        "capture value differs from ledger at - Start monotonic time:"
    );
    ensure!(
        (observed_end - end).abs() <= 1e-6,
        "capture value differs from ledger at - End monotonic time:"
    );
    let observed_coding = ledger_number_any(
        &text,
        &[
            "- Coding charge:",
            "- Total coding charged:",
            "- Coding charged:",
            "- Coding-dominant interval charged:",
        ],
    )?;
    let observed_experiment =
        ledger_number_any(&text, &["- Exempt experiment runtime:"])?;
    ensure!(
        observed_coding.is_finite()
            && observed_experiment.is_finite()
            && CODING_SECONDS.contains(&observed_coding)
            && observed_experiment >= 0.0
            && (observed_coding - coding).abs() <= 1e-6
            && (observed_experiment - experiment).abs() <= 1e-6,
        "capture coding/experiment partition differs from ledger"
    );
    ensure!(
        ledger_yes(&text, "- Background workload handed off:")? == handoff
            && ledger_yes(
                &text,
                "- Background result access deferred to a later round:",
            )? == deferred,
        "capture handoff/deferral state differs from ledger"
    );
    Ok(())
}

fn ledger_text<'a>(text: &'a str, label: &str) -> Result<&'a str> {
    let matches = text
        .lines()
        .filter_map(|line| line.strip_prefix(label))
        .collect::<Vec<_>>();
    ensure!(
        matches.len() == 1,
        "ledger must contain exactly one {label}; observed {}",
        matches.len()
    );
    let value = matches[0].trim();
    let value =
        if value.len() >= 2 && value.starts_with('`') && value.ends_with('`') {
            &value[1..value.len() - 1]
        } else {
            value
        };
    ensure!(!value.is_empty(), "ledger field {label} is empty");
    Ok(value)
}

fn ledger_number_value(value: &str, label: &str) -> Result<f64> {
    let tokens = value.split_ascii_whitespace().collect::<Vec<_>>();
    ensure!(
        tokens.len() == 2 && tokens[1] == "s",
        "ledger number at {label} must be exactly '<number> s'"
    );
    tokens[0]
        .parse()
        .with_context(|| format!("invalid ledger number at {label}"))
}

fn ledger_number(text: &str, label: &str) -> Result<f64> {
    ledger_number_value(ledger_text(text, label)?, label)
}

fn ledger_number_any(text: &str, labels: &[&str]) -> Result<f64> {
    let mut observed = Vec::new();
    for label in labels {
        for line in text.lines() {
            if line.strip_prefix(label).is_some() {
                observed.push(*label);
            }
        }
    }
    ensure!(
        observed.len() == 1,
        "ledger must contain exactly one registered charged-time label; observed {}",
        observed.len()
    );
    ledger_number(text, observed[0])
}

fn ledger_yes(text: &str, label: &str) -> Result<bool> {
    let value = ledger_text(text, label)?;
    if value == "yes" {
        Ok(true)
    } else if value == "no" {
        Ok(false)
    } else {
        bail!("ledger has malformed yes/no value at {label}")
    }
}

fn ledger_status_is_closed(value: &str) -> bool {
    if value == "closed" {
        return true;
    }
    let Some(rest) = value.strip_prefix("Round ") else {
        return false;
    };
    let Some((number, closure)) = rest.split_once(' ') else {
        return false;
    };
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    closure == "closed" || closure.starts_with("closed;")
}

fn parse_utc_z(value: &str, name: &str) -> Result<DateTime<Utc>> {
    ensure!(
        value.ends_with('Z'),
        "{name} is not an RFC3339 UTC Z timestamp"
    );
    Ok(DateTime::parse_from_rfc3339(value)
        .with_context(|| format!("{name} is not an RFC3339 UTC Z timestamp"))?
        .with_timezone(&Utc))
}

fn validate_round_interval(
    start_utc: &str,
    end_utc: &str,
    start_monotonic_seconds: f64,
    end_monotonic_seconds: f64,
    previous_end_utc: Option<DateTime<Utc>>,
    previous_end_monotonic_seconds: Option<f64>,
) -> Result<(DateTime<Utc>, f64)> {
    let parsed_start_utc = parse_utc_z(start_utc, "capture-round start")?;
    let parsed_end_utc = parse_utc_z(end_utc, "capture-round end")?;
    ensure!(
        start_monotonic_seconds.is_finite()
            && end_monotonic_seconds.is_finite()
            && start_monotonic_seconds > 0.0
            && end_monotonic_seconds >= start_monotonic_seconds
            && parsed_end_utc >= parsed_start_utc,
        "capture-round interval is inadmissible"
    );
    ensure!(
        previous_end_monotonic_seconds
            .is_none_or(|previous| start_monotonic_seconds >= previous),
        "capture-round monotonic intervals are not chronological"
    );
    ensure!(
        previous_end_utc.is_none_or(|previous| parsed_start_utc >= previous),
        "capture-round UTC intervals are not chronological"
    );
    Ok((parsed_end_utc, end_monotonic_seconds))
}

pub fn final_file_sets(
    root: &Path,
    rows: &[RunRow],
    capture: &CaptureInfo,
) -> Result<()> {
    let raw = rows
        .iter()
        .map(|r| format!("{}.json", r.record_id))
        .collect::<BTreeSet<_>>();
    let warmup = rows
        .iter()
        .map(|r| format!("{}.json", r.warmup_id))
        .collect::<BTreeSet<_>>();
    let flow = rows
        .iter()
        .flat_map(|row| {
            [
                format!("warmup-{}.json", row.warmup_id),
                format!("timed-{}.json", row.record_id),
            ]
        })
        .collect::<BTreeSet<_>>();
    let rounds = invocation_round_filenames(capture);
    ensure!(
        json_filenames(&root.join("raw"))? == raw,
        "raw final JSON set is not exactly the run sheet"
    );
    ensure!(
        json_filenames(&root.join("warmup"))? == warmup,
        "warmup final JSON set is not exactly the run sheet"
    );
    ensure!(
        json_filenames(&root.join("flow"))? == flow,
        "flow final JSON set is not exactly the run sheet"
    );
    ensure!(
        json_filenames(&root.join("rounds"))? == rounds,
        "invocation-round JSON set is not exactly the measurement capture_rounds"
    );
    Ok(())
}

fn invocation_round_filenames(capture: &CaptureInfo) -> BTreeSet<String> {
    capture
        .rounds
        .iter()
        .filter(|(_, round)| round.phase == "measurement")
        .map(|(id, _)| format!("{id}.json"))
        .collect()
}

fn json_filenames(dir: &Path) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for item in
        fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))?
    {
        let item = item?;
        ensure!(item.file_type()?.is_file(), "non-file evidence entry");
        let name = item
            .file_name()
            .into_string()
            .map_err(|_| anyhow!("non-UTF-8 evidence filename"))?;
        if name.ends_with(".json") {
            names.insert(name);
        } else if !name.ends_with(".partial") {
            bail!("unexpected evidence file {name}");
        }
    }
    Ok(names)
}

/// The values the first admitted record fixes for the whole run.
///
/// Each field stays empty until a record supplies it, and from then on a
/// record carrying a different value is refused. Holding the five together
/// is what keeps them advancing as one: a record admitted against four of
/// them and refused by the fifth would leave those four fixed by a record
/// the run goes on to reject.
#[derive(Debug, Default)]
pub struct FixedValues {
    /// The query plan every record repeats.
    pub plan: Option<Value>,
    /// The `bc` operation contract every record repeats.
    pub bc_operation: Option<Value>,
    /// The common operation contract every record repeats.
    pub common_operation: Option<Value>,
    /// The canonical scaled integer every record answers.
    pub scalar: Option<String>,
    /// The network route every record takes.
    pub route: Option<Value>,
}

pub fn record_and_warmup(
    row: &RunRow,
    raw: &Value,
    warmup: &Value,
    evidence_root: &Path,
    fixed: &mut FixedValues,
    capture: &CaptureInfo,
    frozen: &FrozenOracle,
) -> Result<AdmittedRecord> {
    raw_identity(row, raw, evidence_root, capture)?;
    require_all_true(
        req_object(raw, "/admission_checks")?,
        &[
            "run_sheet_match",
            "fixed_hosts",
            "direct_pod_ip",
            "no_service",
            "no_snat",
            "no_dnat",
            "eth0_counter",
            "route_to_100g_master",
            "warmup_atomic_complete",
            "warmup_immediate",
            "warmup_separate_process",
            "warmup_same_path",
            "end_to_end_boundary_order",
            "sample_sequence_valid",
            "sample_gap_valid",
            "counters_valid",
            "no_unrelated_flow",
            "packet_classification",
            "scalar_equal",
            "bc_operation_contract_valid",
            "process_success",
            "round_ledger_opened",
        ],
    )?;
    placement_and_network(raw, &mut fixed.route, frozen)?;
    ensure!(
        value_at(raw, "/engine")? == &frozen.engine,
        "raw engine controls differ from frozen oracle"
    );
    let plan = plan_and_operation(
        row,
        raw,
        &mut fixed.plan,
        &mut fixed.bc_operation,
        &mut fixed.common_operation,
    )?;
    ensure!(plan == frozen.plan, "raw plan differs from frozen oracle");
    let scalar = req_str(raw, "/result/canonical_scaled_integer")?.to_owned();
    ensure!(!scalar.is_empty(), "empty canonical scalar");
    scalar
        .parse::<i64>()
        .context("canonical scalar is not a signed integer string")?;
    ensure!(
        req_i64(raw, "/result/canonical_scalar/signed_scale_4_i64")?
            .to_string()
            == scalar
            && req_i64(raw, "/result/canonical_scalar/scale")? == 4,
        "canonical scalar typed representation differs"
    );
    if let Some(expected) = &fixed.scalar {
        ensure!(*expected == scalar, "canonical scalars differ");
    } else {
        fixed.scalar = Some(scalar.clone());
    }
    ensure!(scalar == frozen.scalar, "scalar differs from frozen oracle");
    ensure!(
        fixed.common_operation.as_ref() == Some(&frozen.common_operation),
        "raw operation differs from frozen oracle"
    );
    is_true(raw, "/result/matches_expected")?;
    warmup_matches(row, raw, warmup, &plan, &scalar)?;
    validate_flow_evidence(row, raw, warmup, evidence_root)?;
    ensure!(
        frozen.published_monotonic_ns
            < req_u64(warmup, "/started_monotonic_ns")?
            && req_u64(warmup, "/started_monotonic_ns")?
                < req_u64(raw, "/warmup/completed_monotonic_ns")?,
        "frozen oracle was not published before the warm-up"
    );
    let (elapsed_ns, traffic_bytes, samples) = measurement(raw)?;
    ensure!(
        req_u64(raw, "/result/scalar_arrival_monotonic_ns")?
            == req_u64(raw, "/measurement/end/monotonic_ns")?,
        "scalar arrival is not measurement end"
    );
    ensure!(
        req_u64(raw, "/warmup/timed_process_started_monotonic_ns")?
            <= req_u64(raw, "/measurement/start/monotonic_ns")?,
        "measurement boundary predates the timed process"
    );
    Ok(AdmittedRecord {
        row: row.clone(),
        warmup_completed_ns: req_u64(raw, "/warmup/completed_monotonic_ns")?,
        timed_process_started_ns: req_u64(
            raw,
            "/warmup/timed_process_started_monotonic_ns",
        )?,
        measurement_start_ns: req_u64(raw, "/measurement/start/monotonic_ns")?,
        measurement_end_ns: req_u64(raw, "/measurement/end/monotonic_ns")?,
        elapsed_ns,
        traffic_bytes,
        samples,
        scalar,
    })
}

fn raw_identity(
    row: &RunRow,
    raw: &Value,
    evidence_root: &Path,
    capture: &CaptureInfo,
) -> Result<()> {
    eq_str(raw, "/schema_version", "indis26.raw-record.v2")?;
    eq_str(raw, "/record_id", &row.record_id)?;
    ensure!(
        req_u64(raw, "/global_order")? == u64::from(row.global_order),
        "raw global_order"
    );
    eq_str(raw, "/experiment", &row.experiment)?;
    ensure!(
        req_u64(raw, "/cycle")? == u64::from(row.cycle)
            && req_u64(raw, "/position")? == u64::from(row.position),
        "raw cycle/position"
    );
    eq_str(raw, "/path", &row.path)?;
    eq_str(raw, "/record_state", "complete")?;
    is_true(raw, "/complete")?;
    is_true(raw, "/admitted")?;
    empty_array(raw, "/admission_failures")?;
    utc(req_str(raw, "/completed_at_utc")?)?;
    is_true(raw, "/round/ledger_opened_before_actions")?;
    let round_id = req_str(raw, "/round/round_id")?;
    let ledger = req_str(raw, "/round/ledger_path")?;
    let capture_round = capture
        .rounds
        .get(round_id)
        .ok_or_else(|| anyhow!("raw record references an unlisted round"))?;
    ensure!(
        !round_id.is_empty()
            && !ledger.is_empty()
            && ledger == capture_round.ledger_path,
        "raw round reference"
    );
    ensure!(
        capture_round.phase == "measurement",
        "raw record references a non-measurement capture round"
    );
    let runtime = req_f64(raw, "/round/experiment_runtime_seconds")?;
    is_true(raw, "/round/experiment_runtime_exempt_from_coding_charge")?;
    ensure!(
        runtime.is_finite()
            && runtime >= 0.0
            && runtime
                <= capture_round.exempt_experiment_runtime_seconds + 1e-6
            && capture_round.coding_charge_seconds <= 3600.0
            && capture_round.end_monotonic_seconds
                >= capture_round.start_monotonic_seconds,
        "raw exempt experiment runtime is invalid"
    );
    let expected_round_file = format!("rounds/{round_id}.json");
    eq_str(raw, "/round/evidence_file", &expected_round_file)?;
    let invocation = read_json(&confined_evidence_file(
        evidence_root,
        &expected_round_file,
    )?)?;
    eq_str(
        &invocation,
        "/schema_version",
        "indis26.invocation-round.v1",
    )?;
    is_true(&invocation, "/complete")?;
    is_true(&invocation, "/admitted")?;
    empty_array(&invocation, "/admission_failures")?;
    is_true(&invocation, "/ledger_opened_before_actions")?;
    eq_str(&invocation, "/round_id", round_id)?;
    eq_str(&invocation, "/ledger_path", ledger)?;
    let start = req_f64(&invocation, "/round_start_monotonic_seconds")?;
    let stop = req_f64(&invocation, "/stop_new_work_monotonic_seconds")?;
    let hard = req_f64(&invocation, "/hard_stop_monotonic_seconds")?;
    // Invocation boundaries use the analytical client's monotonic clock. The
    // capture ledger uses the controller's monotonic clock, so only durations
    // and identities—not absolute readings—are comparable across the domains.
    validate_invocation_round_boundaries(start, stop, hard)?;
    for pointer in [
        "/round_start_monotonic_seconds",
        "/stop_new_work_monotonic_seconds",
        "/hard_stop_monotonic_seconds",
    ] {
        ensure!(
            value_at(raw, &format!("/round{pointer}"))?
                == value_at(&invocation, pointer)?,
            "raw round boundary differs from invocation evidence"
        );
    }
    let invocation_start_ns =
        req_u64(raw, "/round/experiment_invocation_started_monotonic_ns")?;
    let launch_ns =
        req_u64(raw, "/round/experiment_process_launched_monotonic_ns")?;
    let completed_ns = req_u64(raw, "/round/record_completed_monotonic_ns")?;
    validate_experiment_invocation_start(start, stop, invocation_start_ns)?;
    validate_exempt_experiment_timing(
        invocation_start_ns,
        launch_ns,
        completed_ns,
        runtime,
    )?;
    ensure!(
        req_u64(raw, "/warmup/started_monotonic_ns")? >= invocation_start_ns
            && launch_ns
                == req_u64(raw, "/warmup/timed_process_started_monotonic_ns")?,
        "raw timed-process launch differs from round launch"
    );
    Ok(())
}

fn validate_experiment_invocation_start(
    round_start_monotonic_seconds: f64,
    stop_new_work_monotonic_seconds: f64,
    invocation_started_monotonic_ns: u64,
) -> Result<()> {
    ensure!(
        round_start_monotonic_seconds.is_finite()
            && stop_new_work_monotonic_seconds.is_finite()
            && round_start_monotonic_seconds > 0.0
            && stop_new_work_monotonic_seconds > round_start_monotonic_seconds,
        "invalid experiment launch boundary"
    );
    let start_ns = (round_start_monotonic_seconds * 1_000_000_000.0).floor();
    let stop_ns = (stop_new_work_monotonic_seconds * 1_000_000_000.0).floor();
    ensure!(
        start_ns <= u64::MAX as f64 && stop_ns <= u64::MAX as f64,
        "experiment launch boundary overflows nanoseconds"
    );
    let start_ns = start_ns as u64;
    let stop_ns = stop_ns as u64;
    ensure!(
        invocation_started_monotonic_ns >= start_ns
            && invocation_started_monotonic_ns < stop_ns,
        "experiment runner was not invoked before stop-new-work"
    );
    Ok(())
}

fn validate_invocation_round_boundaries(
    start_monotonic_seconds: f64,
    stop_new_work_monotonic_seconds: f64,
    hard_stop_monotonic_seconds: f64,
) -> Result<()> {
    ensure!(
        start_monotonic_seconds.is_finite()
            && stop_new_work_monotonic_seconds.is_finite()
            && hard_stop_monotonic_seconds.is_finite()
            && start_monotonic_seconds > 0.0
            && (stop_new_work_monotonic_seconds
                - (start_monotonic_seconds + 3480.0))
                .abs()
                <= 1e-6
            && (hard_stop_monotonic_seconds
                - (start_monotonic_seconds + 3600.0))
                .abs()
                <= 1e-6,
        "invocation-round boundaries violate the registered duration policy"
    );
    Ok(())
}

fn validate_exempt_experiment_timing(
    invocation_started_monotonic_ns: u64,
    process_launched_monotonic_ns: u64,
    completed_monotonic_ns: u64,
    runtime_seconds: f64,
) -> Result<()> {
    ensure!(
        process_launched_monotonic_ns >= invocation_started_monotonic_ns
            && completed_monotonic_ns >= process_launched_monotonic_ns
            && runtime_seconds.is_finite()
            && runtime_seconds >= 0.0,
        "internal experiment process timing is invalid"
    );
    let recomputed = completed_monotonic_ns
        .checked_sub(process_launched_monotonic_ns)
        .context("experiment completion predates launch")?
        as f64
        / 1_000_000_000.0;
    ensure!(
        (runtime_seconds - recomputed).abs() <= 1e-6,
        "experiment runtime differs from monotonic boundaries"
    );
    Ok(())
}

fn placement_and_network(
    raw: &Value,
    fixed_route: &mut Option<Value>,
    frozen: &FrozenOracle,
) -> Result<()> {
    eq_str(raw, "/placement/client_node", CLIENT_NODE)?;
    eq_str(raw, "/placement/storage_node", STORAGE_NODE)?;
    for pointer in [
        "/placement/client_pod_name",
        "/placement/client_pod_uid",
        "/placement/storage_pod_name",
        "/placement/storage_pod_uid",
    ] {
        ensure!(!req_str(raw, pointer)?.is_empty(), "empty placement field");
    }
    let client_ip = req_str(raw, "/network/client_pod_ip")?;
    let storage_ip = req_str(raw, "/network/storage_pod_ip")?;
    ensure!(
        literal_ip(client_ip)
            && literal_ip(storage_ip)
            && client_ip != storage_ip,
        "invalid observed PodIP pair"
    );
    let s3 = req_str(raw, "/network/s3_endpoint")?;
    let result = req_str(raw, "/network/result_return_endpoint")?;
    ensure!(
        endpoint_host(s3)? == storage_ip
            && endpoint_host(result)? == storage_ip,
        "endpoint is not direct storage PodIP"
    );
    let expected_active = if req_str(raw, "/path")? == "A-compute-pulls-data" {
        s3
    } else {
        result
    };
    eq_str(raw, "/network/active_endpoint", expected_active)?;
    eq_str(raw, "/network/client_socket_peer_ip", storage_ip)?;
    eq_str(raw, "/network/server_observed_peer_ip", client_ip)?;
    is_false(raw, "/network/service_used")?;
    is_false(raw, "/network/snat_observed")?;
    is_false(raw, "/network/dnat_observed")?;
    eq_str(raw, "/network/counter_namespace", "client-pod")?;
    eq_str(raw, "/network/counter_interface", "eth0")?;
    ensure!(req_u64(raw, "/network/counter_ifindex")? > 0, "ifindex");
    for pointer in [
        "/network/host_route_output_interface",
        "/network/host_master_interface",
        "/network/route_mapping_evidence",
    ] {
        let value = req_str(raw, pointer)?;
        ensure!(
            !value.is_empty()
                && !value.contains("PENDING")
                && !value.contains('<'),
            "unresolved route evidence"
        );
    }
    ensure!(
        req_u64(raw, "/network/host_master_link_speed_bps")? == 100_000_000_000,
        "host master is not 100G"
    );
    let route = object_subset(
        raw,
        &[
            "/placement/client_node",
            "/placement/storage_node",
            "/placement/client_pod_name",
            "/placement/client_pod_uid",
            "/placement/storage_pod_name",
            "/placement/storage_pod_uid",
            "/network/client_pod_ip",
            "/network/storage_pod_ip",
            "/network/s3_endpoint",
            "/network/result_return_endpoint",
            "/network/client_socket_peer_ip",
            "/network/server_observed_peer_ip",
            "/network/counter_namespace",
            "/network/counter_interface",
            "/network/counter_ifindex",
            "/network/host_route_output_interface",
            "/network/host_master_interface",
            "/network/host_master_link_speed_bps",
            "/network/route_mapping_evidence",
        ],
    )?;
    if let Some(frozen) = fixed_route {
        ensure!(*frozen == route, "fixed placement or route changed");
    } else {
        *fixed_route = Some(route);
    }
    for (key, pointer) in [
        ("client_node", "/placement/client_node"),
        ("storage_node", "/placement/storage_node"),
        ("client_pod_name", "/placement/client_pod_name"),
        ("client_pod_uid", "/placement/client_pod_uid"),
        ("storage_pod_name", "/placement/storage_pod_name"),
        ("storage_pod_uid", "/placement/storage_pod_uid"),
        ("client_pod_ip", "/network/client_pod_ip"),
        ("storage_pod_ip", "/network/storage_pod_ip"),
        ("s3_endpoint", "/network/s3_endpoint"),
        ("result_return_endpoint", "/network/result_return_endpoint"),
        ("counter_interface", "/network/counter_interface"),
        ("counter_ifindex", "/network/counter_ifindex"),
        (
            "host_route_output_interface",
            "/network/host_route_output_interface",
        ),
        ("host_master_interface", "/network/host_master_interface"),
        (
            "host_master_link_speed_bps",
            "/network/host_master_link_speed_bps",
        ),
        ("route_mapping_evidence", "/network/route_mapping_evidence"),
    ] {
        ensure!(
            frozen.route.get(key) == Some(value_at(raw, pointer)?),
            "raw route differs from frozen oracle at {pointer}"
        );
    }
    Ok(())
}

fn literal_ip(value: &str) -> bool {
    value.parse::<::std::net::IpAddr>().is_ok()
        && !value.contains("PENDING")
        && !value.contains('<')
}

fn endpoint_host(endpoint: &str) -> Result<&str> {
    ensure!(
        !endpoint.contains("PENDING") && !endpoint.contains('<'),
        "endpoint placeholder"
    );
    let authority = endpoint
        .split_once("://")
        .map_or(endpoint, |(_, rest)| rest)
        .split('/')
        .next()
        .unwrap_or("");
    let (host, port) = authority
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("endpoint lacks explicit port"))?;
    ensure!(
        !host.is_empty() && port.parse::<u16>().is_ok(),
        "invalid endpoint"
    );
    Ok(host.trim_matches(['[', ']']))
}

fn plan_and_operation(
    row: &RunRow,
    raw: &Value,
    fixed_plan: &mut Option<Value>,
    fixed_bc_operation: &mut Option<Value>,
    fixed_common_operation: &mut Option<Value>,
) -> Result<Value> {
    is_true(raw, "/plan/verified")?;
    is_true(raw, "/measurement/start_before_planning")?;
    is_true(raw, "/measurement/plan_verified_before_action")?;
    ensure!(
        req_u64(raw, "/plan/verification_completed_monotonic_ns")? > 0,
        "non-positive plan-verification time"
    );
    let start = req_u64(raw, "/measurement/start/monotonic_ns")?;
    let planning = req_u64(raw, "/observation/planning_started_monotonic_ns")?;
    let verified =
        req_u64(raw, "/observation/plan_verification_completed_monotonic_ns")?;
    let action = req_u64(raw, "/observation/action_started_monotonic_ns")?;
    let end = req_u64(raw, "/measurement/end/monotonic_ns")?;
    ensure!(
        start < planning
            && planning <= verified
            && verified < action
            && action < end
            && verified
                == req_u64(raw, "/plan/verification_completed_monotonic_ns",)?,
        "end-to-end planning, verification, action, and end order changed"
    );
    ensure!(
        !req_str(raw, "/plan/snapshot_id")?.is_empty(),
        "empty snapshot ID"
    );
    ensure!(
        req_i64(raw, "/plan/schema_id")? >= 0
            && req_i64(raw, "/plan/partition_spec_id")? >= 0,
        "negative schema or partition-spec ID"
    );
    let planned_files = string_array(raw, "/plan/planned_files")?;
    let projected = string_array(raw, "/plan/projected_columns")?;
    ensure!(
        !planned_files.is_empty() && !projected.is_empty(),
        "empty planned files or projection"
    );
    ensure!(
        planned_files.windows(2).all(|pair| pair[0] < pair[1]),
        "planned files are not strictly ordered and unique"
    );
    req_object(raw, "/plan/query_parameters")?;
    let plan = object_subset(
        raw,
        &[
            "/plan/snapshot_id",
            "/plan/schema_id",
            "/plan/partition_spec_id",
            "/plan/planned_files",
            "/plan/projected_columns",
            "/plan/query_parameters",
            "/plan/expected_storage_input_sequence",
        ],
    )?;
    let expected = range_sequence(value_at(
        raw,
        "/plan/expected_storage_input_sequence",
    )?)?;
    ensure!(!expected.is_empty(), "empty storage-input sequence");
    let planned_set = planned_files.into_iter().collect::<BTreeSet<_>>();
    ensure!(
        expected
            .iter()
            .all(|range| planned_set.contains(range.file.as_str())),
        "storage-input range references an unplanned file"
    );
    if let Some(frozen) = fixed_plan {
        ensure!(*frozen == plan, "fixed plan changed");
    } else {
        *fixed_plan = Some(plan.clone());
    }
    eq_str(raw, "/operation/logical_operation_id", "tpch-q6-derived")?;
    eq_str(
        raw,
        "/operation/result_type",
        "DECIMAL(38,4) canonical scaled integer",
    )?;
    ensure!(
        value_at(raw, "/operation/query_parameters")?
            == value_at(raw, "/plan/query_parameters")?,
        "operation query parameters differ"
    );
    value_at(raw, "/operation/predicate")?
        .as_object()
        .ok_or_else(|| anyhow!("predicate is not an object"))?;
    ensure!(
        !req_str(raw, "/operation/aggregate")?.is_empty(),
        "empty aggregate"
    );
    let common_operation = object_subset(
        raw,
        &[
            "/operation/logical_operation_id",
            "/operation/query_parameters",
            "/operation/projection",
            "/operation/predicate",
            "/operation/aggregate",
            "/operation/result_type",
        ],
    )?;
    if let Some(frozen) = fixed_common_operation {
        ensure!(
            *frozen == common_operation,
            "logical operation changed between paths"
        );
    } else {
        *fixed_common_operation = Some(common_operation);
    }
    match row.path.as_str() {
        "A-compute-pulls-data" => {
            ensure!(
                value_at(raw, "/operation/max_in_flight_depth")?.is_null(),
                "A depth must be null"
            );
            ensure!(
                raw.pointer("/operation/submission_sequence").is_none(),
                "A has submission sequence"
            );
            ensure!(
                raw.pointer("/observation/completion_order").is_none(),
                "A has completion order"
            );
            for pointer in [
                "/observation/result_return_scalar_only",
                "/observation/trace_collected_after_boundary",
                "/observation/trace_collection_started_monotonic_ns",
            ] {
                ensure!(
                    raw.pointer(pointer).is_none(),
                    "A has B/C trace field"
                );
            }
        }
        "B-wasm-serial" | "C-wasm-batch" | "C-wasm-edma" => {
            let depth = if row.path == "B-wasm-serial" { 1 } else { 8 };
            ensure!(
                req_u64(raw, "/operation/max_in_flight_depth")? == depth,
                "B/C depth"
            );
            let submitted = range_sequence(value_at(
                raw,
                "/operation/submission_sequence",
            )?)?;
            ensure!(submitted == expected, "submission differs from plan");
            completion_order(
                value_at(raw, "/observation/completion_order")?,
                submitted.len(),
            )?;
            is_true(raw, "/observation/result_return_scalar_only")?;
            is_true(raw, "/observation/trace_collected_after_boundary")?;
            ensure!(
                req_u64(
                    raw,
                    "/observation/trace_collection_started_monotonic_ns",
                )? > req_u64(raw, "/measurement/end/monotonic_ns")?,
                "B/C trace was not collected strictly after the boundary"
            );
            let mut operation = value_at(raw, "/operation")?.clone();
            operation
                .as_object_mut()
                .ok_or_else(|| anyhow!("operation is not an object"))?
                .remove("max_in_flight_depth");
            if let Some(frozen) = fixed_bc_operation {
                ensure!(
                    *frozen == operation,
                    "B/C operation differs beyond depth"
                );
            } else {
                *fixed_bc_operation = Some(operation);
            }
        }
        _ => bail!("unknown path"),
    }
    ensure!(
        !req_str(raw, "/observation/process_instance_id")?.is_empty(),
        "empty timed process"
    );
    Ok(plan)
}

fn range_sequence(value: &Value) -> Result<Vec<RangeEntry>> {
    let values = value
        .as_array()
        .ok_or_else(|| anyhow!("range sequence is not an array"))?;
    let mut output = Vec::with_capacity(values.len());
    for (index, item) in values.iter().enumerate() {
        let ordinal = req_u64(item, "/ordinal")?;
        ensure!(ordinal == index as u64, "range ordinals not contiguous");
        let file = req_str(item, "/file")?.to_owned();
        ensure!(!file.is_empty(), "empty range file");
        let length_bytes = req_u64(item, "/length_bytes")?;
        ensure!(length_bytes > 0, "zero-length range");
        let offset_bytes = req_u64(item, "/offset_bytes")?;
        offset_bytes
            .checked_add(length_bytes)
            .ok_or_else(|| anyhow!("range end overflows u64"))?;
        output.push(RangeEntry {
            ordinal,
            file,
            offset_bytes,
            length_bytes,
        });
    }
    Ok(output)
}

fn completion_order(value: &Value, count: usize) -> Result<()> {
    let values = value
        .as_array()
        .ok_or_else(|| anyhow!("completion order is not array"))?;
    ensure!(values.len() == count, "completion-order length");
    let mut observed = BTreeSet::new();
    for item in values {
        let ordinal = item
            .as_u64()
            .ok_or_else(|| anyhow!("completion ordinal is not u64"))?;
        ensure!(
            ordinal < count as u64 && observed.insert(ordinal),
            "completion order is not a permutation"
        );
    }
    Ok(())
}

fn warmup_matches(
    row: &RunRow,
    raw: &Value,
    warmup: &Value,
    fixed_plan: &Value,
    scalar: &str,
) -> Result<()> {
    eq_str(warmup, "/schema_version", "indis26.warmup.v3")?;
    eq_str(warmup, "/warmup_id", &row.warmup_id)?;
    eq_str(warmup, "/record_id", &row.record_id)?;
    eq_str(warmup, "/path", &row.path)?;
    is_true(warmup, "/complete")?;
    is_true(warmup, "/admitted")?;
    empty_array(warmup, "/admission_failures")?;
    ensure!(req_i64(warmup, "/exit_code")? == 0, "warm-up exit code");
    is_true(warmup, "/plan/verified")?;
    let warmup_plan = object_subset(
        warmup,
        &[
            "/plan/snapshot_id",
            "/plan/schema_id",
            "/plan/partition_spec_id",
            "/plan/planned_files",
            "/plan/projected_columns",
            "/plan/query_parameters",
            "/plan/expected_storage_input_sequence",
        ],
    )?;
    ensure!(warmup_plan == *fixed_plan, "warm-up plan differs");
    ensure!(
        value_at(warmup, "/operation")? == value_at(raw, "/operation")?,
        "warm-up operation controls differ from timed record"
    );
    ensure!(
        value_at(warmup, "/engine")? == value_at(raw, "/engine")?
            && req_u64(warmup, "/engine/datafusion_partitions")? == 16,
        "warm-up engine controls differ from timed record"
    );
    eq_str(
        warmup,
        "/engine/iceberg_scan_task_granularity",
        "whole-data-file",
    )?;
    eq_str(warmup, "/client_node", CLIENT_NODE)?;
    eq_str(warmup, "/storage_node", STORAGE_NODE)?;
    for (warm_pointer, raw_pointer) in [
        ("/client_pod_ip", "/network/client_pod_ip"),
        ("/storage_pod_ip", "/network/storage_pod_ip"),
        ("/s3_endpoint", "/network/s3_endpoint"),
        ("/result_return_endpoint", "/network/result_return_endpoint"),
    ] {
        eq_str(warmup, warm_pointer, req_str(raw, raw_pointer)?)?;
    }
    eq_str(warmup, "/counter_interface", "eth0")?;
    ensure!(
        req_u64(warmup, "/counter_ifindex")? > 0,
        "warm-up counter ifindex"
    );
    let started = req_u64(warmup, "/started_monotonic_ns")?;
    let measurement_start = req_u64(warmup, "/measurement_start_monotonic_ns")?;
    let planning = req_u64(warmup, "/planning_started_monotonic_ns")?;
    let verified =
        req_u64(warmup, "/plan_verification_completed_monotonic_ns")?;
    let action = req_u64(warmup, "/action_started_monotonic_ns")?;
    let measurement_end = req_u64(warmup, "/measurement_end_monotonic_ns")?;
    ensure!(
        req_u64(warmup, "/plan/verification_completed_monotonic_ns")?
            == verified,
        "warm-up plan/boundary mismatch"
    );
    eq_str(warmup, "/canonical_scaled_integer", scalar)?;
    let completed = req_u64(warmup, "/completed_monotonic_ns")?;
    ensure!(
        started <= measurement_start
            && measurement_start < planning
            && planning <= verified
            && verified < action
            && action < measurement_end
            && measurement_end < completed,
        "warm-up measurement/process ordering"
    );
    if row.path == "A-compute-pulls-data" {
        for pointer in [
            "/result_return_scalar_only",
            "/trace_collected_after_boundary",
            "/trace_collection_started_monotonic_ns",
        ] {
            ensure!(
                warmup.pointer(pointer).is_none(),
                "A warm-up has B/C trace field"
            );
        }
    } else {
        is_true(warmup, "/result_return_scalar_only")?;
        is_true(warmup, "/trace_collected_after_boundary")?;
        ensure!(
            req_u64(warmup, "/trace_collection_started_monotonic_ns")?
                > measurement_end,
            "B/C warm-up trace was not collected strictly after the boundary"
        );
    }
    eq_str(raw, "/warmup/warmup_id", &row.warmup_id)?;
    eq_str(
        raw,
        "/warmup/evidence_file",
        &format!("warmup/{}.json", row.warmup_id),
    )?;
    is_true(raw, "/warmup/complete")?;
    is_true(raw, "/warmup/admitted")?;
    eq_str(raw, "/warmup/path", &row.path)?;
    let process = req_str(warmup, "/process_instance_id")?;
    ensure!(!process.is_empty(), "empty warm-up process");
    eq_str(raw, "/warmup/process_instance_id", process)?;
    ensure!(
        process != req_str(raw, "/observation/process_instance_id")?,
        "warm-up and timed process are identical"
    );
    ensure!(
        req_u64(raw, "/warmup/started_monotonic_ns")? == started,
        "warm-up start mismatch"
    );
    ensure!(
        req_u64(raw, "/warmup/completed_monotonic_ns")? == completed,
        "warm-up completion mismatch"
    );
    ensure!(
        completed < req_u64(raw, "/warmup/timed_process_started_monotonic_ns")?,
        "warm-up is not before timed process"
    );
    for pointer in [
        "/warmup/same_endpoints",
        "/warmup/no_intervening_workload",
        "/warmup/scalar_equal",
    ] {
        is_true(raw, pointer)?;
    }
    Ok(())
}

fn validate_flow_evidence(
    row: &RunRow,
    raw: &Value,
    warmup: &Value,
    evidence_root: &Path,
) -> Result<()> {
    let endpoint_socket = |endpoint: &str| -> Result<SocketAddr> {
        endpoint
            .split_once("://")
            .map_or(endpoint, |(_, rest)| rest)
            .split('/')
            .next()
            .unwrap_or("")
            .parse()
            .context("flow endpoint is not literal IP:port")
    };
    let s3 = endpoint_socket(req_str(raw, "/network/s3_endpoint")?)?;
    let result_return =
        endpoint_socket(req_str(raw, "/network/result_return_endpoint")?)?;
    let expected = if row.path == "A-compute-pulls-data" {
        vec![("s3", s3)]
    } else {
        vec![("s3-planning", s3), ("result-return", result_return)]
    };
    let storage_ip = req_str(raw, "/network/storage_pod_ip")?;
    ensure!(
        expected
            .iter()
            .all(|(_, endpoint)| endpoint.ip().to_string() == storage_ip),
        "allowed flow endpoint is not the frozen storage PodIP"
    );

    let timed_relative = format!("flow/timed-{}.json", row.record_id);
    eq_str(raw, "/observation/unrelated_flow_evidence", &timed_relative)?;
    let warmup_relative = format!("flow/warmup-{}.json", row.warmup_id);
    let warmup_flow =
        read_json(&confined_evidence_file(evidence_root, &warmup_relative)?)?;
    let timed_flow =
        read_json(&confined_evidence_file(evidence_root, &timed_relative)?)?;
    validate_one_flow(
        &warmup_flow,
        row,
        "warmup",
        req_u64(warmup, "/measurement_start_monotonic_ns")?,
        req_u64(warmup, "/measurement_end_monotonic_ns")?,
        req_str(warmup, "/counter_interface")?,
        req_u64(warmup, "/counter_ifindex")?,
        &expected,
    )?;
    validate_one_flow(
        &timed_flow,
        row,
        "timed",
        req_u64(raw, "/measurement/start/monotonic_ns")?,
        req_u64(raw, "/measurement/end/monotonic_ns")?,
        req_str(raw, "/network/counter_interface")?,
        req_u64(raw, "/network/counter_ifindex")?,
        &expected,
    )?;
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "each parameter names one field of the flow record under \
validation, and the evidence schema fixes that field list"
)]
fn validate_one_flow(
    value: &Value,
    row: &RunRow,
    phase: &str,
    start_monotonic_ns: u64,
    end_monotonic_ns: u64,
    interface: &str,
    ifindex: u64,
    expected: &[(&str, SocketAddr)],
) -> Result<()> {
    eq_str(value, "/schema_version", "indis26.flow-guard.v4")?;
    eq_str(value, "/record_id", &row.record_id)?;
    eq_str(value, "/phase", phase)?;
    eq_str(value, "/interface", interface)?;
    ensure!(
        req_u64(value, "/ifindex")? == ifindex && ifindex > 0,
        "flow ifindex differs from measurement"
    );
    ensure!(
        req_u64(value, "/start_monotonic_ns")? == start_monotonic_ns
            && req_u64(value, "/end_monotonic_ns")? == end_monotonic_ns
            && start_monotonic_ns < end_monotonic_ns,
        "flow boundary differs from measurement"
    );
    eq_str(value, "/timestamp_clock", "CLOCK_REALTIME")?;
    is_true(value, "/clock_alignment_valid")?;
    let start_clock = validate_flow_clock_bracket(
        value,
        "/start_clock_bracket",
        start_monotonic_ns,
    )?;
    let end_clock = validate_flow_clock_bracket(
        value,
        "/end_clock_bracket",
        end_monotonic_ns,
    )?;
    ensure!(
        start_clock.1 < end_clock.0,
        "flow realtime brackets overlap"
    );
    let lower_bounds = [
        i128::from(start_clock.1) - i128::from(start_clock.3),
        i128::from(end_clock.1) - i128::from(end_clock.3),
    ];
    let upper_bounds = [
        i128::from(start_clock.0) - i128::from(start_clock.2),
        i128::from(end_clock.0) - i128::from(end_clock.2),
    ];
    ensure!(
        lower_bounds.iter().copied().max().unwrap_or_default()
            <= upper_bounds.iter().copied().min().unwrap_or_default(),
        "flow realtime/monotonic offset intervals do not intersect"
    );
    let allowed = req_array(value, "/allowed_peers")?;
    ensure!(
        allowed.len() == expected.len(),
        "flow allowed endpoint count differs from path contract"
    );
    for (item, (role, endpoint)) in allowed.iter().zip(expected) {
        ensure!(
            matches!(endpoint, SocketAddr::V4(_)),
            "frozen flow endpoint is not IPv4"
        );
        eq_str(item, "/role", role)?;
        eq_str(item, "/peer_ip", &endpoint.ip().to_string())?;
        ensure!(
            req_u64(item, "/peer_port")? == u64::from(endpoint.port()),
            "flow allowed port differs from frozen endpoint"
        );
    }
    eq_str(value, "/capture_source", "linux-af-packet-sock-raw-eth0")?;
    is_true(value, "/capture_complete")?;
    is_true(value, "/no_unrelated_flow")?;
    is_true(value, "/complete")?;
    is_true(value, "/admitted")?;
    empty_array(value, "/admission_failures")?;
    let captured = req_u64(value, "/captured_packets")?;
    let processed = req_u64(value, "/processed_packets")?;
    let in_window = req_u64(value, "/in_window_packets")?;
    let pre_window = req_u64(value, "/pre_window_packets")?;
    let post_window = req_u64(value, "/post_window_packets")?;
    let ambiguous = req_u64(value, "/ambiguous_window_packets")?;
    let timestamp_errors = req_u64(value, "/timestamp_error_packets")?;
    let timestamp_missing = req_u64(value, "/timestamp_missing_packets")?;
    let timestamp_duplicate = req_u64(value, "/timestamp_duplicate_packets")?;
    let timestamp_malformed = req_u64(value, "/timestamp_malformed_packets")?;
    let control_truncated = req_u64(value, "/control_truncated_packets")?;
    let timestamp_error_breakdown = timestamp_missing
        .checked_add(timestamp_duplicate)
        .and_then(|sum| sum.checked_add(timestamp_malformed))
        .and_then(|sum| sum.checked_add(control_truncated))
        .context("timestamp-error count overflow")?;
    let partitioned = in_window
        .checked_add(pre_window)
        .and_then(|sum| sum.checked_add(post_window))
        .and_then(|sum| sum.checked_add(ambiguous))
        .and_then(|sum| sum.checked_add(timestamp_errors))
        .context("capture-window count overflow")?;
    ensure!(
        captured > 0
            && processed == captured
            && in_window > 0
            && partitioned == processed
            && timestamp_error_breakdown == timestamp_errors
            && timestamp_errors == 0
            && ambiguous == 0
            && req_u64(value, "/packet_statistics_snapshots")? >= 3
            && req_u64(value, "/capture_drops")? == 0,
        "flow capture accounting is incomplete"
    );

    let allowed_transport = req_u64(
        value,
        "/packet_classification/allowed_ipv4_tcp_transport_packets",
    )?;
    let non_application_control = req_u64(
        value,
        "/packet_classification/non_application_control_packets",
    )?;
    let rejected = req_u64(value, "/packet_classification/rejected_packets")?;
    let control_breakdown = validate_positive_sorted_kind_breakdown(
        value,
        "/packet_classification/non_application_control_by_type",
    )?;
    let rejected_breakdown = validate_positive_sorted_kind_breakdown(
        value,
        "/packet_classification/rejected_by_reason",
    )?;
    ensure!(
        non_application_control == control_breakdown,
        "non-application-control packet total differs from its breakdown"
    );
    ensure!(
        rejected == rejected_breakdown,
        "rejected packet total differs from its breakdown"
    );
    ensure!(
        non_application_control == 0
            && req_array(
                value,
                "/packet_classification/non_application_control_by_type",
            )?
            .is_empty(),
        "non-application-control packets are not allowed"
    );
    ensure!(
        rejected == 0
            && req_array(value, "/packet_classification/rejected_by_reason",)?
                .is_empty(),
        "rejected packets are present"
    );

    let flows = req_array(value, "/observed_flows")?;
    ensure!(!flows.is_empty(), "flow artifact has no observed flow");
    let mut previous_flow: Option<(String, Ipv4Addr, u64)> = None;
    let mut observed_allowed_transport = 0_u64;
    for flow in flows {
        eq_str(flow, "/transport", "tcp")?;
        let peer_ip = req_str(flow, "/peer_ip")?;
        let peer_ipv4 = peer_ip
            .parse::<Ipv4Addr>()
            .context("observed flow peer is not an IPv4 address")?;
        let peer_port = req_u64(flow, "/peer_port")?;
        let packet_count = req_u64(flow, "/packet_count")?;
        ensure!(packet_count > 0, "observed flow packet count is zero");
        observed_allowed_transport = observed_allowed_transport
            .checked_add(packet_count)
            .context("observed flow packet count overflow")?;
        let flow_key = ("tcp".to_owned(), peer_ipv4, peer_port);
        ensure!(
            previous_flow
                .as_ref()
                .is_none_or(|previous| previous < &flow_key),
            "observed flow breakdown is not sorted and unique"
        );
        previous_flow = Some(flow_key);
        ensure!(
            expected.iter().any(|(_, endpoint)| {
                matches!(endpoint, SocketAddr::V4(_))
                    && peer_ip == endpoint.ip().to_string()
                    && peer_port == u64::from(endpoint.port())
            }),
            "observed flow is outside the exact allowed endpoint set"
        );
        let first = req_u64(flow, "/first_realtime_ns")?;
        let last = req_u64(flow, "/last_realtime_ns")?;
        ensure!(
            first <= last && first > start_clock.1 && last < end_clock.0,
            "observed flow does not overlap the measurement boundary"
        );
    }
    for (_, endpoint) in expected {
        ensure!(
            flows.iter().any(|flow| {
                req_str(flow, "/peer_ip").is_ok_and(|ip| {
                    ip == endpoint.ip().to_string()
                        && req_u64(flow, "/peer_port").ok()
                            == Some(u64::from(endpoint.port()))
                })
            }),
            "an allowed endpoint has no observed timed flow"
        );
    }
    ensure!(
        allowed_transport == observed_allowed_transport,
        "allowed transport packet total differs from observed-flow breakdown"
    );
    let classified = allowed_transport
        .checked_add(non_application_control)
        .and_then(|total| total.checked_add(rejected))
        .context("packet classification total overflow")?;
    ensure!(
        classified == in_window,
        "packet classification does not account for the measurement window"
    );
    Ok(())
}

fn validate_flow_clock_bracket(
    value: &Value,
    pointer: &str,
    boundary_monotonic_ns: u64,
) -> Result<(u64, u64, u64, u64)> {
    let bracket = value
        .pointer(pointer)
        .with_context(|| format!("missing {pointer}"))?;
    let monotonic_before = req_u64(bracket, "/monotonic_before_ns")?;
    let realtime_before = req_u64(bracket, "/realtime_before_ns")?;
    let boundary = req_u64(bracket, "/boundary_monotonic_ns")?;
    let realtime_after = req_u64(bracket, "/realtime_after_ns")?;
    let monotonic_after = req_u64(bracket, "/monotonic_after_ns")?;
    ensure!(
        monotonic_before > 0
            && realtime_before > 0
            && monotonic_before <= boundary
            && boundary <= monotonic_after
            && boundary == boundary_monotonic_ns
            && realtime_before <= realtime_after
            && monotonic_after - monotonic_before <= 5_000_000
            && realtime_after - realtime_before <= 5_000_000,
        "invalid flow clock bracket"
    );
    Ok((
        realtime_before,
        realtime_after,
        monotonic_before,
        monotonic_after,
    ))
}

fn validate_positive_sorted_kind_breakdown(
    value: &Value,
    pointer: &str,
) -> Result<u64> {
    let mut previous_kind: Option<&str> = None;
    let mut total = 0_u64;
    for item in req_array(value, pointer)? {
        let kind = req_str(item, "/kind")?;
        ensure!(
            !kind.is_empty() && kind.trim() == kind,
            "{pointer} contains an invalid kind"
        );
        ensure!(
            previous_kind.is_none_or(|previous| previous < kind),
            "{pointer} is not sorted and unique"
        );
        previous_kind = Some(kind);
        let count = req_u64(item, "/count")?;
        ensure!(count > 0, "{pointer} contains a zero count");
        total = total
            .checked_add(count)
            .with_context(|| format!("{pointer} packet count overflow"))?;
    }
    Ok(total)
}

fn measurement(raw: &Value) -> Result<(u64, u64, Vec<Sample>)> {
    eq_str(raw, "/measurement/clock", "CLOCK_MONOTONIC")?;
    ensure!(
        req_u64(raw, "/measurement/sample_target_period_ns")? == BIN_NS,
        "sample target changed"
    );
    ensure!(
        req_u64(raw, "/measurement/max_sample_gap_ns")? == MAX_SAMPLE_GAP_NS,
        "sample gap bound changed"
    );
    is_true(raw, "/measurement/end_at_scalar_arrival")?;
    let samples: Vec<Sample> = ::serde_json::from_value(
        value_at(raw, "/measurement/samples")?.clone(),
    )
    .context("decode samples")?;
    ensure!(samples.len() >= 2, "fewer than two samples");
    for (index, sample) in samples.iter().enumerate() {
        ensure!(
            sample.sequence == index as u64,
            "sample sequence gap/duplicate"
        );
        if index > 0 {
            let prior = samples[index - 1];
            ensure!(
                sample.monotonic_ns > prior.monotonic_ns,
                "non-increasing sample time"
            );
            ensure!(
                sample.monotonic_ns - prior.monotonic_ns <= MAX_SAMPLE_GAP_NS,
                "sample gap exceeds bound"
            );
            ensure!(
                sample.rx_bytes >= prior.rx_bytes
                    && sample.tx_bytes >= prior.tx_bytes,
                "counter moved backwards"
            );
        }
    }
    let start = samples[0];
    let end = *samples.last().expect("length checked");
    ensure!(
        value_at(raw, "/measurement/start")? == &::serde_json::to_value(start)?,
        "start differs from first sample"
    );
    ensure!(
        value_at(raw, "/measurement/end")? == &::serde_json::to_value(end)?,
        "end differs from last sample"
    );
    let elapsed = end.monotonic_ns - start.monotonic_ns;
    let rx = end.rx_bytes - start.rx_bytes;
    let tx = end.tx_bytes - start.tx_bytes;
    let traffic = rx
        .checked_add(tx)
        .ok_or_else(|| anyhow!("traffic overflow"))?;
    ensure!(
        req_u64(raw, "/measurement/elapsed_ns")? == elapsed
            && req_u64(raw, "/measurement/rx_delta_bytes")? == rx
            && req_u64(raw, "/measurement/tx_delta_bytes")? == tx
            && req_u64(raw, "/measurement/traffic_bytes")? == traffic,
        "stored measurement derivation differs"
    );
    Ok((elapsed, traffic, samples))
}

fn utc(value: &str) -> Result<()> {
    parse_utc_z(value, "timestamp").map(|_| ())
}

fn object_subset(root: &Value, pointers: &[&str]) -> Result<Value> {
    let mut output = Map::new();
    for pointer in pointers {
        let key = pointer
            .rsplit('/')
            .next()
            .ok_or_else(|| anyhow!("invalid pointer"))?;
        output.insert(key.to_owned(), value_at(root, pointer)?.clone());
    }
    Ok(Value::Object(output))
}

fn require_all_true(
    object: &Map<String, Value>,
    required: &[&str],
) -> Result<()> {
    let actual = object.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected = required.iter().copied().collect::<BTreeSet<_>>();
    ensure!(actual == expected, "admission check key set is not exact");
    ensure!(
        object.values().all(|value| value == &Value::Bool(true)),
        "false or non-boolean admission check"
    );
    for key in required {
        ensure!(
            object.get(*key) == Some(&Value::Bool(true)),
            "missing admission check {key}"
        );
    }
    Ok(())
}

fn value_at<'a>(value: &'a Value, pointer: &str) -> Result<&'a Value> {
    value
        .pointer(pointer)
        .ok_or_else(|| anyhow!("missing JSON field {pointer}"))
}

fn req_str<'a>(value: &'a Value, pointer: &str) -> Result<&'a str> {
    value_at(value, pointer)?
        .as_str()
        .ok_or_else(|| anyhow!("{pointer} is not a string"))
}

fn req_u64(value: &Value, pointer: &str) -> Result<u64> {
    value_at(value, pointer)?
        .as_u64()
        .ok_or_else(|| anyhow!("{pointer} is not an unsigned integer"))
}

fn req_i64(value: &Value, pointer: &str) -> Result<i64> {
    value_at(value, pointer)?
        .as_i64()
        .ok_or_else(|| anyhow!("{pointer} is not an integer"))
}

fn req_f64(value: &Value, pointer: &str) -> Result<f64> {
    value_at(value, pointer)?
        .as_f64()
        .ok_or_else(|| anyhow!("{pointer} is not a number"))
}

fn req_bool(value: &Value, pointer: &str) -> Result<bool> {
    value_at(value, pointer)?
        .as_bool()
        .ok_or_else(|| anyhow!("{pointer} is not a boolean"))
}

fn req_array<'a>(value: &'a Value, pointer: &str) -> Result<&'a Vec<Value>> {
    value_at(value, pointer)?
        .as_array()
        .ok_or_else(|| anyhow!("{pointer} is not an array"))
}

fn string_array<'a>(value: &'a Value, pointer: &str) -> Result<Vec<&'a str>> {
    req_array(value, pointer)?
        .iter()
        .map(|item| {
            let item = item
                .as_str()
                .ok_or_else(|| anyhow!("{pointer} contains a non-string"))?;
            ensure!(!item.is_empty(), "{pointer} contains an empty string");
            Ok(item)
        })
        .collect()
}

fn req_object<'a>(
    value: &'a Value,
    pointer: &str,
) -> Result<&'a Map<String, Value>> {
    value_at(value, pointer)?
        .as_object()
        .ok_or_else(|| anyhow!("{pointer} is not an object"))
}

fn eq_str(value: &Value, pointer: &str, expected: &str) -> Result<()> {
    ensure!(
        req_str(value, pointer)? == expected,
        "{pointer} differs from frozen value"
    );
    Ok(())
}

fn is_true(value: &Value, pointer: &str) -> Result<()> {
    ensure!(req_bool(value, pointer)?, "{pointer} is false");
    Ok(())
}

fn is_false(value: &Value, pointer: &str) -> Result<()> {
    ensure!(!req_bool(value, pointer)?, "{pointer} is true");
    Ok(())
}

fn empty_array(value: &Value, pointer: &str) -> Result<()> {
    ensure!(
        req_array(value, pointer)?.is_empty(),
        "{pointer} is not empty"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{BTreeMap, BTreeSet},
        fs, io,
        path::{Path, PathBuf},
    };

    use crate::model::{CaptureInfo, CaptureRound, RunRow};
    use crate::validate::{
        CaptureDesign, capture_admission_check_names, capture_round_coverage,
        confined_evidence_file, input_layout, invocation_round_filenames,
        ledger_status_is_closed, read_run_sheet, registered_schedule,
        sha256_hex, validate_capture_admission_checks,
        validate_capture_typed_scalars, validate_exempt_experiment_timing,
        validate_experiment_invocation_start,
        LedgerExpectation, validate_invocation_round_boundaries,
        validate_ledger_file,
        validate_one_flow, validate_positive_sorted_kind_breakdown,
        validate_prefreeze_oracle_binding, validate_round_interval,
    };
    use serde_json::Value;

    /// Reads the run sheet the paper repository carries, when that repository
    /// is checked out beside this one.
    ///
    /// The file lives outside this repository, so whether it is here is a fact
    /// about the checkout and not a verdict on the schedule. Absence answers
    /// `None`. Presence is a different answer entirely: a file that is here
    /// has to be readable, and one that is not readable is a real failure, so
    /// that arm still carries the reason out.
    fn repository_run_sheet(path: &Path) -> Option<Vec<RunRow>> {
        match fs::metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            _ => Some(read_run_sheet(path).unwrap()),
        }
    }

    #[test]
    fn repository_run_sheet_matches_the_registered_schedule() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
            "../../../paper-indis-2026/experiments/indis26-lakehouse-q6-edma-01/RUN-SHEET.csv",
        );
        match repository_run_sheet(&path) {
            Some(rows) => registered_schedule(&rows).unwrap(),
            None => assert!(
                fs::metadata(&path).is_err(),
                "{} answered absent while it is present",
                path.display()
            ),
        }
    }

    fn registered_r10_rows() -> Vec<RunRow> {
        let schedule = [
            ["A-compute-pulls-data", "C-wasm-edma"],
            ["C-wasm-edma", "A-compute-pulls-data"],
            ["A-compute-pulls-data", "C-wasm-edma"],
            ["C-wasm-edma", "A-compute-pulls-data"],
            ["A-compute-pulls-data", "C-wasm-edma"],
            ["C-wasm-edma", "A-compute-pulls-data"],
        ];
        schedule
            .iter()
            .enumerate()
            .flat_map(|(cycle, paths)| {
                paths.iter().enumerate().map(move |(position, path)| {
                    let order = cycle * 2 + position + 1;
                    let suffix = if *path == "A-compute-pulls-data" {
                        "A"
                    } else {
                        "C"
                    };
                    let tail = format!(
                        "network-c{:02}-p{}-{suffix}",
                        cycle + 1,
                        position + 1
                    );
                    RunRow {
                        global_order: order as u32,
                        record_id: format!("R{order:03}-{tail}"),
                        experiment: "practical".to_owned(),
                        cycle: cycle as u32 + 1,
                        position: position as u32 + 1,
                        path: (*path).to_owned(),
                        max_in_flight_depth: (*path == "C-wasm-edma")
                            .then_some(8),
                        warmup_id: format!("W{order:03}-{tail}"),
                    }
                })
            })
            .collect()
    }

    #[test]
    fn r10_schedule_is_exact_and_rejects_registered_field_mutations() {
        let rows = registered_r10_rows();
        registered_schedule(&rows).unwrap();
        for mutate in ["order", "path", "depth", "identifier", "experiment"] {
            let mut changed = rows.clone();
            match mutate {
                "order" => changed[1].global_order = 1,
                "path" => changed[0].path = "C-wasm-edma".to_owned(),
                "depth" => changed[1].max_in_flight_depth = Some(1),
                "identifier" => changed[0].record_id.push('x'),
                "experiment" => changed[0].experiment = "core".to_owned(),
                _ => unreachable!(),
            }
            assert!(
                registered_schedule(&changed).is_err(),
                "r10 schedule accepted {mutate} mutation"
            );
        }
    }

    fn bound_prefreeze_fixture(root: &::std::path::Path) -> (Value, Value) {
        let plan = ::serde_json::json!({
            "snapshot_id": "123",
            "schema_id": 0,
            "partition_spec_id": 0,
            "planned_files": ["s3://indis26/data/part.parquet"],
            "projected_columns": [
                "l_shipdate", "l_discount", "l_quantity", "l_extendedprice"
            ],
            "query_parameters": {"q": 6},
            "expected_storage_input_sequence": [{
                "ordinal": 0,
                "file": "s3://indis26/data/part.parquet",
                "offset_bytes": 0,
                "length_bytes": 4096
            }]
        });
        let flow_guard = ::serde_json::json!({
            "schema_version": "indis26.flow-guard.v4",
            "record_id": "prefreeze-r09",
            "phase": "oracle",
            "interface": "eth0",
            "ifindex": 2,
            "start_monotonic_ns": 11,
            "end_monotonic_ns": 19,
            "timestamp_clock": "CLOCK_REALTIME",
            "start_clock_bracket": {"monotonic_before_ns":10,"realtime_before_ns":1000,"boundary_monotonic_ns":11,"realtime_after_ns":1001,"monotonic_after_ns":12},
            "end_clock_bracket": {"monotonic_before_ns":18,"realtime_before_ns":1008,"boundary_monotonic_ns":19,"realtime_after_ns":1009,"monotonic_after_ns":20},
            "allowed_peers": [
                {"role":"s3","peer_ip":"10.1.0.2","peer_port":7070},
                {"role":"result-return","peer_ip":"10.1.0.2","peer_port":9000}
            ],
            "observed_flows": [
                {"transport":"tcp","peer_ip":"10.1.0.2","peer_port":7070,"packet_count":1,"first_realtime_ns":1002,"last_realtime_ns":1007},
                {"transport":"tcp","peer_ip":"10.1.0.2","peer_port":9000,"packet_count":1,"first_realtime_ns":1002,"last_realtime_ns":1007}
            ],
            "packet_classification": {
                "allowed_ipv4_tcp_transport_packets": 2,
                "non_application_control_packets": 0,
                "rejected_packets": 0,
                "non_application_control_by_type": [],
                "rejected_by_reason": []
            },
            "capture_source": "linux-af-packet-sock-raw-eth0",
            "capture_complete": true,
            "capture_drops": 0,
            "captured_packets": 2,
            "processed_packets": 2,
            "packet_statistics_snapshots": 3,
            "in_window_packets": 2,
            "pre_window_packets": 0,
            "post_window_packets": 0,
            "ambiguous_window_packets": 0,
            "timestamp_error_packets": 0,
            "timestamp_missing_packets": 0,
            "timestamp_duplicate_packets": 0,
            "timestamp_malformed_packets": 0,
            "control_truncated_packets": 0,
            "clock_alignment_valid": true,
            "no_unrelated_flow": true,
            "complete": true,
            "admitted": true,
            "admission_failures": []
        });
        let oracle = ::serde_json::json!({
            "schema_version": "indis26.prefreeze-oracle.v1",
            "complete": true,
            "admitted": true,
            "admission_failures": [],
            "record_id": "prefreeze-r09",
            "phase": "oracle",
            "started_monotonic_ns": 10,
            "completed_monotonic_ns": 20,
            "client_pod_ip": "10.1.0.1",
            "storage_pod_ip": "10.1.0.2",
            "s3_endpoint": "http://10.1.0.2:7070",
            "result_return_endpoint": "http://10.1.0.2:9000",
            "counter_interface": "eth0",
            "counter_ifindex": 2,
            "datafusion_partitions": 16,
            "iceberg_scan_task_granularity": "whole-data-file",
            "result_return_depth": 1,
            "result_return_scalar_only": true,
            "trace_collected_out_of_bound": true,
            "af_packet_capture_ready": true,
            "whole_data_file_plan_verified": true,
            "direct_client_peer_verified": true,
            "direct_server_peer_verified": true,
            "scalar_equality_verified": true,
            "expected_canonical_scaled_integer": "170000",
            "plan": plan,
            "flow_guard": flow_guard
        });
        let relative = "frozen/prefreeze-oracle.json";
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut bytes = ::serde_json::to_vec(&oracle).unwrap();
        bytes.push(b'\n');
        fs::write(&path, &bytes).unwrap();
        let frozen = ::serde_json::json!({
            "prefreeze_oracle": {
                "evidence_file": relative,
                "sha256": sha256_hex(&bytes),
                "record_id": "prefreeze-r09",
                "started_monotonic_ns": 10,
                "completed_monotonic_ns": 20
            },
            "network": {
                "client_pod_ip": "10.1.0.1",
                "storage_pod_ip": "10.1.0.2",
                "s3_endpoint": "http://10.1.0.2:7070",
                "result_return_endpoint": "http://10.1.0.2:9000",
                "counter_interface": "eth0",
                "counter_ifindex": 2
            },
            "engine": {
                "datafusion_partitions": 16,
                "iceberg_scan_task_granularity": "whole-data-file"
            },
            "expected_canonical_scaled_integer": "170000",
            "plan": plan
        });
        (frozen, oracle)
    }

    #[test]
    fn analyzer_binds_exact_prefreeze_oracle_bytes() {
        let directory = ::tempfile::tempdir().unwrap();
        let (frozen, _) = bound_prefreeze_fixture(directory.path());
        validate_prefreeze_oracle_binding(&frozen, directory.path(), 50, 1)
            .unwrap();

        let path = directory.path().join("frozen/prefreeze-oracle.json");
        let mut bytes = fs::read(&path).unwrap();
        bytes.extend_from_slice(b" \n");
        fs::write(path, bytes).unwrap();
        assert!(
            validate_prefreeze_oracle_binding(&frozen, directory.path(), 50, 1)
                .is_err()
        );
    }

    #[test]
    fn r10_prefreeze_oracle_requires_depth_eight() {
        let directory = ::tempfile::tempdir().unwrap();
        let (mut frozen, mut oracle) =
            bound_prefreeze_fixture(directory.path());
        oracle["result_return_depth"] = ::serde_json::json!(8);
        let mut bytes = ::serde_json::to_vec(&oracle).unwrap();
        bytes.push(b'\n');
        fs::write(
            directory.path().join("frozen/prefreeze-oracle.json"),
            &bytes,
        )
        .unwrap();
        frozen["prefreeze_oracle"]["sha256"] =
            ::serde_json::json!(sha256_hex(&bytes));
        validate_prefreeze_oracle_binding(&frozen, directory.path(), 50, 8)
            .unwrap();
        assert!(
            validate_prefreeze_oracle_binding(
                &frozen,
                directory.path(),
                50,
                1,
            )
            .is_err()
        );
    }

    #[test]
    fn analyzer_rejects_missing_or_mismatched_prefreeze_oracle() {
        let directory = ::tempfile::tempdir().unwrap();
        let (mut frozen, mut oracle) =
            bound_prefreeze_fixture(directory.path());
        fs::remove_file(directory.path().join("frozen/prefreeze-oracle.json"))
            .unwrap();
        assert!(
            validate_prefreeze_oracle_binding(&frozen, directory.path(), 50, 1)
                .is_err()
        );

        oracle["expected_canonical_scaled_integer"] =
            ::serde_json::json!("170001");
        let mut bytes = ::serde_json::to_vec(&oracle).unwrap();
        bytes.push(b'\n');
        let path = directory.path().join("frozen/prefreeze-oracle.json");
        fs::write(path, &bytes).unwrap();
        frozen["prefreeze_oracle"]["sha256"] =
            ::serde_json::json!(sha256_hex(&bytes));
        assert!(
            validate_prefreeze_oracle_binding(&frozen, directory.path(), 50, 1)
                .is_err()
        );
    }

    #[test]
    fn analysis_uses_the_same_direct_final_root_as_the_runner() {
        let directory = ::tempfile::tempdir().unwrap();
        let ledger_root = directory.path();
        let evidence_root = ledger_root.join("evidence/final");
        fs::create_dir_all(&evidence_root).unwrap();
        let run_sheet = ledger_root.join("RUN-SHEET.csv");
        let capture = evidence_root.join("CAPTURE-ADMISSION.json");
        let frozen = evidence_root.join("FROZEN-CONFIG.json");
        for path in [&run_sheet, &capture, &frozen] {
            fs::write(path, b"{}\n").unwrap();
        }
        input_layout(
            &run_sheet,
            &evidence_root,
            ledger_root,
            &capture,
            &frozen,
        )
        .unwrap();

        let nested = evidence_root.join("final");
        fs::create_dir(&nested).unwrap();
        let nested_frozen = nested.join("FROZEN-CONFIG.json");
        fs::write(&nested_frozen, b"{}\n").unwrap();
        assert!(
            input_layout(
                &run_sheet,
                &evidence_root,
                ledger_root,
                &capture,
                &nested_frozen,
            )
            .is_err()
        );
    }

    #[test]
    fn strict_v4_flow_validation_rejects_every_classification_mutation() {
        let row = RunRow {
            global_order: 1,
            record_id: "R001-core-c01-p1-B".to_owned(),
            experiment: "core".to_owned(),
            cycle: 1,
            position: 1,
            path: "B-wasm-serial".to_owned(),
            max_in_flight_depth: Some(1),
            warmup_id: "W001-core-c01-p1-B".to_owned(),
        };
        let expected = [
            ("s3-planning", "10.1.0.2:7070".parse().unwrap()),
            ("result-return", "10.1.0.2:9000".parse().unwrap()),
        ];
        let mut flow = ::serde_json::json!({
            "schema_version": "indis26.flow-guard.v4",
            "record_id": row.record_id,
            "phase": "timed",
            "interface": "eth0",
            "ifindex": 2,
            "start_monotonic_ns": 100,
            "end_monotonic_ns": 200,
            "timestamp_clock": "CLOCK_REALTIME",
            "start_clock_bracket": {"monotonic_before_ns":99,"realtime_before_ns":1000,"boundary_monotonic_ns":100,"realtime_after_ns":1001,"monotonic_after_ns":101},
            "end_clock_bracket": {"monotonic_before_ns":199,"realtime_before_ns":1100,"boundary_monotonic_ns":200,"realtime_after_ns":1101,"monotonic_after_ns":201},
            "allowed_peers": [
                {"role":"s3-planning","peer_ip":"10.1.0.2","peer_port":7070},
                {"role":"result-return","peer_ip":"10.1.0.2","peer_port":9000}
            ],
            "observed_flows": [
                {"transport":"tcp","peer_ip":"10.1.0.2","peer_port":7070,"packet_count":2,"first_realtime_ns":1020,"last_realtime_ns":1080},
                {"transport":"tcp","peer_ip":"10.1.0.2","peer_port":9000,"packet_count":2,"first_realtime_ns":1020,"last_realtime_ns":1080}
            ],
            "packet_classification": {
                "allowed_ipv4_tcp_transport_packets": 4,
                "non_application_control_packets": 0,
                "rejected_packets": 0,
                "non_application_control_by_type": [],
                "rejected_by_reason": []
            },
            "capture_source": "linux-af-packet-sock-raw-eth0",
            "capture_complete": true,
            "capture_drops": 0,
            "captured_packets": 4,
            "processed_packets": 4,
            "packet_statistics_snapshots": 3,
            "in_window_packets": 4,
            "pre_window_packets": 0,
            "post_window_packets": 0,
            "ambiguous_window_packets": 0,
            "timestamp_error_packets": 0,
            "timestamp_missing_packets": 0,
            "timestamp_duplicate_packets": 0,
            "timestamp_malformed_packets": 0,
            "control_truncated_packets": 0,
            "clock_alignment_valid": true,
            "no_unrelated_flow": true,
            "complete": true,
            "admitted": true,
            "admission_failures": []
        });
        validate_one_flow(&flow, &row, "timed", 100, 200, "eth0", 2, &expected)
            .unwrap();

        let mut v2 = flow.clone();
        v2["schema_version"] = ::serde_json::json!("indis26.flow-guard.v2");
        assert!(
            validate_one_flow(
                &v2, &row, "timed", 100, 200, "eth0", 2, &expected
            )
            .is_err()
        );

        let mut tampered_total = flow.clone();
        tampered_total["packet_classification"]["allowed_ipv4_tcp_transport_packets"] =
            ::serde_json::json!(3);
        assert!(
            validate_one_flow(
                &tampered_total,
                &row,
                "timed",
                100,
                200,
                "eth0",
                2,
                &expected,
            )
            .is_err()
        );

        let mut control = flow.clone();
        control["packet_classification"]["non_application_control_packets"] =
            ::serde_json::json!(1);
        control["packet_classification"]["non_application_control_by_type"] =
            ::serde_json::json!([{"kind":"arp","count":1}]);
        control["captured_packets"] = ::serde_json::json!(5);
        control["processed_packets"] = ::serde_json::json!(5);
        assert!(
            validate_one_flow(
                &control, &row, "timed", 100, 200, "eth0", 2, &expected,
            )
            .is_err()
        );

        let mut rejected = flow.clone();
        rejected["packet_classification"]["rejected_packets"] =
            ::serde_json::json!(1);
        rejected["packet_classification"]["rejected_by_reason"] =
            ::serde_json::json!([{"kind":"udp-transport","count":1}]);
        rejected["captured_packets"] = ::serde_json::json!(5);
        rejected["processed_packets"] = ::serde_json::json!(5);
        assert!(
            validate_one_flow(
                &rejected, &row, "timed", 100, 200, "eth0", 2, &expected,
            )
            .is_err()
        );

        let mut unregistered_transport = flow.clone();
        unregistered_transport["observed_flows"][0]["transport"] =
            ::serde_json::json!("udp");
        assert!(
            validate_one_flow(
                &unregistered_transport,
                &row,
                "timed",
                100,
                200,
                "eth0",
                2,
                &expected,
            )
            .is_err()
        );

        let mut unsorted = flow.clone();
        unsorted["observed_flows"]
            .as_array_mut()
            .unwrap()
            .swap(0, 1);
        assert!(
            validate_one_flow(
                &unsorted, &row, "timed", 100, 200, "eth0", 2, &expected,
            )
            .is_err()
        );

        let mut zero_breakdown = flow.clone();
        zero_breakdown["observed_flows"][0]["packet_count"] =
            ::serde_json::json!(0);
        assert!(
            validate_one_flow(
                &zero_breakdown,
                &row,
                "timed",
                100,
                200,
                "eth0",
                2,
                &expected,
            )
            .is_err()
        );

        flow["allowed_peers"][0]["peer_ip"] = ::serde_json::json!("10.1.0.99");
        flow["observed_flows"][0]["peer_ip"] = ::serde_json::json!("10.1.0.99");
        assert!(
            validate_one_flow(
                &flow, &row, "timed", 100, 200, "eth0", 2, &expected,
            )
            .is_err()
        );
    }

    #[test]
    fn packet_kind_breakdowns_are_independently_positive_sorted_and_unique() {
        let valid = ::serde_json::json!({
            "items": [
                {"kind":"alpha","count":1},
                {"kind":"beta","count":2}
            ]
        });
        assert_eq!(
            validate_positive_sorted_kind_breakdown(&valid, "/items").unwrap(),
            3
        );

        for invalid in [
            ::serde_json::json!({"items":[
                {"kind":"beta","count":1},
                {"kind":"alpha","count":1}
            ]}),
            ::serde_json::json!({"items":[
                {"kind":"alpha","count":1},
                {"kind":"alpha","count":1}
            ]}),
            ::serde_json::json!({"items":[{"kind":"alpha","count":0}]}),
        ] {
            assert!(
                validate_positive_sorted_kind_breakdown(&invalid, "/items")
                    .is_err()
            );
        }
    }

    #[test]
    fn capture_admission_rejects_predeclared_analysis_gates() {
        let checks = capture_admission_check_names(CaptureDesign::LegacyR09)
            .into_iter()
            .map(|name| (name.to_owned(), ::serde_json::Value::Bool(true)))
            .collect::<::serde_json::Map<_, _>>();
        let mut capture = ::serde_json::json!({"admission_checks": checks});
        validate_capture_admission_checks(&capture, CaptureDesign::LegacyR09)
            .unwrap();

        capture["admission_checks"]["statistical_gates"] =
            ::serde_json::Value::Bool(true);
        assert!(
            validate_capture_admission_checks(
                &capture,
                CaptureDesign::LegacyR09
            )
            .is_err()
        );
        capture["admission_checks"]
            .as_object_mut()
            .unwrap()
            .remove("statistical_gates");
        capture["traffic_guard"] = ::serde_json::Value::Bool(true);
        assert!(
            validate_capture_admission_checks(
                &capture,
                CaptureDesign::LegacyR09
            )
            .is_err()
        );
    }

    #[test]
    fn r10_capture_admission_uses_exact_r10_check_names() {
        let checks = capture_admission_check_names(CaptureDesign::OffloadR10)
            .into_iter()
            .map(|name| (name.to_owned(), ::serde_json::Value::Bool(true)))
            .collect::<::serde_json::Map<_, _>>();
        let mut capture = ::serde_json::json!({"admission_checks": checks});
        validate_capture_admission_checks(&capture, CaptureDesign::OffloadR10)
            .unwrap();
        assert_eq!(
            capture["admission_checks"]["twelve_unique_records"],
            ::serde_json::Value::Bool(true)
        );
        assert_eq!(
            capture["admission_checks"]["offload_operation_identity"],
            ::serde_json::Value::Bool(true)
        );
        assert!(
            capture["admission_checks"]
                .get("thirty_unique_records")
                .is_none()
        );
        assert!(
            capture["admission_checks"]
                .get("bc_operation_identity")
                .is_none()
        );
        let operation = capture["admission_checks"]
            .as_object_mut()
            .unwrap()
            .remove("offload_operation_identity")
            .unwrap();
        capture["admission_checks"]["bc_operation_identity"] = operation;
        assert!(
            validate_capture_admission_checks(
                &capture,
                CaptureDesign::OffloadR10
            )
            .is_err()
        );
    }

    #[test]
    fn typed_scalar_gate_covers_six_r10_practical_pairs() {
        let directory = ::tempfile::tempdir().unwrap();
        let raw_dir = directory.path().join("raw");
        fs::create_dir(&raw_dir).unwrap();
        let mut rows = Vec::new();
        let paths = [("A-compute-pulls-data", None), ("C-wasm-edma", Some(8))];
        for cycle in 1..=6 {
            for (position, (path, depth)) in paths.iter().enumerate() {
                let order = (cycle - 1) * 2 + position as u32 + 1;
                let suffix = path.chars().next().unwrap();
                let record_id = format!(
                    "R{order:03}-network-c{cycle:02}-p{}-{suffix}",
                    position + 1
                );
                let row = RunRow {
                    global_order: order,
                    record_id: record_id.clone(),
                    experiment: "practical".to_owned(),
                    cycle,
                    position: position as u32 + 1,
                    path: (*path).to_owned(),
                    max_in_flight_depth: *depth,
                    warmup_id: format!("W{order:03}"),
                };
                fs::write(
                    raw_dir.join(format!("{record_id}.json")),
                    ::serde_json::to_vec(&::serde_json::json!({
                        "schema_version":"indis26.raw-record.v2",
                        "result": {
                            "canonical_scaled_integer":"170000",
                            "canonical_scalar": {
                                "signed_scale_4_i64":170000,
                                "scale":4
                            }
                        }
                    }))
                    .unwrap(),
                )
                .unwrap();
                rows.push(row);
            }
        }
        validate_capture_typed_scalars(&rows, directory.path()).unwrap();

        let last =
            raw_dir.join(format!("{}.json", rows.last().unwrap().record_id));
        fs::write(
            last,
            br#"{"schema_version":"indis26.raw-record.v2","result":{"canonical_scaled_integer":"170000","canonical_scalar":{"signed_scale_4_i64":170000,"scale":2}}}"#,
        )
        .unwrap();
        assert!(
            validate_capture_typed_scalars(&rows, directory.path()).is_err()
        );
    }

    #[test]
    fn missing_listed_capture_ledger_is_rejected() {
        let directory = ::tempfile::tempdir().unwrap();
        assert!(
            confined_evidence_file(
                directory.path(),
                "TIME-LEDGER-CAPTURE-MISSING.md",
            )
            .is_err()
        );
    }

    fn valid_capture_ledger() -> String {
        [
            "- Status: Round 23 closed; complete",
            "- Start UTC: `2026-07-24T20:00:00Z`",
            "- End UTC: `2026-07-24T20:01:00Z`",
            "- Start monotonic time: `100.0 s`",
            "- End monotonic time: `101.0 s`",
            "- Coding charge: `1.0 s`",
            "- Exempt experiment runtime: `2.0 s`",
            "- Background workload handed off: yes",
            "- Background result access deferred to a later round: yes",
            "",
        ]
        .join("\n")
    }

    fn validate_capture_ledger_text(text: &str) -> ::anyhow::Result<()> {
        let directory = ::tempfile::tempdir().unwrap();
        let path = directory.path().join("TIME-LEDGER.md");
        fs::write(&path, text).unwrap();
        validate_ledger_file(
            &path,
            &LedgerExpectation {
                start_utc: "2026-07-24T20:00:00Z",
                end_utc: "2026-07-24T20:01:00Z",
                start: 100.0,
                end: 101.0,
                coding: 1.0,
                experiment: 2.0,
                handoff: true,
                deferred: true,
            },
        )
    }

    #[test]
    fn capture_ledger_requires_each_registered_label_exactly_once() {
        let valid = valid_capture_ledger();
        validate_capture_ledger_text(&valid).unwrap();

        for line in valid.lines().filter(|line| !line.is_empty()) {
            let duplicate = format!("{valid}{line}\n");
            assert!(
                validate_capture_ledger_text(&duplicate).is_err(),
                "duplicate ledger label was accepted: {line}"
            );
        }

        let multiple_charge =
            format!("{valid}- Total coding charged: `1.0 s`\n");
        assert!(validate_capture_ledger_text(&multiple_charge).is_err());
    }

    #[test]
    fn capture_ledger_rejects_prefix_and_extra_token_tricks() {
        let valid = valid_capture_ledger();
        for invalid in [
            valid.replace(
                "- Status: Round 23 closed; complete",
                "- Status: not closed",
            ),
            valid.replace(
                "- Status: Round 23 closed; complete",
                "- Status: Round 23 closedish",
            ),
            valid.replace(
                "- Status: Round 23 closed; complete",
                "- Status: Round x closed",
            ),
            valid.replace("`100.0 s`", "`100.0`"),
            valid.replace("`100.0 s`", "`100.0 seconds`"),
            valid.replace("`100.0 s`", "`100.0 s trailing`"),
            valid.replace("- Coding charge:", "- Coding charge extra:"),
            valid.replace(
                "- Background workload handed off: yes",
                "- Background workload handed off: yes please",
            ),
            valid.replace(
                "- Background result access deferred to a later round: yes",
                "- Background result access deferred to a later round: no later",
            ),
        ] {
            assert!(validate_capture_ledger_text(&invalid).is_err());
        }
    }

    #[test]
    fn capture_ledger_rejects_invalid_or_unordered_time_domains() {
        let valid = valid_capture_ledger();
        for invalid in [
            valid.replace("2026-07-24T20:00:00Z", "2026-07-24T20:00:00+00:00"),
            valid.replace("2026-07-24T20:01:00Z", "2026-07-24T19:59:59Z"),
            valid.replace("`100.0 s`", "`0.0 s`"),
            valid.replace("`101.0 s`", "`99.0 s`"),
            valid.replace("`100.0 s`", "`NaN s`"),
            valid.replace("`101.0 s`", "`inf s`"),
        ] {
            assert!(validate_capture_ledger_text(&invalid).is_err());
        }

        let (first_end_utc, first_end_monotonic) = validate_round_interval(
            "2026-07-24T20:00:00Z",
            "2026-07-24T20:01:00Z",
            100.0,
            101.0,
            None,
            None,
        )
        .unwrap();
        validate_round_interval(
            "2026-07-24T20:01:00Z",
            "2026-07-24T20:02:00Z",
            101.0,
            102.0,
            Some(first_end_utc),
            Some(first_end_monotonic),
        )
        .unwrap();
        assert!(
            validate_round_interval(
                "2026-07-24T20:00:59Z",
                "2026-07-24T20:02:00Z",
                101.0,
                102.0,
                Some(first_end_utc),
                Some(first_end_monotonic),
            )
            .is_err()
        );
        assert!(
            validate_round_interval(
                "2026-07-24T20:01:00Z",
                "2026-07-24T20:02:00Z",
                100.999,
                102.0,
                Some(first_end_utc),
                Some(first_end_monotonic),
            )
            .is_err()
        );
    }

    #[test]
    fn capture_ledger_closed_status_is_explicit() {
        for accepted in
            ["closed", "Round 1 closed", "Round 23 closed; complete"]
        {
            assert!(ledger_status_is_closed(accepted));
        }
        for rejected in [
            "not closed",
            "CLOSED",
            "closed later",
            "Round closed",
            "Round x closed",
            "Round 23 not closed",
            "Round 23 closedish",
        ] {
            assert!(!ledger_status_is_closed(rejected));
        }
    }

    #[test]
    fn only_measurement_rounds_require_exact_raw_coverage() {
        let rounds = [
            (
                "deployment-round".to_owned(),
                CaptureRound {
                    phase: "deployment".to_owned(),
                    ledger_path: "deployment.md".to_owned(),
                    start_monotonic_seconds: 1.0,
                    end_monotonic_seconds: 2.0,
                    coding_charge_seconds: 1.0,
                    exempt_experiment_runtime_seconds: 0.0,
                },
            ),
            (
                "measurement-round".to_owned(),
                CaptureRound {
                    phase: "measurement".to_owned(),
                    ledger_path: "measurement.md".to_owned(),
                    start_monotonic_seconds: 3.0,
                    end_monotonic_seconds: 4.0,
                    coding_charge_seconds: 1.0,
                    exempt_experiment_runtime_seconds: 0.0,
                },
            ),
        ]
        .into_iter()
        .collect::<BTreeMap<_, _>>();
        let capture = CaptureInfo {
            created_at_utc: "2026-07-24T00:00:00Z".to_owned(),
            rounds,
            resource_final_observed_monotonic_ns: 10,
            environment_final_observed_monotonic_ns: 10,
        };
        capture_round_coverage(
            &capture,
            &BTreeSet::from(["measurement-round".to_owned()]),
        )
        .unwrap();
        assert_eq!(
            invocation_round_filenames(&capture),
            BTreeSet::from(["measurement-round.json".to_owned()])
        );
        assert!(capture_round_coverage(&capture, &BTreeSet::new()).is_err());
        assert!(
            capture_round_coverage(
                &capture,
                &BTreeSet::from([
                    "deployment-round".to_owned(),
                    "measurement-round".to_owned(),
                ]),
            )
            .is_err()
        );
    }

    #[test]
    fn analyzer_admits_pre_stop_runner_with_post_hard_stop_child() {
        let invocation_start = 4_479_000_000_000_u64;
        let launch = 4_610_000_000_000_u64;
        let completion = 4_700_000_000_000_u64;
        validate_experiment_invocation_start(1000.0, 4480.0, invocation_start)
            .unwrap();
        validate_exempt_experiment_timing(
            invocation_start,
            launch,
            completion,
            90.0,
        )
        .unwrap();
        assert!(completion > 4_600_000_000_000_u64);
    }

    #[test]
    fn invocation_round_policy_uses_only_the_client_clock_domain() {
        let client_start = 21_739_996.0;
        validate_invocation_round_boundaries(
            client_start,
            client_start + 3480.0,
            client_start + 3600.0,
        )
        .unwrap();
        assert!(
            validate_invocation_round_boundaries(
                client_start,
                client_start + 3479.0,
                client_start + 3600.0,
            )
            .is_err()
        );
    }

    #[test]
    fn analyzer_rejects_runner_invocation_at_stop_new_work() {
        assert!(
            validate_experiment_invocation_start(
                1000.0,
                4480.0,
                4_480_000_000_000,
            )
            .is_err()
        );
    }
}
