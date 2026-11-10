use std::{
    collections::BTreeSet,
    fs,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use chrono::{DateTime, Utc};
use lakehouse_q6_dossier::{
    consts::{
        BATCH_CAMPAIGN, CAPTURE_ADMISSION_SCHEMA, CAPTURE_ROUND_PHASES,
        CODING_CHARGE_LABELS, DOSSIER_CONFIG_SCHEMA, ENVIRONMENT_FINAL_SCHEMA,
        FLOW_GUARD_SCHEMA, INVOCATION_ROUND_SCHEMA, MASTER_LINK_SPEED_BPS,
        MAX_BRACKET_WIDTH_NS, MAX_SAMPLE_GAP_NS, OFFLOAD_CAMPAIGN,
        OPENING_GATE_SCHEMA, PREFREEZE_ORACLE_SCHEMA, Q6_AGGREGATE,
        Q6_OPERATION_ID, Q6_PROJECTION, Q6_RESULT_TYPE, Q6_SCAN_COLUMNS,
        RAW_RECORD_SCHEMA, RECORD_ADMISSION_CHECKS, REQUESTED_CAPACITY_BYTES,
        RESOURCE_FINAL_SCHEMA, ROUND_SECONDS, SAMPLE_TARGET_PERIOD_NS,
        STOP_NEW_WORK_MARGIN_SECONDS, WARMUP_SCHEMA,
    },
    shared::{
        Campaign, RangeEntry, RunRow, Sample, capture_admission_check_names,
        direct_confined_dossier_file, endpoint_socket, is_lower_hex_sha256,
        is_placeholder, json_filenames, ledger_number, ledger_number_any,
        ledger_status_is_closed, ledger_text, ledger_yes, parse_utc_z,
        q6_query_parameters, read_json, require_direct_regular_file,
        sha256_hex, vet_batch_run_sheet, vet_exempt_experiment_timing,
        vet_experiment_invocation_start, vet_offload_run_sheet,
    },
};
use serde_json::{Map, Value};

use crate::{
    consts::{
        CODING_SECONDS,
        vet::{ISOLATION_FLAGS, NETWORK_FIELDS, OPERATION_FIELDS, PLAN_FIELDS},
    },
    model::{AdmittedRecord, CaptureInfo, CaptureRound, FrozenOracle, Site},
};

/// Answers the registered campaign a capture of `row_count` records runs.
fn capture_campaign(row_count: usize) -> Result<Campaign> {
    match row_count {
        30 => Ok(BATCH_CAMPAIGN),
        12 => Ok(OFFLOAD_CAMPAIGN),
        _ => bail!("run sheet holds exactly 30 batch or 12 offload rows"),
    }
}

pub fn input_layout(
    run_sheet: &Path,
    dossier_root: &Path,
    ledger_root: &Path,
    capture_admission: &Path,
    frozen_config: &Path,
) -> Result<()> {
    let ledger = ledger_root.canonicalize()?;
    let dossier = dossier_root.canonicalize()?;
    ensure!(
        dossier == ledger.join("dossier/final").canonicalize()?,
        "dossier-root is the capture's fixed dossier/final directory"
    );
    ensure!(
        run_sheet.canonicalize()?
            == ledger.join("RUN-SHEET.csv").canonicalize()?,
        "run sheet is the capture's authoritative RUN-SHEET.csv"
    );
    exact_regular_file(capture_admission, &dossier, "CAPTURE-ADMISSION.json")?;
    exact_regular_file(frozen_config, &dossier, "FROZEN-CONFIG.json")?;
    Ok(())
}

fn exact_regular_file(path: &Path, parent: &Path, name: &str) -> Result<()> {
    require_direct_regular_file(path, name)?;
    ensure!(
        path.file_name().and_then(|value| value.to_str()) == Some(name)
            && path
                .parent()
                .ok_or_else(|| anyhow!("fixed input has no parent"))?
                .canonicalize()?
                == parent,
        "fixed input is outside the dossier root or has the wrong name"
    );
    Ok(())
}

pub fn registered_schedule(rows: &[RunRow]) -> Result<()> {
    if capture_campaign(rows.len())? == BATCH_CAMPAIGN {
        vet_batch_run_sheet(rows)
    } else {
        vet_offload_run_sheet(rows)
    }
}

pub fn frozen_oracle(
    value: &Value,
    config_path: &Path,
    dossier_root: &Path,
    capture: &Value,
    site: &Site,
) -> Result<FrozenOracle> {
    eq_str(value, "/schema_version", DOSSIER_CONFIG_SCHEMA)?;
    let campaign = capture_campaign(
        usize::try_from(req_u64(capture, "/run_sheet_row_count")?)
            .context("capture row count exceeds usize")?,
    )?;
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
        "opening gate observation precedes frozen publication"
    );
    ensure!(
        req_u64(capture, "/frozen_config/published_monotonic_ns")?
            == published_monotonic_ns,
        "capture oracle publication time differs"
    );
    eq_str(
        capture,
        "/frozen_config/sha256",
        &sha256_hex(&fs::read(config_path)?),
    )?;
    let scalar =
        req_str(value, "/expected_canonical_scaled_integer")?.to_owned();
    scalar
        .parse::<i64>()
        .context("frozen expected scalar takes a signed integer string")?;
    ensure!(
        req_u64(value, "/engine/datafusion_partitions")? == 16,
        "frozen DataFusion partition count is 16"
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
    let expected_parameters = q6_query_parameters();
    ensure!(
        value_at(value, "/plan/query_parameters")? == &expected_parameters,
        "frozen config is the registered Q6 parameter set"
    );
    ensure!(
        string_array(value, "/plan/projected_columns")? == Q6_SCAN_COLUMNS,
        "frozen plan projection changed"
    );
    ensure!(
        string_array(value, "/operation/projection")? == Q6_PROJECTION,
        "frozen operation projection changed"
    );
    eq_str(value, "/operation/logical_operation_id", Q6_OPERATION_ID)?;
    eq_str(value, "/operation/aggregate", Q6_AGGREGATE)?;
    eq_str(value, "/operation/result_type", Q6_RESULT_TYPE)?;
    ensure!(
        value_at(value, "/operation/query_parameters")? == &expected_parameters,
        "frozen operation parameters changed"
    );
    ensure!(
        value_at(value, "/operation/predicate")? == &expected_parameters,
        "frozen predicate is the registered Q6 predicate"
    );

    let plan = object_subset(value, &PLAN_FIELDS)?;
    ensure!(
        !req_str(value, "/plan/snapshot_id")?.is_empty(),
        "empty snapshot"
    );
    let files = string_array(value, "/plan/planned_files")?;
    ensure!(
        !files.is_empty() && files.windows(2).all(|pair| pair[0] < pair[1]),
        "frozen files run in strict unique order"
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
    let common_operation = object_subset(value, &OPERATION_FIELDS)?;
    vet_prefreeze_oracle_binding(
        value,
        dossier_root,
        published_monotonic_ns,
        u64::from(campaign.oracle_result_return_depth),
    )?;
    eq_str(value, "/placement/client_node", &site.client_node)?;
    eq_str(value, "/placement/storage_node", &site.storage_node)?;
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
        "frozen endpoint is the direct storage PodIP"
    );
    for flag in ISOLATION_FLAGS {
        is_false(value, &format!("/network/{flag}"))?;
    }
    ensure!(
        req_u64(value, "/network/host_master_link_speed_bps")?
            == MASTER_LINK_SPEED_BPS,
        "frozen host link runs at 100G"
    );
    eq_str(value, "/network/counter_interface", "eth0")?;
    ensure!(
        req_u64(value, "/network/counter_ifindex")? > 0,
        "frozen counter ifindex"
    );
    for field in NETWORK_FIELDS {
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
            "/network/route_mapping_dossier",
        ],
    )?;
    let route_path = req_str(value, "/network/route_mapping_dossier")?;
    let route_dossier = direct_confined_dossier_file(
        dossier_root,
        route_path,
        "route dossier",
    )?;
    let route_text = fs::read_to_string(&route_dossier).with_context(|| {
        format!("read route dossier {}", route_dossier.display())
    })?;
    for required in [
        req_str(value, "/network/client_pod_ip")?,
        req_str(value, "/network/storage_pod_ip")?,
        req_str(value, "/network/host_route_output_interface")?,
        req_str(value, "/network/host_master_interface")?,
    ] {
        ensure!(
            route_text.contains(required),
            "route dossier omits a frozen route identity"
        );
    }
    ensure!(
        route_text.contains("100000") || route_text.contains("100G"),
        "route dossier omits the 100G link rate"
    );
    let opening_path = direct_confined_dossier_file(
        dossier_root,
        req_str(value, "/opening_gate/dossier_file")?,
        "opening-gate dossier",
    )?;
    let opening = read_json::<Value>(&opening_path)?;
    eq_str(&opening, "/schema_version", OPENING_GATE_SCHEMA)?;
    is_true(&opening, "/complete")?;
    is_true(&opening, "/admitted")?;
    empty_array(&opening, "/admission_failures")?;
    is_true(&opening, "/resolved_before_first_warmup")?;
    ensure!(
        req_u64(&opening, "/observed_monotonic_ns")?
            == opening_observed_monotonic_ns,
        "opening-gate observation time differs from frozen config"
    );
    for field in NETWORK_FIELDS.into_iter().chain(ISOLATION_FLAGS) {
        ensure!(
            value_at(&opening, &format!("/{field}"))?
                == value_at(value, &format!("/network/{field}"))?,
            "opening-gate dossier differs from frozen network at {field}"
        );
    }
    eq_str(value, "/resource_isolation/namespace", campaign.namespace)?;
    eq_str(
        value,
        "/resource_isolation/persistent_volume_claim",
        campaign.persistent_volume_claim,
    )?;
    eq_str(
        value,
        "/resource_isolation/storage_class",
        "ceph-filesystem",
    )?;
    eq_str(value, "/resource_isolation/access_mode", "ReadWriteMany")?;
    ensure!(
        req_u64(value, "/resource_isolation/requested_capacity_bytes")?
            == REQUESTED_CAPACITY_BYTES,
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
            == campaign.rejected_prior_resources,
        "frozen rejected-resource set matches the registration"
    );
    for pointer in [
        "/resource_isolation/namespace_uid",
        "/resource_isolation/pvc_uid",
        "/resource_isolation/pv_name",
        "/resource_isolation/pv_uid",
    ] {
        ensure!(
            !is_placeholder(req_str(value, pointer)?),
            "frozen resource identity is absent"
        );
    }
    let isolation_path = req_str(value, "/resource_isolation/dossier_file")?;
    let isolation_dossier = direct_confined_dossier_file(
        dossier_root,
        isolation_path,
        "resource-isolation dossier",
    )?;
    let isolation_text = fs::read_to_string(&isolation_dossier)?;
    for required in [
        campaign.namespace,
        campaign.persistent_volume_claim,
        "ceph-filesystem",
        site.storage_node.as_str(),
    ]
    .into_iter()
    .chain(campaign.rejected_prior_resources.iter().copied())
    {
        ensure!(
            isolation_text.contains(required),
            "resource dossier omits a frozen identity"
        );
    }
    let environment_path = req_str(value, "/environment/dossier_file")?;
    let environment_dossier = direct_confined_dossier_file(
        dossier_root,
        environment_path,
        "environment dossier",
    )?;
    let environment_text = fs::read_to_string(&environment_dossier)?;
    for (key, expected) in site.identities.pairs() {
        eq_str(value, &format!("/environment/identities/{key}"), expected)?;
        ensure!(
            environment_text.contains(expected),
            "environment dossier omits frozen identity {key}"
        );
    }
    let final_environment_path = direct_confined_dossier_file(
        dossier_root,
        req_str(capture, "/environment/final_dossier_file")?,
        "final environment dossier",
    )?;
    let final_environment = read_json::<Value>(&final_environment_path)?;
    ensure!(
        value_at(&final_environment, "/identities")?
            == value_at(value, "/environment/identities")?,
        "final environment identities differ from the frozen oracle"
    );
    let final_resource_path = direct_confined_dossier_file(
        dossier_root,
        req_str(capture, "/resource_isolation/final_dossier_file")?,
        "final resource dossier",
    )?;
    let final_resource = read_json::<Value>(&final_resource_path)?;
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
    let capture_root = dossier_root
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| anyhow!("dossier root has no capture parent"))?;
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
        campaign.namespace,
        campaign.persistent_volume_claim,
    ] {
        ensure!(
            preregistration.contains(required),
            "pre-registration holds a resolved frozen identity"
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

fn vet_prefreeze_oracle_binding(
    frozen: &Value,
    dossier_root: &Path,
    published_monotonic_ns: u64,
    expected_result_return_depth: u64,
) -> Result<()> {
    let relative = req_str(frozen, "/prefreeze_oracle/dossier_file")?;
    let registered_sha256 = req_str(frozen, "/prefreeze_oracle/sha256")?;
    ensure!(
        is_lower_hex_sha256(registered_sha256),
        "prefreeze-oracle sha256 identity is invalid"
    );
    let path = direct_confined_dossier_file(
        dossier_root,
        relative,
        "prefreeze-oracle dossier",
    )?;
    let bytes = fs::read(&path)?;
    ensure!(
        sha256_hex(&bytes) == registered_sha256,
        "prefreeze-oracle fingerprint differs from frozen identity"
    );
    let oracle: Value = ::serde_json::from_slice(&bytes)
        .context("parse prefreeze-oracle dossier")?;
    eq_str(&oracle, "/schema_version", PREFREEZE_ORACLE_SCHEMA)?;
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
        .context("prefreeze-oracle scalar takes a signed integer")?;
    ensure!(
        req_u64(&oracle, "/result_return_depth")?
            == expected_result_return_depth,
        "prefreeze-oracle Result Return depth changed"
    );
    for pointer in [
        "/result_return_scalar_only",
        "/trace_collected_out_of_bound",
        "/af_packet_capture_ready",
        "/whole_data_file_plan_confirmed",
        "/direct_client_peer_confirmed",
        "/direct_server_peer_confirmed",
        "/scalar_equality_confirmed",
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
        let s3 = endpoint_socket(req_str(frozen, "/network/s3_endpoint")?)
            .context("frozen S3 endpoint takes a literal socket")?;
        let result_return = endpoint_socket(req_str(
            frozen,
            "/network/result_return_endpoint",
        )?)
        .context("frozen Result Return endpoint takes a literal socket")?;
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
        vet_one_flow(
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
    dossier_root: &Path,
    ledger_root: &Path,
) -> Result<CaptureInfo> {
    eq_str(value, "/schema_version", CAPTURE_ADMISSION_SCHEMA)?;
    registered_schedule(rows)?;
    let campaign = capture_campaign(rows.len())?;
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
    vet_capture_typed_scalars(rows, dossier_root)?;

    vet_capture_admission_checks(value, rows.len())?;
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
            CAPTURE_ROUND_PHASES.contains(&phase),
            "capture admission contains a post-capture round"
        );
        ensure!(!req_str(round, "/ledger_path")?.is_empty(), "empty ledger");
        let start_utc = req_str(round, "/start_utc")?;
        let end_utc = req_str(round, "/end_utc")?;
        let start = req_f64(round, "/start_monotonic_seconds")?;
        let end = req_f64(round, "/end_monotonic_seconds")?;
        let (parsed_end_utc, vetted_end) = vet_round_interval(
            start_utc,
            end_utc,
            start,
            end,
            previous_end_utc,
            previous_end,
        )?;
        previous_end_utc = Some(parsed_end_utc);
        previous_end = Some(vetted_end);
        let coding = req_f64(round, "/coding_charge_seconds")?;
        let experiment = req_f64(round, "/exempt_experiment_runtime_seconds")?;
        ensure!(
            coding.is_finite()
                && experiment.is_finite()
                && coding >= 0.0
                && experiment >= 0.0,
            "negative or non-finite round time"
        );
        ensure!(
            CODING_SECONDS.contains(&coding),
            "round coding charge exceeds one round"
        );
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
        let ledger = direct_confined_dossier_file(
            ledger_root,
            req_str(round, "/ledger_path")?,
            "capture-round ledger",
        )?;
        ensure!(
            admitted_ledger_files.insert(ledger.clone()),
            "duplicate ledger path"
        );
        vet_ledger_file(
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
    eq_str(value, "/resource_isolation/namespace", campaign.namespace)?;
    eq_str(
        value,
        "/resource_isolation/persistent_volume_claim",
        campaign.persistent_volume_claim,
    )?;
    ensure!(
        string_array(value, "/resource_isolation/rejected_prior_resources")?
            == campaign.rejected_prior_resources,
        "capture rejected-resource set matches the registration"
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
    let resource_file = direct_confined_dossier_file(
        dossier_root,
        req_str(value, "/resource_isolation/final_dossier_file")?,
        "final resource dossier",
    )?;
    let resource = read_json::<Value>(&resource_file)?;
    eq_str(&resource, "/schema_version", RESOURCE_FINAL_SCHEMA)?;
    is_true(&resource, "/complete")?;
    is_true(&resource, "/admitted")?;
    empty_array(&resource, "/admission_failures")?;
    eq_str(&resource, "/namespace", campaign.namespace)?;
    eq_str(
        &resource,
        "/persistent_volume_claim",
        campaign.persistent_volume_claim,
    )?;
    ensure!(
        string_array(&resource, "/rejected_prior_resources")?
            == campaign.rejected_prior_resources,
        "final rejected-resource set matches the registration"
    );
    eq_str(&resource, "/storage_class", "ceph-filesystem")?;
    eq_str(&resource, "/access_mode", "ReadWriteMany")?;
    ensure!(
        req_u64(&resource, "/requested_capacity_bytes")?
            == REQUESTED_CAPACITY_BYTES,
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
        "PVC mount set equals the storage pod"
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
    let environment_file = direct_confined_dossier_file(
        dossier_root,
        req_str(value, "/environment/final_dossier_file")?,
        "final environment dossier",
    )?;
    let environment = read_json::<Value>(&environment_file)?;
    eq_str(&environment, "/schema_version", ENVIRONMENT_FINAL_SCHEMA)?;
    is_true(&environment, "/complete")?;
    is_true(&environment, "/admitted")?;
    empty_array(&environment, "/admission_failures")?;
    is_true(&environment, "/remained_fixed")?;
    let resource_final_observed_monotonic_ns =
        req_u64(&resource, "/observed_monotonic_ns")?;
    let environment_final_observed_monotonic_ns =
        req_u64(&environment, "/observed_monotonic_ns")?;
    let opening_file = direct_confined_dossier_file(
        dossier_root,
        req_str(value, "/opening_gate/final_dossier_file")?,
        "final opening-gate dossier",
    )?;
    let opening = read_json::<Value>(&opening_file)?;
    eq_str(&opening, "/schema_version", OPENING_GATE_SCHEMA)?;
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
    for flag in ISOLATION_FLAGS {
        is_false(&opening, &format!("/{flag}"))?;
    }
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
            "capture opening gate differs from its dossier"
        );
    }
    Ok(CaptureInfo {
        created_at_utc: created,
        rounds: capture_rounds,
        resource_final_observed_monotonic_ns,
        environment_final_observed_monotonic_ns,
    })
}

fn vet_capture_typed_scalars(
    rows: &[RunRow],
    dossier_root: &Path,
) -> Result<()> {
    let expected_paths = if capture_campaign(rows.len())? == BATCH_CAMPAIGN {
        [Lane::ComputePullsData, Lane::WasmSerial, Lane::WasmBatch].as_slice()
    } else {
        [Lane::ComputePullsData, Lane::WasmEdma].as_slice()
    }
    .iter()
    .map(|lane| lane.name().to_owned())
    .collect::<BTreeSet<_>>();
    let mut all_scalar: Option<i64> = None;
    let mut practical = ::std::collections::BTreeMap::<
        u32,
        (BTreeSet<String>, BTreeSet<i64>),
    >::new();
    for row in rows {
        let raw = read_json::<Value>(&direct_confined_dossier_file(
            dossier_root,
            &format!("raw/{}.json", row.record_id),
            "raw record",
        )?)?;
        eq_str(&raw, "/schema_version", RAW_RECORD_SCHEMA)?;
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
        "six practical cycles hold the exact paths and one typed scalar"
    );
    Ok(())
}

fn vet_capture_admission_checks(value: &Value, row_count: usize) -> Result<()> {
    ensure!(
        value.pointer("/statistical_gates").is_none()
            && value
                .pointer("/admission_checks/statistical_gates")
                .is_none()
            && value.pointer("/traffic_guard").is_none()
            && value.pointer("/admission_checks/traffic_guard").is_none(),
        "capture admission leaves statistical and traffic gates to the analysis"
    );
    require_all_true(
        req_object(value, "/admission_checks")?,
        &capture_admission_check_names(row_count)?,
    )
}

pub fn capture_round_coverage(
    capture: &CaptureInfo,
    used_round_ids: &BTreeSet<String>,
) -> Result<()> {
    let declared = capture
        .rounds
        .iter()
        .filter(|(_, round)| round.phase == Phase::Measurement.name())
        .map(|(id, _)| id.clone())
        .collect::<BTreeSet<_>>();
    ensure!(
        &declared == used_round_ids,
        "capture_rounds cover raw.round identities exactly"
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

fn vet_ledger_file(
    path: &Path,
    expected: &LedgerExpectation<'_>,
) -> Result<()> {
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
        "ledger stays open"
    );
    let ledger_start_utc = ledger_text(&text, "- Start UTC:")?;
    let ledger_end_utc = ledger_text(&text, "- End UTC:")?;
    ensure!(
        ledger_start_utc == start_utc && ledger_end_utc == end_utc,
        "capture UTC values differ from ledger"
    );
    let observed_start = ledger_number(&text, "- Start monotonic time:")?;
    let observed_end = ledger_number(&text, "- End monotonic time:")?;
    vet_round_interval(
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
    let observed_coding = ledger_number_any(&text, &CODING_CHARGE_LABELS)?;
    let observed_experiment =
        ledger_number(&text, "- Exempt experiment runtime:")?;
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

fn vet_round_interval(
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
        "capture-round monotonic intervals run in chronological order"
    );
    ensure!(
        previous_end_utc.is_none_or(|previous| parsed_start_utc >= previous),
        "capture-round UTC intervals run in chronological order"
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
        "raw final JSON set equals the run sheet"
    );
    ensure!(
        json_filenames(&root.join("warmup"))? == warmup,
        "warmup final JSON set equals the run sheet"
    );
    ensure!(
        json_filenames(&root.join("flow"))? == flow,
        "flow final JSON set equals the run sheet"
    );
    ensure!(
        json_filenames(&root.join("rounds"))? == rounds,
        "invocation-round JSON set equals the measurement capture_rounds"
    );
    Ok(())
}

fn invocation_round_filenames(capture: &CaptureInfo) -> BTreeSet<String> {
    capture
        .rounds
        .iter()
        .filter(|(_, round)| round.phase == Phase::Measurement.name())
        .map(|(id, _)| format!("{id}.json"))
        .collect()
}

/// The values the first admitted record fixes for the whole run.
///
/// Each field stays empty until a record supplies it, and from then on a
/// record carrying a different value stops the run. The five advance as one:
/// a record has to match all five before any of them takes its value, so a
/// record that fails the fifth leaves the other four as they stood.
#[derive(Debug, Default)]
pub struct FixedValues {
    /// The query plan every record repeats.
    pub plan: Option<Value>,
    /// The `bc` operation pact every record repeats.
    pub bc_operation: Option<Value>,
    /// The common operation pact every record repeats.
    pub common_operation: Option<Value>,
    /// The canonical scaled integer every record answers.
    pub scalar: Option<String>,
    /// The network route every record takes.
    pub route: Option<Value>,
}

#[allow(clippy::too_many_arguments)]
pub fn record_and_warmup(
    row: &RunRow,
    raw: &Value,
    warmup: &Value,
    dossier_root: &Path,
    fixed: &mut FixedValues,
    capture: &CaptureInfo,
    frozen: &FrozenOracle,
    site: &Site,
) -> Result<AdmittedRecord> {
    raw_identity(row, raw, dossier_root, capture)?;
    require_all_true(
        req_object(raw, "/admission_checks")?,
        &BTreeSet::from(RECORD_ADMISSION_CHECKS),
    )?;
    placement_and_network(raw, &mut fixed.route, frozen, site)?;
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
        .context("canonical scalar takes a signed integer string")?;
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
    warmup_matches(row, raw, warmup, &plan, &scalar, site)?;
    vet_flow_dossier(row, raw, warmup, dossier_root)?;
    ensure!(
        frozen.published_monotonic_ns
            < req_u64(warmup, "/started_monotonic_ns")?
            && req_u64(warmup, "/started_monotonic_ns")?
                < req_u64(raw, "/warmup/completed_monotonic_ns")?,
        "frozen oracle publication precedes the warm-up"
    );
    let (elapsed_ns, traffic_bytes, samples) = measurement(raw)?;
    ensure!(
        req_u64(raw, "/result/scalar_arrival_monotonic_ns")?
            == req_u64(raw, "/measurement/end/monotonic_ns")?,
        "scalar arrival marks the measurement end"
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
    dossier_root: &Path,
    capture: &CaptureInfo,
) -> Result<()> {
    eq_str(raw, "/schema_version", RAW_RECORD_SCHEMA)?;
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
        capture_round.phase == Phase::Measurement.name(),
        "raw record references a non-measurement capture round"
    );
    let runtime = req_f64(raw, "/round/experiment_runtime_seconds")?;
    is_true(raw, "/round/experiment_runtime_exempt_from_coding_charge")?;
    ensure!(
        runtime.is_finite()
            && runtime >= 0.0
            && runtime
                <= capture_round.exempt_experiment_runtime_seconds + 1e-6
            && CODING_SECONDS.contains(&capture_round.coding_charge_seconds)
            && capture_round.end_monotonic_seconds
                >= capture_round.start_monotonic_seconds,
        "raw exempt experiment runtime is invalid"
    );
    let expected_round_file = format!("rounds/{round_id}.json");
    eq_str(raw, "/round/dossier_file", &expected_round_file)?;
    let invocation = read_json::<Value>(&direct_confined_dossier_file(
        dossier_root,
        &expected_round_file,
        "invocation round",
    )?)?;
    eq_str(&invocation, "/schema_version", INVOCATION_ROUND_SCHEMA)?;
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
    // capture ledger uses the controller's monotonic clock, so durations and
    // identities compare across the domains and absolute readings stay apart.
    vet_invocation_round_boundaries(start, stop, hard)?;
    for pointer in [
        "/round_start_monotonic_seconds",
        "/stop_new_work_monotonic_seconds",
        "/hard_stop_monotonic_seconds",
    ] {
        ensure!(
            value_at(raw, &format!("/round{pointer}"))?
                == value_at(&invocation, pointer)?,
            "raw round boundary differs from invocation dossier"
        );
    }
    let invocation_start_ns =
        req_u64(raw, "/round/experiment_invocation_started_monotonic_ns")?;
    let launch_ns =
        req_u64(raw, "/round/experiment_process_launched_monotonic_ns")?;
    let completed_ns = req_u64(raw, "/round/record_completed_monotonic_ns")?;
    vet_experiment_invocation_start(start, stop, invocation_start_ns)?;
    vet_exempt_experiment_timing(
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

fn vet_invocation_round_boundaries(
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
                - (start_monotonic_seconds + ROUND_SECONDS
                    - STOP_NEW_WORK_MARGIN_SECONDS))
                .abs()
                <= 1e-6
            && (hard_stop_monotonic_seconds
                - (start_monotonic_seconds + ROUND_SECONDS))
                .abs()
                <= 1e-6,
        "invocation-round boundaries violate the registered duration policy"
    );
    Ok(())
}

fn placement_and_network(
    raw: &Value,
    fixed_route: &mut Option<Value>,
    frozen: &FrozenOracle,
    site: &Site,
) -> Result<()> {
    eq_str(raw, "/placement/client_node", &site.client_node)?;
    eq_str(raw, "/placement/storage_node", &site.storage_node)?;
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
        "endpoint is the direct storage PodIP"
    );
    let expected_active =
        if req_str(raw, "/path")? == Lane::ComputePullsData.name() {
            s3
        } else {
            result
        };
    eq_str(raw, "/network/active_endpoint", expected_active)?;
    eq_str(raw, "/network/client_socket_peer_ip", storage_ip)?;
    eq_str(raw, "/network/server_observed_peer_ip", client_ip)?;
    for flag in ISOLATION_FLAGS {
        is_false(raw, &format!("/network/{flag}"))?;
    }
    eq_str(raw, "/network/counter_namespace", "client-pod")?;
    eq_str(raw, "/network/counter_interface", "eth0")?;
    ensure!(req_u64(raw, "/network/counter_ifindex")? > 0, "ifindex");
    for pointer in [
        "/network/host_route_output_interface",
        "/network/host_master_interface",
        "/network/route_mapping_dossier",
    ] {
        ensure!(
            !is_placeholder(req_str(raw, pointer)?),
            "unresolved route dossier"
        );
    }
    ensure!(
        req_u64(raw, "/network/host_master_link_speed_bps")?
            == MASTER_LINK_SPEED_BPS,
        "host master runs at 100G"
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
            "/network/route_mapping_dossier",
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
        ("route_mapping_dossier", "/network/route_mapping_dossier"),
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
}

fn endpoint_host(endpoint: &str) -> Result<&str> {
    ensure!(!is_placeholder(endpoint), "endpoint placeholder");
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
    is_true(raw, "/plan/confirmed")?;
    is_true(raw, "/measurement/start_before_planning")?;
    is_true(raw, "/measurement/plan_confirmed_before_action")?;
    ensure!(
        req_u64(raw, "/plan/confirmation_completed_monotonic_ns")? > 0,
        "non-positive plan-confirmation time"
    );
    let start = req_u64(raw, "/measurement/start/monotonic_ns")?;
    let planning = req_u64(raw, "/observation/planning_started_monotonic_ns")?;
    let confirmed =
        req_u64(raw, "/observation/plan_confirmation_completed_monotonic_ns")?;
    let action = req_u64(raw, "/observation/action_started_monotonic_ns")?;
    let end = req_u64(raw, "/measurement/end/monotonic_ns")?;
    ensure!(
        start < planning
            && planning <= confirmed
            && confirmed < action
            && action < end
            && confirmed
                == req_u64(raw, "/plan/confirmation_completed_monotonic_ns",)?,
        "end-to-end planning, confirmation, action, and end order changed"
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
        "planned files run in strict unique order"
    );
    req_object(raw, "/plan/query_parameters")?;
    let plan = object_subset(raw, &PLAN_FIELDS)?;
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
    eq_str(raw, "/operation/logical_operation_id", Q6_OPERATION_ID)?;
    eq_str(raw, "/operation/result_type", Q6_RESULT_TYPE)?;
    ensure!(
        value_at(raw, "/operation/query_parameters")?
            == value_at(raw, "/plan/query_parameters")?,
        "operation query parameters differ"
    );
    value_at(raw, "/operation/predicate")?
        .as_object()
        .ok_or_else(|| anyhow!("predicate takes an object"))?;
    ensure!(
        !req_str(raw, "/operation/aggregate")?.is_empty(),
        "empty aggregate"
    );
    let common_operation = object_subset(raw, &OPERATION_FIELDS)?;
    if let Some(frozen) = fixed_common_operation {
        ensure!(
            *frozen == common_operation,
            "logical operation changed between paths"
        );
    } else {
        *fixed_common_operation = Some(common_operation);
    }
    match Lane::of(&row.path) {
        Some(Lane::ComputePullsData) => {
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
        Some(lane @ (Lane::WasmSerial | Lane::WasmBatch | Lane::WasmEdma)) => {
            let depth = if lane == Lane::WasmSerial { 1 } else { 8 };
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
                "B/C trace collection follows the boundary strictly"
            );
            let mut operation = value_at(raw, "/operation")?.clone();
            operation
                .as_object_mut()
                .ok_or_else(|| anyhow!("operation takes an object"))?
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
        None => bail!("unknown path"),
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
        .ok_or_else(|| anyhow!("range sequence takes an array"))?;
    let mut output = Vec::with_capacity(values.len());
    for (index, item) in values.iter().enumerate() {
        let ordinal = req_u64(item, "/ordinal")?;
        ensure!(ordinal == index as u64, "range ordinals run contiguous");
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
        .ok_or_else(|| anyhow!("completion order takes an array"))?;
    ensure!(values.len() == count, "completion-order length");
    let mut observed = BTreeSet::new();
    for item in values {
        let ordinal = item
            .as_u64()
            .ok_or_else(|| anyhow!("completion ordinal takes u64"))?;
        ensure!(
            ordinal < count as u64 && observed.insert(ordinal),
            "completion order is a permutation"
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
    site: &Site,
) -> Result<()> {
    eq_str(warmup, "/schema_version", WARMUP_SCHEMA)?;
    eq_str(warmup, "/warmup_id", &row.warmup_id)?;
    eq_str(warmup, "/record_id", &row.record_id)?;
    eq_str(warmup, "/path", &row.path)?;
    is_true(warmup, "/complete")?;
    is_true(warmup, "/admitted")?;
    empty_array(warmup, "/admission_failures")?;
    ensure!(req_i64(warmup, "/exit_code")? == 0, "warm-up exit code");
    is_true(warmup, "/plan/confirmed")?;
    let warmup_plan = object_subset(warmup, &PLAN_FIELDS)?;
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
    eq_str(warmup, "/client_node", &site.client_node)?;
    eq_str(warmup, "/storage_node", &site.storage_node)?;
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
    let confirmed =
        req_u64(warmup, "/plan_confirmation_completed_monotonic_ns")?;
    let action = req_u64(warmup, "/action_started_monotonic_ns")?;
    let measurement_end = req_u64(warmup, "/measurement_end_monotonic_ns")?;
    ensure!(
        req_u64(warmup, "/plan/confirmation_completed_monotonic_ns")?
            == confirmed,
        "warm-up plan/boundary mismatch"
    );
    eq_str(warmup, "/canonical_scaled_integer", scalar)?;
    let completed = req_u64(warmup, "/completed_monotonic_ns")?;
    ensure!(
        started <= measurement_start
            && measurement_start < planning
            && planning <= confirmed
            && confirmed < action
            && action < measurement_end
            && measurement_end < completed,
        "warm-up measurement/process ordering"
    );
    if row.path == Lane::ComputePullsData.name() {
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
            "B/C warm-up trace collection follows the boundary strictly"
        );
    }
    eq_str(raw, "/warmup/warmup_id", &row.warmup_id)?;
    eq_str(
        raw,
        "/warmup/dossier_file",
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
        "warm-up precedes the timed process"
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

fn vet_flow_dossier(
    row: &RunRow,
    raw: &Value,
    warmup: &Value,
    dossier_root: &Path,
) -> Result<()> {
    let s3 = endpoint_socket(req_str(raw, "/network/s3_endpoint")?)
        .context("flow endpoint takes a literal IP:port")?;
    let result_return =
        endpoint_socket(req_str(raw, "/network/result_return_endpoint")?)
            .context("flow endpoint takes a literal IP:port")?;
    let expected = if row.path == Lane::ComputePullsData.name() {
        vec![("s3", s3)]
    } else {
        vec![("s3-planning", s3), ("result-return", result_return)]
    };
    let storage_ip = req_str(raw, "/network/storage_pod_ip")?;
    ensure!(
        expected
            .iter()
            .all(|(_, endpoint)| endpoint.ip().to_string() == storage_ip),
        "allowed flow endpoint is the frozen storage PodIP"
    );

    let timed_relative = format!("flow/timed-{}.json", row.record_id);
    eq_str(raw, "/observation/unrelated_flow_dossier", &timed_relative)?;
    let warmup_relative = format!("flow/warmup-{}.json", row.warmup_id);
    let warmup_flow = read_json::<Value>(&direct_confined_dossier_file(
        dossier_root,
        &warmup_relative,
        "warm-up flow guard",
    )?)?;
    let timed_flow = read_json::<Value>(&direct_confined_dossier_file(
        dossier_root,
        &timed_relative,
        "timed flow guard",
    )?)?;
    vet_one_flow(
        &warmup_flow,
        row,
        "warmup",
        req_u64(warmup, "/measurement_start_monotonic_ns")?,
        req_u64(warmup, "/measurement_end_monotonic_ns")?,
        req_str(warmup, "/counter_interface")?,
        req_u64(warmup, "/counter_ifindex")?,
        &expected,
    )?;
    vet_one_flow(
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
vetting, and the dossier schema fixes that field list"
)]
fn vet_one_flow(
    value: &Value,
    row: &RunRow,
    phase: &str,
    start_monotonic_ns: u64,
    end_monotonic_ns: u64,
    interface: &str,
    ifindex: u64,
    expected: &[(&str, SocketAddr)],
) -> Result<()> {
    eq_str(value, "/schema_version", FLOW_GUARD_SCHEMA)?;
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
    let start_clock = vet_flow_clock_bracket(
        value,
        "/start_clock_bracket",
        start_monotonic_ns,
    )?;
    let end_clock =
        vet_flow_clock_bracket(value, "/end_clock_bracket", end_monotonic_ns)?;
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
        "flow realtime/monotonic offset intervals intersect"
    );
    let allowed = req_array(value, "/allowed_peers")?;
    ensure!(
        allowed.len() == expected.len(),
        "flow allowed endpoint count differs from path pact"
    );
    for (item, (role, endpoint)) in allowed.iter().zip(expected) {
        ensure!(
            matches!(endpoint, SocketAddr::V4(_)),
            "frozen flow endpoint takes IPv4"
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
    let control_breakdown = vet_positive_sorted_kind_breakdown(
        value,
        "/packet_classification/non_application_control_by_type",
    )?;
    let rejected_breakdown = vet_positive_sorted_kind_breakdown(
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
        "application-control packets alone pass"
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
            .context("observed flow peer takes an IPv4 address")?;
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
            "observed flow breakdown takes sorted unique entries"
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
            "observed flow overlaps the measurement boundary"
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
        "packet classification accounts for the measurement window"
    );
    Ok(())
}

fn vet_flow_clock_bracket(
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
            && monotonic_after - monotonic_before <= MAX_BRACKET_WIDTH_NS
            && realtime_after - realtime_before <= MAX_BRACKET_WIDTH_NS,
        "invalid flow clock bracket"
    );
    Ok((
        realtime_before,
        realtime_after,
        monotonic_before,
        monotonic_after,
    ))
}

fn vet_positive_sorted_kind_breakdown(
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
            "{pointer} takes sorted unique entries"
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
        req_u64(raw, "/measurement/sample_target_period_ns")?
            == SAMPLE_TARGET_PERIOD_NS,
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
    required: &BTreeSet<&str>,
) -> Result<()> {
    ensure!(
        object.keys().map(String::as_str).collect::<BTreeSet<_>>() == *required,
        "admission check key set matches the registration"
    );
    ensure!(
        object.values().all(|value| value == &Value::Bool(true)),
        "false or non-boolean admission check"
    );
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
        .ok_or_else(|| anyhow!("{pointer} takes a string"))
}

fn req_u64(value: &Value, pointer: &str) -> Result<u64> {
    value_at(value, pointer)?
        .as_u64()
        .ok_or_else(|| anyhow!("{pointer} takes an unsigned integer"))
}

fn req_i64(value: &Value, pointer: &str) -> Result<i64> {
    value_at(value, pointer)?
        .as_i64()
        .ok_or_else(|| anyhow!("{pointer} takes an integer"))
}

fn req_f64(value: &Value, pointer: &str) -> Result<f64> {
    value_at(value, pointer)?
        .as_f64()
        .ok_or_else(|| anyhow!("{pointer} takes a number"))
}

fn req_bool(value: &Value, pointer: &str) -> Result<bool> {
    value_at(value, pointer)?
        .as_bool()
        .ok_or_else(|| anyhow!("{pointer} takes a boolean"))
}

fn req_array<'a>(value: &'a Value, pointer: &str) -> Result<&'a Vec<Value>> {
    value_at(value, pointer)?
        .as_array()
        .ok_or_else(|| anyhow!("{pointer} takes an array"))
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
        .ok_or_else(|| anyhow!("{pointer} takes an object"))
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
        "{pointer} takes an empty value"
    );
    Ok(())
}

/// A measured path of the analysis.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Lane {
    ComputePullsData,
    WasmSerial,
    WasmBatch,
    WasmEdma,
}

impl Lane {
    /// The path `name` names.
    fn of(name: &str) -> Option<Self> {
        match name {
            "A-compute-pulls-data" => Some(Self::ComputePullsData),
            "B-wasm-serial" => Some(Self::WasmSerial),
            "C-wasm-batch" => Some(Self::WasmBatch),
            "C-wasm-edma" => Some(Self::WasmEdma),
            _ => None,
        }
    }

    /// The name of the path.
    const fn name(self) -> &'static str {
        match self {
            Self::ComputePullsData => "A-compute-pulls-data",
            Self::WasmSerial => "B-wasm-serial",
            Self::WasmBatch => "C-wasm-batch",
            Self::WasmEdma => "C-wasm-edma",
        }
    }
}

/// The phase of a capture round the analysis reads.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Phase {
    Measurement,
}

impl Phase {
    /// The text of the phase.
    const fn name(self) -> &'static str {
        match self {
            Self::Measurement => "measurement",
        }
    }
}
