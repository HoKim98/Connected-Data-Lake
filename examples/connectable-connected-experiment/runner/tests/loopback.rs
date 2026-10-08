use std::fs;
use std::net::TcpListener;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn complete_loopback_matrix_is_diagnostic_and_separates_boundaries() {
    let binary = env!("CARGO_BIN_EXE_connectable-connected-experiment");
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = wasm_direct_example_base::temporary_root().join(format!(
        "connectable-connected-integration-{}-{unique}",
        ::std::process::id()
    ));
    let fixture = root.join("fixture.log");
    let results = root.join("results");
    let schedule_one = root.join("schedule-one.csv");
    let schedule_two = root.join("schedule-two.csv");
    fs::create_dir(&root).unwrap();

    let fixture_status = Command::new(binary)
        .args([
            "fixture",
            "--output",
            fixture.to_str().unwrap(),
            "--records",
            "128",
            "--error-every",
            "7",
            "--payload-bytes",
            "31",
        ])
        .status()
        .unwrap();
    assert!(fixture_status.success());

    let campaign_status = Command::new(binary)
        .args([
            "campaign",
            "--dataset",
            fixture.to_str().unwrap(),
            "--output-dir",
            results.to_str().unwrap(),
            "--trials",
            "1",
            "--chunk-bytes",
            "127",
            "--node-label",
            "integration-loopback",
        ])
        .status()
        .unwrap();
    assert!(campaign_status.success());

    let trials = fs::read_to_string(results.join("trials.csv")).unwrap();
    assert_eq!(trials.lines().count(), 5);
    let mut lines = trials.lines();
    let header: Vec<&str> = lines.next().unwrap().split(',').collect();
    let column =
        |name: &str| header.iter().position(|field| *field == name).unwrap();
    let condition_column = column("condition");
    let placement_column = column("data_placement");
    let operation_column = column("data_operation_placement");
    let input_column = column("dataset_bytes");
    let expected_result_column = column("expected_result_bytes");
    let result_column = column("result_bytes");
    let holder_gateway_sender_column =
        column("holder_gateway_sender_payload_bytes");
    let holder_gateway_receiver_column =
        column("holder_gateway_receiver_payload_bytes");
    let gateway_client_sender_column =
        column("gateway_client_sender_payload_bytes");
    let gateway_client_receiver_column =
        column("gateway_client_receiver_payload_bytes");
    let additional_hop_column = column("additional_storage_hop");
    let predicate_column = column("in_storage_node_predicate");
    let status_column = column("status");
    let validated_column = column("validated");
    let physical_manifest_column = column("physical_manifest_sha256");
    let mut observed_conditions = Vec::new();
    for line in lines {
        let row: Vec<&str> = line.split(',').collect();
        assert_eq!(row.len(), header.len());
        let input = row[input_column].parse::<u64>().unwrap();
        let output = row[expected_result_column].parse::<u64>().unwrap();
        assert_eq!(row[result_column].parse::<u64>().unwrap(), output);
        let expected_holder_gateway = if row[placement_column] == "remote" {
            input
        } else {
            0
        };
        let expected_gateway_client =
            if row[operation_column] == "client-execution" {
                input
            } else {
                output
            };
        assert_eq!(
            row[holder_gateway_sender_column].parse::<u64>().unwrap(),
            expected_holder_gateway
        );
        assert_eq!(
            row[holder_gateway_receiver_column].parse::<u64>().unwrap(),
            expected_holder_gateway
        );
        assert_eq!(
            row[gateway_client_sender_column].parse::<u64>().unwrap(),
            expected_gateway_client
        );
        assert_eq!(
            row[gateway_client_receiver_column].parse::<u64>().unwrap(),
            expected_gateway_client
        );
        assert_eq!(
            row[additional_hop_column],
            if row[placement_column] == "remote" {
                "true"
            } else {
                "false"
            }
        );
        let expected_status = match row[placement_column] {
            "co-located" => "pass-diagnostic",
            "remote" => "pass-diagnostic-with-placement-unverified",
            other => panic!("unexpected placement: {other:?}"),
        };
        let expected_predicate = "indeterminate";
        assert_eq!(row[predicate_column], expected_predicate);
        assert_eq!(row[status_column], expected_status);
        assert_eq!(row[validated_column], "false");
        assert_eq!(row[physical_manifest_column], "none");
        assert_eq!(row[column("byte_conservation")], "true");
        assert_eq!(row[column("hash_conservation")], "true");
        assert_eq!(row[column("result_oracle_conservation")], "true");
        assert_eq!(row[column("endpoint_conservation")], "true");
        observed_conditions.push(row[condition_column]);
    }
    observed_conditions.sort_unstable();
    assert_eq!(
        observed_conditions,
        [
            "client-execution--co-located",
            "client-execution--remote",
            "gateway-execution--co-located",
            "gateway-execution--remote",
        ]
    );

    let placements =
        fs::read_to_string(results.join("placements.csv")).unwrap();
    assert_eq!(placements.lines().count(), 5);
    let environment =
        fs::read_to_string(results.join("environment.txt")).unwrap();
    assert!(environment.contains("scope=loopback-protocol-validation"));
    assert!(environment.contains("validated=false"));
    assert!(results.join("complete.marker").is_file());

    let unused_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let unused_endpoint = unused_listener.local_addr().unwrap().to_string();
    drop(unused_listener);
    let failure_results = root.join("failure-results");
    let failure_status = Command::new(binary)
        .args([
            "client",
            "--gateway",
            &unused_endpoint,
            "--placement",
            "remote",
            "--operation",
            "gateway-execution",
            "--expected-bytes",
            "1",
            "--expected-sha256",
            "3e8659d6efdf048bca6d682d376c74cf742a43cac66cb2a514241a103284f289",
            "--expected-result-bytes",
            "1",
            "--expected-result-sha256",
            "256358e3c3faf140412d17fac0ec40981c97301a9a5c54c8a9bc4e238c114aac",
            "--physical-manifest-sha256",
            "0296b064a7fd74f0b8f86adf4eb539ef6cfe9a1cbf0df6713bf872e1ad460e77",
            "--node-label",
            "failure-client",
            "--output-dir",
            failure_results.to_str().unwrap(),
            "--session",
            "failure-session",
        ])
        .status()
        .unwrap();
    assert!(!failure_status.success());
    let failure_csv =
        fs::read_to_string(failure_results.join("trials.csv")).unwrap();
    assert!(failure_csv.contains("fail:protocol-or-transport:"));
    assert!(failure_csv.contains(",indeterminate,"));
    let completion =
        fs::read_to_string(failure_results.join("complete.marker")).unwrap();
    assert!(completion.contains("all_accepted=false"));

    for schedule in [&schedule_one, &schedule_two] {
        let status = Command::new(binary)
            .args([
                "schedule",
                "--input-sha256",
                "3e8659d6efdf048bca6d682d376c74cf742a43cac66cb2a514241a103284f289",
                "--artifact-sha256",
                "256358e3c3faf140412d17fac0ec40981c97301a9a5c54c8a9bc4e238c114aac",
                "--output",
                schedule.to_str().unwrap(),
                "--blocks",
                "10",
            ])
            .status()
            .unwrap();
        assert!(status.success());
    }
    let first_schedule = fs::read_to_string(&schedule_one).unwrap();
    let second_schedule = fs::read_to_string(&schedule_two).unwrap();
    assert_eq!(first_schedule, second_schedule);
    assert!(first_schedule.contains(
        "7d111d79e2cf7b077fdd26ea8d0bd4f9c457c74daa16a19474e8fdaaf1aa9308"
    ));
    assert_eq!(first_schedule.lines().count(), 41);
    for block in 0..10 {
        let block_text = block.to_string();
        assert_eq!(
            first_schedule
                .lines()
                .skip(1)
                .filter(
                    |line| line.split(',').nth(2) == Some(block_text.as_str())
                )
                .count(),
            4
        );
    }

    fs::remove_dir_all(&root).unwrap();
}
