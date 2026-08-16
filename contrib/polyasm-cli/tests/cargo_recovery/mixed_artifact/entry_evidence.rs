use crate::test_support::*;

use super::{
    embedded_graph::SourceBlockIdentity,
    lane_evidence::LaneEvidence,
    report::{
        ReportIdentity, parse_report_field, report_field, required_report_field,
    },
};

pub(super) fn assert_complete_entry_evidence(
    stdout: &str,
    specialized: &polyasm_compiler::graph::Module,
    entry_index: u32,
    lane_bindings: &[(LaneEvidence, SourceBlockIdentity)],
) {
    let entry = &specialized.functions[entry_index as usize];
    let reachable = reachable_graph_blocks(entry);
    let expected_sequences = expected_region_sequences(specialized);
    let mut reached = Vec::new();
    let mut block = entry.entry;
    loop {
        assert!(
            reachable.contains(&block),
            "entry execution reached non-CFG block {block}",
        );
        assert!(
            !reached.contains(&block),
            "the mixed entry path is cyclic and cannot have an exact one-invocation multiset: {reached:?}",
        );
        reached.push(block);
        let body = &entry.blocks[block as usize];
        block = match body.terminator {
            GraphTerminator::Jump(target) => target,
            GraphTerminator::Return(_) => break,
            GraphTerminator::Branch { .. } => panic!(
                "the mixed entry retained a runtime branch; exact reached-region evidence is not independently knowable",
            ),
            GraphTerminator::PortableFallback { .. } => {
                panic!("the mixed entry retained a whole-function fallback")
            }
            GraphTerminator::Unreachable => {
                panic!("the mixed entry path terminates as unreachable")
            }
        };
    }
    assert_eq!(
        reached.len(),
        reachable.len(),
        "the mixed entry has reachable regions outside its exact execution path: reached={reached:?} reachable={reachable:?}",
    );

    let entry_name = entry.name.as_str();
    let entry_index_text = entry_index.to_string();
    let prepared = stdout
        .lines()
        .filter(|line| {
            line.starts_with("prepared:")
                && report_field(line, "function")
                    == Some(entry_index_text.as_str())
                && report_field(line, "name") == Some(entry_name)
        })
        .collect::<Vec<_>>();
    let routed = stdout
        .lines()
        .filter(|line| {
            line.starts_with("routed:")
                && report_field(line, "function")
                    == Some(entry_index_text.as_str())
                && report_field(line, "name") == Some(entry_name)
        })
        .collect::<Vec<_>>();
    let all_routed = stdout
        .lines()
        .filter(|line| line.starts_with("routed:"))
        .collect::<Vec<_>>();
    assert_eq!(
        all_routed, routed,
        "the call-free specialized entry emitted route records for another function:\n{stdout}",
    );
    assert_eq!(
        prepared.len(),
        reachable.len(),
        "entry preparation multiset has missing, duplicate, or extra records:\n{stdout}",
    );
    assert_eq!(
        routed.len(),
        reached.len(),
        "entry route multiset has missing, duplicate, or extra records:\n{stdout}",
    );

    let prepared_identities = prepared
        .iter()
        .map(|line| ReportIdentity::from_line(line))
        .collect::<Vec<_>>();
    let routed_identities = routed
        .iter()
        .map(|line| ReportIdentity::from_line(line))
        .collect::<Vec<_>>();
    for &expected_block in &reachable {
        let expected_sequence =
            expected_sequences[entry_index as usize][&expected_block];
        let prepared = prepared_identities
            .iter()
            .filter(|identity| identity.block == expected_block)
            .collect::<Vec<_>>();
        assert_eq!(
            prepared.len(),
            1,
            "entry block {expected_block} has no unique preparation identity: {prepared_identities:?}",
        );
        assert_eq!(
            (
                prepared[0].invocation,
                prepared[0].epoch,
                prepared[0].sequence,
                prepared[0].function,
            ),
            (1_u64, 1_u64, expected_sequence, entry_index),
            "entry block {expected_block} has the wrong invocation/plan/sequence identity",
        );
    }
    for (&expected_block, identity) in reached.iter().zip(&routed_identities) {
        assert_eq!(
            identity.block, expected_block,
            "route record order differs from the independently evaluated entry CFG",
        );
        let prepared = prepared_identities
            .iter()
            .find(|prepared| prepared.block == expected_block)
            .unwrap();
        assert_eq!(
            identity, prepared,
            "entry block {expected_block} route does not exactly join preparation",
        );
    }

    let lane_blocks = lane_bindings
        .iter()
        .map(|(_, identity)| identity.entry_block)
        .collect::<Vec<_>>();
    assert_eq!(
        lane_blocks.len(),
        14,
        "the mixed artifact has the wrong exact lane count",
    );
    let mut unique_lane_blocks = lane_blocks.clone();
    unique_lane_blocks.sort_unstable();
    unique_lane_blocks.dedup();
    assert_eq!(
        unique_lane_blocks.len(),
        lane_blocks.len(),
        "two source workload identities collapsed onto one entry block: {lane_bindings:?}",
    );
    for block in lane_blocks {
        assert!(
            reached.contains(&block),
            "source workload block {block} was prepared but never reached",
        );
    }

    let executed = stdout
        .lines()
        .filter(|line| {
            line.starts_with("executed:")
                && report_field(line, "function")
                    == Some(entry_index_text.as_str())
        })
        .collect::<Vec<_>>();
    let all_executed = stdout
        .lines()
        .filter(|line| line.starts_with("executed:"))
        .collect::<Vec<_>>();
    assert_eq!(
        all_executed, executed,
        "the call-free specialized entry emitted backend records for another function:\n{stdout}",
    );
    let backend_routes = routed
        .iter()
        .filter(|line| report_field(line, "route") == Some("Backend"))
        .copied()
        .collect::<Vec<_>>();
    assert_eq!(
        executed.len(),
        backend_routes.len(),
        "backend event multiset differs from reached Backend routes:\n{stdout}",
    );
    for route in backend_routes {
        let route_identity = ReportIdentity::from_line(route);
        let matches = executed
            .iter()
            .filter(|line| {
                let backend = ReportIdentity::from_line(line);
                backend.invocation == route_identity.invocation
                    && backend.epoch == route_identity.epoch
                    && backend.sequence == route_identity.sequence
                    && backend.function == route_identity.function
                    && backend.block == route_identity.block
                    && backend.activation_target
                        == route_identity.activation_target
                    && backend.activation_device
                        == route_identity.activation_device
                    && backend.lane == route_identity.lane
                    && backend.runtime_fingerprint
                        == route_identity.runtime_fingerprint
                    && backend.generation == route_identity.generation
                    && backend.transport == route_identity.transport
                    && backend.target == route_identity.target
                    && format!("Some({})", backend.scope)
                        == route_identity.scope
                    && backend.device == route_identity.device
            })
            .collect::<Vec<_>>();
        assert_eq!(
            matches.len(),
            1,
            "Backend route has no exact unique execution identity {route_identity:?}: {executed:?}",
        );
        assert_eq!(
            report_field(matches[0], "completed"),
            Some("true"),
            "Backend route did not complete for {route_identity:?}",
        );
    }
    for route in &routed {
        let route_kind = required_report_field(route, "route");
        let block = parse_report_field::<u32>(route, "block");
        let body = &entry.blocks[block as usize];
        let expected_route = if body.instructions.is_empty() {
            "Control"
        } else if matches!(
            body.instructions.as_slice(),
            [GraphInstruction::Call { .. }]
        ) {
            "Call"
        } else {
            "Backend"
        };
        assert_eq!(
            route_kind, expected_route,
            "entry block {block} has a route kind inconsistent with its decoded operations",
        );
        let expected_fields = match route_kind {
            "Backend" if report_field(route, "target") == Some("Wasm") => [
                ("prepared", "true"),
                ("offload-attempted", "false"),
                ("offload-completed", "false"),
                ("fallback-completed", "true"),
                ("outcome", "wasm"),
            ],
            "Backend" => [
                ("prepared", "true"),
                ("offload-attempted", "true"),
                ("offload-completed", "true"),
                ("fallback-completed", "false"),
                ("outcome", "offload"),
            ],
            "Control" => [
                ("prepared", "true"),
                ("offload-attempted", "false"),
                ("offload-completed", "false"),
                ("fallback-completed", "false"),
                ("outcome", "control"),
            ],
            "Call" => [
                ("prepared", "true"),
                ("offload-attempted", "false"),
                ("offload-completed", "false"),
                ("fallback-completed", "false"),
                ("outcome", "call"),
            ],
            unexpected => panic!(
                "entry block {block} has unsupported route kind {unexpected}"
            ),
        };
        for (field, expected) in expected_fields {
            assert_eq!(
                report_field(route, field),
                Some(expected),
                "entry block {block} has the wrong exact {route_kind} field {field}",
            );
        }
        if route_kind != "Backend" {
            assert!(
                executed.iter().all(|line| {
                    let backend = ReportIdentity::from_line(line);
                    backend.invocation
                        != parse_report_field::<u64>(route, "invocation")
                        || backend.epoch
                            != parse_report_field::<u64>(route, "epoch")
                        || backend.sequence
                            != parse_report_field::<u64>(route, "sequence")
                        || backend.function
                            != parse_report_field::<u32>(route, "function")
                        || backend.block != block
                }),
                "dispatch-only entry block {block} emitted a backend record",
            );
        }
    }
}

fn expected_region_sequences(
    module: &polyasm_compiler::graph::Module,
) -> Vec<BTreeMap<u32, u64>> {
    let mut sequence = 0_u64;
    module
        .functions
        .iter()
        .map(|function| {
            reachable_graph_blocks(function)
                .into_iter()
                .map(|block| {
                    let current = sequence;
                    sequence = sequence.checked_add(1).unwrap();
                    (block, current)
                })
                .collect()
        })
        .collect()
}

fn reachable_graph_blocks(
    function: &polyasm_compiler::graph::Function,
) -> Vec<u32> {
    let mut reachable = Vec::new();
    let mut pending = vec![function.entry];
    while let Some(block) = pending.pop() {
        assert!(
            (block as usize) < function.blocks.len(),
            "function {} has an open CFG edge to block {block}",
            function.name,
        );
        if reachable.contains(&block) {
            continue;
        }
        reachable.push(block);
        function.blocks[block as usize]
            .terminator
            .visit_successors(|successor| pending.push(successor));
    }
    reachable.sort_unstable();
    reachable
}

pub(super) fn expected_mixed_digest() -> u32 {
    let digest = [
        42_u32,
        30_u32,
        7_u32,
        75_u32,
        19_u32,
        31_u32,
        41_u32,
        61_u32,
        47_u32,
        89_u32,
        3.75_f32.to_bits(),
        0x4552_524f_u32,
        512_u32,
        59_u32,
    ]
    .into_iter()
    .enumerate()
    .fold(0x811c_9dc5_u32, |digest, (index, value)| {
        (digest ^ (index as u32 + 1_u32) ^ value).wrapping_mul(0x0100_0193_u32)
    });
    assert_eq!(digest, 205_499_588_u32);
    digest
}
