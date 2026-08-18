use crate::test_support::*;

use super::report::{
    ReportIdentity, parse_report_field, report_field, required_report_field,
};

pub(super) fn assert_complete_reachable_evidence(
    stdout: &str,
    specialized: &polyasm_compiler::graph::Module,
    reachable: &[bool],
) {
    assert_eq!(reachable.len(), specialized.functions.len());
    let preparations = stdout
        .lines()
        .filter(|line| line.starts_with("prepared:"))
        .collect::<Vec<_>>();
    assert_preparation_plan_order(&preparations, specialized);
    let prepared = preparations
        .iter()
        .copied()
        .filter(|line| parse_report_field::<u64>(line, "visits") != 0)
        .collect::<Vec<_>>();
    let routed = stdout
        .lines()
        .filter(|line| line.starts_with("routed:"))
        .collect::<Vec<_>>();
    let executed = stdout
        .lines()
        .filter(|line| line.starts_with("executed:"))
        .collect::<Vec<_>>();
    let mut claimed_routes = 0_usize;
    let mut claimed_executions = 0_usize;
    let mut skipped_positive_preparations = 0_usize;
    for preparation in prepared {
        let identity = ReportIdentity::from_line(preparation);
        let function = identity.function as usize;
        let block = identity.block as usize;
        assert!(
            reachable.get(function) == Some(&true),
            "unreachable function {} received positive demand:\n{stdout}",
            identity.function,
        );
        let body = specialized
            .functions
            .get(function)
            .and_then(|function| function.blocks.get(block))
            .unwrap_or_else(|| {
                panic!(
                    "preparation has an invalid function/block identity: {identity:?}"
                )
            });
        let visits = parse_report_field::<usize>(preparation, "visits");
        assert_ne!(visits, 0);
        let matching_routes = routed
            .iter()
            .filter(|line| ReportIdentity::from_line(line) == identity)
            .copied()
            .collect::<Vec<_>>();
        assert!(
            matching_routes.len() <= visits,
            "actual routes exceed the conservative visit bound for {identity:?}:\n{stdout}",
        );
        if matching_routes.is_empty() {
            skipped_positive_preparations =
                skipped_positive_preparations.checked_add(1).unwrap();
        }
        claimed_routes =
            claimed_routes.checked_add(matching_routes.len()).unwrap();

        let expected_route = if matches!(
            body.terminator,
            GraphTerminator::PortableFallback { .. }
        ) {
            "Backend"
        } else if body.instructions.is_empty() {
            "Control"
        } else if matches!(
            body.instructions.as_slice(),
            [GraphInstruction::Call { .. }]
        ) {
            "Call"
        } else {
            "Backend"
        };
        for route in &matching_routes {
            let route_kind = required_report_field(route, "route");
            assert_eq!(
                route_kind, expected_route,
                "function {} block {} has a route kind inconsistent with its decoded operations",
                identity.function, identity.block,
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
                    "function {} block {} has unsupported route kind {unexpected}",
                    identity.function, identity.block,
                ),
            };
            for (field, expected) in expected_fields {
                assert_eq!(
                    report_field(route, field),
                    Some(expected),
                    "function {} block {} has the wrong exact {route_kind} field {field}",
                    identity.function,
                    identity.block,
                );
            }
        }

        let matching_executions = executed
            .iter()
            .filter(|line| {
                let backend = ReportIdentity::from_line(line);
                backend.invocation == identity.invocation
                    && backend.epoch == identity.epoch
                    && backend.sequence == identity.sequence
                    && backend.function == identity.function
                    && backend.block == identity.block
                    && backend.activation_target == identity.activation_target
                    && backend.activation_device == identity.activation_device
                    && backend.lane == identity.lane
                    && backend.runtime_fingerprint
                        == identity.runtime_fingerprint
                    && backend.generation == identity.generation
                    && backend.transport == identity.transport
                    && backend.target == identity.target
                    && format!("Some({})", backend.scope) == identity.scope
                    && backend.device == identity.device
            })
            .copied()
            .collect::<Vec<_>>();
        let expected_executions = if expected_route == "Backend" {
            matching_routes.len()
        } else {
            0
        };
        assert_eq!(
            matching_executions.len(),
            expected_executions,
            "backend execution multiset differs from routes for {identity:?}:\n{stdout}",
        );
        assert!(
            matching_executions.iter().all(|line| {
                report_field(line, "completed") == Some("true")
            })
        );
        claimed_executions =
            claimed_executions.checked_add(expected_executions).unwrap();
    }
    assert_ne!(
        skipped_positive_preparations, 0,
        "the mixed branch fixture lost its conservatively demanded skipped preparation",
    );
    assert_eq!(
        claimed_routes,
        routed.len(),
        "orphan route record:\n{stdout}"
    );
    assert_eq!(
        claimed_executions,
        executed.len(),
        "orphan backend execution record:\n{stdout}",
    );
}

fn assert_preparation_plan_order(
    preparations: &[&str],
    module: &polyasm_compiler::graph::Module,
) {
    assert!(
        !preparations.is_empty(),
        "execution reported no preparations"
    );
    let reachable = module
        .functions
        .iter()
        .map(reachable_graph_blocks)
        .collect::<Vec<_>>();
    let mut previous = None;
    for (sequence, preparation) in preparations.iter().enumerate() {
        let identity = ReportIdentity::from_line(preparation);
        let function = identity.function as usize;
        module
            .functions
            .get(function)
            .and_then(|function| {
                function.blocks.get(identity.block as usize)
            })
            .unwrap_or_else(|| {
                panic!(
                    "preparation has an invalid function/block identity: {identity:?}"
                )
            });
        assert!(
            reachable[function].binary_search(&identity.block).is_ok(),
            "preparation refers to a CFG-unreachable block: {identity:?}",
        );
        assert_eq!(
            report_field(preparation, "name"),
            Some(module.functions[function].name.as_str()),
            "preparation name differs from its execution-authoritative function",
        );
        assert_eq!(identity.invocation, 1);
        assert_eq!(identity.epoch, 1);
        assert_eq!(
            identity.sequence, sequence as u64,
            "preparation sequences are not contiguous in deterministic plan order",
        );
        let current = (identity.function, identity.block);
        assert!(
            previous.is_none_or(|previous| previous < current),
            "preparation plan order is not unique and increasing: {identity:?}",
        );
        previous = Some(current);
    }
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

pub(crate) fn expected_mixed_digest() -> u32 {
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
