use crate::mixed_artifact::{
    embedded_graph::OperationAnchor, report::report_field,
};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum ExpectedTarget {
    Ebpf,
    Verilog,
    Wasm,
}

impl ExpectedTarget {
    fn matches(self, target: &str) -> bool {
        match self {
            Self::Ebpf => target == "Ebpf",
            Self::Verilog => target == "Verilog(\"xilinx-zynq-7000-100mhz\")",
            Self::Wasm => target == "Wasm",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) struct LaneEvidence {
    fingerprint: OperationAnchor,
    pub(crate) function: &'static str,
    retained_lane: &'static str,
    retained_target: ExpectedTarget,
}

impl LaneEvidence {
    pub(super) fn retained(
        function: &'static str,
        fingerprint: OperationAnchor,
        target: ExpectedTarget,
        retained_scope: &'static str,
    ) -> Self {
        Self {
            retained_lane: match (target, retained_scope) {
                (ExpectedTarget::Ebpf, "LinuxKernel") => "EbpfKernel",
                (ExpectedTarget::Ebpf, "UserSpace") => "EbpfUser",
                (ExpectedTarget::Verilog, _) => "VerilogEmulator",
                (ExpectedTarget::Wasm, "UserSpace") => "Wasm",
                _ => panic!("a retained lane has no exact activation identity"),
            },
            fingerprint,
            function,
            retained_target: target,
        }
    }
}

pub(super) fn assert_joined_lane(
    stdout: &str,
    module: &::polyasm::Module,
    artifact_id: &str,
    entry_index: u32,
    block: u32,
    lane: LaneEvidence,
) {
    let lowered = crate::test_support::lower_module(module).unwrap();
    let specialized =
        crate::test_support::specialize_closed_calls(&lowered).unwrap();
    let selected =
        &specialized.functions[entry_index as usize].blocks[block as usize];
    assert!(
        selected
            .instructions
            .iter()
            .any(|instruction| lane.fingerprint.matches(instruction)),
        "{} block {block} lost its source-operation anchor",
        lane.function,
    );
    assert!(
        !matches!(
            selected.terminator,
            crate::test_support::GraphTerminator::PortableFallback { .. }
        ),
        "{} block {block} replaced its semantic lane operation with PortableFallback",
        lane.function,
    );
    let entry = &module.functions()[entry_index as usize];
    let entry_index = entry_index.to_string();
    let block = block.to_string();
    let retained = stdout
        .lines()
        .filter(|line| {
            line.starts_with("candidate:")
                && report_field(line, "function") == Some(entry_index.as_str())
                && report_field(line, "block") == Some(block.as_str())
                && report_field(line, "lane") == Some(lane.retained_lane)
                && report_field(line, "target")
                    .is_some_and(|target| lane.retained_target.matches(target))
                && report_field(line, "generation") == Some("2")
                && report_field(line, "reference-only") == Some("false")
                && report_field(line, "regional-accounting")
                    == Some("ExactPerVisitInclusive")
        })
        .collect::<Vec<_>>();
    assert_eq!(
        retained.len(),
        1,
        "{} block {block} has no unique retained {} candidate:\n{stdout}",
        lane.function,
        lane.retained_lane,
    );
    assert_eq!(
        report_field(retained[0], "region-artifact"),
        Some(artifact_id),
        "{} block {block} candidate names another artifact",
        lane.function,
    );
    let prepared = stdout
        .lines()
        .filter(|line| {
            line.starts_with("prepared:")
                && report_field(line, "function") == Some(entry_index.as_str())
                && report_field(line, "name") == Some(entry.name())
                && report_field(line, "block") == Some(block.as_str())
        })
        .collect::<Vec<_>>();
    assert_eq!(
        prepared.len(),
        1,
        "{} block {block} has no unique preparation record:\n{stdout}",
        lane.function,
    );
    for field in [
        "target",
        "lane",
        "device",
        "runtime-fingerprint",
        "generation",
        "transport",
    ] {
        assert_eq!(
            report_field(retained[0], field),
            report_field(prepared[0], field),
            "{} block {block} candidate/preparation identity differs at {field}",
            lane.function,
        );
    }
    assert_eq!(
        report_field(prepared[0], "invocation"),
        Some("1"),
        "{} block {block} used the wrong invocation identity",
        lane.function,
    );
    assert_eq!(
        report_field(prepared[0], "epoch"),
        Some("1"),
        "{} block {block} used the wrong plan epoch",
        lane.function,
    );
    assert!(
        report_field(prepared[0], "sequence")
            .is_some_and(|value| value.parse::<u64>().is_ok()),
        "{} block {block} has no numeric region sequence",
        lane.function,
    );
    let executed = stdout
        .lines()
        .filter(|line| {
            line.starts_with("executed:")
                && report_field(line, "function") == Some(entry_index.as_str())
                && report_field(line, "block") == Some(block.as_str())
        })
        .collect::<Vec<_>>();
    assert_eq!(
        executed.len(),
        1,
        "{} block {block} has no unique execution record:\n{stdout}",
        lane.function,
    );
    let executed_name = entry.name();
    assert_eq!(
        report_field(executed[0], "name"),
        Some(executed_name),
        "{} block {block} backend has the wrong exact region source name",
        lane.function,
    );
    let routed = stdout
        .lines()
        .filter(|line| {
            line.starts_with("routed:")
                && report_field(line, "function") == Some(entry_index.as_str())
                && report_field(line, "name") == Some(entry.name())
                && report_field(line, "block") == Some(block.as_str())
        })
        .collect::<Vec<_>>();
    assert_eq!(
        routed.len(),
        1,
        "{} block {block} has no unique route record:\n{stdout}",
        lane.function,
    );

    for field in [
        "invocation",
        "epoch",
        "sequence",
        "function",
        "block",
        "target",
        "activation-target",
        "lane",
        "scope",
        "device",
        "activation-device",
        "runtime-fingerprint",
        "generation",
        "transport",
    ] {
        assert_eq!(
            report_field(prepared[0], field),
            report_field(routed[0], field),
            "{} block {block} preparation/route identity differs at {field}",
            lane.function,
        );
    }
    for field in [
        "invocation",
        "epoch",
        "sequence",
        "function",
        "block",
        "target",
        "activation-target",
        "lane",
        "device",
        "activation-device",
        "runtime-fingerprint",
        "generation",
        "transport",
    ] {
        assert_eq!(
            report_field(executed[0], field),
            report_field(routed[0], field),
            "{} block {block} backend/route identity differs at {field}",
            lane.function,
        );
    }

    let target = report_field(prepared[0], "target").unwrap();
    assert_eq!(
        report_field(prepared[0], "activation-target"),
        Some(target),
        "{} block {block} activation target differs from its selected target",
        lane.function,
    );
    assert_eq!(
        report_field(prepared[0], "activation-device"),
        report_field(prepared[0], "device"),
        "{} block {block} activation device differs from its selected device",
        lane.function,
    );
    assert_eq!(
        report_field(prepared[0], "generation"),
        Some("2"),
        "{} block {block} used an unexpected runtime generation",
        lane.function,
    );
    assert_eq!(
        report_field(executed[0], "target"),
        Some(target),
        "{} block {block} execution did not join its prepared target",
        lane.function,
    );
    assert_eq!(
        report_field(routed[0], "target"),
        Some(target),
        "{} block {block} route did not join its prepared target",
        lane.function,
    );
    assert_eq!(
        report_field(prepared[0], "ready"),
        Some("true"),
        "{} block {block} target was not ready",
        lane.function,
    );
    assert_eq!(
        report_field(executed[0], "completed"),
        Some("true"),
        "{} block {block} target did not complete",
        lane.function,
    );
    assert_eq!(
        report_field(routed[0], "scope"),
        report_field(prepared[0], "scope"),
        "{} block {block} route did not join its prepared scope",
        lane.function,
    );
    let prepared_scope = report_field(prepared[0], "scope")
        .and_then(|scope| scope.strip_prefix("Some("))
        .and_then(|scope| scope.strip_suffix(')'))
        .unwrap();
    assert_eq!(
        report_field(executed[0], "scope"),
        Some(prepared_scope),
        "{} block {block} execution did not join its prepared scope",
        lane.function,
    );
    assert_eq!(
        report_field(routed[0], "route"),
        Some("Backend"),
        "{} block {block} was not classified as a backend route",
        lane.function,
    );
    let route = if target == "Wasm" {
        [
            ("prepared", "true"),
            ("offload-attempted", "false"),
            ("offload-completed", "false"),
            ("fallback-completed", "true"),
            ("outcome", "wasm"),
        ]
    } else {
        [
            ("prepared", "true"),
            ("offload-attempted", "true"),
            ("offload-completed", "true"),
            ("fallback-completed", "false"),
            ("outcome", "offload"),
        ]
    };
    for (field, expected) in route {
        assert_eq!(
            report_field(routed[0], field),
            Some(expected),
            "{} block {block} has a false route field {field}",
            lane.function,
        );
    }
    let expected_engine = if target == "Wasm" {
        "internal-wasm"
    } else {
        "none"
    };
    assert_eq!(
        report_field(executed[0], "fallback-engine"),
        Some(expected_engine),
        "{} block {block} backend has the wrong execution engine authority",
        lane.function,
    );
    assert_eq!(
        report_field(routed[0], "fallback-engine"),
        report_field(executed[0], "fallback-engine"),
        "{} block {block} has the wrong execution engine authority",
        lane.function,
    );
}
