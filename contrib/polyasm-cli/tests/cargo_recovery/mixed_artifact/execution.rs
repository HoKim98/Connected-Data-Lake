use crate::test_support::*;
use std::collections::BTreeSet;

use super::{
    embedded_graph::{
        OperationAnchor, SourceBlockIdentity, specialized_entry_block,
    },
    entry_evidence::{assert_complete_entry_evidence, expected_mixed_digest},
    lane_evidence::{ExpectedTarget, LaneEvidence, assert_joined_lane},
    report::{parse_report_field, report_field, required_report_field},
    runtime_contract::assert_runtime_clock_runs,
    scope_contract::direct_source_function,
};

pub(crate) fn assert_one_mixed_run(artifact: &Path) {
    let module = polyasm::decode(&fs::read(artifact).unwrap()).unwrap();
    let lowered = lower_module(&module).unwrap();
    let specialized = specialize_closed_calls(&lowered).unwrap();
    let entry_index = specialized.entry.unwrap();
    let entry = &specialized.functions[entry_index as usize];
    assert!(
        entry.blocks.iter().all(|block| {
            block.instructions.iter().all(|instruction| {
                !matches!(instruction, GraphInstruction::Call { .. })
            }) && !matches!(
                block.terminator,
                GraphTerminator::PortableFallback { .. }
            )
        }),
        "the mixed entry did not become one closed specialized graph",
    );
    let lanes = mixed_lanes();
    let mut lane_bindings = Vec::new();
    let mut source_identities = Vec::new();
    for lane in lanes {
        let identity = specialized_entry_block(
            &module,
            &lowered,
            &specialized,
            lane.function,
            lane.fingerprint,
        );
        assert!(
            !source_identities
                .contains(&(identity.source_function, identity.source_block,)),
            "{} reused another lane's source provenance identity",
            lane.function,
        );
        source_identities
            .push((identity.source_function, identity.source_block));
        lane_bindings.push((lane, identity));
    }
    let desired = desired_lanes(entry_index, &lane_bindings);
    // The production loader invokes raw bpf(2) directly and never shells out
    // for privilege. This integration test deliberately launches the whole
    // CLI process with one test-only passwordless-sudo boundary so planning
    // and execution observe the same host/runtime identity.
    let mut plan = privileged_polytime();
    plan.arg("plan").arg(artifact);
    let plan = run_required(&mut plan, "mixed-artifact telemetry preflight");
    let plan = String::from_utf8(plan.stdout).unwrap();
    let telemetry = algorithmic_exact_metric_fixture(&plan, &desired);
    let metrics_directory = TemporaryDirectory::new();
    let metrics = metrics_directory.path().join("mixed-exact.prom");
    fs::write(&metrics, telemetry).unwrap();
    let mut run = privileged_polytime();
    run.arg("run")
        .arg(artifact)
        .arg("--show-placement")
        .arg("--prometheus")
        .arg(&metrics);
    let output = run_required(&mut run, "one mixed-device PolyASM execution");
    let stdout = String::from_utf8(output.stdout).unwrap();
    for function in [
        "ebpf_only",
        "ebpf_compatible",
        "ebpf_user_only",
        "verilog_only",
        "universal",
        "static_closure_choice",
        "static_current_closure_choice",
        "static_current_fast",
        "static_current_function_choice",
        "static_current_slow",
        "static_fast",
        "static_function_choice",
        "static_slow",
        "static_safe_fast",
        "static_safe_function_choice",
        "static_safe_slow",
        "wasm_only",
        "fixed_pointer_filter",
        "fixed_chunk_sum",
        "generic_registered",
        "runtime_function_choice",
        "runtime_closure_choice",
        "runtime_capturing_closure_choice",
        "polyasm_entry",
    ] {
        let source = direct_source_function(&module, function);
        if !function.starts_with("runtime_") {
            assert!(
                source.code().iter().all(|instruction| {
                    instruction.opcode != polyasm::Opcode::PortableFallback
                }),
                "prepared source function {function} survived only as PortableFallback",
            );
        }
        let preparations = stdout
            .lines()
            .filter(|line| {
                line.starts_with("prepared:")
                    && report_field(line, "name") == Some(source.name())
            })
            .collect::<Vec<_>>();
        assert!(
            !preparations.is_empty(),
            "{function} has no selected plan identity:\n{stdout}",
        );
        if function == "polyasm_entry" {
            assert!(preparations.iter().all(|line| {
                report_field(line, "visits") != Some("0")
                    && report_field(line, "ready") == Some("true")
                    && report_field(line, "scope") != Some("None")
            }));
        } else {
            assert!(preparations.iter().all(|line| {
                report_field(line, "visits") == Some("0")
                    && report_field(line, "ready") == Some("false")
                    && report_field(line, "scope") == Some("None")
            }));
        }
    }

    let entry_identity = entry_index.to_string();
    for preparation in
        stdout.lines().filter(|line| line.starts_with("prepared:"))
    {
        if report_field(preparation, "function")
            == Some(entry_identity.as_str())
        {
            assert!(report_field(preparation, "visits").is_some_and(
                |visits| visits != "0" && visits.parse::<u128>().is_ok()
            ));
            assert_eq!(report_field(preparation, "ready"), Some("true"));
            assert_ne!(report_field(preparation, "scope"), Some("None"));
        } else {
            assert_eq!(report_field(preparation, "visits"), Some("0"));
            assert_eq!(report_field(preparation, "ready"), Some("false"));
            assert_eq!(report_field(preparation, "scope"), Some("None"));
        }
    }

    assert!(stdout.lines().any(|line| {
        line.starts_with("placement:")
            && report_field(line, "optimal") == Some("true")
            && report_field(line, "proof") == Some("ExhaustiveFixedCharge")
            && report_field(line, "objective-scope")
                == Some("supplied-bound-metric-snapshot")
    }));
    assert_complete_exact_telemetry(&stdout);
    assert_exhaustive_objective(&stdout);
    assert_selected_lanes(&stdout, &desired);

    for (lane, identity) in &lane_bindings {
        assert_joined_lane(
            &stdout,
            &module,
            entry_index,
            identity.entry_block,
            *lane,
        );
    }
    assert_complete_entry_evidence(
        &stdout,
        &specialized,
        entry_index,
        &lane_bindings,
    );
    assert!(
        stdout.lines().all(|line| {
            !line.starts_with("routed:")
                || report_field(line, "name").is_none_or(|name| {
                    ![
                        "runtime_function_choice",
                        "runtime_closure_choice",
                        "runtime_capturing_closure_choice",
                    ]
                    .into_iter()
                    .any(|item| {
                        name == direct_source_function(&module, item).name()
                    })
                })
        }),
        "the runtime tick regression polluted the main one-artifact route:\n{stdout}",
    );
    let expected = format!("{}\n", expected_mixed_digest());
    assert!(stdout.ends_with(&expected), "{stdout}");
    assert_runtime_clock_runs(&module);
}

fn privileged_polytime() -> Command {
    let mut command = Command::new("sudo");
    command.arg("-n").arg(env!("CARGO_BIN_EXE_polytime"));
    command
}

fn mixed_lanes() -> [LaneEvidence; 14] {
    [
        LaneEvidence::retained(
            "ebpf_only",
            OperationAnchor::Const(Immediate::I32(42)),
            ExpectedTarget::Ebpf,
            "LinuxKernel",
        ),
        LaneEvidence::retained(
            "ebpf_compatible",
            OperationAnchor::Const(Immediate::U32(30)),
            ExpectedTarget::Verilog,
            "Device",
        ),
        LaneEvidence::retained(
            "ebpf_user_only",
            OperationAnchor::LoadLittleU32,
            ExpectedTarget::Ebpf,
            "UserSpace",
        ),
        LaneEvidence::retained(
            "verilog_only",
            OperationAnchor::BinaryImmediate {
                operator: BinaryOperator::DivUnsigned,
                ty: GraphValueType::U32,
                rhs: Immediate::U32(31),
            },
            ExpectedTarget::Verilog,
            "Device",
        ),
        LaneEvidence::retained(
            "universal",
            OperationAnchor::Const(Immediate::U32(19)),
            ExpectedTarget::Verilog,
            "Device",
        ),
        LaneEvidence::retained(
            "static_function_choice",
            OperationAnchor::Const(Immediate::U32(31)),
            ExpectedTarget::Verilog,
            "Device",
        ),
        LaneEvidence::retained(
            "static_closure_choice",
            OperationAnchor::Const(Immediate::U32(41)),
            ExpectedTarget::Verilog,
            "Device",
        ),
        LaneEvidence::retained(
            "static_current_function_choice",
            OperationAnchor::Const(Immediate::U32(61)),
            ExpectedTarget::Verilog,
            "Device",
        ),
        LaneEvidence::retained(
            "static_current_closure_choice",
            OperationAnchor::Const(Immediate::U32(47)),
            ExpectedTarget::Verilog,
            "Device",
        ),
        LaneEvidence::retained(
            "static_safe_function_choice",
            OperationAnchor::Const(Immediate::U32(89)),
            ExpectedTarget::Verilog,
            "Device",
        ),
        LaneEvidence::wasm(
            "wasm_only",
            OperationAnchor::Const(Immediate::F32(3.75_f32.to_bits())),
        ),
        LaneEvidence::retained(
            "fixed_pointer_filter",
            OperationAnchor::Const(Immediate::U32(0x4552_524f)),
            ExpectedTarget::Ebpf,
            "LinuxKernel",
        ),
        LaneEvidence::retained(
            "fixed_chunk_sum",
            OperationAnchor::Const(Immediate::U32(512)),
            ExpectedTarget::Verilog,
            "Device",
        ),
        LaneEvidence::retained(
            "generic_registered",
            OperationAnchor::Const(Immediate::U32(59)),
            ExpectedTarget::Verilog,
            "Device",
        ),
    ]
}

fn desired_lanes(
    entry: u32,
    bindings: &[(LaneEvidence, SourceBlockIdentity)],
) -> BTreeMap<(u32, u32), &'static str> {
    let mut desired = BTreeMap::new();
    for (function, lane) in [
        ("ebpf_only", "EbpfKernel"),
        ("ebpf_user_only", "EbpfUser"),
        ("verilog_only", "VerilogEmulator"),
        ("wasm_only", "Wasm"),
    ] {
        let block = bindings
            .iter()
            .find(|(candidate, _)| candidate.function == function)
            .map(|(_, identity)| identity.entry_block)
            .unwrap();
        assert_eq!(
            desired.insert((entry, block), lane),
            None,
            "two required lanes collapsed onto entry block {block}",
        );
    }
    desired
}

#[derive(Clone, Debug)]
struct ExactCandidate {
    artifact: String,
    block: u32,
    device: Option<String>,
    function: u32,
    generation: u64,
    host: String,
    input_bytes_per_query: u64,
    lane: String,
    output_bytes_per_query: u64,
    queries: u64,
    runtime_fingerprint: Option<String>,
    target: String,
    transport: String,
}

impl ExactCandidate {
    fn from_report(line: &str) -> Self {
        let function = parse_report_field(line, "function");
        let block = parse_report_field(line, "block");
        assert_eq!(
            parse_report_field::<u32>(line, "region-function"),
            function,
        );
        assert_eq!(parse_report_field::<u32>(line, "region-block"), block);
        Self {
            artifact: required_report_field(line, "region-artifact").to_owned(),
            block,
            device: parse_debug_option(required_report_field(line, "device")),
            function,
            generation: parse_report_field(line, "generation"),
            host: required_report_field(line, "region-host").to_owned(),
            input_bytes_per_query: parse_report_field(
                line,
                "region-input-bytes-per-query",
            ),
            lane: required_report_field(line, "lane").to_owned(),
            output_bytes_per_query: parse_report_field(
                line,
                "region-output-bytes-per-query",
            ),
            queries: parse_report_field(line, "region-queries"),
            runtime_fingerprint: match required_report_field(
                line,
                "runtime-fingerprint",
            ) {
                "None" => None,
                fingerprint => Some(fingerprint.to_owned()),
            },
            target: required_report_field(line, "target").to_owned(),
            transport: required_report_field(line, "transport").to_owned(),
        }
    }

    fn activation_key(&self) -> String {
        format!(
            "{}|{:?}|{:?}|{}|{}|{}|{}",
            self.target,
            self.device,
            self.runtime_fingerprint,
            self.lane,
            self.generation,
            self.transport,
            self.host,
        )
    }

    fn labels(&self, region: bool, sequence: u64) -> String {
        let mut labels = format!(
            "target=\"{}\",",
            prometheus_escape(&wire_target(&self.target)),
        );
        if let Some(device) = &self.device {
            labels.push_str(&format!(
                "device=\"{}\",",
                prometheus_escape(device),
            ));
        }
        if let Some(runtime_fingerprint) = &self.runtime_fingerprint {
            labels.push_str(&format!(
                "runtime_fingerprint=\"{}\",",
                runtime_fingerprint,
            ));
        }
        labels.push_str(&format!(
            "lane=\"{}\",runtime_generation=\"{}\",transport=\"{}\",",
            wire_lane(&self.lane),
            self.generation,
            prometheus_escape(&self.transport),
        ));
        if region {
            labels.push_str(&format!(
                concat!(
                    "artifact=\"{}\",host=\"{}\",function=\"{}\",",
                    "block=\"{}\",queries=\"{}\",",
                    "input_bytes_per_query=\"{}\",",
                    "output_bytes_per_query=\"{}\",",
                ),
                self.artifact,
                self.host,
                self.function,
                self.block,
                self.queries,
                self.input_bytes_per_query,
                self.output_bytes_per_query,
            ));
        } else {
            labels.push_str(&format!("host=\"{}\",", self.host));
        }
        labels.push_str(&format!("sequence=\"{sequence}\""));
        labels
    }
}

fn algorithmic_exact_metric_fixture(
    plan: &str,
    desired: &BTreeMap<(u32, u32), &'static str>,
) -> String {
    // These deterministic values are an algorithmic contract fixture, not a
    // physical-device benchmark or a production performance claim. The test
    // proves that exact caller-supplied measurements are identity-bound and
    // that the global optimizer selects their independently computed minimum.
    let demanded = plan
        .lines()
        .filter(|line| {
            line.starts_with("prepared:")
                && report_field(line, "visits") != Some("0")
        })
        .map(|line| {
            (
                parse_report_field::<u32>(line, "function"),
                parse_report_field::<u32>(line, "block"),
            )
        })
        .collect::<Vec<_>>();
    assert!(
        !demanded.is_empty(),
        "preflight has no demanded regions:\n{plan}"
    );
    let candidates = plan
        .lines()
        .filter(|line| {
            line.starts_with("candidate:")
                && report_field(line, "regional-accounting")
                    == Some("ExactPerVisitInclusive")
                && report_field(line, "reference-only") == Some("false")
        })
        .map(ExactCandidate::from_report)
        .filter(|candidate| {
            demanded.contains(&(candidate.function, candidate.block))
        })
        .collect::<Vec<_>>();
    assert!(
        !candidates.is_empty(),
        "preflight has no exact candidates:\n{plan}"
    );
    for (&region, &lane) in desired {
        assert!(
            candidates.iter().any(|candidate| {
                (candidate.function, candidate.block) == region
                    && candidate.lane == lane
            }),
            "actual Cargo artifact region {region:?} has no {lane} exact candidate:\n{plan}",
        );
    }

    let mut output = String::new();
    let mut activations = BTreeMap::new();
    let mut sequence = 1_u64;
    for candidate in &candidates {
        if activations.insert(candidate.activation_key(), ()).is_none() {
            output.push_str(&format!(
                "polyasm_execution_setup_ns{{{}}} 1\n",
                candidate.labels(false, sequence),
            ));
            sequence += 1;
        }
    }
    for candidate in &candidates {
        output.push_str(&format!(
            "polyasm_region_preparation_ns{{{}}} 1\n",
            candidate.labels(true, sequence),
        ));
        sequence += 1;
        let selected = desired
            .get(&(candidate.function, candidate.block))
            .is_some_and(|lane| *lane == candidate.lane);
        output.push_str(&format!(
            "polyasm_region_execution_ns_per_visit{{{}}} {}\n",
            candidate.labels(true, sequence),
            if selected { 1 } else { 1_000_000 },
        ));
        sequence += 1;
    }
    output.push_str("# EOF\n");
    output
}

fn parse_debug_option(value: &str) -> Option<String> {
    if value == "None" {
        return None;
    }
    Some(
        value
            .strip_prefix("Some(\"")
            .and_then(|value| value.strip_suffix("\")"))
            .map(str::to_owned)
            .unwrap_or_else(|| panic!("invalid debug option: {value}")),
    )
}

fn wire_target(target: &str) -> String {
    match target {
        "Wasm" => String::from("wasm"),
        "Ebpf" => String::from("ebpf"),
        "Xdp" => String::from("xdp"),
        "Native(X86_64)" => String::from("native:x86_64"),
        "Native(Aarch64)" => String::from("native:aarch64"),
        "Native(Riscv64)" => String::from("native:riscv64"),
        _ => target
            .strip_prefix("Verilog(\"")
            .and_then(|target| target.strip_suffix("\")"))
            .map(|target| format!("verilog:{target}"))
            .unwrap_or_else(|| panic!("unsupported exact target: {target}")),
    }
}

fn wire_lane(lane: &str) -> &'static str {
    match lane {
        "EbpfKernel" => "ebpf-kernel",
        "EbpfUser" => "ebpf-user",
        "OtherDevice" => "other-device",
        "VerilogDevice" => "verilog-device",
        "VerilogEmulator" => "verilog-emulator",
        "Wasm" => "wasm",
        _ => panic!("unsupported exact lane: {lane}"),
    }
}

fn prometheus_escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn assert_selected_lanes(
    stdout: &str,
    desired: &BTreeMap<(u32, u32), &'static str>,
) {
    for (&(function, block), &lane) in desired {
        let selected = stdout
            .lines()
            .filter(|line| {
                line.starts_with("prepared:")
                    && parse_report_field::<u32>(line, "function") == function
                    && parse_report_field::<u32>(line, "block") == block
                    && report_field(line, "visits") != Some("0")
            })
            .collect::<Vec<_>>();
        assert_eq!(selected.len(), 1, "no unique selected region:\n{stdout}");
        assert_eq!(report_field(selected[0], "lane"), Some(lane));
        assert_eq!(report_field(selected[0], "generation"), Some("2"));
        assert_eq!(report_field(selected[0], "ready"), Some("true"));
    }
}

fn assert_complete_exact_telemetry(stdout: &str) {
    let demanded = stdout
        .lines()
        .filter(|line| {
            line.starts_with("prepared:")
                && report_field(line, "visits") != Some("0")
        })
        .map(|line| {
            (
                parse_report_field::<u32>(line, "function"),
                parse_report_field::<u32>(line, "block"),
            )
        })
        .collect::<BTreeSet<_>>();
    let exact = stdout
        .lines()
        .filter(|line| {
            line.starts_with("candidate:")
                && report_field(line, "reference-only") == Some("false")
                && report_field(line, "regional-accounting")
                    == Some("ExactPerVisitInclusive")
                && demanded.contains(&(
                    parse_report_field::<u32>(line, "function"),
                    parse_report_field::<u32>(line, "block"),
                ))
        })
        .collect::<Vec<_>>();
    assert!(
        !exact.is_empty(),
        "run retained no demanded exact candidates"
    );
    for candidate in exact {
        assert_eq!(
            report_field(candidate, "region-telemetry-available"),
            Some("true"),
        );
        assert_ne!(report_field(candidate, "reason"), Some("MissingTelemetry"),);
        assert_eq!(
            parse_report_field::<u128>(
                candidate,
                "activation-variable-ns-per-query",
            ),
            0,
        );
        assert!(
            parse_report_field::<u128>(candidate, "activation-setup-ns") > 0
        );
        assert!(parse_report_field::<u128>(candidate, "region-setup-ns") > 0);
        assert!(
            parse_report_field::<u128>(candidate, "variable-ns-per-visit") > 0
        );
        for field in ["region-artifact", "region-host"] {
            let digest = required_report_field(candidate, field);
            assert_eq!(digest.len(), 64);
            assert!(digest.bytes().all(|byte| {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }));
            assert!(digest.bytes().any(|byte| byte != b'0'));
        }
        let runtime_fingerprint =
            required_report_field(candidate, "runtime-fingerprint");
        if report_field(candidate, "lane") == Some("EbpfKernel") {
            assert_ne!(runtime_fingerprint, "None");
        }
        if runtime_fingerprint != "None" {
            assert_eq!(runtime_fingerprint.len(), 64);
            assert!(runtime_fingerprint.bytes().all(|byte| {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }));
            assert!(runtime_fingerprint.bytes().any(|byte| byte != b'0'));
        }
    }
}

#[derive(Clone)]
struct ObjectiveCandidate {
    activation: String,
    activation_setup: u128,
    activation_variable: u128,
    region: (u32, u32),
    region_setup: u128,
    variable_per_visit: u128,
}

fn assert_exhaustive_objective(stdout: &str) {
    let placement = stdout
        .lines()
        .find(|line| line.starts_with("placement:"))
        .unwrap();
    let objective = parse_report_field::<u128>(placement, "objective-ns");
    let queries = parse_report_field::<u128>(placement, "queries");
    let demanded = stdout
        .lines()
        .filter(|line| {
            line.starts_with("prepared:")
                && report_field(line, "visits") != Some("0")
        })
        .map(|line| {
            (
                (
                    parse_report_field::<u32>(line, "function"),
                    parse_report_field::<u32>(line, "block"),
                ),
                parse_report_field::<u128>(line, "visits"),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let candidates = stdout
        .lines()
        .filter(|line| {
            line.starts_with("candidate:")
                && report_field(line, "available") == Some("true")
                && report_field(line, "reference-only") == Some("false")
                && report_field(line, "regional-accounting")
                    == Some("ExactPerVisitInclusive")
        })
        .filter_map(|line| {
            let region = (
                parse_report_field::<u32>(line, "function"),
                parse_report_field::<u32>(line, "block"),
            );
            demanded.contains_key(&region).then(|| ObjectiveCandidate {
                activation: format!(
                    "{}|{}|{}|{}|{}|{}|{}",
                    required_report_field(line, "target"),
                    required_report_field(line, "lane"),
                    required_report_field(line, "device"),
                    required_report_field(line, "runtime-fingerprint"),
                    required_report_field(line, "generation"),
                    required_report_field(line, "transport"),
                    required_report_field(line, "region-host"),
                ),
                activation_setup: parse_report_field(
                    line,
                    "activation-setup-ns",
                ),
                activation_variable: parse_report_field(
                    line,
                    "activation-variable-ns-per-query",
                ),
                region,
                region_setup: parse_report_field(line, "region-setup-ns"),
                variable_per_visit: parse_report_field(
                    line,
                    "variable-ns-per-visit",
                ),
            })
        })
        .collect::<Vec<_>>();
    let mut activations = candidates
        .iter()
        .map(|candidate| candidate.activation.clone())
        .collect::<Vec<_>>();
    activations.sort();
    activations.dedup();
    assert!(activations.len() < u64::BITS as usize);
    let mut best = None;
    for mask in 0..(1_u64 << activations.len()) {
        let mut total = 0_u128;
        let mut complete = true;
        for (index, activation) in activations.iter().enumerate() {
            if mask & (1_u64 << index) == 0 {
                continue;
            }
            let costs = candidates
                .iter()
                .filter(|candidate| &candidate.activation == activation)
                .map(|candidate| {
                    (candidate.activation_setup, candidate.activation_variable)
                })
                .collect::<Vec<_>>();
            assert!(costs.iter().all(|cost| *cost == costs[0]));
            total += costs[0].0 + costs[0].1 * queries;
        }
        for (&region, &visits) in &demanded {
            let region_cost = candidates
                .iter()
                .filter(|candidate| {
                    candidate.region == region
                        && mask
                            & (1_u64
                                << activations
                                    .binary_search(&candidate.activation)
                                    .unwrap())
                            != 0
                })
                .map(|candidate| {
                    candidate.region_setup
                        + candidate.variable_per_visit * visits
                })
                .min();
            let Some(region_cost) = region_cost else {
                complete = false;
                break;
            };
            total += region_cost;
        }
        if complete {
            best = Some(best.map_or(total, |best: u128| best.min(total)));
        }
    }
    assert_eq!(
        best,
        Some(objective),
        "reported plan is not globally minimal"
    );
}
