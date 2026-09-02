use std::collections::BTreeSet;

use crate::test_support::{
    BTreeMap, BinaryOperator, ByteOrder, Command, GraphInstruction,
    GraphValueType, Immediate, Path, TemporaryDirectory, fs, lower_module,
    run_required, specialize_closed_calls,
};

use crate::mixed_artifact::{
    embedded_graph::{
        OperationAnchor, specialized_function_block,
        specialized_function_blocks,
    },
    entry_evidence::assert_complete_reachable_evidence,
    lane_evidence::{ExpectedTarget, LaneEvidence, assert_joined_lane},
    report::{
        assert_report_schema_controls, parse_report_field, report_field,
        required_report_field,
    },
    runtime_contract::assert_runtime_clock_runs,
};

pub(crate) fn assert_one_reachable_mixed_run(artifact: &Path) {
    let artifact_bytes = fs::read(artifact).unwrap();
    let module = ::polyasm::decode(&artifact_bytes).unwrap();
    let artifact_id = ::polytime_compiler::module_artifact_id(&module)
        .unwrap()
        .to_string();
    let lowered = lower_module(&module).unwrap();
    let specialized = specialize_closed_calls(&lowered).unwrap();
    let entry = specialized.entry.unwrap();
    let source_function = |name: &str| {
        module
            .functions()
            .iter()
            .position(|function| {
                super::scope_contract::is_direct_source_function(
                    function.name(),
                    name,
                )
            })
            .unwrap_or_else(|| panic!("mixed artifact lost {name}"))
            as u32
    };
    let raw_identity = specialized_function_block(
        &module,
        &lowered,
        &specialized,
        "polyasm_entry",
        "ebpf_only",
        OperationAnchor::Const(Immediate::I32(42)),
    );
    let user_identity = specialized_function_block(
        &module,
        &lowered,
        &specialized,
        "polyasm_entry",
        "ebpf_user_only",
        OperationAnchor::LoadLittleU32,
    );
    let verilog_identity = specialized_function_block(
        &module,
        &lowered,
        &specialized,
        "polyasm_entry",
        "verilog_only",
        OperationAnchor::BinaryImmediate {
            operator: BinaryOperator::DivUnsigned,
            ty: GraphValueType::U32,
            rhs: Immediate::U32(31),
        },
    );
    let wasm_identity = specialized_function_block(
        &module,
        &lowered,
        &specialized,
        "polyasm_entry",
        "wasm_only_bits",
        OperationAnchor::Reinterpret {
            order: ByteOrder::Little,
            ty: GraphValueType::U32,
        },
    );
    let difference_identities = specialized_function_blocks(
        &module,
        &lowered,
        &specialized,
        "polyasm_entry",
        "tier_difference",
        OperationAnchor::Binary {
            operator: BinaryOperator::Xor,
            ty: GraphValueType::U32,
        },
    );
    for (identity, source) in [
        (raw_identity, "ebpf_only"),
        (user_identity, "ebpf_user_only"),
        (verilog_identity, "verilog_only"),
        (wasm_identity, "wasm_only_bits"),
    ] {
        assert_eq!(
            identity.source_function,
            source_function(source),
            "embedded {source} block lost its direct source function"
        );
    }
    assert_eq!(
        difference_identities.len(),
        14,
        "entry lost one of its fourteen exact embedded tier comparisons"
    );
    assert!(difference_identities.iter().all(|identity| {
        identity.source_function == source_function("tier_difference")
    }));
    let lanes = [
        (
            entry,
            raw_identity.entry_block,
            "EbpfKernel",
            LaneEvidence::retained(
                "ebpf_only_u32",
                OperationAnchor::Const(Immediate::I32(42)),
                ExpectedTarget::Ebpf,
                "LinuxKernel",
            ),
        ),
        (
            entry,
            user_identity.entry_block,
            "EbpfUser",
            LaneEvidence::retained(
                "ebpf_user_only",
                OperationAnchor::LoadLittleU32,
                ExpectedTarget::Ebpf,
                "UserSpace",
            ),
        ),
        (
            entry,
            verilog_identity.entry_block,
            "VerilogEmulator",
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
        ),
        (
            entry,
            wasm_identity.entry_block,
            "Wasm",
            LaneEvidence::retained(
                "wasm_only_bits",
                OperationAnchor::Reinterpret {
                    order: ByteOrder::Little,
                    ty: GraphValueType::U32,
                },
                ExpectedTarget::Wasm,
                "UserSpace",
            ),
        ),
    ];
    let desired = lanes
        .iter()
        .map(|&(function, block, lane, _)| ((function, block), lane))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(
        desired.len(),
        lanes.len(),
        "mixed lanes did not retain four distinct embedded entry blocks"
    );

    let mut plan = privileged_polytime();
    plan.arg("plan").arg(artifact);
    let plan = run_required(&mut plan, "reachable mixed telemetry preflight");
    let plan = String::from_utf8(plan.stdout).unwrap();
    let telemetry =
        algorithmic_exact_metric_fixture(&plan, &desired, &artifact_id);
    let metrics_directory = TemporaryDirectory::new();
    let metrics = metrics_directory.path().join("reachable-mixed-exact.prom");
    fs::write(&metrics, telemetry).unwrap();
    let mut run = privileged_polytime();
    run.arg("run")
        .arg(artifact)
        .arg("--show-placement")
        .arg("--prometheus")
        .arg(&metrics);
    let output = run_required(&mut run, "one reachable mixed-device run");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_report_schema_controls(&stdout);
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
    for &(function, block, _, lane) in &lanes {
        assert_joined_lane(
            &stdout,
            &module,
            &artifact_id,
            function,
            block,
            lane,
        );
    }

    let mut reachable = vec![false; specialized.functions.len()];
    let mut pending = vec![entry as usize];
    while let Some(function) = pending.pop() {
        if reachable[function] {
            continue;
        }
        reachable[function] = true;
        for block in &specialized.functions[function].blocks {
            for instruction in &block.instructions {
                if let GraphInstruction::Call { function, .. } = instruction {
                    pending.push(*function as usize);
                }
            }
        }
    }
    assert_complete_reachable_evidence(&stdout, &specialized, &reachable);
    assert_eq!(
        reachable
            .iter()
            .enumerate()
            .filter_map(|(function, &reached)| reached.then_some(function))
            .collect::<Vec<_>>(),
        vec![entry as usize],
        "closed mixed callees were not represented solely by their embedded entry graphs"
    );
    for (function, reached) in reachable.into_iter().enumerate() {
        let function = function.to_string();
        let prepared = stdout
            .lines()
            .filter(|line| {
                line.starts_with("prepared:")
                    && report_field(line, "function") == Some(&function)
            })
            .collect::<Vec<_>>();
        if reached {
            assert!(
                !prepared.is_empty(),
                "reachable function {function} is unprepared"
            );
            assert!(prepared.iter().all(|line| {
                report_field(line, "visits") != Some("0")
                    && report_field(line, "ready") == Some("true")
                    && report_field(line, "scope") != Some("None")
            }));
        } else {
            assert!(prepared.iter().all(|line| {
                report_field(line, "visits") == Some("0")
                    && report_field(line, "ready") == Some("false")
                    && report_field(line, "scope") == Some("None")
            }));
        }
    }
    let entry = entry.to_string();
    let difference_blocks = difference_identities
        .iter()
        .map(|identity| identity.entry_block.to_string())
        .collect::<BTreeSet<_>>();
    assert_eq!(difference_blocks.len(), 14);
    let difference_preparations = stdout
        .lines()
        .filter(|line| {
            line.starts_with("prepared:")
                && report_field(line, "function") == Some(&entry)
                && report_field(line, "block")
                    .is_some_and(|block| difference_blocks.contains(block))
        })
        .collect::<Vec<_>>();
    assert_eq!(difference_preparations.len(), 14);
    assert!(
        difference_preparations
            .iter()
            .all(|line| { report_field(line, "visits") == Some("1") })
    );
    assert_eq!(
        stdout.lines().next_back(),
        Some("0"),
        "a mixed tier returned something other than its own exact value:\n{stdout}",
    );
    assert_runtime_clock_runs(&module);
}

fn privileged_polytime() -> Command {
    let mut command = Command::new("sudo");
    command.arg("-n").arg(env!("CARGO_BIN_EXE_polytime"));
    command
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
    artifact_id: &str,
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
    assert!(
        candidates
            .iter()
            .all(|candidate| candidate.artifact.as_str() == artifact_id),
        "preflight exact telemetry is not bound to the loaded artifact",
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
        // An artifact, a host and a runtime generation are named, never
        // summarized, so exact telemetry is authoritative when each field
        // carries a declared identity a reader can recover verbatim.
        for field in ["region-artifact", "region-host"] {
            let name = required_report_field(candidate, field);
            assert_ne!(name, "None", "exact telemetry has no {field}");
            assert!(
                ::polytime_compiler::ModuleId::new(name).is_some(),
                "{field} is not a declared identity: {name}",
            );
        }
        let runtime_fingerprint =
            required_report_field(candidate, "runtime-fingerprint");
        if report_field(candidate, "lane") == Some("EbpfKernel") {
            assert_ne!(runtime_fingerprint, "None");
        }
        if runtime_fingerprint != "None" {
            assert!(
                ::polytime_compiler::ModuleId::new(runtime_fingerprint)
                    .is_some(),
                "runtime generation is not a declared identity: \
                 {runtime_fingerprint}",
            );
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
