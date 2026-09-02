use crate::test_support::{
    Command, GraphInstruction, GraphTerminator, GraphValueType,
    TemporaryDirectory, fs, lower_module, run_required,
    specialize_closed_calls,
};

use crate::mixed_artifact::{
    report::{ReportIdentity, report_field},
    scope_contract::{
        decode_executable, direct_source_function, direct_source_function_index,
    },
};

pub(super) fn assert_runtime_clock_runs(module: &::polyasm::Module) {
    assert_runtime_dynamic_executable_contract(module);
    for (function, expected_left, expected_right) in [
        ("runtime_function_choice", 0xf001_0071_u32, 0xf002_0073_u32),
        ("runtime_closure_choice", 0xc001_0079_u32, 0xc002_0083_u32),
        (
            "runtime_capturing_closure_choice",
            0xca01_0065_u32,
            0xca02_0067_u32,
        ),
    ] {
        assert_runtime_clock_run(
            module,
            function,
            expected_left,
            expected_right,
        );
    }
}

fn assert_runtime_dynamic_executable_contract(module: &::polyasm::Module) {
    let executable = decode_executable(module);
    let record =
        |item: &str| direct_executable_record(module, &executable, item);
    let samples = record("runtime_samples");
    let reset = record("reset_runtime_observation");
    let result = record("runtime_result");
    let function_choice = record("runtime_function_choice");
    let function_left = record("runtime_function_left");
    let function_right = record("runtime_function_right");
    let closure_choice = record("runtime_closure_choice");
    let closure_left = record("runtime_closure_left");
    let closure_right = record("runtime_closure_right");
    let capturing_choice = record("runtime_capturing_closure_choice");
    let capturing_left = record("runtime_capturing_closure_left");
    let capturing_right = record("runtime_capturing_closure_right");
    for (choice, left, right, description) in [
        (
            function_choice,
            function_left,
            function_right,
            "function API",
        ),
        (
            closure_choice,
            closure_left,
            closure_right,
            "zero-capture closure API",
        ),
        (
            capturing_choice,
            capturing_left,
            capturing_right,
            "capturing closure API",
        ),
    ] {
        let reachable = reachable_executable_functions(&executable, choice);
        for required in [reset, samples, result, left, right] {
            assert!(
                reachable.contains(&required),
                "runtime {description} does not retain its volatile input/reset/result path and both competing callables: {reachable:?}",
            );
        }
    }
    for (entry, choice) in [
        ("runtime_function_choice", function_choice),
        ("runtime_closure_choice", closure_choice),
        ("runtime_capturing_closure_choice", capturing_choice),
    ] {
        let source = direct_source_function(module, entry);
        assert_eq!(
            source.params(),
            &[::polyasm::ValueType::U64, ::polyasm::ValueType::U64],
            "{entry} is not one public two-runtime-sample API",
        );
        assert_eq!(
            source.result(),
            Some(::polyasm::ValueType::U32),
            "{entry} has the wrong public result type",
        );
        let reachable =
            reachable_executable_functions(&executable, record(entry));
        assert!(
            reachable.contains(&choice)
                && reachable.contains(&reset)
                && reachable.contains(&samples)
                && reachable.contains(&result),
            "{entry} bypassed the shared runtime comparator: {reachable:?}",
        );
    }
    let data_names = |function: u32| {
        executable.functions()[function as usize]
            .relocations()
            .iter()
            .filter(|relocation| {
                relocation.target()
                    == ::polyasm::executable::RelocationTarget::Data
            })
            .filter_map(|relocation| {
                executable.data().get(relocation.target_index() as usize)
            })
            .map(::polyasm::executable::Data::name)
            .collect::<Vec<_>>()
    };
    let sampled_data = data_names(samples);
    for tick in ["RUNTIME_LEFT_TICKS", "RUNTIME_RIGHT_TICKS"] {
        assert!(
            sampled_data.iter().any(|name| name.contains(tick)),
            "shared runtime comparator has no volatile relocation to {tick}: {sampled_data:?}",
        );
    }
    let reset_data = data_names(reset);
    for state in [
        "RUNTIME_LEFT_CALLS",
        "RUNTIME_LEFT_TICKS",
        "RUNTIME_RIGHT_CALLS",
        "RUNTIME_RIGHT_TICKS",
    ] {
        assert!(
            reset_data.iter().any(|name| name.contains(state)),
            "shared runtime reset has no volatile relocation to {state}: {reset_data:?}",
        );
    }
    let result_data = data_names(result);
    for counter in ["RUNTIME_LEFT_CALLS", "RUNTIME_RIGHT_CALLS"] {
        assert!(
            result_data.iter().any(|name| name.contains(counter)),
            "shared runtime result has no volatile relocation to {counter}: {result_data:?}",
        );
    }
    for (function, counter) in [
        (function_left, "RUNTIME_LEFT_CALLS"),
        (function_right, "RUNTIME_RIGHT_CALLS"),
        (closure_left, "RUNTIME_LEFT_CALLS"),
        (closure_right, "RUNTIME_RIGHT_CALLS"),
        (capturing_left, "RUNTIME_LEFT_CALLS"),
        (capturing_right, "RUNTIME_RIGHT_CALLS"),
    ] {
        let observed = data_names(function);
        assert!(
            observed.iter().any(|name| name.contains(counter)),
            "runtime callable does not increment its exact selected counter {counter}: {observed:?}",
        );
    }
}

fn direct_executable_record(
    module: &::polyasm::Module,
    executable: &::polyasm::executable::Image,
    item: &str,
) -> u32 {
    let name = direct_source_function(module, item).name();
    let matches = executable
        .functions()
        .iter()
        .enumerate()
        .filter(|(_, function)| function.name() == name)
        .map(|(index, _)| u32::try_from(index).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        matches.len(),
        1,
        "runtime contract has no unique executable record for {item}: {matches:?}",
    );
    matches[0]
}

fn reachable_executable_functions(
    executable: &::polyasm::executable::Image,
    entry: u32,
) -> Vec<u32> {
    let mut reachable = Vec::new();
    let mut pending = vec![entry];
    while let Some(function) = pending.pop() {
        if reachable.contains(&function) {
            continue;
        }
        reachable.push(function);
        let body = executable.functions().get(function as usize).unwrap_or_else(
            || {
                panic!(
                    "executable call graph has an open function index {function}"
                )
            },
        );
        for target in body.relocations().iter().filter_map(|relocation| {
            (relocation.target()
                == ::polyasm::executable::RelocationTarget::Function)
                .then_some(relocation.target_index())
        }) {
            pending.push(target);
        }
    }
    reachable.sort_unstable();
    reachable
}

fn assert_runtime_clock_run(
    module: &::polyasm::Module,
    function: &str,
    expected_left: u32,
    expected_right: u32,
) {
    let runtime_index = direct_source_function_index(module, function);
    let source = &module.functions()[runtime_index];
    let source_executable = decode_executable(module);
    let executable_entry =
        direct_executable_record(module, &source_executable, function);
    let lowered = lower_module(module).unwrap();
    let runtime = &lowered.functions[runtime_index];
    assert_eq!(
        runtime.signature.params,
        [GraphValueType::U64, GraphValueType::U64],
        "runtime !const {function} did not retain both runtime sample parameters",
    );
    let reset_index = u32::try_from(direct_source_function_index(
        module,
        "reset_runtime_observation",
    ))
    .unwrap();
    let exact_portable_fallback = matches!(
        runtime.blocks.as_slice(),
        [block]
            if block.instructions.is_empty()
                && matches!(
                    block.terminator,
                    GraphTerminator::PortableFallback { record }
                        if record == executable_entry
                )
    );
    assert!(
        exact_portable_fallback
            || runtime.blocks.iter().any(|block| {
                block.instructions.iter().any(|instruction| {
                    matches!(
                        instruction,
                        GraphInstruction::Call { function, args, .. }
                            if *function == reset_index
                                && args.as_slice() == [0_u16, 1_u16]
                    )
                })
            }),
        "runtime !const {function} neither forwards its two entry registers into the volatile reset path nor retains its exact execution-authoritative portable fallback",
    );
    let specialized = specialize_closed_calls(&lowered).unwrap();
    let runtime = &specialized.functions[runtime_index];
    assert!(
        (runtime.blocks.iter().any(|block| {
            block.instructions.iter().any(|instruction| {
                matches!(instruction, GraphInstruction::Load { .. })
            })
        }) && runtime.blocks.iter().any(|block| {
            matches!(block.terminator, GraphTerminator::Branch { .. })
        })) || runtime.blocks.iter().any(|block| {
            matches!(block.terminator, GraphTerminator::PortableFallback { .. })
        }),
        "runtime !const {function} lost both its domain load/branch and its execution-authoritative portable fallback",
    );

    let directory = TemporaryDirectory::new();
    let artifact = directory.path().join(format!("{function}.poly"));
    let runtime_index = u32::try_from(runtime_index).unwrap();
    let mut runtime_executable =
        ::polyasm::executable::Image::new(executable_entry);
    for function in source_executable.functions().iter().cloned() {
        runtime_executable.push_function(function);
    }
    for data in source_executable.data().iter().cloned() {
        runtime_executable.push_data(data);
    }
    let runtime_executable =
        ::polyasm::executable::encode(&runtime_executable).unwrap();
    let mut runtime_module = ::polyasm::Module::new(module.memory_pages());
    runtime_module.set_entry(runtime_index);
    for source in module.sources().iter().cloned() {
        runtime_module.push_source(source);
    }
    for function in module.functions().iter().cloned() {
        runtime_module.push_function(function);
    }
    for section in module.sections() {
        if section.standardized_kind()
            == Some(::polyasm::SectionKind::PolytimeExecutable)
        {
            runtime_module.push_section(runtime_executable.clone());
        } else {
            runtime_module.push_section(section.clone());
        }
    }
    let artifact_bytes = ::polyasm::encode(&runtime_module).unwrap();
    fs::write(&artifact, &artifact_bytes).unwrap();
    for (left_ticks, right_ticks, expected) in [
        (2_u64, 5_u64, expected_left),
        (5_u64, 2_u64, expected_right),
    ] {
        let before = fs::read(&artifact).unwrap();
        assert_eq!(
            before, artifact_bytes,
            "runtime {function} artifact bytes changed between opposite runtime inputs",
        );
        let mut run = Command::new(env!("CARGO_BIN_EXE_polytime"));
        run.arg("run")
            .arg(&artifact)
            .arg("--show-placement")
            .arg("--")
            .arg(left_ticks.to_string())
            .arg(right_ticks.to_string());
        let output = run_required(&mut run, "runtime !const tick selection");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let runtime_index = runtime_index.to_string();
        let routed = stdout
            .lines()
            .filter(|line| {
                line.starts_with("routed:")
                    && report_field(line, "function")
                        == Some(runtime_index.as_str())
                    && report_field(line, "name") == Some(source.name())
                    && report_field(line, "prepared") == Some("true")
                    && (report_field(line, "offload-completed") == Some("true")
                        || report_field(line, "fallback-completed")
                            == Some("true"))
            })
            .collect::<Vec<_>>();
        assert!(
            !routed.is_empty(),
            "runtime !const callable {function} had no completed actual route for samples ({left_ticks}, {right_ticks}):\n{stdout}",
        );
        let prepared = stdout
            .lines()
            .filter(|line| {
                line.starts_with("prepared:")
                    && report_field(line, "function")
                        == Some(runtime_index.as_str())
                    && report_field(line, "name") == Some(source.name())
            })
            .collect::<Vec<_>>();
        assert!(!prepared.is_empty());
        let executed = stdout
            .lines()
            .filter(|line| {
                line.starts_with("executed:")
                    && report_field(line, "function")
                        == Some(runtime_index.as_str())
            })
            .collect::<Vec<_>>();
        assert!(!executed.is_empty());
        for route in &routed {
            let identity = ReportIdentity::from_line(route);
            let execution_identity = |line: &str| {
                let mut identity = ReportIdentity::from_line(line);
                identity.scope = format!("Some({})", identity.scope);
                identity
            };
            assert_eq!(
                prepared
                    .iter()
                    .filter(|line| ReportIdentity::from_line(line) == identity)
                    .count(),
                1,
                "runtime {function} route has no exact unique preparation identity {identity:?}",
            );
            let matching = executed
                .iter()
                .copied()
                .filter(|line| execution_identity(line) == identity)
                .collect::<Vec<_>>();
            assert_eq!(
                matching.len(),
                1,
                "runtime {function} route has no exact unique execution identity {identity:?}",
            );
            assert_eq!(
                report_field(matching[0], "fallback-engine"),
                report_field(route, "fallback-engine"),
                "runtime {function} route and execution name different engines",
            );
            let mut wrong_identity = identity.clone();
            wrong_identity.invocation = u64::MAX;
            assert!(
                executed
                    .iter()
                    .all(|line| execution_identity(line) != wrong_identity)
            );
        }
        let expected = format!("{expected}\n");
        assert!(
            stdout.ends_with(&expected),
            "runtime {function} selected the wrong exact value or counter multiset for samples ({left_ticks}, {right_ticks}):\n{stdout}",
        );
        let after = fs::read(&artifact).unwrap();
        assert_eq!(
            after, artifact_bytes,
            "runtime {function} execution rewrote its artifact bytes",
        );
    }
}
