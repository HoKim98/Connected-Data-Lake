use crate::test_support::*;

use super::scope_contract::{
    assert_automatic_scopes_exact, assert_compiler_markers_erased,
    assert_root_scope, decode_pulley, direct_source_function, immediate_bits,
    is_direct_source_function,
};

pub(crate) fn assert_mixed_module(artifact: &Path, has_debug_source: bool) {
    let module = polyasm::decode(&fs::read(artifact).unwrap()).unwrap();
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
        "wasm_only",
        "fixed_pointer_filter",
        "fixed_chunk_sum",
        "generic_registered",
        "runtime_function_choice",
        "runtime_closure_choice",
        "runtime_capturing_closure_choice",
        "static_safe_fast",
        "static_safe_function_choice",
        "static_safe_slow",
        "polyasm_entry",
    ] {
        assert!(
            module
                .functions()
                .iter()
                .any(|item| is_direct_source_function(item.name(), function)),
            "{function} was pruned from {}",
            artifact.display()
        );
    }
    let entry_index = usize::try_from(module.entry()).unwrap();
    let entry = module.functions().get(entry_index).unwrap();
    let raw_pointer = module
        .functions()
        .iter()
        .find(|function| {
            is_direct_source_function(function.name(), "ebpf_only")
        })
        .expect("mixed module has no exact raw-pointer function");
    let user = module
        .functions()
        .iter()
        .find(|function| {
            is_direct_source_function(function.name(), "ebpf_user_only")
        })
        .expect("mixed module has no ebpf_user_only function");
    let verilog = module
        .functions()
        .iter()
        .find(|function| {
            is_direct_source_function(function.name(), "verilog_only")
        })
        .expect("mixed module has no verilog_only function");
    let automatic_scopes = verilog
        .always_scopes()
        .iter()
        .filter(|scope| {
            scope.kind() != polyasm::AlwaysScopeKind::StatementRange
        })
        .collect::<Vec<_>>();
    assert_eq!(
        automatic_scopes.first().map(|scope| scope.kind()),
        Some(polyasm::AlwaysScopeKind::Function),
        "verilog_only lost its automatic Function scope: {automatic_scopes:?}",
    );
    assert_eq!(
        automatic_scopes
            .iter()
            .filter(|scope| scope.kind() == polyasm::AlwaysScopeKind::Function)
            .count(),
        1,
        "verilog_only has duplicate automatic Function scopes: {automatic_scopes:?}",
    );
    assert!(
        automatic_scopes.iter().skip(1).all(|scope| {
            scope.kind() == polyasm::AlwaysScopeKind::Statement
                && scope.block() != u32::MAX
                && scope.instruction() != u32::MAX
                && scope.capabilities() & Capability::Wasm.bit() != 0
        }),
        "verilog_only automatic statement scopes have the wrong kind, coordinates, or capability: {automatic_scopes:?}",
    );
    let statement_proofs = verilog
        .always_scopes()
        .iter()
        .filter(|scope| {
            scope.kind() == polyasm::AlwaysScopeKind::StatementRange
        })
        .collect::<Vec<_>>();
    assert!(
        statement_proofs.iter().all(|scope| {
            scope.range().is_some_and(|range| {
                range.start < range.end
                    && range.end as usize <= verilog.code().len()
            })
        }),
        "statement proof ranges are not exact in-bounds PC ranges: {statement_proofs:?}",
    );
    assert!(
        statement_proofs.iter().any(|scope| {
            scope.capabilities()
                & polyasm_compiler::capability::Capability::Verilog.bit()
                != 0
                && scope
                    .range()
                    .is_some_and(|range| range.end - range.start > 1)
        }),
        "the multi-instruction Verilog block was not preserved as an exact decoded range: {statement_proofs:?}",
    );
    let expected_statement_proofs = [
        (Capability::Ebpf, 0..1, &[polyasm::Opcode::Xor][..]),
        (Capability::Wasm, 2..3, &[polyasm::Opcode::And][..]),
        (
            Capability::Verilog,
            4..7,
            &[
                polyasm::Opcode::Or,
                polyasm::Opcode::Const,
                polyasm::Opcode::Xor,
            ][..],
        ),
    ];
    assert_eq!(
        statement_proofs.len(),
        expected_statement_proofs.len(),
        "verilog_only explicit StatementRange multiset has duplicates or extras: {statement_proofs:?}",
    );
    for (index, (capability, expected_range, expected_opcodes)) in
        expected_statement_proofs.into_iter().enumerate()
    {
        let proof = statement_proofs[index];
        assert_eq!(
            proof.capabilities(),
            capability.bit(),
            "verilog_only statement proof has extra capabilities for {capability:?}: {proof:?}",
        );
        let range = proof.range().unwrap();
        assert_eq!(
            range, expected_range,
            "verilog_only statement proof moved to the wrong exact PCs for {capability:?}",
        );
        assert_eq!(
            verilog.code()[range.start as usize..range.end as usize]
                .iter()
                .map(|instruction| instruction.opcode)
                .collect::<Vec<_>>(),
            expected_opcodes,
            "verilog_only statement proof covers the wrong decoded instructions for {capability:?}",
        );
    }
    let division_pcs = verilog
        .code()
        .iter()
        .enumerate()
        .filter_map(|(pc, instruction)| {
            (instruction.opcode == polyasm::Opcode::Div).then_some(pc)
        })
        .collect::<Vec<_>>();
    assert_eq!(
        division_pcs.len(),
        1,
        "verilog_only must retain exactly one decoded integer Div opcode: {:?}",
        verilog.code(),
    );
    assert!(
        statement_proofs.iter().all(|scope| {
            scope
                .range()
                .is_some_and(|range| !range.contains(&(division_pcs[0] as u32)))
        }),
        "the function-level Verilog-only Div was incorrectly attached to a statement proof",
    );
    let root = automatic_scopes[0];
    assert_ne!(
        root.capabilities() & Capability::Verilog.bit(),
        0,
        "the decoded Div function lost Verilog capability",
    );
    assert_ne!(
        root.capabilities() & Capability::Wasm.bit(),
        0,
        "the decoded Div function lost Wasm capability",
    );
    assert_eq!(
        root.capabilities() & Capability::Ebpf.bit(),
        0,
        "the decoded Div function incorrectly retained eBPF capability",
    );
    let pulley = decode_pulley(&module);
    assert_compiler_markers_erased(&module, &pulley);
    assert_automatic_scopes_exact(&module, raw_pointer);
    assert_automatic_scopes_exact(&module, verilog);
    assert_automatic_scopes_exact(&module, user);
    assert_automatic_scopes_exact(
        &module,
        direct_source_function(&module, "wasm_only"),
    );
    assert_root_scope(
        raw_pointer,
        polyasm::AlwaysScopeKind::Function,
        &[Capability::StaticMemory, Capability::Ebpf],
    );
    let raw_pointer_root = raw_pointer
        .always_scopes()
        .iter()
        .find(|scope| {
            scope.kind() == polyasm::AlwaysScopeKind::Function
                && scope.block() == u32::MAX
                && scope.instruction() == u32::MAX
        })
        .unwrap();
    assert_eq!(
        raw_pointer_root.capabilities() & Capability::Verilog.bit(),
        0,
        "the exact raw-pointer function lost its negative Verilog evidence",
    );
    let positive_closure = module
        .functions()
        .iter()
        .find(|function| {
            function.name().contains("verify_offload_matrix")
                && function.code().iter().any(|instruction| {
                    instruction.opcode == polyasm::Opcode::Const
                        && instruction.ty == polyasm::ValueType::U32
                        && instruction.immediate == 23
                })
                && function.always_scopes().iter().any(|scope| {
                    scope.kind() == polyasm::AlwaysScopeKind::Closure
                        && scope.block() == u32::MAX
                        && scope.instruction() == u32::MAX
                        && scope.capabilities() & Capability::Ebpf.bit() != 0
                })
        })
        .expect("reachable positive eBPF closure lost its Closure scope");
    let negative_closure = module
        .functions()
        .iter()
        .find(|function| {
            function.name().contains("verify_offload_matrix")
                && function.code().iter().any(|instruction| {
                    instruction.opcode == polyasm::Opcode::Const
                        && instruction.ty == polyasm::ValueType::F32
                        && instruction.immediate == i64::from(2.5_f32.to_bits())
                })
                && function.always_scopes().iter().any(|scope| {
                    scope.kind() == polyasm::AlwaysScopeKind::Closure
                        && scope.block() == u32::MAX
                        && scope.instruction() == u32::MAX
                        && scope.capabilities() & Capability::Ebpf.bit() == 0
                        && scope.capabilities() & Capability::Wasm.bit() != 0
                })
        })
        .expect("reachable negative eBPF closure lost its Closure scope");
    assert!(
        positive_closure.code().iter().all(|instruction| {
            instruction.opcode != polyasm::Opcode::PortableFallback
        }),
        "positive closure survived only as a portable fallback",
    );
    assert!(
        negative_closure.code().iter().any(|instruction| {
            instruction.opcode == polyasm::Opcode::Const
                && instruction.ty == polyasm::ValueType::F32
                && instruction.immediate == i64::from(2.5_f32.to_bits())
        }),
        "negative closure is not the compiler-checked floating-point body",
    );
    assert_root_scope(
        positive_closure,
        polyasm::AlwaysScopeKind::Closure,
        &[Capability::Ebpf, Capability::Wasm],
    );
    assert_root_scope(
        negative_closure,
        polyasm::AlwaysScopeKind::Closure,
        &[Capability::Wasm],
    );
    assert_automatic_scopes_exact(&module, negative_closure);
    let negative_root = negative_closure
        .always_scopes()
        .iter()
        .find(|scope| {
            scope.kind() == polyasm::AlwaysScopeKind::Closure
                && scope.block() == u32::MAX
                && scope.instruction() == u32::MAX
        })
        .unwrap();
    assert_eq!(
        negative_root.capabilities() & Capability::Ebpf.bit(),
        0,
        "negative closure incorrectly proves eBPF",
    );
    let load = user
        .code()
        .iter()
        .find(|instruction| instruction.opcode == polyasm::Opcode::LoadLittle)
        .unwrap_or_else(|| {
            panic!(
                "ebpf_user_only was not lowered to a fixed little-endian load: {:?}",
                user.code()
            )
        });
    assert_eq!(load.ty, polyasm::ValueType::U32);
    let address = user
        .code()
        .iter()
        .find(|instruction| {
            instruction.opcode == polyasm::Opcode::Const
                && instruction.dst == load.src0
        })
        .expect("ebpf_user_only has no linked guest data address");
    assert!(
        u32::try_from(address.immediate)
            .ok()
            .is_some_and(|address| {
                u64::from(address)
                    .checked_add(u64::try_from(load.ty.bytes()).unwrap())
                    .is_some_and(|end| {
                        end <= u64::from(module.memory_pages())
                            * polyasm::PAGE_SIZE as u64
                    })
            }),
        "ebpf_user_only data address is outside fixed guest memory"
    );
    assert!(
        is_direct_source_function(entry.name(), "polyasm_entry"),
        "wrong entry function"
    );
    assert!(
        entry.code().iter().all(|instruction| instruction.opcode
            != polyasm::Opcode::PortableFallback),
        "polyasm_entry was replaced by a PortableFallback"
    );
    assert_static_clock_choice(&module, "static_function_choice", 31, 37);
    assert_static_clock_choice(&module, "static_closure_choice", 41, 43);
    assert_static_clock_choice(
        &module,
        "static_current_function_choice",
        61,
        67,
    );
    assert_static_clock_choice(
        &module,
        "static_current_closure_choice",
        47,
        53,
    );
    assert_static_clock_choice(&module, "static_safe_function_choice", 89, 97);
    for (caller_index, function) in module.functions().iter().enumerate() {
        for instruction in function
            .code()
            .iter()
            .filter(|instruction| instruction.opcode == polyasm::Opcode::Call)
        {
            let callee = usize::try_from(instruction.immediate)
                .ok()
                .and_then(|index| module.functions().get(index));
            assert!(
                callee.is_some(),
                "function {caller_index} contains an open Call index {}",
                instruction.immediate
            );
        }
    }
    let runtime_callees = [
        "ebpf_only",
        "ebpf_compatible",
        "ebpf_user_only",
        "verilog_only",
        "universal",
        "static_closure_choice",
        "static_current_closure_choice",
        "static_current_function_choice",
        "static_function_choice",
        "static_safe_function_choice",
        "wasm_only",
        "fixed_pointer_filter",
        "fixed_chunk_sum",
        "generic_registered",
    ];
    let mut expected_calls = Vec::new();
    for callee_name in runtime_callees {
        let matches = module
            .functions()
            .iter()
            .enumerate()
            .filter(|(_, function)| {
                is_direct_source_function(function.name(), callee_name)
            })
            .collect::<Vec<_>>();
        assert_eq!(
            matches.len(),
            1,
            "expected one retained {callee_name}, found {matches:?}"
        );
        let callee_index = i64::try_from(matches[0].0).unwrap();
        expected_calls.push(callee_index);
        assert!(
            entry.code().iter().any(|instruction| {
                instruction.opcode == polyasm::Opcode::Call
                    && instruction.immediate == callee_index
            }),
            "polyasm_entry has no semantic Call to {callee_name} at closed index {callee_index}"
        );
    }
    expected_calls.sort_unstable();
    let mut observed_calls = entry
        .code()
        .iter()
        .filter_map(|instruction| {
            (instruction.opcode == polyasm::Opcode::Call)
                .then_some(instruction.immediate)
        })
        .collect::<Vec<_>>();
    observed_calls.sort_unstable();
    assert_eq!(
        observed_calls, expected_calls,
        "polyasm_entry runtime call multiset has an extra compiler/evidence wrapper or lost one workload function",
    );
    assert_eq!(!module.sources().is_empty(), has_debug_source);
    if has_debug_source {
        assert!(
            module
                .functions()
                .iter()
                .filter(|function| {
                    function.source().is_some()
                        && function.code().iter().all(|instruction| {
                            instruction.opcode
                                != polyasm::Opcode::PortableFallback
                        })
                })
                .all(|function| {
                    !function.locations().is_empty()
                        && function.locations().iter().all(|location| {
                            location.pc < function.code().len() as u32
                                && (location.source as usize)
                                    < module.sources().len()
                        })
                }),
            "debug Cargo artifact lost valid Rust source-to-PC mappings",
        );
        let lowered = lower_module(&module).unwrap();
        let debug = lowered.debug.expect(
            "debug Cargo artifact did not lower its Rust recovery record",
        );
        assert!(
            !debug.mappings.is_empty(),
            "debug Cargo artifact lowered an empty Rust source-to-graph map",
        );
    } else {
        assert!(
            module
                .functions()
                .iter()
                .all(|function| function.locations().is_empty()),
            "release Cargo artifact retained Rust source-to-PC mappings",
        );
    }
}

fn assert_static_clock_choice(
    module: &polyasm::Module,
    function_name: &str,
    fast_value: i64,
    slow_value: i64,
) {
    let choice = module
        .functions()
        .iter()
        .find(|function| {
            is_direct_source_function(function.name(), function_name)
        })
        .unwrap_or_else(|| {
            panic!("mixed module has no {function_name} function")
        });
    assert!(
        choice.code().iter().all(|instruction| instruction.opcode
            != polyasm::Opcode::PortableFallback),
        "{function_name} was replaced by a PortableFallback: {:?}",
        choice.code(),
    );
    let calls = choice
        .code()
        .iter()
        .filter(|instruction| instruction.opcode == polyasm::Opcode::Call)
        .collect::<Vec<_>>();
    assert_eq!(
        calls.len(),
        1,
        "{function_name} must retain exactly one selected static call: {:?}",
        choice.code(),
    );
    let selected_index = usize::try_from(calls[0].immediate)
        .expect("static-clock selection has a negative Call index");
    let selected = module
        .functions()
        .get(selected_index)
        .expect("static-clock selection has an open Call index");
    let choice_index = module
        .functions()
        .iter()
        .position(|function| core::ptr::eq(function, choice))
        .unwrap();
    assert!(
        selected.code().iter().any(|instruction| {
            instruction.opcode == polyasm::Opcode::Const
                && instruction.immediate == fast_value
        }),
        "{function_name} did not select the faster body: {:?}",
        selected.code(),
    );
    assert!(
        selected.code().iter().all(|instruction| {
            instruction.opcode != polyasm::Opcode::Const
                || instruction.immediate != slow_value
        }),
        "{function_name} retained the slower body in its selected call edge: {:?}",
        selected.code(),
    );
    let slow = module
        .functions()
        .iter()
        .filter(|function| {
            function.code().iter().any(|instruction| {
                instruction.opcode == polyasm::Opcode::Const
                    && instruction.immediate == slow_value
            })
        })
        .collect::<Vec<_>>();
    assert!(
        slow.len() <= 1,
        "{function_name} has ambiguous slower callable bodies: {slow:?}",
    );
    let reachable = reachable_domain_functions(
        module,
        u32::try_from(choice_index).unwrap(),
    );
    assert!(
        reachable.contains(&u32::try_from(selected_index).unwrap()),
        "{function_name} domain graph does not reach its selected fast body: {reachable:?}",
    );
    if let Some(slow) = slow.first() {
        let slow_index = module
            .functions()
            .iter()
            .position(|function| core::ptr::eq(function, *slow))
            .unwrap();
        assert!(
            !reachable.contains(&u32::try_from(slow_index).unwrap()),
            "{function_name} domain graph transitively reaches its slower body: {reachable:?}",
        );
    }

    let pulley = decode_pulley(module);
    let pulley_function = |name: &str| {
        let matches = pulley
            .functions()
            .iter()
            .enumerate()
            .filter(|(_, function)| function.name() == name)
            .collect::<Vec<_>>();
        assert_eq!(
            matches.len(),
            1,
            "wrong Pulley records for {name}: {matches:?}",
        );
        matches[0]
    };
    let (choice_index, pulley_choice) = pulley_function(choice.name());
    let (selected_index, _) = pulley_function(selected.name());
    let slow_index = slow.first().map(|slow| pulley_function(slow.name()).0);
    let function_relocations = pulley_choice
        .relocations()
        .iter()
        .filter(|relocation| {
            relocation.target() == polyasm::pulley::RelocationTarget::Function
        })
        .collect::<Vec<_>>();
    assert_eq!(
        function_relocations.len(),
        1,
        "Pulley {function_name} must retain exactly one static fast-call relocation at function record {choice_index}: {function_relocations:?}",
    );
    assert_eq!(
        function_relocations[0].target_index(),
        u32::try_from(selected_index).unwrap(),
        "Pulley {function_name} does not target its compiler-selected fast callable",
    );
    if let Some(slow_index) = slow_index {
        assert_eq!(
            function_relocations
                .iter()
                .filter(|relocation| {
                    relocation.target_index()
                        == u32::try_from(slow_index).unwrap()
                })
                .count(),
            0,
            "Pulley {function_name} retained a relocation to its slower callable",
        );
    }

    let graph =
        specialize_closed_calls(&lower_module(module).unwrap()).unwrap();
    let entry = &graph.functions[graph.entry.unwrap() as usize];
    assert!(
        entry.blocks.iter().all(|block| {
            block.instructions.iter().all(|instruction| {
                !matches!(
                    instruction,
                    GraphInstruction::Const { value, .. }
                        if immediate_bits(*value) == slow_value as u64
                )
            })
        }),
        "{function_name} retained the slower callable value in the specialized entry graph",
    );
}

fn reachable_domain_functions(
    module: &polyasm::Module,
    entry: u32,
) -> Vec<u32> {
    let mut reachable = Vec::new();
    let mut pending = vec![entry];
    while let Some(function) = pending.pop() {
        if reachable.contains(&function) {
            continue;
        }
        reachable.push(function);
        let body =
            module
                .functions()
                .get(function as usize)
                .unwrap_or_else(|| {
                    panic!("domain call graph has open function {function}")
                });
        for target in body.code().iter().filter_map(|instruction| {
            (instruction.opcode == polyasm::Opcode::Call)
                .then(|| u32::try_from(instruction.immediate).ok())
                .flatten()
        }) {
            pending.push(target);
        }
    }
    reachable.sort_unstable();
    reachable
}
