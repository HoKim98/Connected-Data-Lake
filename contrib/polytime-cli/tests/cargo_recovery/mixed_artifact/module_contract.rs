use crate::test_support::{
    ByteOrder, Capability, GraphInstruction, GraphTerminator, GraphValueType,
    Path, UnaryOperator, fs, lower_module, specialize_closed_calls,
};

use crate::mixed_artifact::scope_contract::{
    assert_automatic_scopes_exact, assert_compiler_markers_erased,
    assert_root_scope, decode_executable, direct_source_function,
    immediate_bits, is_direct_source_function,
};

pub(crate) fn assert_mixed_module(artifact: &Path, has_debug_source: bool) {
    let module = ::polyasm::decode(&fs::read(artifact).unwrap()).unwrap();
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
        "static_fast",
        "static_function_choice",
        "static_proven_function_choice",
        "wasm_only",
        "wasm_only_bits",
        "fixed_pointer_filter",
        "fixed_chunk_sum",
        "generic_registered",
        "runtime_function_choice",
        "runtime_closure_choice",
        "runtime_capturing_closure_choice",
        "static_safe_fast",
        "static_safe_function_choice",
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
    // LANG rule 17: a static-clock comparison compiles one side. The rejected
    // callable is proven and then never lowered, so it has no artifact record
    // at all rather than an unreachable one.
    for function in ["static_current_slow", "static_safe_slow", "static_slow"] {
        assert!(
            module
                .functions()
                .iter()
                .all(|item| !is_direct_source_function(item.name(), function)),
            "{function} lost its comparison and was compiled into {}",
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
    let wasm_bits_index = module
        .functions()
        .iter()
        .position(|function| {
            is_direct_source_function(function.name(), "wasm_only_bits")
        })
        .expect("mixed module has no wasm_only_bits function");
    let wasm_bits = &module.functions()[wasm_bits_index];
    let reinterpret = wasm_bits
        .code()
        .iter()
        .filter(|instruction| {
            instruction.opcode == ::polyasm::Opcode::ReinterpretLittle
                && instruction.ty == ::polyasm::ValueType::U32
        })
        .collect::<Vec<_>>();
    assert_eq!(
        reinterpret.len(),
        1,
        "wasm_only_bits lost its unique explicit little-endian U32 reinterpret: {:?}",
        wasm_bits.code(),
    );
    assert!(
        wasm_bits.code().iter().all(|instruction| {
            instruction.opcode != ::polyasm::Opcode::PortableFallback
        }),
        "wasm_only_bits regressed to an opaque PortableFallback",
    );
    let lowered = lower_module(&module).unwrap();
    let wasm_bits_graph = &lowered.functions[wasm_bits_index];
    assert_eq!(
        wasm_bits_graph
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .filter(|instruction| {
                matches!(
                    instruction,
                    GraphInstruction::Unary {
                        operator: UnaryOperator::Reinterpret(ByteOrder::Little),
                        ty: GraphValueType::U32,
                        ..
                    }
                )
            })
            .count(),
        1,
        "wasm_only_bits graph lost its semantic Reinterpret(Little, U32)",
    );
    assert!(
        wasm_bits_graph.blocks.iter().all(|block| {
            !matches!(
                block.terminator,
                GraphTerminator::PortableFallback { .. }
            )
        }),
        "wasm_only_bits graph regressed to PortableFallback",
    );
    let automatic_scopes = verilog
        .always_scopes()
        .iter()
        .filter(|scope| {
            scope.kind() != ::polyasm::AlwaysScopeKind::StatementRange
        })
        .collect::<Vec<_>>();
    assert_eq!(
        automatic_scopes.first().map(|scope| scope.kind()),
        Some(::polyasm::AlwaysScopeKind::Function),
        "verilog_only lost its automatic Function scope: {automatic_scopes:?}",
    );
    assert_eq!(
        automatic_scopes
            .iter()
            .filter(|scope| scope.kind() == ::polyasm::AlwaysScopeKind::Function)
            .count(),
        1,
        "verilog_only has duplicate automatic Function scopes: {automatic_scopes:?}",
    );
    assert!(
        automatic_scopes.iter().skip(1).all(|scope| {
            scope.kind() == ::polyasm::AlwaysScopeKind::Statement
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
            scope.kind() == ::polyasm::AlwaysScopeKind::StatementRange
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
                & ::polytime_compiler::capability::Capability::Verilog.bit()
                != 0
                && scope
                    .range()
                    .is_some_and(|range| range.end - range.start > 1)
        }),
        "the multi-instruction Verilog block was not preserved as an exact decoded range: {statement_proofs:?}",
    );
    let expected_statement_proofs = [
        (Capability::Ebpf, 0..1, &[::polyasm::Opcode::Xor][..]),
        (Capability::Wasm, 2..3, &[::polyasm::Opcode::And][..]),
        (
            Capability::Verilog,
            4..7,
            &[
                ::polyasm::Opcode::Or,
                ::polyasm::Opcode::Const,
                ::polyasm::Opcode::Xor,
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
            (instruction.opcode == ::polyasm::Opcode::Div).then_some(pc)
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
    let executable = decode_executable(&module);
    assert_compiler_markers_erased(&module, &executable);
    assert_automatic_scopes_exact(
        &module,
        raw_pointer,
        ::polyasm::AlwaysScopeKind::Function,
    );
    assert_automatic_scopes_exact(
        &module,
        verilog,
        ::polyasm::AlwaysScopeKind::Function,
    );
    assert_automatic_scopes_exact(
        &module,
        user,
        ::polyasm::AlwaysScopeKind::Function,
    );
    assert_automatic_scopes_exact(
        &module,
        direct_source_function(&module, "wasm_only"),
        ::polyasm::AlwaysScopeKind::Function,
    );
    assert_automatic_scopes_exact(
        &module,
        wasm_bits,
        ::polyasm::AlwaysScopeKind::Function,
    );
    assert_root_scope(
        wasm_bits,
        ::polyasm::AlwaysScopeKind::Function,
        &[Capability::Wasm],
    );
    let wasm_bits_root = wasm_bits
        .always_scopes()
        .iter()
        .find(|scope| {
            scope.kind() == ::polyasm::AlwaysScopeKind::Function
                && scope.block() == u32::MAX
                && scope.instruction() == u32::MAX
        })
        .unwrap();
    assert_eq!(
        wasm_bits_root.capabilities()
            & (Capability::Ebpf.bit() | Capability::Verilog.bit()),
        0,
        "wasm_only_bits incorrectly proves a non-Wasm target",
    );
    assert_root_scope(
        raw_pointer,
        ::polyasm::AlwaysScopeKind::Function,
        &[Capability::StaticMemory, Capability::Ebpf],
    );
    let raw_pointer_root = raw_pointer
        .always_scopes()
        .iter()
        .find(|scope| {
            scope.kind() == ::polyasm::AlwaysScopeKind::Function
                && scope.block() == u32::MAX
                && scope.instruction() == u32::MAX
        })
        .unwrap();
    assert_eq!(
        raw_pointer_root.capabilities() & Capability::Verilog.bit(),
        0,
        "the exact raw-pointer function lost its negative Verilog evidence",
    );
    let positive_closures = module
        .functions()
        .iter()
        .filter(|function| {
            function.code().iter().any(|instruction| {
                instruction.opcode == ::polyasm::Opcode::Const
                    && instruction.ty == ::polyasm::ValueType::U32
                    && instruction.immediate == 23
            }) && function.always_scopes().iter().any(|scope| {
                scope.kind() == ::polyasm::AlwaysScopeKind::Closure
                    && scope.block() == u32::MAX
                    && scope.instruction() == u32::MAX
                    && scope.capabilities() & Capability::Ebpf.bit() != 0
            })
        })
        .collect::<Vec<_>>();
    assert_eq!(
        positive_closures.len(),
        1,
        "reachable positive eBPF closure lost its unique compiler-owned Closure identity: {positive_closures:?}",
    );
    let positive_closure = positive_closures[0];
    let negative_closures = module
        .functions()
        .iter()
        .filter(|function| {
            function.code().iter().any(|instruction| {
                instruction.opcode == ::polyasm::Opcode::Const
                    && instruction.ty == ::polyasm::ValueType::F32
                    && instruction.immediate == i64::from(2.5_f32.to_bits())
            }) && function.always_scopes().iter().any(|scope| {
                scope.kind() == ::polyasm::AlwaysScopeKind::Closure
                    && scope.block() == u32::MAX
                    && scope.instruction() == u32::MAX
                    && scope.capabilities() & Capability::Ebpf.bit() == 0
                    && scope.capabilities() & Capability::Wasm.bit() != 0
            })
        })
        .collect::<Vec<_>>();
    assert_eq!(
        negative_closures.len(),
        1,
        "reachable negative eBPF closure lost its unique compiler-owned Closure identity: {negative_closures:?}",
    );
    let negative_closure = negative_closures[0];
    assert!(
        positive_closure.code().iter().all(|instruction| {
            instruction.opcode != ::polyasm::Opcode::PortableFallback
        }),
        "positive closure survived only as a portable fallback",
    );
    assert!(
        negative_closure.code().iter().any(|instruction| {
            instruction.opcode == ::polyasm::Opcode::Const
                && instruction.ty == ::polyasm::ValueType::F32
                && instruction.immediate == i64::from(2.5_f32.to_bits())
        }),
        "negative closure is not the compiler-checked floating-point body",
    );
    assert_root_scope(
        positive_closure,
        ::polyasm::AlwaysScopeKind::Closure,
        &[Capability::Ebpf, Capability::Wasm],
    );
    assert_root_scope(
        negative_closure,
        ::polyasm::AlwaysScopeKind::Closure,
        &[Capability::Wasm],
    );
    assert_automatic_scopes_exact(
        &module,
        negative_closure,
        ::polyasm::AlwaysScopeKind::Closure,
    );
    let negative_root = negative_closure
        .always_scopes()
        .iter()
        .find(|scope| {
            scope.kind() == ::polyasm::AlwaysScopeKind::Closure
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
        .find(|instruction| instruction.opcode == ::polyasm::Opcode::LoadLittle)
        .unwrap_or_else(|| {
            panic!(
                "ebpf_user_only was not lowered to a fixed little-endian load: {:?}",
                user.code()
            )
        });
    assert_eq!(load.ty, ::polyasm::ValueType::U32);
    let address = user
        .code()
        .iter()
        .find(|instruction| {
            instruction.opcode == ::polyasm::Opcode::Const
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
                            * ::polyasm::PAGE_SIZE as u64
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
            != ::polyasm::Opcode::PortableFallback),
        "polyasm_entry was replaced by a PortableFallback"
    );
    assert_static_clock_choice(
        &module,
        "static_function_choice",
        31,
        37,
        has_debug_source,
    );
    assert_static_clock_choice(
        &module,
        "static_closure_choice",
        41,
        43,
        has_debug_source,
    );
    assert_static_clock_choice(
        &module,
        "static_current_function_choice",
        61,
        67,
        has_debug_source,
    );
    assert_static_clock_choice(
        &module,
        "static_current_closure_choice",
        47,
        53,
        has_debug_source,
    );
    assert_static_clock_choice(
        &module,
        "static_safe_function_choice",
        89,
        97,
        has_debug_source,
    );
    assert_static_clock_choice(
        &module,
        "static_proven_function_choice",
        31,
        37,
        has_debug_source,
    );
    for (caller_index, function) in module.functions().iter().enumerate() {
        for instruction in function
            .code()
            .iter()
            .filter(|instruction| instruction.opcode == ::polyasm::Opcode::Call)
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
        "ebpf_only_u32",
        "ebpf_compatible",
        "ebpf_user_only",
        "verilog_only",
        "universal",
        "static_closure_choice",
        "static_current_closure_choice",
        "static_current_function_choice",
        "static_function_choice",
        "static_safe_function_choice",
        "wasm_only_bits",
        "fixed_pointer_filter",
        "fixed_chunk_sum",
        "generic_registered",
    ];
    for (wrapper_name, leaf_name) in [
        ("ebpf_only_u32", "ebpf_only"),
        ("wasm_only_bits", "wasm_only"),
    ] {
        let wrapper = direct_source_function(&module, wrapper_name);
        let leaf_index = module
            .functions()
            .iter()
            .position(|function| {
                is_direct_source_function(function.name(), leaf_name)
            })
            .expect("mixed wrapper leaf was not retained");
        assert!(
            wrapper.code().iter().any(|instruction| {
                instruction.opcode == ::polyasm::Opcode::Call
                    && usize::try_from(instruction.immediate).ok()
                        == Some(leaf_index)
            }),
            "{wrapper_name} has no semantic Call to {leaf_name} at closed index {leaf_index}",
        );
    }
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
                instruction.opcode == ::polyasm::Opcode::Call
                    && instruction.immediate == callee_index
            }),
            "polyasm_entry has no semantic Call to {callee_name} at closed index {callee_index}"
        );
    }
    let difference_matches = module
        .functions()
        .iter()
        .enumerate()
        .filter(|(_, function)| {
            is_direct_source_function(function.name(), "tier_difference")
        })
        .collect::<Vec<_>>();
    assert_eq!(
        difference_matches.len(),
        1,
        "expected one retained tier_difference, found {difference_matches:?}",
    );
    let difference_index = i64::try_from(difference_matches[0].0).unwrap();
    for _ in 0..runtime_callees.len() {
        expected_calls.push(difference_index);
    }
    expected_calls.sort_unstable();
    let mut observed_calls = entry
        .code()
        .iter()
        .filter_map(|instruction| {
            (instruction.opcode == ::polyasm::Opcode::Call)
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
                                != ::polyasm::Opcode::PortableFallback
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
    module: &::polyasm::Module,
    function_name: &str,
    fast_value: i64,
    slow_value: i64,
    has_debug_source: bool,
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
            != ::polyasm::Opcode::PortableFallback),
        "{function_name} was replaced by a PortableFallback: {:?}",
        choice.code(),
    );
    let calls = choice
        .code()
        .iter()
        .filter(|instruction| instruction.opcode == ::polyasm::Opcode::Call)
        .collect::<Vec<_>>();
    assert!(
        calls.len() <= 1,
        "{function_name} retained more than one static call: {:?}",
        choice.code(),
    );
    let selected_index = calls.first().map(|call| {
        usize::try_from(call.immediate)
            .expect("static-clock selection has a negative Call index")
    });
    if has_debug_source {
        let call = calls.first().unwrap_or_else(|| {
            panic!(
                "debug {function_name} inlined away its selected static call"
            )
        });
        let call_pc = choice
            .code()
            .iter()
            .position(|instruction| ::core::ptr::eq(instruction, *call))
            .expect("selected static call does not belong to its function");
        let call_locations = choice
            .locations()
            .iter()
            .filter(|location| usize::try_from(location.pc) == Ok(call_pc))
            .collect::<Vec<_>>();
        assert_eq!(
            call_locations.len(),
            1,
            "debug {function_name} lost its unique selected static call source mapping: {:?}",
            choice.locations(),
        );
        let expected =
            expected_static_call_position(module, choice, function_name);
        assert_eq!(
            (
                call_locations[0].source,
                call_locations[0].line,
                call_locations[0].column,
            ),
            expected,
            "debug {function_name} maps its selected call to the wrong source byte",
        );
    }
    let selected = selected_index
        .map(|index| {
            module
                .functions()
                .get(index)
                .expect("static-clock selection has an open Call index")
        })
        .unwrap_or(choice);
    let closure_choice = matches!(
        function_name,
        "static_closure_choice" | "static_current_closure_choice"
    );
    if closure_choice && let Some(call) = calls.first() {
        assert_eq!(
            call.src1, 0,
            "{function_name} retained a compiler-private closure environment argument: {call:?}",
        );
        assert_eq!(
            call.src0,
            u16::MAX,
            "{function_name} zero-argument closure call has a noncanonical first argument: {call:?}",
        );
        assert!(
            selected.params().is_empty(),
            "{function_name} selected closure exposes a synthetic public parameter: {:?}",
            selected.params(),
        );
        assert!(
            selected.code().iter().all(|instruction| {
                instruction.opcode != ::polyasm::Opcode::PortableFallback
            }),
            "{function_name} selected closure survived only as a portable fallback: {:?}",
            selected.code(),
        );
        assert_root_scope(
            selected,
            ::polyasm::AlwaysScopeKind::Closure,
            &[Capability::StaticClock],
        );
        assert_automatic_scopes_exact(
            module,
            selected,
            ::polyasm::AlwaysScopeKind::Closure,
        );
    }
    let choice_index = module
        .functions()
        .iter()
        .position(|function| ::core::ptr::eq(function, choice))
        .unwrap();
    assert!(
        selected.code().iter().any(|instruction| {
            instruction.opcode == ::polyasm::Opcode::Const
                && instruction.immediate == fast_value
        }),
        "{function_name} did not select the faster body: {:?}",
        selected.code(),
    );
    assert!(
        selected.code().iter().all(|instruction| {
            instruction.opcode != ::polyasm::Opcode::Const
                || instruction.immediate != slow_value
        }),
        "{function_name} retained the slower body in its selected path: {:?}",
        selected.code(),
    );
    // The rejected body is not merely unreachable: no function in the module
    // carries its value, because the compiler never lowered it.
    let slow = module
        .functions()
        .iter()
        .filter(|function| {
            function.code().iter().any(|instruction| {
                instruction.opcode == ::polyasm::Opcode::Const
                    && instruction.immediate == slow_value
            })
        })
        .collect::<Vec<_>>();
    assert!(
        slow.is_empty(),
        "{function_name} compiled its slower callable body: {slow:?}",
    );
    let reachable = reachable_domain_functions(
        module,
        u32::try_from(choice_index).unwrap(),
    );
    if let Some(selected_index) = selected_index {
        assert!(
            reachable.contains(&u32::try_from(selected_index).unwrap()),
            "{function_name} domain graph does not reach its selected fast body: {reachable:?}",
        );
    }

    let executable = decode_executable(module);
    let executable_function = |name: &str| {
        let matches = executable
            .functions()
            .iter()
            .enumerate()
            .filter(|(_, function)| function.name() == name)
            .collect::<Vec<_>>();
        assert_eq!(
            matches.len(),
            1,
            "wrong executable records for {name}: {matches:?}",
        );
        matches[0]
    };
    let (choice_index, executable_choice) = executable_function(choice.name());
    let selected_index =
        selected_index.map(|_| executable_function(selected.name()).0);
    let function_relocations = executable_choice
        .relocations()
        .iter()
        .filter(|relocation| {
            relocation.target()
                == ::polyasm::executable::RelocationTarget::Function
        })
        .collect::<Vec<_>>();
    assert_eq!(
        function_relocations.len(),
        usize::from(selected_index.is_some()),
        "executable {function_name} must inline the fast value or retain exactly one static fast-call relocation at function record {choice_index}: {function_relocations:?}",
    );
    if let Some(selected_index) = selected_index {
        assert_eq!(
            function_relocations[0].target_index(),
            u32::try_from(selected_index).unwrap(),
            "executable {function_name} does not target its compiler-selected fast callable",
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

fn expected_static_call_position(
    module: &::polyasm::Module,
    choice: &::polyasm::Function,
    function_name: &str,
) -> (u32, u32, u32) {
    let source_index = choice.source().unwrap_or_else(|| {
        panic!("debug {function_name} has no authoritative source identity")
    });
    let source =
        module
            .sources()
            .get(source_index as usize)
            .unwrap_or_else(|| {
                panic!("debug {function_name} has an open source identity")
            });
    let expected_path = Path::new("contrib/polyasm-cargo-example/src/lib.rs");
    assert!(
        Path::new(source.path()).ends_with(expected_path),
        "debug {function_name} points at the wrong source file: {}",
        source.path(),
    );
    let source_text =
        ::std::str::from_utf8(source.contents()).unwrap_or_else(|error| {
            panic!("debug Rust source is not UTF-8: {error}")
        });
    let declaration = format!("pub fn {function_name}() -> u32 {{");
    let declarations =
        source_text.match_indices(&declaration).collect::<Vec<_>>();
    assert_eq!(
        declarations.len(),
        1,
        "debug source has no unique declaration for {function_name}: {declarations:?}",
    );
    let declaration_offset = declarations[0].0;
    let function_tail = &source_text[declaration_offset..];
    let function_end = function_tail.find("\n}\n").unwrap_or_else(|| {
        panic!("debug source has no exact end for {function_name}")
    });
    let function_source = &function_tail[..function_end];
    // Each guest comparison names the one selection form it uses: bound proofs,
    // the current architecture, or a registered board pair.
    let marker = match function_name {
        "static_proven_function_choice" => {
            "invoke_static_faster_proven(fast, slow)"
        }
        "static_current_function_choice" => "invoke_static_faster_on::<",
        _ => "invoke_static_faster_exact::<",
    };
    let markers = function_source.match_indices(marker).collect::<Vec<_>>();
    assert_eq!(
        markers.len(),
        1,
        "debug source has no unique static-call marker for {function_name}: {markers:?}",
    );
    let marker_offset = declaration_offset + markers[0].0;
    let line_start = source_text[..marker_offset]
        .rfind('\n')
        .map_or(0, |newline| newline + 1);
    let line = source_text.as_bytes()[..marker_offset]
        .iter()
        .filter(|&&byte| byte == b'\n')
        .count()
        + 1;
    let column = marker_offset - line_start + 1;
    (
        source_index,
        u32::try_from(line).unwrap(),
        u32::try_from(column).unwrap(),
    )
}

fn reachable_domain_functions(
    module: &::polyasm::Module,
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
            (instruction.opcode == ::polyasm::Opcode::Call)
                .then(|| u32::try_from(instruction.immediate).ok())
                .flatten()
        }) {
            pending.push(target);
        }
    }
    reachable.sort_unstable();
    reachable
}
