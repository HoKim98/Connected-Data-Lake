use crate::test_support::*;

pub(super) fn direct_source_function<'module>(
    module: &'module polyasm::Module,
    item: &str,
) -> &'module polyasm::Function {
    &module.functions()[direct_source_function_index(module, item)]
}

pub(super) fn direct_source_function_index(
    module: &polyasm::Module,
    item: &str,
) -> usize {
    let matches = module
        .functions()
        .iter()
        .enumerate()
        .filter(|(_, function)| {
            is_direct_source_function(function.name(), item)
        })
        .collect::<Vec<_>>();
    assert_eq!(
        matches.len(),
        1,
        "wrong retained source functions for {item}: {matches:?}",
    );
    matches[0].0
}

pub(super) fn immediate_bits(value: Immediate) -> u64 {
    match value {
        Immediate::I32(value) => value as u32 as u64,
        Immediate::I64(value) => value as u64,
        Immediate::U32(value) | Immediate::F32(value) => u64::from(value),
        Immediate::U64(value) | Immediate::F64(value) => value,
    }
}

pub(crate) fn decode_pulley(
    module: &polyasm::Module,
) -> polyasm::pulley::Image {
    let sections = module
        .sections()
        .iter()
        .filter(|section| {
            section.standardized_kind() == Some(polyasm::SectionKind::Pulley32)
        })
        .collect::<Vec<_>>();
    assert_eq!(
        sections.len(),
        1,
        "module has no unique Pulley32 section: {sections:?}",
    );
    polyasm::pulley::decode(sections[0]).unwrap()
}

pub(crate) fn assert_compiler_markers_erased(
    module: &polyasm::Module,
    pulley: &polyasm::pulley::Image,
) {
    const COMPILER_MARKERS: &[&str] = &[
        "polyasm_bind_static_clock",
        "polyasm_compiler_bind_static_clock",
        "polyasm_compiler_require_always",
        "polyasm_compiler_require_not_always",
        "polyasm_compiler_require_statement",
        "polyasm_invoke_static_faster",
    ];
    const EVIDENCE_WRAPPERS: &[&str] = &[
        "register",
        "register_ebpf",
        "register_evidence",
        "register_inner",
        "invoke_static_faster",
        "invoke_static_faster_proven",
        "verify_offload_matrix",
    ];
    let is_marker = |name: &str| {
        COMPILER_MARKERS.iter().any(|marker| name.contains(marker))
            || EVIDENCE_WRAPPERS
                .iter()
                .any(|wrapper| is_direct_source_function(name, wrapper))
    };
    let domain_functions = module
        .functions()
        .iter()
        .filter(|function| is_marker(function.name()))
        .map(polyasm::Function::name)
        .collect::<Vec<_>>();
    assert!(
        domain_functions.is_empty(),
        "compiler-only marker functions survived in the domain: {domain_functions:?}",
    );
    for function in module.functions() {
        for instruction in function
            .code()
            .iter()
            .filter(|instruction| instruction.opcode == polyasm::Opcode::Call)
        {
            let target = usize::try_from(instruction.immediate)
                .ok()
                .and_then(|index| module.functions().get(index))
                .unwrap_or_else(|| {
                    panic!(
                        "{} has an open marker-audit call {}",
                        function.name(),
                        instruction.immediate,
                    )
                });
            assert!(
                !is_marker(target.name()),
                "domain call still targets compiler-only marker {}",
                target.name(),
            );
        }
    }
    let pulley_markers = pulley
        .functions()
        .iter()
        .filter(|function| is_marker(function.name()))
        .map(polyasm::pulley::Function::name)
        .collect::<Vec<_>>();
    assert!(
        pulley_markers.is_empty(),
        "compiler-only marker functions survived in Pulley: {pulley_markers:?}",
    );
    for relocation in pulley
        .functions()
        .iter()
        .flat_map(|function| function.relocations())
        .chain(pulley.data().iter().flat_map(|data| data.relocations()))
    {
        assert!(
            !is_marker(relocation.name()),
            "Pulley relocation retained compiler-only marker metadata {}",
            relocation.name(),
        );
        if relocation.target() == polyasm::pulley::RelocationTarget::Function {
            let target = pulley
                .functions()
                .get(relocation.target_index() as usize)
                .unwrap_or_else(|| {
                    panic!(
                        "Pulley relocation has an open function target {}",
                        relocation.target_index(),
                    )
                });
            assert!(
                !is_marker(target.name()),
                "Pulley relocation still targets compiler-only marker {}",
                target.name(),
            );
        }
    }
}

pub(super) fn assert_root_scope(
    function: &polyasm::Function,
    kind: polyasm::AlwaysScopeKind,
    capabilities: &[Capability],
) {
    let roots = function
        .always_scopes()
        .iter()
        .filter(|scope| {
            scope.kind() == kind
                && scope.block() == u32::MAX
                && scope.instruction() == u32::MAX
        })
        .collect::<Vec<_>>();
    assert_eq!(
        roots.len(),
        1,
        "{} has no unique {kind:?} root scope: {roots:?}",
        function.name(),
    );
    for capability in capabilities {
        assert_ne!(
            roots[0].capabilities() & capability.bit(),
            0,
            "{} {kind:?} scope does not prove {capability:?}: {:?}",
            function.name(),
            roots[0],
        );
    }
}

pub(super) fn assert_automatic_scopes_exact(
    module: &polyasm::Module,
    function: &polyasm::Function,
) {
    module
        .functions()
        .iter()
        .position(|candidate| core::ptr::eq(candidate, function))
        .expect("automatic-scope function does not belong to its module");
    let expected_statements = independent_automatic_statements(function);
    let observed = function
        .always_scopes()
        .iter()
        .filter(|scope| {
            scope.kind() != polyasm::AlwaysScopeKind::StatementRange
        })
        .collect::<Vec<_>>();
    assert_eq!(
        observed.len(),
        expected_statements.len() + 1,
        "{} automatic root/statement scope multiset has duplicates or omissions: {observed:?}",
        function.name(),
    );
    let mut observed_coordinates = observed
        .iter()
        .map(|scope| (scope.kind(), scope.block(), scope.instruction()))
        .collect::<Vec<_>>();
    observed_coordinates.sort_unstable();
    observed_coordinates.dedup();
    assert_eq!(
        observed_coordinates.len(),
        observed.len(),
        "{} automatic root/Statement coordinate multiset contains duplicates: {observed:?}",
        function.name(),
    );
    let root_kind = if function.name().contains("::{closure#")
        || function.name().contains("::{{closure}}")
    {
        polyasm::AlwaysScopeKind::Closure
    } else {
        polyasm::AlwaysScopeKind::Function
    };
    let roots = observed
        .iter()
        .filter(|scope| {
            scope.block() == u32::MAX && scope.instruction() == u32::MAX
        })
        .collect::<Vec<_>>();
    assert_eq!(
        roots.len(),
        1,
        "{} has no unique automatic callable root: {observed:?}",
        function.name(),
    );
    assert_eq!(
        roots[0].kind(),
        root_kind,
        "{} has the wrong automatic callable root kind",
        function.name(),
    );
    assert!(
        !expected_statements.is_empty(),
        "{} did not provide a non-vacuous automatic Statement proof",
        function.name(),
    );
    let mut observed_statements = observed
        .into_iter()
        .filter(|scope| scope.kind() == polyasm::AlwaysScopeKind::Statement)
        .collect::<Vec<_>>();
    assert_eq!(
        observed_statements.len(),
        expected_statements.len(),
        "{} has a non-Statement extra or a missing Statement automatic scope",
        function.name(),
    );
    observed_statements
        .sort_by_key(|scope| (scope.block(), scope.instruction()));
    for (scope, (block, instruction, capabilities)) in
        observed_statements.into_iter().zip(expected_statements)
    {
        assert_eq!(
            (
                scope.kind(),
                scope.block(),
                scope.instruction(),
                scope.capabilities(),
            ),
            (
                polyasm::AlwaysScopeKind::Statement,
                block,
                instruction,
                capabilities,
            ),
            "{} automatic Statement identity or capability differs from the decoded-operation oracle",
            function.name(),
        );
    }
}

fn independent_automatic_statements(
    function: &polyasm::Function,
) -> Vec<(u32, u32, u32)> {
    let mut starts = vec![0_u32];
    for (pc, instruction) in function.code().iter().enumerate() {
        let next = pc + 1;
        if matches!(
            instruction.opcode,
            polyasm::Opcode::Branch | polyasm::Opcode::BranchIf
        ) {
            let target = u32::try_from(instruction.immediate).unwrap_or_else(
                |_| {
                    panic!(
                        "{} has a negative automatic-scope branch target at {pc}",
                        function.name(),
                    )
                },
            );
            assert!(
                (target as usize) < function.code().len(),
                "{} has an open automatic-scope branch target {target}",
                function.name(),
            );
            starts.push(target);
        }
        if next < function.code().len()
            && independent_scope_terminal(instruction.opcode)
        {
            starts.push(u32::try_from(next).unwrap());
        }
    }
    starts.sort_unstable();
    starts.dedup();
    let mut statements = Vec::new();
    for (block, &start) in starts.iter().enumerate() {
        let end = starts
            .get(block + 1)
            .copied()
            .unwrap_or_else(|| u32::try_from(function.code().len()).unwrap());
        let terminal = function
            .code()
            .get(end.saturating_sub(1) as usize)
            .is_some_and(|instruction| {
                independent_scope_terminal(instruction.opcode)
            });
        let statement_end = if terminal { end - 1 } else { end };
        for pc in start..statement_end {
            statements.push((
                u32::try_from(block).unwrap(),
                pc - start,
                independent_bytecode_capabilities(function.code()[pc as usize]),
            ));
        }
    }
    statements
}

fn independent_scope_terminal(opcode: polyasm::Opcode) -> bool {
    matches!(
        opcode,
        polyasm::Opcode::Branch
            | polyasm::Opcode::BranchIf
            | polyasm::Opcode::PortableFallback
            | polyasm::Opcode::Return
            | polyasm::Opcode::Trap
    )
}

fn independent_bytecode_capabilities(instruction: polyasm::Instruction) -> u32 {
    let memory = capability_mask(&[
        Capability::StaticMemory,
        Capability::StaticMemoryUpper,
    ]);
    let portable = capability_mask(&[
        Capability::Wasm,
        Capability::Rust,
        Capability::Native,
        Capability::LlvmBridge,
        Capability::StaticClock,
    ]) | memory;
    let accelerator = capability_mask(&[
        Capability::Verilog,
        Capability::Accelerator,
        Capability::Cuda,
        Capability::Dpa,
        Capability::Ptx,
    ]);
    let integer = capability_mask(&[
        Capability::Ebpf,
        Capability::Xdp,
        Capability::LinuxSafe,
        Capability::P4,
    ]);
    match instruction.opcode {
        polyasm::Opcode::Const
        | polyasm::Opcode::Move
        | polyasm::Opcode::Neg
        | polyasm::Opcode::Add
        | polyasm::Opcode::Mul
        | polyasm::Opcode::Sub => {
            if instruction.ty.is_float() {
                portable | (accelerator & !Capability::Verilog.bit())
            } else {
                portable | accelerator | integer
            }
        }
        // Compiler-private `DataAddress` is linked into this public Const
        // form before the independent oracle sees the artifact.
        polyasm::Opcode::Div | polyasm::Opcode::Rem => {
            if instruction.ty.is_float() {
                portable | (accelerator & !Capability::Verilog.bit())
            } else {
                portable | accelerator
            }
        }
        polyasm::Opcode::Not
        | polyasm::Opcode::And
        | polyasm::Opcode::Or
        | polyasm::Opcode::ShiftLeft
        | polyasm::Opcode::ShiftRight
        | polyasm::Opcode::Xor
        | polyasm::Opcode::CompareEq
        | polyasm::Opcode::CompareGe
        | polyasm::Opcode::CompareGt
        | polyasm::Opcode::CompareLe
        | polyasm::Opcode::CompareLt
        | polyasm::Opcode::CompareNe => portable | accelerator | integer,
        polyasm::Opcode::LoadLittle => portable | Capability::Ebpf.bit(),
        unsupported => panic!(
            "representative automatic Statement oracle does not silently accept unsupported decoded opcode {unsupported:?}",
        ),
    }
}

fn capability_mask(capabilities: &[Capability]) -> u32 {
    capabilities
        .iter()
        .fold(0_u32, |mask, capability| mask | capability.bit())
}

pub(crate) fn is_direct_source_function(symbol: &str, item: &str) -> bool {
    symbol == item || symbol.ends_with(&format!("{}{item}", item.len()))
}
