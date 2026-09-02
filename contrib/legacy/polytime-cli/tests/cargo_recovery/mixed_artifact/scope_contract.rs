use crate::test_support::{Capability, Immediate};

const COMPILER_MARKER_PATHS: &[&[&str]] = &[
    &[
        "polyasm",
        "property",
        "function",
        "__polyasm_compiler_bind_static_clock",
    ],
    &[
        "polyasm",
        "property",
        "function",
        "__polyasm_compiler_require_always",
    ],
    &[
        "polyasm",
        "property",
        "function",
        "__polyasm_compiler_require_not_always",
    ],
    &[
        "polyasm",
        "property",
        "function",
        "__polyasm_compiler_require_statement",
    ],
    &[
        "polyasm",
        "property",
        "callable",
        "invoke_static_faster_exact",
    ],
    &["polyasm", "property", "callable", "invoke_static_faster_on"],
    &[
        "polyasm",
        "property",
        "callable",
        "invoke_static_faster_proven",
    ],
];

pub(super) fn direct_source_function<'module>(
    module: &'module ::polyasm::Module,
    item: &str,
) -> &'module ::polyasm::Function {
    &module.functions()[direct_source_function_index(module, item)]
}

pub(super) fn direct_source_function_index(
    module: &::polyasm::Module,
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

pub(crate) fn decode_executable(
    module: &::polyasm::Module,
) -> ::polyasm::executable::Image {
    let sections = module
        .sections()
        .iter()
        .filter(|section| {
            section.standardized_kind()
                == Some(::polyasm::SectionKind::PolytimeExecutable)
        })
        .collect::<Vec<_>>();
    assert_eq!(
        sections.len(),
        1,
        "module has no unique PolyASM executable section: {sections:?}",
    );
    ::polyasm::executable::decode(sections[0]).unwrap()
}

pub(crate) fn assert_compiler_markers_erased(
    module: &::polyasm::Module,
    executable: &::polyasm::executable::Image,
) {
    let domain_functions = module
        .functions()
        .iter()
        .filter(|function| is_compiler_only_item(function.name()))
        .map(::polyasm::Function::name)
        .collect::<Vec<_>>();
    assert!(
        domain_functions.is_empty(),
        "compiler-only marker functions survived in the domain: {domain_functions:?}",
    );
    for function in module.functions() {
        for instruction in function
            .code()
            .iter()
            .filter(|instruction| instruction.opcode == ::polyasm::Opcode::Call)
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
                !is_compiler_only_item(target.name()),
                "domain call still targets compiler-only marker {}",
                target.name(),
            );
        }
    }
    let executable_markers = executable
        .functions()
        .iter()
        .filter(|function| is_compiler_only_item(function.name()))
        .map(::polyasm::executable::Function::name)
        .collect::<Vec<_>>();
    assert!(
        executable_markers.is_empty(),
        "compiler-only marker functions survived in the executable: {executable_markers:?}",
    );
    for relocation in executable
        .functions()
        .iter()
        .flat_map(|function| function.relocations())
        .chain(executable.data().iter().flat_map(|data| data.relocations()))
    {
        assert!(
            !is_compiler_only_item(relocation.name()),
            "executable relocation retained compiler-only marker metadata {}",
            relocation.name(),
        );
        if relocation.target()
            == ::polyasm::executable::RelocationTarget::Function
        {
            let target = executable
                .functions()
                .get(relocation.target_index() as usize)
                .unwrap_or_else(|| {
                    panic!(
                        "executable relocation has an open function target {}",
                        relocation.target_index(),
                    )
                });
            assert!(
                !is_compiler_only_item(target.name()),
                "executable relocation still targets compiler-only marker {}",
                target.name(),
            );
        }
    }
}

pub(super) fn assert_root_scope(
    function: &::polyasm::Function,
    kind: ::polyasm::AlwaysScopeKind,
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

pub(crate) fn assert_automatic_scopes_exact(
    module: &::polyasm::Module,
    function: &::polyasm::Function,
    root_kind: ::polyasm::AlwaysScopeKind,
) {
    module
        .functions()
        .iter()
        .position(|candidate| ::core::ptr::eq(candidate, function))
        .expect("automatic-scope function does not belong to its module");
    let expected_statements =
        independent_automatic_statements(module, function);
    let observed = function
        .always_scopes()
        .iter()
        .filter(|scope| {
            scope.kind() != ::polyasm::AlwaysScopeKind::StatementRange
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
        .filter(|scope| scope.kind() == ::polyasm::AlwaysScopeKind::Statement)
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
                ::polyasm::AlwaysScopeKind::Statement,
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
    module: &::polyasm::Module,
    function: &::polyasm::Function,
) -> Vec<(u32, u32, u32)> {
    let mut starts = vec![0_u32];
    for (pc, instruction) in function.code().iter().enumerate() {
        let next = pc + 1;
        if matches!(
            instruction.opcode,
            ::polyasm::Opcode::Branch | ::polyasm::Opcode::BranchIf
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
                independent_bytecode_capabilities(
                    module,
                    function.code()[pc as usize],
                ),
            ));
        }
    }
    statements
}

fn independent_scope_terminal(opcode: ::polyasm::Opcode) -> bool {
    matches!(
        opcode,
        ::polyasm::Opcode::Branch
            | ::polyasm::Opcode::BranchIf
            | ::polyasm::Opcode::PortableFallback
            | ::polyasm::Opcode::Return
            | ::polyasm::Opcode::Trap
    )
}

fn independent_bytecode_capabilities(
    module: &::polyasm::Module,
    instruction: ::polyasm::Instruction,
) -> u32 {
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
    let reinterpret = capability_mask(&[
        Capability::Wasm,
        Capability::StaticMemory,
        Capability::StaticMemoryUpper,
        Capability::StaticClock,
    ]);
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
        ::polyasm::Opcode::Call => {
            let callee = usize::try_from(instruction.immediate)
                .ok()
                .and_then(|index| module.functions().get(index))
                .unwrap_or_else(|| {
                    panic!(
                        "automatic Call Statement has open target {}",
                        instruction.immediate,
                    )
                });
            let roots = callee
                .always_scopes()
                .iter()
                .filter(|scope| {
                    scope.block() == u32::MAX
                        && scope.instruction() == u32::MAX
                        && matches!(
                            scope.kind(),
                            ::polyasm::AlwaysScopeKind::Closure
                                | ::polyasm::AlwaysScopeKind::Function
                        )
                })
                .collect::<Vec<_>>();
            assert_eq!(
                roots.len(),
                1,
                "automatic Call Statement target has no unique callable root: {roots:?}",
            );
            roots[0].capabilities()
        }
        ::polyasm::Opcode::Const
        | ::polyasm::Opcode::Move
        | ::polyasm::Opcode::Neg
        | ::polyasm::Opcode::Add
        | ::polyasm::Opcode::Mul
        | ::polyasm::Opcode::Sub => {
            if instruction.ty.is_float() {
                portable | (accelerator & !Capability::Verilog.bit())
            } else {
                portable | accelerator | integer
            }
        }
        // Compiler-private `DataAddress` is linked into this public Const
        // form before the independent oracle sees the artifact.
        ::polyasm::Opcode::Div | ::polyasm::Opcode::Rem => {
            if instruction.ty.is_float() {
                portable | (accelerator & !Capability::Verilog.bit())
            } else {
                portable | accelerator
            }
        }
        ::polyasm::Opcode::ReinterpretLittle
        | ::polyasm::Opcode::ReinterpretBig => match instruction.ty {
            ::polyasm::ValueType::F32
            | ::polyasm::ValueType::F64
            | ::polyasm::ValueType::U32
            | ::polyasm::ValueType::U64 => reinterpret,
            invalid => panic!(
                "automatic Reinterpret Statement has invalid typed anchor {invalid:?}",
            ),
        },
        ::polyasm::Opcode::Not
        | ::polyasm::Opcode::And
        | ::polyasm::Opcode::Or
        | ::polyasm::Opcode::ShiftLeft
        | ::polyasm::Opcode::ShiftRight
        | ::polyasm::Opcode::Xor
        | ::polyasm::Opcode::CompareEq
        | ::polyasm::Opcode::CompareGe
        | ::polyasm::Opcode::CompareGt
        | ::polyasm::Opcode::CompareLe
        | ::polyasm::Opcode::CompareLt
        | ::polyasm::Opcode::CompareNe => portable | accelerator | integer,
        ::polyasm::Opcode::LoadLittle => portable | Capability::Ebpf.bit(),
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
    symbol == item
        || rust_v0_value_path(symbol)
            .and_then(|path| path.last().copied())
            .is_some_and(|component| component.name == item)
}

fn is_compiler_only_item(symbol: &str) -> bool {
    let Some(path) = rust_v0_value_path(symbol) else {
        return false;
    };
    COMPILER_MARKER_PATHS
        .iter()
        .any(|expected| rust_v0_path_matches(&path, expected))
}

fn rust_v0_path_matches(
    path: &[RustV0Component<'_>],
    expected: &[&str],
) -> bool {
    path.len() == expected.len()
        && path.iter().zip(expected).enumerate().all(
            |(index, (component, expected))| {
                let namespace = if index == 0 {
                    None
                } else if index + 1 == path.len() {
                    Some(b'v')
                } else {
                    Some(b't')
                };
                component.namespace == namespace
                    && !component.punycode
                    && component.name == *expected
            },
        )
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct RustV0Component<'symbol> {
    name: &'symbol str,
    namespace: Option<u8>,
    punycode: bool,
}

struct RustV0Path<'symbol> {
    index: usize,
    symbol: &'symbol str,
}

impl<'symbol> RustV0Path<'symbol> {
    fn path(&mut self, depth: u8) -> Option<Vec<RustV0Component<'symbol>>> {
        if depth == 64 {
            return None;
        }
        let tag_index = self.index;
        match self.take()? {
            b'C' => {
                self.disambiguator()?;
                let (name, punycode) = self.identifier()?;
                Some(vec![RustV0Component {
                    name,
                    namespace: None,
                    punycode,
                }])
            }
            b'N' => {
                let namespace = self.take()?;
                if !namespace.is_ascii_alphabetic() {
                    return None;
                }
                let mut path = self.path(depth + 1)?;
                self.disambiguator()?;
                let (name, punycode) = self.identifier()?;
                path.push(RustV0Component {
                    name,
                    namespace: Some(namespace),
                    punycode,
                });
                Some(path)
            }
            b'I' => self.path(depth + 1),
            b'B' => {
                let offset = self.integer_62()?;
                if offset >= tag_index {
                    return None;
                }
                RustV0Path {
                    index: offset,
                    symbol: self.symbol,
                }
                .path(depth + 1)
            }
            _ => None,
        }
    }

    fn disambiguator(&mut self) -> Option<()> {
        if self.eat(b's') {
            self.integer_62()?;
        }
        Some(())
    }

    fn eat(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.index += 1;
            true
        } else {
            false
        }
    }

    fn identifier(&mut self) -> Option<(&'symbol str, bool)> {
        let punycode = self.eat(b'u');
        let mut length = usize::from(self.take()?.checked_sub(b'0')?);
        if length > 9 {
            return None;
        }
        if length != 0 {
            while let Some(digit) =
                self.peek().and_then(|byte| byte.checked_sub(b'0'))
            {
                if digit > 9 {
                    break;
                }
                self.index += 1;
                length =
                    length.checked_mul(10)?.checked_add(usize::from(digit))?;
            }
        }
        self.eat(b'_');
        let start = self.index;
        self.index = self.index.checked_add(length)?;
        let name = self.symbol.get(start..self.index)?;
        Some((name, punycode))
    }

    fn integer_62(&mut self) -> Option<usize> {
        if self.eat(b'_') {
            return Some(0);
        }
        let mut value = 0_usize;
        while !self.eat(b'_') {
            let digit = match self.take()? {
                byte @ b'0'..=b'9' => usize::from(byte - b'0'),
                byte @ b'a'..=b'z' => usize::from(byte - b'a') + 10,
                byte @ b'A'..=b'Z' => usize::from(byte - b'A') + 36,
                _ => return None,
            };
            value = value.checked_mul(62)?.checked_add(digit)?;
        }
        value.checked_add(1)
    }

    fn peek(&self) -> Option<u8> {
        self.symbol.as_bytes().get(self.index).copied()
    }

    fn take(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.index += 1;
        Some(byte)
    }
}

fn rust_v0_value_path(symbol: &str) -> Option<Vec<RustV0Component<'_>>> {
    let symbol = symbol
        .strip_prefix("__R")
        .or_else(|| symbol.strip_prefix("_R"))
        .or_else(|| symbol.strip_prefix('R'))?;
    if !symbol.is_ascii() {
        return None;
    }
    let path = RustV0Path { index: 0, symbol }.path(0)?;
    path.last()
        .is_some_and(|component| {
            component.namespace == Some(b'v') && !component.punycode
        })
        .then_some(path)
}

#[cfg(test)]
fn rust_v0_identifier(item: &str) -> String {
    let separator = item
        .as_bytes()
        .first()
        .is_some_and(|byte| *byte == b'_' || byte.is_ascii_digit())
        .then_some("_")
        .unwrap_or("");
    format!("{}{separator}{item}", item.len())
}

#[cfg(test)]
fn generic_v0_symbol(path: &[&str]) -> String {
    assert!(path.len() >= 2);
    let mut encoded = format!("Cs123_{}", rust_v0_identifier(path[0]));
    for module in &path[1..path.len() - 1] {
        encoded = format!("Nt{encoded}{}", rust_v0_identifier(module));
    }
    encoded =
        format!("Nv{encoded}{}", rust_v0_identifier(path[path.len() - 1]));
    format!("_RI{encoded}INtCs456_4core6OptionmEECs789_6caller")
}

#[test]
fn generic_compiler_marker_functions_are_detected() {
    for &path in COMPILER_MARKER_PATHS {
        let symbol = generic_v0_symbol(path);
        let mut module = ::polyasm::Module::new(1);
        module.push_function(::polyasm::Function::new(
            symbol.clone(),
            vec![],
            None,
            vec![],
            vec![],
        ));
        let survivors = module
            .functions()
            .iter()
            .filter(|function| is_compiler_only_item(function.name()))
            .map(::polyasm::Function::name)
            .collect::<Vec<_>>();
        assert_eq!(
            survivors,
            [symbol.as_str()],
            "generic compiler marker survived the exact v0 oracle: {symbol}",
        );
    }
}

#[test]
fn generic_compiler_marker_relocations_are_detected() {
    for &path in COMPILER_MARKER_PATHS {
        let symbol = generic_v0_symbol(path);
        let stream = ::polyasm::executable::InstructionStream::new(&[
            ::polyasm::executable::InstructionRecord::new(
                ::polyasm::executable::Opcode::Nop,
                1,
                1,
                vec![],
            )
            .unwrap(),
        ])
        .unwrap();
        let mut executable = ::polyasm::executable::Image::new(0);
        executable.push_function(::polyasm::executable::Function::defined(
            "safe",
            ::polyasm::executable::Linkage::Local,
            ::polyasm::executable::CallingConvention::Fast,
            vec![],
            vec![],
            1,
            stream,
            vec![::polyasm::executable::Relocation::new(
                0,
                0,
                ::polyasm::executable::RelocationKind::Absolute32,
                ::polyasm::executable::RelocationTarget::Function,
                symbol.clone(),
                0,
                0,
                0,
            )],
        ));
        let survivors = executable
            .functions()
            .iter()
            .flat_map(|function| function.relocations())
            .filter(|relocation| is_compiler_only_item(relocation.name()))
            .map(::polyasm::executable::Relocation::name)
            .collect::<Vec<_>>();
        assert_eq!(
            survivors,
            [symbol.as_str()],
            "generic compiler marker relocation survived the exact v0 oracle: {symbol}",
        );
    }
}

#[test]
fn compiler_marker_identity_is_fully_qualified() {
    let legal_paths: &[&[&str]] = &[
        &["polyasm_evidence_roots", "register_evidence"],
        &["evidence_dependency", "register"],
        &["evidence_dependency", "register_inner"],
        &["other_crate", "register_evidence"],
        &["other_crate", "register_ebpf"],
        &["polyasm", "other", "register"],
        &["polyasm_cargo_example", "verify_offload_matrix"],
        &["polyasm", "property", "callable", "invoke_static_faster"],
        &[
            "other_crate",
            "property",
            "function",
            "__polyasm_compiler_require_always",
        ],
        &[
            "polyasm",
            "other",
            "function",
            "__polyasm_compiler_require_always",
        ],
        &[
            "polyasm",
            "property",
            "other",
            "invoke_static_faster_proven",
        ],
        &["polyasm", "property", "other", "invoke_static_faster_on"],
    ];
    for path in legal_paths {
        let symbol = generic_v0_symbol(path);
        assert!(
            !is_compiler_only_item(&symbol),
            "non-marker v0 path produced a fully-qualified false positive: {symbol}",
        );
    }
    for symbol in [
        "register",
        "register_evidence",
        "register_inner",
        "verify_offload_matrix",
    ] {
        assert!(
            !is_compiler_only_item(symbol),
            "unqualified production item produced a false positive: {symbol}",
        );
    }
}

#[test]
fn rust_v0_path_identity_ignores_nested_generic_substrings() {
    for symbol in [
        generic_v0_symbol(&["crate", "register_suffix"]),
        "_RINvCs123_5crate4safeNtCs456_4core8registerE".into(),
        "_RINvCs123_5crate4safeINtCs456_4core6OptionNtCs789_4core8registerEE"
            .into(),
        "_RINvNtCs123_5crate8register4safemE".into(),
        "_RINvCs123_8register4safemE".into(),
    ] {
        assert!(
            !is_compiler_only_item(&symbol),
            "non-marker v0 path produced a substring false positive: {symbol}",
        );
    }
}
