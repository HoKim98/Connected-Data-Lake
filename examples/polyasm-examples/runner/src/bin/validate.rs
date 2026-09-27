//! Structural judge for a compiler-emitted PolyASM evidence guest.
//!
//! The Cranelift lane publishes the semantic domain together with its
//! executable section, while the LLVM bridge publishes the executable
//! section directly. Both forms are accepted, but each is judged at the
//! strongest boundary it carries: compiler-owned `Always` metadata in the
//! semantic form and selected executable reachability in both forms.

use ::std::{collections::BTreeSet, fs, io::Write as _, process::ExitCode};

use ::polyasm::{
    ALWAYS_CAPABILITY_MASK, AlwaysScopeKind, Function as DomainFunction,
    Section, SectionKind, ValueType,
    executable::{
        self, AbiParam, Image as ExecutableImage, RelocationTarget, ScalarType,
    },
    polyasm_format::{decode_container, decode_sections, transfer},
};

const CAP_WASM: u32 = 1 << 0;
const CAP_EBPF: u32 = 1 << 2;
const CAP_XDP: u32 = 1 << 3;
const CAP_VERILOG: u32 = 1 << 4;
const CAP_STATIC_MEMORY: u32 = 1 << 5;
const CAP_STATIC_MEMORY_UPPER: u32 = 1 << 6;
const CAP_LINUX_SAFE: u32 = 1 << 7;
const CAP_CUDA: u32 = 1 << 11;
const CAP_DPA: u32 = 1 << 12;
const CAP_PTX: u32 = 1 << 13;
const STATIC_WINNERS: [&str; 10] = [
    "exact_left_winner",
    "exact_right_winner",
    "exact_tie_left_winner",
    "proven_left_winner",
    "proven_right_winner",
    "proven_tie_left_winner",
    "exact_closure_left_winner",
    "exact_closure_right_winner",
    "current_left_winner",
    "current_right_winner",
];
const STATIC_LOSERS: [&str; 11] = [
    "exact_left_loser",
    "exact_right_loser",
    "exact_tie_right_loser",
    "proven_left_loser",
    "proven_right_loser",
    "proven_tie_right_loser",
    "exact_closure_left_loser",
    "exact_closure_right_loser",
    "current_left_loser",
    "current_right_loser",
    "current_loser_leaf",
];
const ENTRY_ORACLES: [&str; 20] = [
    "validate_evidence",
    "universal",
    "local_pointer",
    "floating",
    "quotient",
    "pointer_width_identity",
    "exact_function_clock",
    "exact_function_clock_right",
    "exact_function_clock_tie",
    "proven_function_clock",
    "proven_function_clock_right",
    "proven_function_clock_tie",
    "exact_closure_clock",
    "exact_closure_clock_right",
    "current_function_clock",
    "current_function_clock_right",
    "runtime_function_clock",
    "runtime_function_clock_tie",
    "runtime_call_counts",
    "reset_runtime_call_counts",
];
/// Every compiler-owned marker, spelled as the emitted symbol carries it.
///
/// Seven of the eight are named by their verb alone, which no other callable
/// in this guest spells. The offload marker is named in full, because
/// `polyasm_format::executable::Image::request_offload` is an ordinary
/// library callable an image may legitimately carry, and the verb alone
/// would refuse an image for holding the function that writes requests
/// rather than for holding a proof that escaped codegen.
const PROOF_MARKERS: [&str; 8] = [
    "__polyasm_compiler_offload",
    "bind_static_clock",
    "invoke_static_faster_exact",
    "invoke_static_faster_on",
    "invoke_static_faster_proven",
    "require_always",
    "require_not_always",
    "require_statement",
];

/// One stable failure status for each boundary the validation script names.
#[derive(Copy, Clone)]
enum Refusal {
    Arguments,
    Read,
    Container,
    Domain,
    Executable,
    Entry,
    Universal,
    ClosureFull,
    ClosureNegative,
    Statement,
    Negative,
    StaticSelection,
    DomainRuntimeCallable,
    ExecutableRuntimeSelection,
    RuntimeReachability,
    DomainPointerWidth,
    ExecutablePointerWidth,
    Reachability,
}

impl Refusal {
    /// Converts this refusal into the process protocol the shell consumes.
    fn exit(self) -> ExitCode {
        let status = match self {
            Self::Arguments => 2,
            Self::Read => 3,
            Self::Container => 4,
            Self::Domain => 5,
            Self::Executable => 6,
            Self::Entry => 7,
            Self::Universal => 8,
            Self::ClosureFull => 9,
            Self::ClosureNegative => 20,
            Self::Statement => 10,
            Self::Negative => 11,
            Self::StaticSelection => 12,
            Self::DomainRuntimeCallable => 19,
            Self::ExecutableRuntimeSelection => 18,
            Self::RuntimeReachability => 17,
            Self::DomainPointerWidth => 14,
            Self::Reachability => 15,
            Self::ExecutablePointerWidth => 16,
        };
        ExitCode::from(status)
    }
}

/// The pointer width named by the target tuple under validation.
#[derive(Copy, Clone)]
enum ExpectedPointerWidth {
    Bits32,
    Bits64,
}

impl ExpectedPointerWidth {
    /// Reads the shell's target contract without accepting another width.
    fn parse(value: &::std::ffi::OsStr) -> Option<Self> {
        match value.to_str() {
            Some("32") => Some(Self::Bits32),
            Some("64") => Some(Self::Bits64),
            _ => None,
        }
    }

    /// Returns the semantic-domain scalar spelling of `usize`.
    const fn domain(self) -> ValueType {
        match self {
            Self::Bits32 => ValueType::U32,
            Self::Bits64 => ValueType::U64,
        }
    }

    /// Returns the portable executable scalar spelling of `usize`.
    const fn executable(self) -> ScalarType {
        match self {
            Self::Bits32 => ScalarType::I32,
            Self::Bits64 => ScalarType::I64,
        }
    }
}

/// Returns the root capability record of one compiler-owned callable.
fn root(function: &DomainFunction) -> Option<(AlwaysScopeKind, u32)> {
    function.always_scopes().iter().find_map(|scope| {
        (scope.block.is_none()
            && scope.instruction.is_none()
            && matches!(
                scope.kind,
                AlwaysScopeKind::Closure | AlwaysScopeKind::Function
            ))
        .then_some((scope.kind, scope.capabilities))
    })
}

/// Finds one named source callable whose root includes and excludes exact bits.
fn has_capabilities(
    functions: &[DomainFunction],
    name: &str,
    included: u32,
    excluded: u32,
) -> bool {
    functions.iter().any(|function| {
        function.name().contains(name)
            && root(function).is_some_and(|(_, capabilities)| {
                capabilities & included == included
                    && capabilities & excluded == 0
            })
    })
}

/// Judges compiler-authored property metadata in a semantic-domain artifact.
fn validate_domain(
    functions: &[DomainFunction],
    entry: Option<u32>,
    pointer_width: ExpectedPointerWidth,
) -> Result<(), Refusal> {
    let entry = entry
        .and_then(|entry| usize::try_from(entry).ok())
        .and_then(|entry| functions.get(entry))
        .ok_or(Refusal::Entry)?;
    if !entry.name().contains("polyasm_entry") {
        return Err(Refusal::Entry);
    }

    if !has_capabilities(functions, "universal", ALWAYS_CAPABILITY_MASK, 0) {
        return Err(Refusal::Universal);
    }

    let pointer = functions
        .iter()
        .find(|function| function.name().contains("pointer_width_identity"))
        .ok_or(Refusal::DomainPointerWidth)?;
    if pointer.params() != [pointer_width.domain()]
        || pointer.result() != Some(pointer_width.domain())
    {
        return Err(Refusal::DomainPointerWidth);
    }

    let closure_full = functions.iter().any(|function| {
        function.name().contains("validate_evidence")
            && root(function)
                == Some((AlwaysScopeKind::Closure, ALWAYS_CAPABILITY_MASK))
    });
    let closure_negative = functions.iter().any(|function| {
        function.name().contains("validate_evidence")
            && root(function).is_some_and(|(kind, capabilities)| {
                kind == AlwaysScopeKind::Closure
                    && capabilities & (CAP_WASM | CAP_CUDA | CAP_DPA | CAP_PTX)
                        == CAP_WASM | CAP_CUDA | CAP_DPA | CAP_PTX
                    && capabilities
                        & (CAP_EBPF | CAP_XDP | CAP_VERILOG | CAP_LINUX_SAFE)
                        == 0
            })
    });
    if !closure_full {
        let mut diagnostic = ::std::io::stderr().lock();
        for function in functions
            .iter()
            .filter(|function| function.name().contains("validate_evidence"))
        {
            let _ = writeln!(
                diagnostic,
                "closure evidence candidate: {} {:?}",
                function.name(),
                root(function),
            );
        }
        return Err(Refusal::ClosureFull);
    }
    if !closure_negative {
        return Err(Refusal::ClosureNegative);
    }

    let mut statement_ebpf = false;
    let mut statement_verilog = false;
    for function in functions
        .iter()
        .filter(|function| function.name().contains("validate_evidence"))
    {
        for scope in function
            .always_scopes()
            .iter()
            .filter(|scope| scope.kind == AlwaysScopeKind::StatementRange)
        {
            statement_ebpf |= scope.capabilities == CAP_EBPF;
            statement_verilog |= scope.capabilities == CAP_VERILOG;
        }
    }
    if !statement_ebpf || !statement_verilog {
        return Err(Refusal::Statement);
    }

    let floating_excluded = CAP_EBPF | CAP_XDP | CAP_VERILOG | CAP_LINUX_SAFE;
    let quotient_excluded = CAP_EBPF | CAP_XDP | CAP_LINUX_SAFE | (1 << 14);
    let floating_valid = has_capabilities(
        functions,
        "floating",
        CAP_WASM | CAP_CUDA | CAP_DPA | CAP_PTX,
        floating_excluded,
    );
    let quotient_valid =
        has_capabilities(functions, "quotient", CAP_VERILOG, quotient_excluded);
    let pointer_valid = has_capabilities(
        functions,
        "local_pointer",
        CAP_EBPF | CAP_STATIC_MEMORY | CAP_STATIC_MEMORY_UPPER,
        CAP_VERILOG,
    );
    if !(floating_valid && quotient_valid && pointer_valid) {
        let mut diagnostic = ::std::io::stderr().lock();
        for fragment in ["floating", "quotient", "local_pointer"] {
            for function in functions
                .iter()
                .filter(|function| function.name().contains(fragment))
            {
                let _ = writeln!(
                    diagnostic,
                    "property evidence candidate: {} {:?}",
                    function.name(),
                    root(function),
                );
            }
        }
        return Err(Refusal::Negative);
    }

    validate_names(functions.iter().map(DomainFunction::name))?;
    let _runtime = functions
        .iter()
        .find(|function| {
            function.name().contains("runtime_function_clock")
                && !function.name().contains("runtime_function_clock_tie")
        })
        .ok_or(Refusal::DomainRuntimeCallable)?;
    Ok(())
}

/// Finds and decodes the one portable executable section.
fn executable(sections: &[Section]) -> Result<ExecutableImage, Refusal> {
    let mut sections = sections.iter().filter(|section| {
        section.standardized_kind() == SectionKind::PolytimeExecutable
    });
    let section = sections.next().ok_or(Refusal::Executable)?;
    if sections.next().is_some() {
        return Err(Refusal::Executable);
    }
    executable::decode(section).map_err(|_| Refusal::Executable)
}

/// Judges reachability after either rustc backend has emitted machine input.
fn validate_executable(
    image: &ExecutableImage,
    pointer_width: ExpectedPointerWidth,
) -> Result<(), Refusal> {
    let entry = image
        .entry()
        .and_then(|entry| usize::try_from(entry).ok())
        .and_then(|entry| image.functions().get(entry))
        .ok_or(Refusal::Entry)?;
    if !entry.name().contains("polyasm_entry") {
        return Err(Refusal::Entry);
    }
    let scalar = AbiParam::normal(pointer_width.executable());
    let pointer = image
        .functions()
        .iter()
        .find(|function| function.name().contains("pointer_width_identity"))
        .ok_or(Refusal::ExecutablePointerWidth)?;
    if pointer.params() != [scalar] || pointer.returns() != [scalar] {
        return Err(Refusal::ExecutablePointerWidth);
    }
    validate_names(image.functions().iter().map(|function| function.name()))?;
    if !image.functions().iter().any(|function| {
        (function.name().contains("runtime_function_clock")
            || function.name().contains("invoke_runtime_faster"))
            && function.instructions().any(|instruction| {
                transfer::branches(instruction.opcode())
                    || transfer::steps_and_branches(instruction.opcode())
            })
    }) {
        return Err(Refusal::ExecutableRuntimeSelection);
    }
    validate_entry_reachability(image)?;
    Ok(())
}

/// Proves each value oracle remains on the final entry's executable call graph.
fn validate_entry_reachability(image: &ExecutableImage) -> Result<(), Refusal> {
    let entry = image.entry().ok_or(Refusal::Entry)?;
    let mut pending = ::std::vec![entry];
    let mut reached = BTreeSet::new();
    while let Some(record) = pending.pop() {
        if !reached.insert(record) {
            continue;
        }
        let function = usize::try_from(record)
            .ok()
            .and_then(|record| image.functions().get(record))
            .ok_or(Refusal::Reachability)?;
        for relocation in function.relocations() {
            if relocation.target == RelocationTarget::Function {
                pending.push(relocation.target_index);
            }
        }
    }
    for oracle in ENTRY_ORACLES {
        if !reached.iter().any(|record| {
            usize::try_from(*record)
                .ok()
                .and_then(|record| image.functions().get(record))
                .is_some_and(|function| function.name().contains(oracle))
        }) {
            return Err(Refusal::Reachability);
        }
    }
    for winner in STATIC_WINNERS {
        if !reached.iter().any(|record| {
            usize::try_from(*record)
                .ok()
                .and_then(|record| image.functions().get(record))
                .is_some_and(|function| function.name().contains(winner))
        }) {
            return Err(Refusal::StaticSelection);
        }
    }
    for callable in ["runtime_left", "runtime_right"] {
        if !reached.iter().any(|record| {
            usize::try_from(*record)
                .ok()
                .and_then(|record| image.functions().get(record))
                .is_some_and(|function| function.name().contains(callable))
        }) {
            return Err(Refusal::RuntimeReachability);
        }
    }
    Ok(())
}

/// Proves that static selection retained every winner and no rejected path.
fn validate_names<'a>(
    names: impl Iterator<Item = &'a str> + Clone,
) -> Result<(), Refusal> {
    for winner in STATIC_WINNERS {
        if !names.clone().any(|name| name.contains(winner)) {
            return Err(Refusal::StaticSelection);
        }
    }
    if STATIC_LOSERS
        .into_iter()
        .chain(PROOF_MARKERS)
        .any(|fragment| names.clone().any(|name| name.contains(fragment)))
    {
        return Err(Refusal::StaticSelection);
    }
    Ok(())
}

/// Decodes and judges exactly one artifact path.
fn validate() -> Result<(), Refusal> {
    let mut arguments = example_runner::arguments_os().into_iter().skip(1);
    let artifact = arguments.next().ok_or(Refusal::Arguments)?;
    let pointer_width = arguments
        .next()
        .as_deref()
        .and_then(ExpectedPointerWidth::parse)
        .ok_or(Refusal::Arguments)?;
    if arguments.next().is_some() {
        return Err(Refusal::Arguments);
    }
    let bytes = fs::read(artifact).map_err(|_| Refusal::Read)?;

    if let Ok(module) = ::polyasm::decode(&bytes) {
        validate_domain(&module.functions, module.entry, pointer_width)?;
        return validate_executable(
            &executable(&module.sections)?,
            pointer_width,
        );
    }

    let container = decode_container(&bytes).map_err(|_| Refusal::Container)?;
    let sections =
        decode_sections(container.payload()).map_err(|_| Refusal::Domain)?;
    let image = executable(&sections)?;
    if usize::try_from(container.header().function_count).ok()
        != Some(image.functions().len())
    {
        return Err(Refusal::Container);
    }
    validate_executable(&image, pointer_width)
}

fn main() -> ExitCode {
    match validate() {
        Ok(()) => ExitCode::SUCCESS,
        Err(refusal) => refusal.exit(),
    }
}
