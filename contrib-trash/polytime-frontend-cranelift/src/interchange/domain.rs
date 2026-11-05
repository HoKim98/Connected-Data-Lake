//! Deterministic closure and linkage of relocatable semantic fragments.
//!
//! Every object of a crate graph carries a fragment, and the final link
//! closes them into the domain records of one `.poly` container: calls and
//! data addresses resolve to the linked indexes, sources intern, capability
//! reports close over the call graph, and
//! [`::polytime_machine_polyasm::image::module`] writes the container. Each
//! function index survives exactly as the interchange image numbers it.

use ::alloc::{
    borrow::ToOwned,
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    vec,
    vec::Vec,
};
use ::polyasm::{
    Definition, Module,
    object::{
        CallableKind, FunctionSignature,
        domain::{
            AlwaysScope, AlwaysScopeKind, ClosureEnvironment, Fragment,
            Function, Instruction, Opcode, Source, ValueType,
            capability::close_always_scopes,
            signature::{domain_signature, domain_signature_admits},
        },
    },
};
use ::polyasm_format::{Section, container::NO_ENTRY, syscall::PointerWidth};

/// One object's semantic fragment and the provenance of its real interchange
/// bodies.
pub(crate) struct LinkFragment {
    /// Whether each interchange body of the object is a compiler instance,
    /// by symbol.
    pub(crate) definitions: BTreeMap<String, bool>,
    /// The object's semantic fragment.
    pub(crate) fragment: Fragment,
    /// The object's position in the link order.
    pub(crate) origin: usize,
}

/// Everything one closure of the semantic fragments reads.
pub(crate) struct Finishing<'a, E>
where
    E: FnOnce(&[Function]) -> Result<Section, String>,
{
    /// The linked interchange signature of every function, by index.
    pub(crate) signatures: &'a [FunctionSignature],
    /// The guest address every linked data object starts at.
    pub(crate) data_starts: &'a BTreeMap<String, u32>,
    /// The entry index, or [`NO_ENTRY`] for a library.
    pub(crate) entry: u32,
    /// The executable section, built once the semantic functions stand.
    pub(crate) executable: E,
    /// Every object's fragment.
    pub(crate) fragments: Vec<LinkFragment>,
    /// The linear memory the image declares.
    pub(crate) memory_bytes: u64,
    /// The object each retained interchange body came from, by symbol.
    pub(crate) retained_origins: &'a BTreeMap<String, usize>,
    /// The sections the executable one is placed in front of.
    pub(crate) sections: Vec<Section>,
    /// The target's pointer width.
    pub(crate) width: PointerWidth,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum CandidateProvenance {
    Retained,
    DiscardedCompilerInstance,
    ExactCopy,
}

impl CandidateProvenance {
    const fn requires_remap(self) -> bool {
        !matches!(self, Self::DiscardedCompilerInstance)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CallTargetError {
    Negative,
    OutOfRange(usize),
    NonCanonicalFallback,
    NonSelfFallback(String),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum CallRemap {
    Complete,
    Opaque,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum DataAddressError {
    NonCanonical,
    InvalidSymbolIndex,
    OutOfRange(usize),
    Missing(String),
    Overflowing,
}

/// The sources every fragment names, interned once each.
#[derive(Default)]
struct Interned {
    indices: BTreeMap<(Vec<u8>, String), usize>,
    ordered: Vec<Source>,
}

impl Interned {
    fn intern(&mut self, source: Source) -> usize {
        let key = (source.contents.clone(), source.path.clone());
        if let Some(&index) = self.indices.get(&key) {
            index
        } else {
            let index = self.ordered.len();
            self.indices.insert(key, index);
            self.ordered.push(source);
            index
        }
    }
}

fn candidate_provenance(
    origin: usize,
    retained_origin: usize,
    compiler_instance: bool,
    retained_compiler_instance: bool,
) -> CandidateProvenance {
    if origin == retained_origin {
        CandidateProvenance::Retained
    } else if compiler_instance && retained_compiler_instance {
        CandidateProvenance::DiscardedCompilerInstance
    } else {
        CandidateProvenance::ExactCopy
    }
}

/// Closes and deterministically remaps all relocatable semantic fragments.
///
/// Every dependency-local numeric function index is resolved at this
/// boundary, and the container this answers carries the linked indexes
/// alone.
///
/// # Errors
///
/// Answers `Err` where a fragment is malformed, two definitions conflict, or
/// the container fails to encode.
pub(crate) fn finish<E>(finishing: Finishing<'_, E>) -> Result<Vec<u8>, String>
where
    E: FnOnce(&[Function]) -> Result<Section, String>,
{
    let Finishing {
        signatures,
        data_starts,
        entry,
        executable,
        fragments,
        memory_bytes,
        retained_origins,
        mut sections,
        width,
    } = finishing;
    let mut indices = BTreeMap::new();
    for (index, signature) in signatures.iter().enumerate() {
        let index = u32::try_from(index)
            .map_err(|_| "PolyASM function index exceeds u32".to_owned())?;
        indices.insert(signature.name.clone(), index);
    }
    let mut emitted = vec![None; signatures.len()];
    let mut exact_copies = vec![Vec::new(); signatures.len()];
    let mut opaque = vec![false; signatures.len()];
    let mut sources = Interned::default();
    let retained_compiler_instances = retained_origins
        .iter()
        .filter_map(|(name, origin)| {
            fragments
                .iter()
                .find(|fragment| fragment.origin == *origin)
                .and_then(|fragment| fragment.definitions.get(name))
                .copied()
                .filter(|value| *value)
                .map(|_| name.clone())
        })
        .collect::<BTreeSet<_>>();

    for input in fragments {
        let LinkFragment {
            definitions,
            fragment,
            origin,
        } = input;
        let source_indices = intern_sources(&mut sources, fragment.sources)?;
        for mut function in fragment.functions {
            // A dependency carries semantic descriptions for functions that
            // final interchange reachability eliminated. They stay out, even
            // where their rlib is present.
            let Some(&index) = indices.get(&function.name) else {
                continue;
            };
            let index = usize::try_from(index).map_err(|_| {
                "PolyASM function index exceeds usize".to_owned()
            })?;
            let Some(signature) = signatures.get(index) else {
                continue;
            };
            if !function_matches_signature(&function, signature) {
                continue;
            }
            let Some(&compiler_instance) = definitions.get(&function.name)
            else {
                return Err(format!(
                    "semantic definition `{}` lacks an interchange body in the same object",
                    function.name
                ));
            };
            let Some(retained_origin) = retained_origins.get(&function.name)
            else {
                return Err(format!(
                    "semantic definition `{}` lacks a retained interchange body",
                    function.name
                ));
            };
            let provenance = candidate_provenance(
                origin,
                *retained_origin,
                compiler_instance,
                retained_compiler_instances.contains(&function.name),
            );
            if !provenance.requires_remap() {
                continue;
            }
            if let Some(source) = function.source.as_mut() {
                *source =
                    remap_source(&function.name, *source, &source_indices)?;
            }
            for location in &mut function.locations {
                location.source = remap_source(
                    &function.name,
                    location.source,
                    &source_indices,
                )?;
            }
            match remap_data_addresses(
                &mut function,
                &fragment.index_names,
                data_starts,
            ) {
                Ok(()) => {}
                Err(DataAddressError::NonCanonical) => {
                    return Err(format!(
                        "semantic function `{}` has a noncanonical data-address instruction",
                        function.name
                    ));
                }
                Err(DataAddressError::InvalidSymbolIndex) => {
                    return Err(format!(
                        "semantic function `{}` has an invalid data-symbol index",
                        function.name
                    ));
                }
                Err(DataAddressError::OutOfRange(symbol)) => {
                    return Err(format!(
                        "semantic function `{}` has an out-of-range data-symbol index {symbol}",
                        function.name
                    ));
                }
                Err(DataAddressError::Missing(target_name)) => {
                    return Err(format!(
                        "semantic function `{}` references missing data `{target_name}`",
                        function.name
                    ));
                }
                Err(DataAddressError::Overflowing) => {
                    return Err(format!(
                        "semantic function `{}` has an overflowing data address",
                        function.name
                    ));
                }
            }
            match remap_call_targets(
                &mut function,
                &fragment.index_names,
                &indices,
            ) {
                Ok(CallRemap::Complete) => {}
                Ok(CallRemap::Opaque) => {
                    if let Some(held) = opaque.get_mut(index) {
                        *held = true;
                    }
                    continue;
                }
                Err(CallTargetError::Negative) => {
                    return Err(format!(
                        "semantic function `{}` has a negative call target",
                        function.name
                    ));
                }
                Err(CallTargetError::OutOfRange(old)) => {
                    return Err(format!(
                        "semantic function `{}` has an out-of-range relocatable call target {old}",
                        function.name
                    ));
                }
                Err(CallTargetError::NonCanonicalFallback) => {
                    return Err(format!(
                        "semantic function `{}` has a noncanonical portable fallback",
                        function.name
                    ));
                }
                Err(CallTargetError::NonSelfFallback(target_name)) => {
                    return Err(format!(
                        "semantic function `{}` has a portable fallback to non-self function `{target_name}`",
                        function.name
                    ));
                }
            }
            let (Some(retained), Some(copies)) =
                (emitted.get_mut(index), exact_copies.get_mut(index))
            else {
                continue;
            };
            if let Err(name) =
                record_candidate(retained, copies, provenance, function)
            {
                return Err(conflicting_definition(&name));
            }
        }
    }

    for (index, copies) in exact_copies.into_iter().enumerate() {
        let mut expected = emitted.get(index).and_then(Option::as_ref);
        for copy in &copies {
            if let Some(previous) = expected {
                if previous != copy {
                    return Err(conflicting_definition(&copy.name));
                }
            } else {
                expected = Some(copy);
            }
        }
    }

    discard_opaque_candidates(&mut emitted, &opaque);

    // Keep a supported caller when one callee is portable-only and its
    // complete scalar ABI still matches the semantic call. The closed call
    // index is shared by both representations, so the runtime dispatches
    // that callee to its interchange record. Any stale or forged sidecar call
    // is discarded before public bytecode encoding.
    for function in &mut emitted {
        let rejected = function.as_ref().is_some_and(|function| {
            !calls_match_signatures(function, signatures)
        });
        if rejected {
            *function = None;
        }
    }
    let mut functions = Vec::with_capacity(signatures.len());
    for ((index, signature), function) in
        signatures.iter().enumerate().zip(emitted)
    {
        functions.push(match function {
            Some(function) => function,
            None => fallback_function(signature, index, None)?,
        });
    }
    propagate_semantic_call_fallbacks(&mut functions, |index| {
        signatures.get(index).map_or_else(
            || Err("PolyASM function index exceeds the signatures".to_owned()),
            |signature| fallback_function(signature, index, None),
        )
    })?;
    close_always_scopes(width, &mut functions)?;
    let sources = compact_sources(&mut functions, sources.ordered)?;
    sections.insert(0, executable(&functions)?);
    encode(Module {
        entry: (entry != NO_ENTRY).then_some(entry),
        functions: functions
            .into_iter()
            .map(public)
            .collect::<Result<Vec<_>, _>>()?,
        memory_bytes,
        sections,
        sources,
    })
}

/// Writes the closed module, field for field, through the one `.poly` writer
/// every frontend ends in.
fn encode(module: Module) -> Result<Vec<u8>, String> {
    ::polytime_machine_polyasm::image::module(&module)
        .map_err(|error| format!("failed to encode PolyASM container: {error}"))
}

/// Answers the public function one closed semantic function is.
fn public(function: Function) -> Result<::polyasm::Function, String> {
    if function.closure_environment != ClosureEnvironment::None {
        return Err(format!(
            "semantic function `{}` retained compiler-private closure-environment metadata",
            function.name,
        ));
    }
    let Function {
        always_scopes,
        code,
        hints,
        debug_scopes,
        debug_variables,
        locations,
        name,
        params,
        registers,
        result,
        source,
        closure_environment: _,
    } = function;
    let mut public_code = Vec::with_capacity(code.len());
    for instruction in code {
        let opcode = match instruction.opcode {
            Opcode::DataAddress => None,
            opcode => ::polyasm::Opcode::from_byte(opcode.to_byte()),
        };
        let Some(opcode) = opcode else {
            return Err(format!(
                "semantic function `{name}` retained an unresolved data address"
            ));
        };
        public_code.push(::polyasm::Instruction {
            opcode,
            ty: instruction.ty,
            dst: instruction.dst,
            src0: instruction.src0,
            src1: instruction.src1,
            immediate: instruction.immediate,
        });
    }
    let mut public = ::polyasm::Function::defined(Definition {
        code: public_code,
        name,
        params,
        registers,
        result,
    });
    public.set_source(source);
    public.always_scopes_mut().extend(always_scopes);
    for hint in hints {
        public.push_hint(hint);
    }
    for location in locations {
        public.push_location(location);
    }
    for scope in debug_scopes {
        public.push_debug_scope(scope);
    }
    for variable in debug_variables {
        public.push_debug_variable(variable);
    }
    Ok(public)
}

fn conflicting_definition(name: &str) -> String {
    format!("conflicting semantic definitions for `{name}`")
}

fn discard_opaque_candidates(
    functions: &mut [Option<Function>],
    opaque: &[bool],
) {
    for (function, &opaque) in functions.iter_mut().zip(opaque) {
        if opaque {
            *function = None;
        }
    }
}

fn record_candidate(
    retained: &mut Option<Function>,
    exact_copies: &mut Vec<Function>,
    provenance: CandidateProvenance,
    function: Function,
) -> Result<(), String> {
    match provenance {
        CandidateProvenance::Retained => {
            if retained
                .as_ref()
                .is_some_and(|existing| existing != &function)
            {
                return Err(function.name);
            }
            if retained.is_none() {
                *retained = Some(function);
            }
        }
        CandidateProvenance::DiscardedCompilerInstance => {
            // This graph describes a compiler instance whose interchange body
            // coalesced away. Mixing it with the retained body's graph would
            // detach semantic admission from executable code, so it stays out.
        }
        CandidateProvenance::ExactCopy => exact_copies.push(function),
    }
    Ok(())
}

fn intern_sources(
    sources: &mut Interned,
    next: Vec<Source>,
) -> Result<Vec<u32>, String> {
    next.into_iter()
        .map(|source| {
            u32::try_from(sources.intern(source))
                .map_err(|_| "PolyASM source index exceeds u32".to_owned())
        })
        .collect()
}

fn remap_source(
    function: &str,
    source: u32,
    indices: &[u32],
) -> Result<u32, String> {
    usize::try_from(source)
        .ok()
        .and_then(|source| indices.get(source))
        .copied()
        .ok_or_else(|| {
            format!(
                "semantic function `{function}` has an out-of-range source index {source}"
            )
        })
}

fn remap_data_addresses(
    function: &mut Function,
    index_names: &[String],
    data_starts: &BTreeMap<String, u32>,
) -> Result<(), DataAddressError> {
    let mut replacements = Vec::new();
    for (index, instruction) in function.code.iter().enumerate() {
        if instruction.opcode != Opcode::DataAddress {
            continue;
        }
        let Some(dst) = instruction.dst else {
            return Err(DataAddressError::NonCanonical);
        };
        if !matches!(instruction.ty, ValueType::U32 | ValueType::U64)
            || instruction.src0.is_some()
            || instruction.src1.is_some()
            || function.registers.get(usize::from(dst.number()))
                != Some(&instruction.ty)
        {
            return Err(DataAddressError::NonCanonical);
        }
        let reference = instruction.immediate.cast_unsigned();
        let symbol = usize::try_from(reference >> 32)
            .map_err(|_| DataAddressError::InvalidSymbolIndex)?;
        let offset = u32::try_from(reference & u64::from(u32::MAX))
            .map_err(|_| DataAddressError::Overflowing)?;
        let target_name = index_names
            .get(symbol)
            .ok_or(DataAddressError::OutOfRange(symbol))?;
        let start = data_starts
            .get(target_name)
            .ok_or_else(|| DataAddressError::Missing(target_name.clone()))?;
        let address = start
            .checked_add(offset)
            .ok_or(DataAddressError::Overflowing)?;
        replacements.push((
            index,
            Instruction::constant(instruction.ty, dst, i64::from(address)),
        ));
    }
    for (index, replacement) in replacements {
        if let Some(held) = function.code.get_mut(index) {
            *held = replacement;
        }
    }
    Ok(())
}

/// Checks every semantic call before changing any local index.
///
/// A direct lowering leaves a well-formed semantic-only call outside
/// interchange reachability at times; that makes the whole optional function
/// sidecar opaque.
/// Malformed local indexes and portable fallbacks remain hard errors.
fn remap_call_targets(
    function: &mut Function,
    index_names: &[String],
    indices: &BTreeMap<String, u32>,
) -> Result<CallRemap, CallTargetError> {
    let mut replacements = Vec::new();
    let mut opaque = false;
    for (index, instruction) in function.code.iter().enumerate() {
        if !matches!(
            instruction.opcode,
            Opcode::Call | Opcode::PortableFallback
        ) {
            continue;
        }
        let old = usize::try_from(instruction.immediate)
            .map_err(|_| CallTargetError::Negative)?;
        let target_name = index_names
            .get(old)
            .ok_or(CallTargetError::OutOfRange(old))?;
        if instruction.opcode == Opcode::PortableFallback {
            if instruction.ty != ValueType::I32
                || instruction.dst.is_some()
                || instruction.src0.is_some()
                || instruction.src1.is_some()
            {
                return Err(CallTargetError::NonCanonicalFallback);
            }
            if target_name != &function.name {
                return Err(CallTargetError::NonSelfFallback(
                    target_name.clone(),
                ));
            }
        }
        if let Some(&target) = indices.get(target_name) {
            replacements.push((index, i64::from(target)));
        } else {
            opaque = true;
        }
    }
    if opaque {
        return Ok(CallRemap::Opaque);
    }
    for (index, target) in replacements {
        if let Some(held) = function.code.get_mut(index) {
            held.immediate = target;
        }
    }
    Ok(CallRemap::Complete)
}

fn compact_sources(
    functions: &mut [Function],
    sources: Vec<Source>,
) -> Result<Vec<Source>, String> {
    let referenced = functions
        .iter()
        .flat_map(|function| {
            function.source.into_iter().chain(
                function.locations.iter().map(|location| location.source),
            )
        })
        .collect::<BTreeSet<_>>();
    let mut remap = BTreeMap::new();
    for (new, old) in referenced.iter().enumerate() {
        let new = u32::try_from(new)
            .map_err(|_| "PolyASM source index exceeds u32".to_owned())?;
        remap.insert(*old, new);
    }
    for function in functions {
        if let Some(source) = function.source.as_mut()
            && let Some(&new) = remap.get(&*source)
        {
            *source = new;
        }
        for location in &mut function.locations {
            if let Some(&new) = remap.get(&location.source) {
                location.source = new;
            }
        }
    }
    let mut kept = Vec::with_capacity(remap.len());
    for (index, source) in sources.into_iter().enumerate() {
        let index = u32::try_from(index)
            .map_err(|_| "PolyASM source index exceeds u32".to_owned())?;
        if remap.contains_key(&index) {
            kept.push(source);
        }
    }
    Ok(kept)
}

fn calls_match_signatures(
    function: &Function,
    signatures: &[FunctionSignature],
) -> bool {
    function
        .code
        .iter()
        .filter(|instruction| instruction.opcode == Opcode::Call)
        .all(|instruction| {
            call_matches_signature(function, *instruction, signatures)
        })
}

fn propagate_semantic_call_fallbacks(
    functions: &mut [Function],
    mut fallback: impl FnMut(usize) -> Result<Function, String>,
) -> Result<(), String> {
    loop {
        let rejected = functions
            .iter()
            .enumerate()
            .filter_map(|(index, function)| {
                (!calls_match_functions(function, functions)).then_some(index)
            })
            .collect::<Vec<_>>();
        if rejected.is_empty() {
            return Ok(());
        }
        for index in rejected {
            let replacement = fallback(index)?;
            if let Some(held) = functions.get_mut(index) {
                *held = replacement;
            }
        }
    }
}

fn calls_match_functions(function: &Function, functions: &[Function]) -> bool {
    function
        .code
        .iter()
        .filter(|instruction| instruction.opcode == Opcode::Call)
        .all(|instruction| {
            let Some(callee) = usize::try_from(instruction.immediate)
                .ok()
                .and_then(|target| functions.get(target))
            else {
                return false;
            };
            semantic_call_signature(
                function,
                *instruction,
                callee.params.len(),
                callee.result.is_some(),
            )
            .is_some_and(|(params, result)| {
                params == callee.params && result == callee.result
            })
        })
}

fn call_matches_signature(
    function: &Function,
    instruction: Instruction,
    signatures: &[FunctionSignature],
) -> bool {
    let Some(signature) = usize::try_from(instruction.immediate)
        .ok()
        .and_then(|target| signatures.get(target))
    else {
        return false;
    };
    let Some((params, result)) = semantic_call_signature(
        function,
        instruction,
        signature.params.len(),
        !signature.returns.is_empty(),
    ) else {
        return false;
    };
    domain_signature_admits(signature, params, result)
}

/// Reads the argument registers and result of one semantic call.
///
/// How many argument registers to read is `arity`, the callee's own declared
/// parameter count, taken from the callee alone. The format keeps a `Call`'s
/// third register slot empty, and one statement of the arity, the callee's
/// signature, is the whole of what the read needs: a caller that disagrees
/// with it disagrees about the register types too, and the slice comparison
/// below catches it.
fn semantic_call_signature(
    function: &Function,
    instruction: Instruction,
    arity: usize,
    has_result: bool,
) -> Option<(&[ValueType], Option<ValueType>)> {
    let params = match instruction.src0 {
        None => (arity == 0).then_some(&[][..])?,
        Some(first) => {
            if arity == 0 {
                return None;
            }
            let start = usize::from(first.number());
            function.registers.get(start..start.checked_add(arity)?)?
        }
    };
    let result = if has_result {
        let dst = instruction.dst?;
        (function.registers.get(usize::from(dst.number()))
            == Some(&instruction.ty))
        .then_some(())?;
        Some(instruction.ty)
    } else {
        (instruction.ty == ValueType::I32 && instruction.dst.is_none())
            .then_some(())?;
        None
    };
    Some((params, result))
}

fn function_matches_signature(
    function: &Function,
    signature: &FunctionSignature,
) -> bool {
    semantic_callable_kind(function) == Some(signature.callable_kind)
        && domain_signature_admits(signature, &function.params, function.result)
        && function.registers.starts_with(&function.params)
}

fn semantic_callable_kind(function: &Function) -> Option<CallableKind> {
    let root = function.always_scopes.first()?;
    if root.block.is_some() || root.instruction.is_some() {
        return None;
    }
    match root.kind {
        AlwaysScopeKind::Closure => Some(CallableKind::Closure),
        AlwaysScopeKind::Function => Some(CallableKind::Function),
        AlwaysScopeKind::Statement | AlwaysScopeKind::StatementRange => None,
    }
}

fn fallback_function(
    signature: &FunctionSignature,
    index: usize,
    source: Option<u32>,
) -> Result<Function, String> {
    // The semantic graph is an optional specialization sidecar. The
    // interchange image owns execution, including hidden struct parameters
    // and multiple returns. Where that ABI outgrows this scalar sidecar, the
    // sidecar keeps the stable function index and an opaque portable-fallback
    // instruction.
    let domain = domain_signature(signature);
    let (params, result) = domain.unwrap_or((Vec::new(), None));
    let index = u32::try_from(index)
        .map_err(|_| "PolyASM function index exceeds u32".to_owned())?;
    let Some(kind) = fallback_root_kind(signature.callable_kind) else {
        return Err(format!(
            "PolyASM function `{}` lacks both a semantic fragment and a callable identity",
            signature.name
        ));
    };
    Ok(Function {
        always_scopes: vec![AlwaysScope {
            block: None,
            capabilities: 0,
            instruction: None,
            kind,
        }],
        code: vec![Instruction::portable_fallback(index)],
        hints: Vec::new(),
        debug_scopes: Vec::new(),
        debug_variables: Vec::new(),
        locations: Vec::new(),
        name: signature.name.clone(),
        params: params.clone(),
        registers: params,
        result,
        source,
        closure_environment: ClosureEnvironment::None,
    })
}

const fn fallback_root_kind(kind: CallableKind) -> Option<AlwaysScopeKind> {
    match kind {
        CallableKind::Unknown => None,
        CallableKind::Function => Some(AlwaysScopeKind::Function),
        CallableKind::Closure => Some(AlwaysScopeKind::Closure),
    }
}
