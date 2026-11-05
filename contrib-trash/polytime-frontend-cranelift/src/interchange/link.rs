//! Final symbolic closure and public `.poly` linkage.
//!
//! Every object of a crate graph comes here once, the local one first, and
//! leaves as one closed executable image: the reachable records are framed
//! through [`crate::interchange::reframe`], every symbol resolves to the
//! index the image assigns, and the semantic and lifecycle fragments close
//! beside it. This is the one path that assigns execution indexes.

use ::alloc::{
    borrow::ToOwned,
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    vec::Vec,
};
use ::polyasm_format::{
    container::NO_ENTRY,
    executable::{
        self, AbiParam, Data as WireData, DefinedFunction,
        Function as WireFunction, Image as WireImage, InstructionStream,
        Linkage, Opcode, Relocation as WireRelocation, RelocationKind,
        RelocationTarget as WireRelocationTarget, ScalarType, SyscallFunction,
    },
    ir::Request,
    library,
    options::{HEAP_BASE_SYMBOL, HEAP_END_SYMBOL},
    syscall::{self, Offered, PointerWidth},
};

use ::polyasm::object::{
    Data, Function, FunctionSignature, Object, Relocation, RelocationTarget,
    domain::CallRequest, merge,
};

use crate::interchange::{
    domain::{self, Finishing, LinkFragment},
    reframe::{self, Framing, runtime},
    work,
};

/// What a final link publishes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Product {
    /// A library of callable roots, with an optional program entry.
    Cdylib,
    /// A program, entered at the compiler-selected entry symbol.
    Executable,
}

/// One final link: every object of a crate graph and what it becomes.
#[derive(Clone, Debug)]
pub(crate) struct Linking {
    /// Every object, the local one first.
    pub(crate) objects: Vec<Object>,
    /// What the link publishes.
    pub(crate) product: Product,
    /// The pointer width the target fixes.
    pub(crate) width: PointerWidth,
}

/// Merges every local and dependency object and emits one closed public
/// image.
///
/// # Errors
///
/// Answers `Err` with the reason the image stops: a symbol every object leaves
/// undefined, two definitions that disagree, a body that stops at framing, or a
/// table that stops at encoding.
pub(crate) fn link(linking: Linking) -> Result<Vec<u8>, String> {
    let Linking {
        mut objects,
        product,
        width,
    } = linking;
    let Some(local) = objects.first() else {
        return Err("PolyASM final linkage received zero objects".to_owned());
    };
    let entry = local.entry.clone();
    let mut root_functions = local
        .interchange
        .functions
        .iter()
        .filter(|function| {
            matches!(function.linkage, Linkage::Export | Linkage::Preemptible)
        })
        .map(|function| function.name.clone())
        .collect::<BTreeSet<_>>();
    let root_data = local
        .interchange
        .data
        .iter()
        .filter(|object| {
            matches!(object.linkage, Linkage::Export | Linkage::Preemptible)
        })
        .map(|object| object.name.clone())
        .collect::<BTreeSet<_>>();
    let local_works = local
        .work
        .as_ref()
        .map(|work| work.works.clone())
        .unwrap_or_default();
    let local_interchange_definitions = interchange_definitions(local);
    let local_domain_definitions = domain_definitions(local);
    if let Some(entry) = &local.entry {
        root_functions.insert(entry.clone());
    }

    // Cargo feature-unifies a dependency's direct-image Work into its
    // rlib. The local direct image owns an exact matching lifecycle; only
    // that dependency copy goes, ahead of ordinary symbol conflict checks.
    for object in objects.iter_mut().skip(1) {
        let dependency_interchange_definitions =
            interchange_definitions(object);
        let dependency_domain_definitions = domain_definitions(object);
        let counts = |name: &str| {
            (
                local_interchange_definitions
                    .get(name)
                    .copied()
                    .unwrap_or(0),
                local_domain_definitions.get(name).copied().unwrap_or(0),
                dependency_interchange_definitions
                    .get(name)
                    .copied()
                    .unwrap_or(0),
                dependency_domain_definitions
                    .get(name)
                    .copied()
                    .unwrap_or(0),
            )
        };
        let mut shadowed = BTreeSet::new();
        let mut shadowed_work_ids = BTreeSet::new();
        if let Some(work) = object.work.as_mut() {
            let mut kept = Vec::with_capacity(work.works.len());
            for record in &work.works {
                let Some(local) = local_works.iter().find(|local| {
                    local.id == record.id
                        && local.alloc == record.alloc
                        && local.dealloc == record.dealloc
                        && local.drop == record.drop
                        && local.poll == record.poll
                        && local.start == record.start
                }) else {
                    kept.push(true);
                    continue;
                };
                let Some(prefix) = local.alloc.strip_suffix("::alloc") else {
                    return Err(
                        "local Work alloc symbol lacks a canonical role suffix"
                            .to_owned(),
                    );
                };
                let mut components = prefix
                    .strip_prefix(::polyasm_format::work::GUEST_SYMBOL_PREFIX)
                    .unwrap_or("")
                    .split("::");
                if components.next().is_none_or(str::is_empty)
                    || components.next().is_none_or(str::is_empty)
                    || components.next().is_some()
                {
                    return Err(
                        "local Work alloc symbol lacks a canonical guest prefix"
                            .to_owned(),
                    );
                }
                if local.dealloc != format!("{prefix}::dealloc")
                    || local.drop != format!("{prefix}::drop")
                    || local.poll != format!("{prefix}::poll")
                    || local.start != format!("{prefix}::start")
                {
                    return Err(
                        "local Work symbols form more than one canonical lifecycle"
                            .to_owned(),
                    );
                }
                if !shadowed_work_ids.insert(local.id) {
                    return Err(format!(
                        "feature-unified dependency contains duplicate Work identity {:#010x}",
                        local.id
                    ));
                }
                shadowed.extend(
                    ["alloc", "dealloc", "drop", "poll", "start"]
                        .map(|role| format!("{prefix}::{role}")),
                );
                let manifest_len = format!("{prefix}::manifest-len");
                let manifest_ptr = format!("{prefix}::manifest-ptr");
                let len = counts(&manifest_len);
                let ptr = counts(&manifest_ptr);
                if len.0 > 1
                    || ptr.0 > 1
                    || len.2 > 1
                    || ptr.2 > 1
                    || len.0 != len.1
                    || ptr.0 != ptr.1
                    || len.2 != len.3
                    || ptr.2 != ptr.3
                    || len.0 != ptr.0
                    || len.2 != ptr.2
                    || len.0 != len.2
                {
                    return Err(format!(
                        "feature-unified dependency Work `{prefix}` has mismatched optional manifest definitions"
                    ));
                }
                if len.0 == 1 {
                    shadowed.extend([manifest_len, manifest_ptr]);
                }
                kept.push(false);
            }
            let mut kept = kept.into_iter();
            work.works.retain(|_| kept.next().unwrap_or(true));
            if work.works.is_empty() {
                object.work = None;
            }
        }
        if !shadowed.is_empty() {
            for name in &shadowed {
                let (
                    local_interchange,
                    local_domain,
                    dependency_interchange,
                    dependency_domain,
                ) = counts(name);
                if local_interchange != 1 || local_domain != 1 {
                    return Err(format!(
                        "local direct-image Work symbol `{name}` must have exactly one interchange and semantic definition"
                    ));
                }
                if dependency_interchange != 1 || dependency_domain != 1 {
                    return Err(format!(
                        "feature-unified dependency Work symbol `{name}` must have exactly one interchange and semantic definition"
                    ));
                }
            }
            object
                .interchange
                .functions
                .retain(|function| !shadowed.contains(&function.name));
            object
                .domain
                .functions
                .retain(|function| !shadowed.contains(&function.name));
        }
    }
    for object in &objects {
        for root in &object.offload_roots {
            root_functions.insert(root.name.clone());
        }
    }
    objects.sort_by(|left, right| left.crate_name.cmp(&right.crate_name));
    let mut functions = BTreeMap::<String, Function>::new();
    let mut data = BTreeMap::<String, Data>::new();
    let mut aliases = BTreeMap::<String, String>::new();
    let mut domains = Vec::new();
    let mut call_requests = Vec::<(usize, CallRequest)>::new();
    let mut retained_origins = BTreeMap::new();
    let mut works = Vec::new();

    for (origin, object) in objects.into_iter().enumerate() {
        let mut definitions = BTreeMap::new();
        for function in object
            .interchange
            .functions
            .iter()
            .filter(|function| function.code.is_some())
        {
            if definitions
                .insert(function.name.clone(), function.compiler_instance)
                .is_some()
            {
                return Err(format!(
                    "duplicate interchange function body `{}` in one PolyASM object",
                    function.name
                ));
            }
        }
        for (symbol, syscall) in object.syscall_aliases {
            if let Some(previous) =
                aliases.insert(symbol.clone(), syscall.clone())
                && previous != syscall
            {
                return Err(format!(
                    "conflicting PolyASM syscall aliases for `{symbol}`: `{previous}` and `{syscall}`"
                ));
            }
        }
        for function in object.interchange.functions {
            merge_function(
                &mut functions,
                &mut retained_origins,
                origin,
                function,
            )?;
        }
        for object in object.interchange.data {
            merge_data(&mut data, object)?;
        }
        call_requests.extend(
            object
                .domain
                .call_requests
                .iter()
                .cloned()
                .map(|call| (origin, call)),
        );
        domains.push(LinkFragment {
            definitions,
            fragment: object.domain,
            origin,
        });
        if let Some(work) = object.work {
            works.push(work);
        }
    }
    reject_linker_data_definitions(&data)?;
    let call_requests = call_requests
        .into_iter()
        .filter(|(origin, call)| {
            retained_origins.get(&call.caller) == Some(origin)
        })
        .map(|(_, call)| call)
        .collect::<Vec<_>>();
    // Lifecycle entries are public roots even when their compiler linkage is
    // hidden. The final Work table refers to these names directly.
    for work in &works {
        root_functions.insert(work.heap_alloc.clone());
        root_functions.insert(work.heap_dealloc.clone());
        for record in &work.works {
            root_functions.extend([
                record.alloc.clone(),
                record.start.clone(),
                record.poll.clone(),
                record.drop.clone(),
                record.dealloc.clone(),
            ]);
        }
    }

    let (reachable_functions, reachable_data) =
        reachable_symbols(&functions, &data, root_functions, root_data)?;
    let call_requests = call_requests
        .into_iter()
        .filter(|call| reachable_functions.contains(&call.caller))
        .collect::<Vec<_>>();
    functions.retain(|name, _| reachable_functions.contains(name));
    data.retain(|name, _| reachable_data.contains(name));
    let linker_data_boundaries = define_linker_data_boundaries(&mut data);
    let data_order = data.keys().cloned().collect::<Vec<_>>();

    // A bodyless record owns zero guest code and therefore zero addresses, and
    // a defined one is reached by address rather than by syscall id. This
    // set decides both: an ordinary relocation naming a host call, through
    // a reified function pointer or a vtable entry, stops the link, and so
    // does a host-call relocation naming a defined record.
    let addressless = functions
        .iter()
        .filter(|(_, function)| function.code.is_none())
        .map(|(name, _)| name.clone())
        .collect::<BTreeSet<_>>();
    let runtime_aliases = aliases
        .iter()
        .filter(|(name, symbol)| {
            addressless.contains(*name) && runtime::operation(symbol).is_some()
        })
        .map(|(name, symbol)| (name.clone(), symbol.clone()))
        .collect::<BTreeMap<_, _>>();
    let function_indices = indexed(functions.keys())?;
    let data_indices = indexed(data_order.iter())?;
    let (data_starts, initialized_bytes) = layout_initialized_data(
        &data,
        &data_order,
        !linker_data_boundaries.is_empty(),
    )?;
    // What the header states is what this image occupies, and stays silent
    // about a heap. The heap is the loader's: it lends the memory and
    // therefore says how far it reaches, and a figure written here would be
    // the image fixing a runtime geometry on every thread that runs it.
    // Byte zero still belongs to every image as the null-address
    // reservation. In particular, release optimization removes every data
    // object from an otherwise executable crate, and encoding that state as
    // zero would produce the zero-memory sentinel every public decoder
    // stops on.
    let memory_bytes = initialized_bytes.max(1);
    // A cdylib publishes its callable roots with an optional program entry.
    // The wire format spells a library's absent entry with this sentinel.
    let entry = match entry {
        Some(entry_name) => {
            function_indices.get(&entry_name).copied().ok_or_else(|| {
                format!(
                    "PolyASM executable entry `{entry_name}` lacks a linked interchange definition"
                )
            })?
        }
        None if product == Product::Cdylib || !works.is_empty() => NO_ENTRY,
        None => {
            return Err(
                "PolyASM final executable lacks a compiler-selected entry symbol"
                    .to_owned(),
            );
        }
    };
    let mut wire_image =
        WireImage::empty_at((entry != NO_ENTRY).then_some(entry), width);
    let mut signatures = Vec::with_capacity(functions.len());
    let mut native_calls = BTreeMap::<String, Vec<(String, u32, u32)>>::new();
    let closing = Closing {
        addressless: &addressless,
        aliases: &aliases,
        data: &data_indices,
        functions: &function_indices,
    };

    for function in functions.into_values() {
        signatures.push(FunctionSignature {
            callable_kind: function.callable_kind,
            name: function.name.clone(),
            params: function.params.clone(),
            returns: function.returns.clone(),
        });
        if let Some(code) = &function.code {
            let framed = reframe::frame(Framing {
                aliases: &runtime_aliases,
                code,
                pointer_width: width,
                relocations: &function.relocations,
            })
            .map_err(|error| {
                format!(
                    "PolyASM function `{}` holds an interchange buffer other than one instruction stream: {error}",
                    function.name
                )
            })?;
            let mut relocations = Vec::new();
            for relocation in &function.relocations {
                // An operator instruction's call names its portable body
                // after the instruction's symbol; the row's record closes on
                // that body.
                let renamed;
                let relocation = match &relocation.target {
                    RelocationTarget::Function(name) => {
                        match library::instruction(name) {
                            Some((_, Some(record))) => {
                                renamed = Relocation {
                                    target: RelocationTarget::Function(
                                        record.to_owned(),
                                    ),
                                    ..relocation.clone()
                                };
                                &renamed
                            }
                            _ => relocation,
                        }
                    }
                    _ => relocation,
                };
                if relocation.kind == RelocationKind::PcRelative32
                    && framed.answers_library_call(relocation.offset)
                {
                    continue;
                }
                if relocation.kind == RelocationKind::HostCall8
                    && relocation.addend == 0
                    && let RelocationTarget::Function(name) = &relocation.target
                    && runtime_aliases.contains_key(name)
                {
                    continue;
                }
                if is_instruction(&relocation.target) {
                    continue;
                }
                if relocation.kind == RelocationKind::PcRelative32
                    && let RelocationTarget::Function(callee) =
                        &relocation.target
                    && let Some(pc) = framed.direct_call_pc(relocation.offset)
                {
                    native_calls
                        .entry(function.name.clone())
                        .or_default()
                        .push((callee.clone(), relocation.offset, pc));
                }
                // Two offsets, and two different numbers. The first is
                // where the fixup is written, which reframing moved; the
                // second is what a pc-relative displacement is measured
                // against, translated across expanded packet frames through
                // the same counter map as in-body branches and jump tables.
                let offset = framed
                    .wire_offset(relocation.offset, relocation.kind)
                    .ok_or_else(|| {
                        format!(
                            "PolyASM relocation in `{}` at offset {} names zero framed instruction operands",
                            function.name, relocation.offset
                        )
                    })?;
                let mut translated = closing.relocation(relocation, offset)?;
                translated.place_offset =
                    framed.counter(relocation.offset).map_err(|error| {
                        format!(
                            "invalid relocated packet instruction counter: {error}"
                        )
                    })?;
                if let RelocationTarget::SelfFunctionOffset(source) =
                    relocation.target
                {
                    translated.target_offset =
                        framed.counter(source).map_err(|error| {
                            format!(
                                "invalid packet instruction landing counter: {error}"
                            )
                        })?;
                }
                relocations.push(translated);
            }
            wire_image.push_function(WireFunction::defined(DefinedFunction {
                alignment: function.alignment,
                call_conv: function.call_conv,
                linkage: function.linkage,
                name: function.name,
                params: function.params,
                relocations,
                returns: function.returns,
                stream: framed.into_stream(),
            }));
        } else {
            wire_image.push_function(import(function, &aliases, width)?);
        }
    }

    for name in data_order {
        let Some(object) = data.remove(&name) else {
            continue;
        };
        let Some(bytes) = object.bytes else {
            return Err(format!(
                "unresolved PolyASM data object `{}` after final linkage",
                object.name
            ));
        };
        let mut relocations = Vec::new();
        for relocation in &object.relocations {
            // A data fixup is written where it is stated, and every
            // initializer keeps its frame, so its two offsets coincide.
            relocations
                .push(closing.relocation(relocation, relocation.offset)?);
        }
        // A boundary record carries zero storage, so it asks for zero
        // alignment: the address it stands for is the loader's to
        // choose and rounding it here would be this linker answering
        // for the loader after all.
        let alignment = match linker_data_boundaries.contains(&object.name) {
            true => None,
            false => Some(object.alignment),
        };
        wire_image.push_data(WireData {
            alignment,
            bytes,
            linkage: object.linkage,
            name: object.name,
            relocations,
            tls: object.tls,
            writable: object.writable,
        });
    }

    let mut sections = Vec::new();
    if let Some(work) = work::finish(width, &signatures, works)? {
        sections.push(work);
    }
    domain::finish(Finishing {
        signatures: &signatures,
        data_starts: &data_starts,
        entry,
        executable: |_semantic| {
            place_call_requests(
                &call_requests,
                &native_calls,
                &mut wire_image,
            )?;
            executable::encode(&wire_image).map_err(|error| {
                format!("invalid translated PolyASM executable image: {error}")
            })
        },
        fragments: domains,
        memory_bytes,
        retained_origins: &retained_origins,
        sections,
        width,
    })
}

/// Answers the record a bodyless declaration links as.
///
/// A host call is the one undefined symbol this image takes, so it is the
/// one that still imports here: the compiler issues every other linkage for
/// a body it expects, a closed compiler helper is declared local, and a
/// marker the guest relies on stops where the image is built. A dropped
/// definition is named as one, ahead of any syscall-table lookup.
fn import(
    function: Function,
    aliases: &BTreeMap<String, String>,
    width: PointerWidth,
) -> Result<WireFunction, String> {
    if function.linkage != Linkage::Import {
        return Err(format!(
            "PolyASM function `{}` is declared as a definition and every object leaves its body out",
            function.name
        ));
    }
    // The `wasm_import_module` map is what makes a record a host call, and
    // the compiler reads that same map to encode a call site as one, so it
    // decides first and alone: a declaration it names is a host import
    // whatever the record's ABI spells, and one it leaves unnamed is an
    // ordinary import every object left undefined.
    let Some(syscall_name) = aliases.get(&function.name) else {
        // An `f16` or `f128` in the ABI is the one missing definition this
        // target creates by construction. The target publishes both widths
        // as unreliable, so the sysroot builds `compiler_builtins` with
        // `f16_enabled` and `f128_enabled` off and it defines zero helpers of
        // either width. Whether such a helper is reached is a
        // whole-program question, and a crate object carries an import
        // that pruning drops at times, so this is the first place able
        // to decide. Only the ABI the record kept is readable here: an
        // `i128` or `f128` return moves into a struct-return pointer on
        // this architecture, so a helper whose sole wide float was its
        // return spells the width in zero places and is named below as
        // the missing definition it is.
        if names_unsupplied_float(&function.params, &function.returns) {
            return Err(format!(
                "PolyASM function `{}` names `f16` or `f128` in its ABI and every object leaves its body out; this target publishes both widths as unreliable, so the compiler helpers of both widths stay unbuilt",
                function.name
            ));
        }
        return Err(format!(
            "PolyASM function `{}` imports zero host modules and every object leaves its body out",
            function.name
        ));
    };
    if let Some(opcode) = runtime::operation(syscall_name) {
        if !runtime::matches(opcode, &function.params, &function.returns, width)
        {
            return Err(format!(
                "PolyASM import `{}` has ABI {:?} -> {:?}, which the dedicated runtime operation `{syscall_name}` names otherwise at a {width:?} pointer",
                function.name, function.params, function.returns
            ));
        }
        // Keep the declaration's index for the semantic call graph. Its
        // executable body is the same dedicated operation selected at direct
        // call sites, followed by an ordinary return.
        let stream = InstructionStream::try_encoded(&[
            runtime::frame(opcode, 1),
            runtime::frame(Opcode::Ret, 1),
        ])
        .map_err(|error| format!("invalid runtime operation: {error}"))?;
        return Ok(WireFunction::defined(DefinedFunction {
            alignment: function.alignment,
            call_conv: function.call_conv,
            linkage: Linkage::Hidden,
            name: function.name,
            params: function.params,
            relocations: Vec::new(),
            returns: function.returns,
            stream,
        }));
    }
    let Some(descriptor) = syscall::compiler_by_name(syscall_name) else {
        return Err(format!(
            "PolyASM host import `{}` names `{syscall_name}`, which lies outside the closed syscall table",
            function.name
        ));
    };
    if !syscall::matches_executable(Offered {
        id: descriptor.id().to_byte(),
        params: &function.params,
        returns: &function.returns,
        width,
    }) {
        return Err(format!(
            "PolyASM syscall `{}` has ABI {:?} -> {:?}, and `{syscall_name}` registers {:?} -> {:?} at a {:?} pointer",
            function.name,
            function.params,
            function.returns,
            descriptor.params(),
            descriptor.returns(),
            width
        ));
    }
    Ok(WireFunction::syscall(SyscallFunction {
        call_conv: function.call_conv,
        name: function.name,
        params: function.params,
        returns: function.returns,
        syscall_id: descriptor.id().to_byte(),
    }))
}

/// Counts the interchange bodies one object defines, by symbol.
fn interchange_definitions(object: &Object) -> BTreeMap<String, usize> {
    let mut definitions = BTreeMap::<String, usize>::new();
    for function in object
        .interchange
        .functions
        .iter()
        .filter(|function| function.code.is_some())
    {
        *definitions.entry(function.name.clone()).or_default() += 1;
    }
    definitions
}

/// Counts the semantic functions one object defines, by symbol.
fn domain_definitions(object: &Object) -> BTreeMap<String, usize> {
    let mut definitions = BTreeMap::<String, usize>::new();
    for function in &object.domain.functions {
        *definitions.entry(function.name.clone()).or_default() += 1;
    }
    definitions
}

/// Numbers every name in order.
fn indexed<'a>(
    names: impl Iterator<Item = &'a String>,
) -> Result<BTreeMap<String, u32>, String> {
    let mut indices = BTreeMap::new();
    for (index, name) in names.enumerate() {
        let index = u32::try_from(index).map_err(|_| {
            "PolyASM image exceeds the u32 record index space".to_owned()
        })?;
        indices.insert(name.clone(), index);
    }
    Ok(indices)
}

/// Answers whether one relocation names a dedicated instruction the reframe
/// already spelled, so it carries zero fixups into the image.
const fn is_instruction(target: &RelocationTarget) -> bool {
    target.packet().is_some()
        || matches!(
            target,
            RelocationTarget::MemoryCompare
                | RelocationTarget::MemoryCopy
                | RelocationTarget::MemoryCopy8
                | RelocationTarget::MemoryCopy64
                | RelocationTarget::MemoryMove
                | RelocationTarget::MemorySet
        )
}

/// Carries each caller-owned request from its native relocation byte offset
/// to the exact framed executable direct-call PC.
fn place_call_requests(
    call_requests: &[CallRequest],
    native_calls: &BTreeMap<String, Vec<(String, u32, u32)>>,
    image: &mut WireImage,
) -> Result<(), String> {
    let mut bound = BTreeMap::<(String, u32), Request>::new();
    for call in call_requests {
        let native_matches = native_calls
            .get(&call.caller)
            .into_iter()
            .flatten()
            .filter(|(target, offset, _)| {
                target == &call.callee && *offset == call.offset
            })
            .map(|(_, _, pc)| *pc)
            .collect::<Vec<_>>();
        let [pc] = native_matches.as_slice() else {
            return Err(format!(
                "PolyASM offload call-site relocation lacks a unique executable call in `{}` for `{}`",
                call.caller, call.callee,
            ));
        };
        if let Some(previous) =
            bound.insert((call.caller.clone(), *pc), call.request)
            && previous != call.request
        {
            return Err(
                "one linked PolyASM call receives conflicting offload requests"
                    .to_owned(),
            );
        }
        if !image.request_call_site(&call.caller, *pc, call.request) {
            return Err(
                "PolyASM offload request names a non-call executable frame"
                    .to_owned(),
            );
        }
    }
    Ok(())
}

fn reject_linker_data_definitions(
    data: &BTreeMap<String, Data>,
) -> Result<(), String> {
    for name in [HEAP_BASE_SYMBOL, HEAP_END_SYMBOL] {
        if data.get(name).is_some_and(|object| object.bytes.is_some()) {
            return Err(format!(
                "PolyASM linker boundary `{name}` belongs to the linker, and an input object defines it"
            ));
        }
    }
    Ok(())
}

/// Gives the linker boundary declarations a body of zero bytes, so that they
/// travel as ordinary data records.
///
/// The two name addresses in the guest's heap, and the heap is the host's: it
/// ends at the length `mmap` answered on the thread that mapped, which exists
/// once a mapping stands, after an image is linked. So this linker declares
/// rather than answers. A record carrying zero bytes takes zero room in the
/// initialized image and reaches the loader by name, and the loader, which
/// holds the reservation, is what places it.
///
/// The answer names which records this defined, because the initialized-data
/// layout reserves the null byte whenever any of them stands.
fn define_linker_data_boundaries(
    data: &mut BTreeMap<String, Data>,
) -> BTreeSet<String> {
    let mut boundaries = BTreeSet::new();
    for name in [HEAP_BASE_SYMBOL, HEAP_END_SYMBOL] {
        let Some(object) = data.get_mut(name) else {
            continue;
        };
        object.bytes = Some(Vec::new());
        object.linkage = Linkage::Local;
        boundaries.insert(name.to_owned());
    }
    boundaries
}

fn layout_initialized_data(
    data: &BTreeMap<String, Data>,
    order: &[String],
    reserve_null: bool,
) -> Result<(BTreeMap<String, u32>, u64), String> {
    let mut starts = BTreeMap::new();
    let mut end = if data.is_empty() && !reserve_null {
        0_u64
    } else {
        1_u64
    };
    for name in order {
        let Some(object) = data.get(name) else {
            continue;
        };
        let Some(bytes) = object.bytes.as_ref() else {
            return Err(format!(
                "unresolved PolyASM data object `{}` after final linkage",
                object.name
            ));
        };
        end = align_u64(end, object.alignment)?;
        starts.insert(
            name.clone(),
            u32::try_from(end)
                .map_err(|_| "PolyASM data offset exceeds u32".to_owned())?,
        );
        end = u64::try_from(bytes.len())
            .ok()
            .and_then(|length| end.checked_add(length))
            .ok_or_else(|| {
                "PolyASM initialized-data size overflow".to_owned()
            })?;
    }
    Ok((starts, end))
}

fn reachable_symbols(
    functions: &BTreeMap<String, Function>,
    data: &BTreeMap<String, Data>,
    root_functions: BTreeSet<String>,
    root_data: BTreeSet<String>,
) -> Result<(BTreeSet<String>, BTreeSet<String>), String> {
    enum Pending {
        Function(String),
        Data(String),
    }

    let mut pending = root_functions
        .into_iter()
        .map(Pending::Function)
        .chain(root_data.into_iter().map(Pending::Data))
        .collect::<Vec<_>>();
    let mut seen_functions = BTreeSet::new();
    let mut seen_data = BTreeSet::new();

    while let Some(symbol) = pending.pop() {
        let relocations = match symbol {
            Pending::Function(name) => {
                if !seen_functions.insert(name.clone()) {
                    continue;
                }
                let Some(function) = functions.get(&name) else {
                    return Err(format!(
                        "reachable PolyASM function `{name}` lacks a declaration"
                    ));
                };
                function.relocations.as_slice()
            }
            Pending::Data(name) => {
                if !seen_data.insert(name.clone()) {
                    continue;
                }
                let Some(object) = data.get(&name) else {
                    return Err(format!(
                        "reachable PolyASM data `{name}` lacks a declaration"
                    ));
                };
                object.relocations.as_slice()
            }
        };
        for relocation in relocations {
            match &relocation.target {
                // An instruction reaches its portable body where it names
                // one, and is a row of its own where it names zero bodies.
                RelocationTarget::Function(name) => {
                    match library::instruction(name) {
                        Some((_, Some(record))) => {
                            pending.push(Pending::Function(record.to_owned()));
                        }
                        Some((_, None)) => {}
                        None => pending.push(Pending::Function(name.clone())),
                    }
                }
                RelocationTarget::Data(name) => {
                    pending.push(Pending::Data(name.clone()));
                }
                // A dedicated instruction, an offset into the record itself
                // and a compiler-internal name each reach themselves alone.
                _ => {}
            }
        }
    }

    Ok((seen_functions, seen_data))
}

fn merge_function(
    functions: &mut BTreeMap<String, Function>,
    retained_origins: &mut BTreeMap<String, usize>,
    origin: usize,
    next: Function,
) -> Result<(), String> {
    let Some(existing) = functions.get_mut(&next.name) else {
        if next.code.is_some() {
            retained_origins.insert(next.name.clone(), origin);
        }
        functions.insert(next.name.clone(), next);
        return Ok(());
    };
    if existing.call_conv != next.call_conv
        || existing.params != next.params
        || existing.returns != next.returns
    {
        return Err(format!(
            "incompatible cross-crate interchange ABI declarations for `{}`",
            next.name
        ));
    }
    let Some(callable_kind) = existing.callable_kind.merge(next.callable_kind)
    else {
        return Err(format!(
            "conflicting cross-crate callable kinds for `{}`",
            next.name
        ));
    };
    let retained_compiler_instance = merge::retained_compiler_instance(
        existing.code.is_some(),
        existing.compiler_instance,
        next.code.is_some(),
        next.compiler_instance,
    );
    match (&existing.code, &next.code) {
        (Some(left), Some(right)) => {
            let linkage = existing.linkage.max(next.linkage);
            let same_definition = left == right
                && existing.relocations == next.relocations
                && existing.alignment == next.alignment;
            let same_compiler_instance =
                existing.compiler_instance && next.compiler_instance;
            if !merge::definitions_may_coalesce(
                existing.linkage,
                next.linkage,
                same_definition,
                same_compiler_instance,
            ) {
                if !same_definition {
                    return Err(format!(
                        "conflicting interchange function definitions for `{}`; unrelated local symbols keep their own binding across PolyASM objects",
                        next.name,
                    ));
                }
                return Err(format!(
                    "duplicate strong cross-crate interchange function definition for `{}`; the link coalesces compiler-identical local/hidden instances, identical private definitions, and exact definitions involving preemptible linkage alone",
                    next.name,
                ));
            }
            existing.linkage = linkage;
        }
        (None, Some(_)) => {
            let linkage = existing.linkage.max(next.linkage);
            retained_origins.insert(next.name.clone(), origin);
            *existing = next;
            existing.linkage = linkage;
        }
        (Some(_), None) => {}
        (None, None) => {
            if next.linkage.to_byte() > existing.linkage.to_byte() {
                existing.linkage = next.linkage;
            }
        }
    }
    existing.callable_kind = callable_kind;
    existing.compiler_instance = retained_compiler_instance;
    Ok(())
}

fn merge_data(
    data: &mut BTreeMap<String, Data>,
    next: Data,
) -> Result<(), String> {
    let Some(existing) = data.get_mut(&next.name) else {
        data.insert(next.name.clone(), next);
        return Ok(());
    };
    // Imported declarations have zero storage and establish zero mutability or
    // TLS. The definition supplies both, as in the codegen-unit merge.
    let both_defined = existing.bytes.is_some() && next.bytes.is_some();
    if both_defined
        && (existing.writable != next.writable || existing.tls != next.tls)
    {
        return Err(format!(
            "incompatible cross-crate interchange data declarations for `{}`",
            next.name
        ));
    }
    match (&existing.bytes, &next.bytes) {
        (Some(left), Some(right)) => {
            if left != right
                || existing.relocations != next.relocations
                || existing.alignment != next.alignment
            {
                return Err(format!(
                    "conflicting cross-crate interchange data definitions for `{}`",
                    next.name
                ));
            }
            if !merge::definitions_may_coalesce(
                existing.linkage,
                next.linkage,
                true,
                false,
            ) {
                return Err(format!(
                    "duplicate strong cross-crate interchange data definition for `{}`; the link coalesces identical local/hidden definitions and definitions involving preemptible linkage alone",
                    next.name
                ));
            }
            if next.linkage.to_byte() > existing.linkage.to_byte() {
                existing.linkage = next.linkage;
            }
        }
        (None, Some(_)) => {
            let linkage = existing.linkage.max(next.linkage);
            *existing = next;
            existing.linkage = linkage;
        }
        (Some(_), None) => {}
        (None, None) => {
            if next.linkage.to_byte() > existing.linkage.to_byte() {
                existing.linkage = next.linkage;
            }
        }
    }
    Ok(())
}

/// What one relocation closes against: every linked index and the host
/// calls.
struct Closing<'a> {
    addressless: &'a BTreeSet<String>,
    aliases: &'a BTreeMap<String, String>,
    data: &'a BTreeMap<String, u32>,
    functions: &'a BTreeMap<String, u32>,
}

impl Closing<'_> {
    /// Closes one symbolic relocation into the public record it is.
    fn relocation(
        &self,
        relocation: &Relocation,
        offset: u32,
    ) -> Result<WireRelocation, String> {
        let kind = relocation.kind;
        let (target, name, target_index, target_offset) = match &relocation
            .target
        {
            RelocationTarget::Function(name)
                if kind == RelocationKind::HostCall8 =>
            {
                // A host call is dispatched by syscall id rather than by
                // address, so its target is the bodyless record final
                // linkage emits as a syscall. A defined record answered here
                // would silently discard the body some object supplied, so
                // the two encodings stay disjoint from both sides: an
                // addressed relocation names a defined record, and this one
                // names a bodyless one.
                if !self.addressless.contains(name) {
                    return Err(format!(
                        "PolyASM function `{name}` has a body, so a host-call relocation stays clear of it"
                    ));
                }
                let Some(syscall_name) = self.aliases.get(name) else {
                    return Err(format!(
                        "host call `{name}` imports zero host modules"
                    ));
                };
                let Some(descriptor) = syscall::compiler_by_name(syscall_name)
                else {
                    return Err(format!(
                        "host call `{name}` names `{syscall_name}`, which lies outside the closed syscall table"
                    ));
                };
                (
                    WireRelocationTarget::Syscall,
                    syscall_name.clone(),
                    u32::from(descriptor.id().to_byte()),
                    0,
                )
            }
            RelocationTarget::Function(name) => {
                if self.addressless.contains(name) {
                    return Err(format!(
                        "PolyASM function `{name}` lacks a body and so a guest address; a {kind:?} relocation names a function with a body"
                    ));
                }
                let Some(&index) = self.functions.get(name) else {
                    return Err(format!(
                        "unresolved interchange function relocation `{name}`"
                    ));
                };
                (WireRelocationTarget::Function, name.clone(), index, 0)
            }
            RelocationTarget::Data(name) => {
                let Some(&index) = self.data.get(name) else {
                    return Err(format!(
                        "unresolved interchange data relocation `{name}`"
                    ));
                };
                (WireRelocationTarget::Data, name.clone(), index, 0)
            }
            RelocationTarget::SelfFunctionOffset(offset) => (
                WireRelocationTarget::FunctionOffset,
                String::new(),
                u32::MAX,
                *offset,
            ),
            RelocationTarget::Unresolved(name) => {
                return Err(format!(
                    "unresolved compiler-internal interchange relocation `{name}` after final linkage"
                ));
            }
            _ => {
                return Err(
                    "a direct PolyASM instruction relocation survived executable translation"
                        .to_owned(),
                );
            }
        };
        Ok(WireRelocation {
            addend: relocation.addend,
            kind,
            name,
            offset,
            place_offset: relocation.offset,
            target,
            target_index,
            target_offset,
        })
    }
}

fn names_unsupplied_float(params: &[AbiParam], returns: &[AbiParam]) -> bool {
    params.iter().chain(returns).any(|parameter| {
        matches!(parameter.ty, ScalarType::F16 | ScalarType::F128)
    })
}

fn align_u64(value: u64, alignment: u32) -> Result<u64, String> {
    if alignment == 0 || !alignment.is_power_of_two() {
        return Err(format!("invalid PolyASM data alignment {alignment}"));
    }
    let alignment = u64::from(alignment);
    value
        .checked_add(alignment - 1)
        .map(|value| value & !(alignment - 1))
        .ok_or_else(|| "PolyASM data-alignment overflow".to_owned())
}
