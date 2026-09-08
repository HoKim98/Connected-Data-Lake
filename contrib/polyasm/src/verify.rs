extern crate alloc;

use alloc::{vec, vec::Vec};

use polyasm_format::work;

use crate::{
    AlwaysScope, AlwaysScopeKind, Function, HintKind, INSTRUCTION_SIZE,
    Instruction, Module, Opcode, Register, SectionKind, Syscall, ValueType,
    block::{always_block_starts, terminates_block},
    error::{Error, ErrorKind, Site},
    format::{
        ALWAYS_SCOPE_SIZE, DEBUG_PROJECTION_SIZE, DEBUG_RANGE_SIZE,
        DEBUG_SCOPE_SIZE, DEBUG_VARIABLE_HEADER_SIZE, HINT_SIZE, LOCATION_SIZE,
        RECORD_FUNCTION_HEADER_BYTES, SOURCE_HEADER_SIZE,
    },
    result::Result,
};

/// Verifies all structural, type, control-flow, and debug invariants.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "verify_module",
    level = tracing::Level::INFO,
    skip(module),
    err(Display),
))]
pub fn verify(module: &Module) -> Result<()> {
    if module.memory_bytes == 0 {
        return Err(Error::module(ErrorKind::InvalidMemory));
    }
    let function_count = u32::try_from(module.functions.len())
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
    let has_work =
        work::decode_for_module(&module.sections, function_count)?.is_some();
    let valid_entry = match module.entry {
        None => has_work,
        Some(entry) => usize::try_from(entry)
            .is_ok_and(|entry| entry < module.functions.len()),
    };
    if module.functions.is_empty() || !valid_entry {
        return Err(Error::module(ErrorKind::InvalidEntry));
    }
    if encoded_payload_len(module)
        .is_none_or(|length| u32::try_from(length).is_err())
    {
        return Err(Error::module(ErrorKind::LimitExceeded));
    }

    for (index, function) in module.functions.iter().enumerate() {
        let ordinal = u32::try_from(index)
            .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
        if function.name().is_empty() {
            return Err(Error::instruction(Site {
                kind: ErrorKind::InvalidInstruction,
                function: ordinal,
                instruction: 0,
            }));
        }
        let earlier = module
            .functions
            .get(..index)
            .ok_or_else(|| Error::module(ErrorKind::LimitExceeded))?;
        if earlier.iter().any(|other| other.name() == function.name()) {
            return Err(Error::instruction(Site {
                kind: ErrorKind::DuplicateFunction,
                function: ordinal,
                instruction: 0,
            }));
        }
        verify_function(module, ordinal, function)?;
    }
    verify_portable_fallbacks(module)?;
    Ok(())
}

/// Checks one function's shape before looking inside it.
///
/// Every count is bounded by the wire field that carries it, and
/// `crate::encode` states that bound as a value: each header count goes
/// through a `try_from` whose failure is the error. A second comparison here
/// would be a policy, and a plugin owns every policy that refuses a body.
fn verify_function(
    module: &Module,
    function_index: u32,
    function: &Function,
) -> Result<()> {
    if function.registers().get(..function.params().len())
        != Some(function.params())
        || function.code().is_empty()
    {
        return Err(Error::instruction(Site {
            kind: ErrorKind::InvalidType,
            function: function_index,
            instruction: 0,
        }));
    }
    if let Some(source) = function.source()
        && usize::try_from(source)
            .ok()
            .is_none_or(|source| source >= module.sources.len())
    {
        return Err(Error::instruction(Site {
            kind: ErrorKind::InvalidSource,
            function: function_index,
            instruction: 0,
        }));
    }

    for (pc, instruction) in function.code().iter().enumerate() {
        let pc = u32::try_from(pc)
            .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
        verify_instruction(module, function_index, function, pc, instruction)?;
    }
    let Some(last) = function.code().last() else {
        return Err(Error::instruction(Site {
            kind: ErrorKind::InvalidInstruction,
            function: function_index,
            instruction: 0,
        }));
    };
    if !matches!(
        last.opcode,
        Opcode::Branch
            | Opcode::PortableFallback
            | Opcode::Return
            | Opcode::Trap
    ) {
        return Err(Error::instruction(Site {
            kind: ErrorKind::InvalidBranch,
            function: function_index,
            instruction: code_length(function)?.saturating_sub(1),
        }));
    }

    let code_len = code_length(function)?;
    verify_always_scopes(function, function_index)?;
    for hint in function.hints() {
        if hint.start >= hint.end
            || hint.end > code_len
            || hint.kind == HintKind::Machine && hint.value == 0
        {
            return Err(Error::instruction(Site {
                kind: ErrorKind::InvalidHint,
                function: function_index,
                instruction: hint.start,
            }));
        }
    }

    let mut previous_pc = None;
    for location in function.locations() {
        if location.pc >= code_len
            || usize::try_from(location.source)
                .ok()
                .is_none_or(|source| source >= module.sources.len())
            || location.line == 0
            || location.column == 0
            || previous_pc.is_some_and(|pc| location.pc < pc)
        {
            return Err(Error::instruction(Site {
                kind: ErrorKind::InvalidDebugInfo,
                function: function_index,
                instruction: location.pc,
            }));
        }
        previous_pc = Some(location.pc);
    }
    verify_debug_variables(function, function_index, code_len)?;
    Ok(())
}

/// Checks that the debug scope tree is well-formed and that every variable's
/// ranges lie inside the code.
///
/// A scope's parent must come strictly before it, which makes the tree
/// unambiguous and makes a walk from any scope to the root terminate; without
/// that a cyclic parent chain would hang every consumer of the debug
/// information rather than being rejected here.
fn verify_debug_variables(
    function: &Function,
    function_index: u32,
    code_len: u32,
) -> Result<()> {
    let error = |pc| {
        Error::instruction(Site {
            kind: ErrorKind::InvalidDebugInfo,
            function: function_index,
            instruction: pc,
        })
    };
    for (index, scope) in function.debug_scopes().iter().enumerate() {
        match (index, scope.parent) {
            (0, None) => {}
            (0, Some(_)) | (_, None) => return Err(error(0)),
            (_, Some(parent))
                if usize::try_from(parent)
                    .ok()
                    .is_none_or(|parent| parent >= index) =>
            {
                return Err(error(0));
            }
            _ => {}
        }
    }
    for variable in function.debug_variables() {
        if variable.name.is_empty()
            || usize::try_from(variable.scope)
                .ok()
                .is_none_or(|scope| scope >= function.debug_scopes().len())
            || variable.register.is_some_and(|register| {
                usize::from(register.number()) >= function.registers().len()
            })
            || variable.ranges.is_empty()
        {
            return Err(error(0));
        }
        let mut previous_end = None;
        for range in &variable.ranges {
            if range.start >= range.end
                || range.end > code_len
                || previous_end.is_some_and(|end| range.start < end)
            {
                return Err(error(range.start));
            }
            previous_end = Some(range.end);
        }
    }
    Ok(())
}

/// Checks that a module using portable fallbacks carries exactly the executable
/// section they need.
///
/// Presence is checked in both directions (a fallback instruction without the
/// section, and the section without any fallback), because either mismatch
/// means the module and its executable image are built from different sources.
fn verify_portable_fallbacks(module: &Module) -> Result<()> {
    let has_fallback = module.functions.iter().any(|function| {
        function
            .code()
            .iter()
            .any(|instruction| instruction.opcode == Opcode::PortableFallback)
    });
    let mut sections = module.sections.iter().filter(|section| {
        section.standardized_kind() == SectionKind::PolytimeExecutable
    });
    let section = match (sections.next(), has_fallback) {
        (None, false) => return Ok(()),
        (None, true) => return Err(Error::module(ErrorKind::InvalidSection)),
        (Some(section), _) => section,
    };
    if sections.next().is_some() {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    let image = crate::executable::decode(section)?;
    if image.entry() != module.entry
        || image.functions().len() != module.functions.len()
    {
        return Err(Error::module(ErrorKind::InvalidSection));
    }

    for (index, (function, portable)) in
        module.functions.iter().zip(image.functions()).enumerate()
    {
        let ordinal = u32::try_from(index)
            .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
        let error = |kind| {
            Error::instruction(Site {
                kind,
                function: ordinal,
                instruction: 0,
            })
        };
        if function.name() != portable.name() {
            return Err(error(ErrorKind::InvalidType));
        }

        let fallback =
            function.code().iter().enumerate().find(|(_, instruction)| {
                instruction.opcode == Opcode::PortableFallback
            });
        let aggregate = crate::abi::aggregate_return(portable)
            .map_err(|_| error(ErrorKind::InvalidType))?;
        // Domain calls carry scalar argument types, with no indication of
        // caller-owned aggregate storage. The portable call graph preserves
        // that convention; a domain caller must not invent it from an integer.
        if aggregate.is_some() && has_domain_caller(module, ordinal) {
            return Err(error(ErrorKind::InvalidCall));
        }
        let signature_matches = portable_signature_matches(function, portable);
        let opaque_internal = !signature_matches
            && fallback.is_some()
            && function.params().is_empty()
            && function.registers().is_empty()
            && function.result().is_none()
            && module.entry != Some(ordinal)
            && !has_domain_caller(module, ordinal);
        let opaque_aggregate = aggregate.is_some()
            && fallback.is_some()
            && function.params().is_empty()
            && function.registers().is_empty()
            && function.result().is_none();
        if !signature_matches && !opaque_internal && !opaque_aggregate {
            return Err(error(ErrorKind::InvalidType));
        }

        if let Some((pc, fallback)) = fallback
            && (function.code().len() != 1
                || pc != 0
                || u32::try_from(fallback.immediate).ok() != Some(ordinal)
                || function
                    .always_scopes()
                    .iter()
                    .any(|scope| scope.capabilities != 0))
        {
            return Err(error(ErrorKind::InvalidCall));
        }
    }
    Ok(())
}

/// Whether any function issues a direct call to `target`.
///
/// A linear scan over the whole module, and no precomputed call graph,
/// because verification runs once per module and building the graph would cost
/// more than the scans it saves.
fn has_domain_caller(module: &Module, target: u32) -> bool {
    module.functions.iter().any(|function| {
        function.code().iter().any(|instruction| {
            instruction.opcode == Opcode::Call
                && u32::try_from(instruction.immediate).ok() == Some(target)
        })
    })
}

/// Whether a domain function and its portable image agree on the boundary they
/// share.
///
/// Both directions of the signature are compared, and the absent result is a
/// case of its own: a domain
/// function with no result must meet a portable one that returns nothing, and
/// treating a one-element return list as compatible with `None` would let a
/// caller read an uninitialised value.
fn portable_signature_matches(
    function: &Function,
    portable: &crate::executable::Function,
) -> bool {
    let returns_match = if let Some(domain) = function.result() {
        portable.returns().len() == 1
            && compatible_abi(domain, portable.returns()[0])
    } else {
        portable.returns().is_empty()
    };
    function.params().len() == portable.params().len()
        && function
            .params()
            .iter()
            .copied()
            .zip(portable.params().iter().copied())
            .all(|(domain, portable)| compatible_abi(domain, portable))
        && returns_match
}

/// Whether one domain type can be passed as one portable ABI parameter.
///
/// A non-normal purpose or a nonzero struct size is refused before the type is
/// even looked at: those describe an indirect or aggregate passing convention
/// that PolyASM's register-passed types cannot express, and admitting one would
/// mean the two sides disagreed about where the value lives, leaving what it
/// is aside.
///
/// The pairs are enumerated rather than derived from widths, because signedness
/// is part of the boundary: an unsigned domain type may meet a signed portable
/// scalar only under the matching extension, and letting width alone decide
/// would silently sign-extend an unsigned value.
fn compatible_abi(
    domain: ValueType,
    portable: crate::executable::AbiParam,
) -> bool {
    use crate::executable::{Extension, Purpose, ScalarType};

    if portable.purpose != Purpose::Normal || portable.struct_size.is_some() {
        return false;
    }
    matches!(
        (domain, portable.ty, portable.extension),
        (ValueType::F32, ScalarType::F32, Extension::None)
            | (ValueType::F64, ScalarType::F64, Extension::None)
            | (
                ValueType::I32,
                ScalarType::I8 | ScalarType::I16 | ScalarType::I32,
                Extension::None | Extension::Signed,
            )
            | (
                ValueType::U32,
                ScalarType::I8 | ScalarType::I16 | ScalarType::I32,
                Extension::None | Extension::Unsigned,
            )
            | (
                ValueType::I64,
                ScalarType::I64,
                Extension::None | Extension::Signed,
            )
            | (
                ValueType::U64,
                ScalarType::I64,
                Extension::None | Extension::Unsigned,
            )
    )
}

/// Checks the `Always` proof scopes a function carries.
///
/// An empty scope list is accepted and returns immediately: a function that
/// proves nothing is not an error, it is a function no placement may rely on.
/// That is the same rule the whole proof system rests on (not knowing and not
/// being able are the same answer), so a frontend that emits no proofs still
/// produces valid modules.
fn verify_always_scopes(
    function: &Function,
    function_index: u32,
) -> Result<()> {
    let scopes = function.always_scopes();
    if scopes.is_empty() {
        return Ok(());
    }
    let error = |instruction| {
        Error::instruction(Site {
            kind: ErrorKind::InvalidProof,
            function: function_index,
            instruction,
        })
    };
    let root = scopes[0];
    if !matches!(
        root.kind,
        AlwaysScopeKind::Closure | AlwaysScopeKind::Function
    ) || root.block.is_some()
        || root.instruction.is_some()
        || root.capabilities & !crate::ALWAYS_CAPABILITY_MASK != 0
    {
        return Err(error(0));
    }

    let counts = always_statement_counts(function).ok_or_else(|| error(0))?;
    let mut required_ranges = Vec::new();
    let mut scope_index = 1_usize;
    for (block, &statements) in counts.iter().enumerate() {
        for instruction in 0..statements {
            let scope = scopes
                .get(scope_index)
                .copied()
                .ok_or_else(|| error(instruction))?;
            if scope.kind != AlwaysScopeKind::Statement
                || scope.block != u32::try_from(block).ok()
                || scope.instruction != Some(instruction)
                || scope.capabilities & !crate::ALWAYS_CAPABILITY_MASK != 0
            {
                return Err(error(scope.instruction.unwrap_or(instruction)));
            }
            scope_index += 1;
        }
    }
    for scope in scopes.get(scope_index..).unwrap_or_default() {
        let Some(range) = scope.range() else {
            return Err(error(scope.instruction.unwrap_or_default()));
        };
        if range.start >= range.end
            || u32::try_from(function.code().len())
                .ok()
                .is_none_or(|length| range.end > length)
            || scope.capabilities & !crate::ALWAYS_CAPABILITY_MASK != 0
            || required_ranges.last().is_some_and(
                |previous: &::core::ops::Range<u32>| {
                    previous.start > range.start
                        || (previous.start == range.start
                            && previous.end >= range.end)
                },
            )
        {
            return Err(error(range.start));
        }
        required_ranges.push(range);
    }
    Ok(())
}

/// Returns the automatic `Always` scope sequence a producer records.
///
/// One scope is derived for the callable itself and one for every normalized
/// statement it retains, so a producer performing no analysis of its own
/// reports `capabilities` for the whole partition, excluding nothing. Like
/// every serialized report those bits are audit metadata a consumer
/// reanalyzes, and a compiler-required statement range is appended after this
/// sequence by whoever requested it. A root kind that is not a callable,
/// unreportable bits, and a body this partition cannot describe all return
/// [`None`].
pub fn always_scopes(
    function: &Function,
    kind: AlwaysScopeKind,
    capabilities: u32,
) -> Option<Vec<AlwaysScope>> {
    if !matches!(kind, AlwaysScopeKind::Closure | AlwaysScopeKind::Function)
        || capabilities & !crate::ALWAYS_CAPABILITY_MASK != 0
    {
        return None;
    }
    let counts = always_statement_counts(function)?;
    let mut scopes = vec![AlwaysScope {
        block: None,
        capabilities,
        instruction: None,
        kind,
    }];
    for (block, &statements) in counts.iter().enumerate() {
        let block = u32::try_from(block).ok()?;
        for instruction in 0..statements {
            scopes.push(AlwaysScope {
                block: Some(block),
                capabilities,
                instruction: Some(instruction),
                kind: AlwaysScopeKind::Statement,
            });
        }
    }
    Some(scopes)
}

/// Counts the statements in each `Always` block, excluding a terminator.
///
/// The terminator is subtracted because a block's statement count is what the
/// proof is about and a branch or return ends the block, with no statement
/// of its own. Every arithmetic step is checked and answers `None` on
/// underflow, so a malformed block boundary is a rejection, and never a
/// wrapped count that would pass a later comparison.
fn always_statement_counts(function: &Function) -> Option<Vec<u32>> {
    let starts = always_block_starts(function)?;
    let mut counts = Vec::with_capacity(starts.len());
    for (block, &start) in starts.iter().enumerate() {
        let end = match starts.get(block + 1).copied() {
            Some(end) => end,
            None => u32::try_from(function.code().len()).ok()?,
        };
        let statements = end.checked_sub(start)?;
        let last = function
            .code()
            .get(usize::try_from(end.checked_sub(1)?).ok()?);
        counts.push(
            if last
                .is_some_and(|instruction| terminates_block(instruction.opcode))
            {
                statements.checked_sub(1)?
            } else {
                statements
            },
        );
    }
    Some(counts)
}

/// Checks one instruction: its operand types, its targets, and its canonical
/// encoding.
///
/// The error closure captures the function and program counter once, so every
/// refusal below names the instruction without each site having to thread the
/// coordinates through. Marked `#[inline]` because it is called once per
/// instruction of the whole module and the closure would otherwise be built
/// behind a call boundary.
///
/// The vector opcodes are checked more loosely than the rest. A vector opcode
/// names its own register bank, which this verifier does not model, so what is
/// checked for them is what still holds without that model: the operand shape,
/// and the integer address a vector load or store rides on.
#[inline]
fn verify_instruction(
    module: &Module,
    function_index: u32,
    function: &Function,
    pc: u32,
    instruction: &crate::Instruction,
) -> Result<()> {
    let error = |kind| {
        Error::instruction(Site {
            kind,
            function: function_index,
            instruction: pc,
        })
    };
    let ty = instruction.ty;
    canonical(instruction, error)?;

    match instruction.opcode {
        Opcode::Nop | Opcode::PortableFallback | Opcode::Trap => {}
        Opcode::Const => register(function, instruction.dst, ty, error)?,
        Opcode::Move | Opcode::Neg => {
            register(function, instruction.dst, ty, error)?;
            register(function, instruction.src0, ty, error)?;
        }
        Opcode::ReinterpretLittle | Opcode::ReinterpretBig => {
            let source = register_type(function, instruction.src0, error)?;
            if !ty.reinterprets(source) {
                return Err(error(ErrorKind::InvalidType));
            }
            register(function, instruction.dst, ty, error)?;
        }
        Opcode::Not => {
            require_integer(ty, error)?;
            register(function, instruction.dst, ty, error)?;
            register(function, instruction.src0, ty, error)?;
        }
        Opcode::Add | Opcode::Div | Opcode::Mul | Opcode::Sub => {
            binary(function, instruction, error)?;
        }
        Opcode::And
        | Opcode::Or
        | Opcode::ShiftLeft
        | Opcode::ShiftRight
        | Opcode::Xor => {
            require_integer(ty, error)?;
            binary(function, instruction, error)?;
        }
        Opcode::Rem => {
            require_integer(ty, error)?;
            binary(function, instruction, error)?;
        }
        Opcode::CompareEq
        | Opcode::CompareGe
        | Opcode::CompareGt
        | Opcode::CompareLe
        | Opcode::CompareLt
        | Opcode::CompareNe => {
            register(function, instruction.src0, ty, error)?;
            register(function, instruction.src1, ty, error)?;
            let result = register_type(function, instruction.dst, error)?;
            require_integer(result, error)?;
            if result.bytes() != 4 {
                return Err(error(ErrorKind::InvalidType));
            }
        }
        Opcode::LoadLittle | Opcode::LoadBig => {
            register(function, instruction.dst, ty, error)?;
            let address = register_type(function, instruction.src0, error)?;
            require_integer(address, error)?;
        }
        Opcode::VectorSplat8 => {
            let source = register_type(function, instruction.src0, error)?;
            require_integer(source, error)?;
        }
        Opcode::VectorLoad => {
            let address = register_type(function, instruction.src0, error)?;
            require_integer(address, error)?;
        }
        Opcode::VectorStore => {
            let address = register_type(function, instruction.src0, error)?;
            require_integer(address, error)?;
        }
        Opcode::VectorCompareEq8 | Opcode::VectorAnd | Opcode::VectorOr => {}
        Opcode::VectorBitmask8 => {
            register(function, instruction.dst, ty, error)?;
            require_integer(ty, error)?;
        }
        Opcode::StoreLittle | Opcode::StoreBig => {
            let address = register_type(function, instruction.src0, error)?;
            require_integer(address, error)?;
            register(function, instruction.src1, ty, error)?;
        }
        Opcode::AtomicAddLittle
        | Opcode::AtomicAddBig
        | Opcode::AtomicAndLittle
        | Opcode::AtomicAndBig
        | Opcode::AtomicExchangeLittle
        | Opcode::AtomicExchangeBig
        | Opcode::AtomicOrLittle
        | Opcode::AtomicOrBig
        | Opcode::AtomicXorLittle
        | Opcode::AtomicXorBig => {
            require_integer(ty, error)?;
            register(function, instruction.dst, ty, error)?;
            let address = register_type(function, instruction.src0, error)?;
            require_integer(address, error)?;
            register(function, instruction.src1, ty, error)?;
        }
        Opcode::AtomicLoadLittle | Opcode::AtomicLoadBig => {
            require_integer(ty, error)?;
            register(function, instruction.dst, ty, error)?;
            let address = register_type(function, instruction.src0, error)?;
            require_integer(address, error)?;
        }
        Opcode::AtomicStoreLittle | Opcode::AtomicStoreBig => {
            require_integer(ty, error)?;
            let address = register_type(function, instruction.src0, error)?;
            require_integer(address, error)?;
            register(function, instruction.src1, ty, error)?;
        }
        Opcode::Branch => branch(function, instruction.immediate, error)?,
        Opcode::BranchIf => {
            let condition = register_type(function, instruction.src0, error)?;
            require_integer(condition, error)?;
            branch(function, instruction.immediate, error)?;
        }
        Opcode::Call => {
            let callee_index = u32::try_from(instruction.immediate)
                .map_err(|_| error(ErrorKind::InvalidCall))?;
            let callee = usize::try_from(callee_index)
                .ok()
                .and_then(|index| module.functions.get(index))
                .ok_or_else(|| error(ErrorKind::InvalidCall))?;
            arguments(function, instruction.src0, callee.params(), error)?;
            match callee.result() {
                Some(result) => {
                    if ty != result {
                        return Err(error(ErrorKind::InvalidType));
                    }
                    register(function, instruction.dst, result, error)?;
                }
                None if instruction.dst.is_some() => {
                    return Err(error(ErrorKind::InvalidRegister));
                }
                None if ty != ValueType::I32 => {
                    return Err(error(ErrorKind::InvalidType));
                }
                None => {}
            }
        }
        Opcode::Return => match function.result() {
            Some(result) if result == ty => {
                register(function, instruction.src0, result, error)?;
            }
            None if instruction.src0.is_none() && ty == ValueType::I32 => {}
            _ => return Err(error(ErrorKind::InvalidType)),
        },
        Opcode::Syscall => {
            let number = u16::try_from(instruction.immediate)
                .map_err(|_| error(ErrorKind::InvalidInstruction))?;
            let syscall = Syscall::from_number(number)
                .ok_or_else(|| error(ErrorKind::InvalidInstruction))?;
            if ty != syscall.result() {
                return Err(error(ErrorKind::InvalidType));
            }
            arguments(function, instruction.src0, syscall.parameters(), error)?;
            register(function, instruction.dst, syscall.result(), error)?;
        }
    }
    Ok(())
}

/// Checks that an instruction's unused fields hold their canonical values.
///
/// This is what makes a module's bytes its identity: if an unused register or
/// immediate could hold anything, two different byte sequences would describe
/// the same program, and the `encoded()` pass-through path (where a `.poly` is
/// copied through rather than re-emitted) would not be an identity.
/// Rejecting here is what lets every other layer treat the bytes as canonical.
fn canonical(
    instruction: &Instruction,
    error: impl Fn(ErrorKind) -> Error,
) -> Result<()> {
    let valid = match instruction.opcode {
        Opcode::Nop | Opcode::Trap => {
            instruction.ty == ValueType::I32
                && instruction.dst.is_none()
                && instruction.src0.is_none()
                && instruction.src1.is_none()
                && instruction.immediate == 0
        }
        Opcode::PortableFallback => {
            instruction.ty == ValueType::I32
                && instruction.dst.is_none()
                && instruction.src0.is_none()
                && instruction.src1.is_none()
                && u32::try_from(instruction.immediate).is_ok()
        }
        Opcode::Const => {
            instruction.src0.is_none()
                && instruction.src1.is_none()
                && canonical_constant(instruction.ty, instruction.immediate)
        }
        Opcode::Move
        | Opcode::Neg
        | Opcode::Not
        | Opcode::ReinterpretLittle
        | Opcode::ReinterpretBig
        | Opcode::VectorSplat8
        | Opcode::VectorBitmask8 => {
            instruction.src1.is_none() && instruction.immediate == 0
        }
        Opcode::VectorLoad | Opcode::VectorStore => instruction.src1.is_none(),
        Opcode::VectorCompareEq8 | Opcode::VectorAnd | Opcode::VectorOr => {
            instruction.immediate == 0
        }
        Opcode::Add
        | Opcode::And
        | Opcode::Div
        | Opcode::Mul
        | Opcode::Or
        | Opcode::Rem
        | Opcode::ShiftLeft
        | Opcode::ShiftRight
        | Opcode::Sub
        | Opcode::Xor
        | Opcode::CompareEq
        | Opcode::CompareGe
        | Opcode::CompareGt
        | Opcode::CompareLe
        | Opcode::CompareLt
        | Opcode::CompareNe => instruction.immediate == 0,
        Opcode::AtomicLoadLittle
        | Opcode::AtomicLoadBig
        | Opcode::LoadLittle
        | Opcode::LoadBig => instruction.src1.is_none(),
        Opcode::AtomicStoreLittle
        | Opcode::AtomicStoreBig
        | Opcode::StoreLittle
        | Opcode::StoreBig => instruction.dst.is_none(),
        Opcode::Branch => {
            instruction.ty == ValueType::I32
                && instruction.dst.is_none()
                && instruction.src0.is_none()
                && instruction.src1.is_none()
        }
        Opcode::BranchIf => {
            instruction.ty == ValueType::I32
                && instruction.dst.is_none()
                && instruction.src1.is_none()
        }
        Opcode::Call | Opcode::Syscall => instruction.src1.is_none(),
        Opcode::Return => {
            instruction.dst.is_none()
                && instruction.src1.is_none()
                && instruction.immediate == 0
        }
        Opcode::AtomicAddLittle
        | Opcode::AtomicAddBig
        | Opcode::AtomicAndLittle
        | Opcode::AtomicAndBig
        | Opcode::AtomicExchangeLittle
        | Opcode::AtomicExchangeBig
        | Opcode::AtomicOrLittle
        | Opcode::AtomicOrBig
        | Opcode::AtomicXorLittle
        | Opcode::AtomicXorBig => true,
    };
    if valid {
        Ok(())
    } else {
        Err(error(ErrorKind::InvalidInstruction))
    }
}

/// Whether a constant's 64-bit immediate is the canonical spelling for its
/// type.
///
/// A 32-bit type must carry an immediate that round-trips through its own
/// width, so that `-1` as an `i32` and `0xffff_ffff` as a `u32` have exactly
/// one encoding each. The 64-bit types accept anything because the field is
/// their width and there is nothing to normalise.
///
/// A vector type is never canonical here, because a vector never carries an
/// immediate constant at all: it is built by a splat or read from memory, so
/// there is no spelling for this function to accept.
#[inline]
const fn canonical_constant(ty: ValueType, immediate: i64) -> bool {
    match ty {
        ValueType::F32 | ValueType::U32 => match u32::try_from(immediate) {
            Ok(narrowed) => immediate == i64::from(narrowed),
            Err(_) => false,
        },
        ValueType::I32 => match i32::try_from(immediate) {
            Ok(narrowed) => immediate == i64::from(narrowed),
            Err(_) => false,
        },
        ValueType::F64 | ValueType::I64 | ValueType::U64 => true,
        ValueType::V128 | ValueType::V256 | ValueType::V512 => false,
    }
}

/// Computes what this module will occupy once encoded, or `None` on overflow.
///
/// Every addition and multiplication is checked through the local macro, so a
/// module whose declared sizes overflow `usize` is refused here rather than
/// producing a buffer smaller than what will be written into it. The size is
/// derived from the same constants the encoder writes with, which is what lets
/// the encoder's `debug_assert`s on record lengths mean anything.
fn encoded_payload_len(module: &Module) -> Option<usize> {
    let mut length = 0_usize;
    macro_rules! add {
        ($value:expr) => {
            length = length.checked_add($value)?
        };
    }

    for source in &module.sources {
        add!(SOURCE_HEADER_SIZE);
        add!(source.path.len());
        add!(source.contents.len());
    }
    for function in &module.functions {
        add!(RECORD_FUNCTION_HEADER_BYTES);
        add!(function.name().len());
        add!(function.params().len());
        add!(function.registers().len());
        add!(function.code().len().checked_mul(INSTRUCTION_SIZE)?);
        add!(
            function
                .always_scopes()
                .len()
                .checked_mul(ALWAYS_SCOPE_SIZE)?
        );
        add!(function.hints().len().checked_mul(HINT_SIZE)?);
        add!(function.locations().len().checked_mul(LOCATION_SIZE)?);
        add!(
            function
                .debug_scopes()
                .len()
                .checked_mul(DEBUG_SCOPE_SIZE)?
        );
        for variable in function.debug_variables() {
            add!(DEBUG_VARIABLE_HEADER_SIZE);
            add!(variable.name.len());
            add!(
                variable
                    .projections
                    .len()
                    .checked_mul(DEBUG_PROJECTION_SIZE)?
            );
            add!(variable.ranges.len().checked_mul(DEBUG_RANGE_SIZE)?);
        }
    }
    Some(length)
}

/// Checks that a run of registers starting at `first` has exactly the expected
/// types.
///
/// An empty expectation requires an empty slot, and accepts no register: an
/// instruction that takes no arguments must not carry a live register name, or
/// two encodings of the same call would exist. The end index is computed with
/// a checked add so a `first` near the top of the table is a rejection and not
/// a wrapped range.
///
/// How many registers to expect is `expected`'s own length. It used to be
/// checked against a count the instruction carried in its third register slot
/// as well, which is one fact stated twice by two parties that could disagree
/// — and the whole of what that check could catch was the disagreement it
/// created. The callee's signature is the one statement now.
fn arguments(
    function: &Function,
    first: Option<Register>,
    expected: &[ValueType],
    error: impl Copy + Fn(ErrorKind) -> Error,
) -> Result<()> {
    let Some(first) = first else {
        return if expected.is_empty() {
            Ok(())
        } else {
            Err(error(ErrorKind::InvalidRegister))
        };
    };
    if expected.is_empty() {
        return Err(error(ErrorKind::InvalidRegister));
    }
    let start = usize::from(first.number());
    let end = start
        .checked_add(expected.len())
        .ok_or_else(|| error(ErrorKind::InvalidRegister))?;
    let actual = function
        .registers()
        .get(start..end)
        .ok_or_else(|| error(ErrorKind::InvalidRegister))?;
    if actual != expected {
        return Err(error(ErrorKind::InvalidType));
    }
    Ok(())
}

/// Checks the three registers of a binary instruction against the instruction's
/// own type.
///
/// All three must be the same type, which is what makes PolyASM's binary
/// operations closed: there is no implicit widening, so a mixed-width operation
/// has to be spelled as an explicit conversion and cannot hide in an add.
fn binary(
    function: &Function,
    instruction: &crate::Instruction,
    error: impl Copy + Fn(ErrorKind) -> Error,
) -> Result<()> {
    register(function, instruction.dst, instruction.ty, error)?;
    register(function, instruction.src0, instruction.ty, error)?;
    register(function, instruction.src1, instruction.ty, error)
}

/// Checks that a branch target names an instruction of this function.
///
/// The target is stored as a signed immediate but must be a valid index, so the
/// conversion failure and the range failure both report `InvalidBranch`, from
/// the guest's side they are the same mistake.
fn branch(
    function: &Function,
    target: i64,
    error: impl Copy + Fn(ErrorKind) -> Error,
) -> Result<()> {
    let target =
        u32::try_from(target).map_err(|_| error(ErrorKind::InvalidBranch))?;
    if usize::try_from(target)
        .ok()
        .is_none_or(|target| target >= function.code().len())
    {
        return Err(error(ErrorKind::InvalidBranch));
    }
    Ok(())
}

/// Checks that one register operand names a register with the expected type.
fn register(
    function: &Function,
    operand: Option<Register>,
    expected: ValueType,
    error: impl Copy + Fn(ErrorKind) -> Error,
) -> Result<()> {
    if register_type(function, operand, error)? != expected {
        return Err(error(ErrorKind::InvalidType));
    }
    Ok(())
}

/// Reads one register's declared type, or reports that no such register
/// exists.
///
/// Split from [`register`] because several checks need the type itself rather
/// than a comparison against a known one, a conversion instruction, for
/// instance, whose two registers must differ.
///
/// An empty slot is the same rejection as an out-of-range one. Both are a
/// caller asking for the type of an operand this opcode requires and the
/// instruction does not have, and there is nothing a later pass could do with
/// the difference.
fn register_type(
    function: &Function,
    operand: Option<Register>,
    error: impl Copy + Fn(ErrorKind) -> Error,
) -> Result<ValueType> {
    let register = operand.ok_or_else(|| error(ErrorKind::InvalidRegister))?;
    function
        .registers()
        .get(usize::from(register.number()))
        .copied()
        .ok_or_else(|| error(ErrorKind::InvalidRegister))
}

/// Refuses a floating-point or vector type where only an integer will do.
///
/// Named as a requirement, so the failure carries the
/// same `InvalidType` every other type mismatch does, and the caller does not
/// have to invent an error for it.
fn require_integer(
    ty: ValueType,
    error: impl Fn(ErrorKind) -> Error,
) -> Result<()> {
    if ty.is_integer() {
        Ok(())
    } else {
        Err(error(ErrorKind::InvalidType))
    }
}

/// Answers how many instructions one function carries, in the width every
/// program counter in this file is spelled in.
///
/// A code array longer than the counter spells is unencodable, so this
/// refusal is the one `crate::encode` states, and every valid module stays
/// below it. It refuses where a saturation would let a branch past the end
/// compare as inside it.
fn code_length(function: &Function) -> Result<u32> {
    u32::try_from(function.code().len())
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::{string::String, vec, vec::Vec};

    use polyasm_format::work::{self, Table, Work};

    use crate::{
        Definition, ErrorKind, Function, Instruction, Module, Opcode, Register,
        ValueType, verify,
    };

    /// A call with no arguments must carry an empty first-argument slot, and
    /// must be refused if it names a register there.
    ///
    /// This pairing is what keeps zero-argument calls single-encoded, and it
    /// is now the only thing that does. An argument count rode in the third
    /// register slot before, and a call carrying a stale first-argument
    /// register could be caught by the count disagreeing with the callee's
    /// signature; there is no count any more, so [`arguments`] refusing a
    /// named register against an empty parameter list carries the whole rule.
    /// The check is easy to write as "anything goes when the list is empty",
    /// which would leave two encodings of the same call, so both halves are
    /// held here.
    #[test]
    fn a_zero_argument_call_carries_an_empty_slot_and_no_register() {
        let callee = |name: &str| Definition {
            code: vec![
                Instruction {
                    opcode: Opcode::Const,
                    ty: ValueType::I32,
                    dst: Register::named(0),
                    src0: None,
                    src1: None,
                    immediate: 7,
                },
                Instruction {
                    opcode: Opcode::Return,
                    ty: ValueType::I32,
                    dst: None,
                    src0: Register::named(0),
                    src1: None,
                    immediate: 0,
                },
            ],
            name: String::from(name),
            params: vec![],
            registers: vec![ValueType::I32],
            result: Some(ValueType::I32),
        };
        let caller = |first_argument| Definition {
            code: vec![
                Instruction {
                    opcode: Opcode::Call,
                    ty: ValueType::I32,
                    dst: Register::named(0),
                    src0: first_argument,
                    src1: None,
                    immediate: 0,
                },
                Instruction {
                    opcode: Opcode::Return,
                    ty: ValueType::I32,
                    dst: None,
                    src0: Register::named(0),
                    src1: None,
                    immediate: 0,
                },
            ],
            name: String::from("entry"),
            params: vec![],
            registers: vec![ValueType::I32],
            result: Some(ValueType::I32),
        };

        let mut empty = Module {
            entry: Some(0),
            functions: Vec::new(),
            memory_bytes: 1,
            sections: Vec::new(),
            sources: Vec::new(),
        };
        assert_eq!(
            empty.push_function(Function::defined(callee("constant"))),
            Some(0)
        );
        assert_eq!(
            empty.push_function(Function::defined(caller(None))),
            Some(1)
        );
        empty.entry = Some(1);
        assert_eq!(
            verify(&empty),
            Ok(()),
            "a zero-argument call with an empty first-argument slot is \
             refused",
        );

        let mut occupied = Module {
            entry: Some(0),
            functions: Vec::new(),
            memory_bytes: 1,
            sections: Vec::new(),
            sources: Vec::new(),
        };
        assert_eq!(
            occupied.push_function(Function::defined(callee("constant"))),
            Some(0)
        );
        assert_eq!(
            occupied
                .push_function(Function::defined(caller(Register::named(0)))),
            Some(1)
        );
        occupied.entry = Some(1);
        assert_eq!(
            verify(&occupied).unwrap_err().kind(),
            ErrorKind::InvalidRegister,
            "a zero-argument call naming a first argument was accepted, so \
             the call has two encodings",
        );
    }

    /// Builds a module with no entry and one work lifecycle, which is the shape
    /// the test below needs and which is easy to get subtly wrong by
    /// leaving an entry at zero where absence belongs.
    fn entryless_work_module() -> Module {
        let mut module = Module {
            entry: Some(0),
            functions: Vec::new(),
            memory_bytes: 1,
            sections: Vec::new(),
            sources: Vec::new(),
        };
        assert_eq!(
            module.push_function(Function::defined(Definition {
                code: vec![Instruction {
                    opcode: Opcode::Return,
                    ty: ValueType::I32,
                    dst: None,
                    src0: None,
                    src1: None,
                    immediate: 0,
                }],
                name: String::from("work-role"),
                params: vec![],
                registers: vec![],
                result: None,
            })),
            Some(0)
        );
        let table = Table {
            heap_alloc: 0,
            heap_dealloc: 0,
            works: vec![Work {
                alloc: 0,
                dealloc: 0,
                drop: 0,
                id: 7,
                manifest: vec![],
                poll: 0,
                start: 0,
            }],
        };
        assert!(module.push_section(work::encode(&table).unwrap()).is_some());
        module.entry = None;
        module
    }

    /// A module without an entry is a library, and the only thing that makes it
    /// runnable is a work lifecycle. Pinning that requirement is what stops an
    /// entryless module with no lifecycle from loading and then having nothing
    /// to call.
    #[test]
    fn absent_entry_requires_one_verified_work_lifecycle() {
        let module = entryless_work_module();
        assert!(verify(&module).is_ok());
        let encoded = crate::encode(&module).unwrap();
        assert_eq!(crate::decode(&encoded).unwrap(), module);

        let mut out_of_range = module.clone();
        out_of_range.entry = Some(1);
        assert_eq!(
            verify(&out_of_range).unwrap_err().kind(),
            ErrorKind::InvalidEntry
        );

        let mut ordinary = Module {
            entry: Some(0),
            functions: Vec::new(),
            memory_bytes: 1,
            sections: Vec::new(),
            sources: Vec::new(),
        };
        assert_eq!(
            ordinary.push_function(Function::defined(Definition {
                code: vec![Instruction {
                    opcode: Opcode::Return,
                    ty: ValueType::I32,
                    dst: None,
                    src0: None,
                    src1: None,
                    immediate: 0,
                }],
                name: String::from("entry"),
                params: vec![],
                registers: vec![],
                result: None,
            })),
            Some(0)
        );
        ordinary.entry = None;
        assert_eq!(
            verify(&ordinary).unwrap_err().kind(),
            ErrorKind::InvalidEntry
        );

        let mut duplicate = module;
        assert!(
            duplicate
                .push_section(duplicate.sections[0].clone())
                .is_some()
        );
        assert_eq!(
            verify(&duplicate).unwrap_err().kind(),
            ErrorKind::InvalidSection
        );
    }
}
