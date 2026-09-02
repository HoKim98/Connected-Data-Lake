extern crate alloc;

use alloc::{vec, vec::Vec};

use polyasm_format::work;

use crate::{
    AlwaysScope, AlwaysScopeKind, Function, HintKind, INSTRUCTION_SIZE,
    Instruction, Module, Opcode, SectionKind, Syscall, UNUSED_REGISTER,
    ValueType,
    block::{always_block_starts, terminates_block},
    error::{Error, ErrorKind},
    format::{
        ALWAYS_SCOPE_SIZE, DEBUG_PROJECTION_SIZE, DEBUG_RANGE_SIZE,
        DEBUG_SCOPE_SIZE, DEBUG_VARIABLE_HEADER_SIZE, FUNCTION_HEADER_SIZE,
        HINT_SIZE, LOCATION_SIZE, SOURCE_HEADER_SIZE,
    },
    limits::{
        MAX_ALWAYS_SCOPES, MAX_CODE, MAX_DEBUG_PROJECTIONS, MAX_DEBUG_RANGES,
        MAX_DEBUG_SCOPES, MAX_DEBUG_VARIABLES, MAX_FUNCTIONS, MAX_HINTS,
        MAX_LOCATIONS, MAX_MEMORY_PAGES, MAX_NAME_BYTES, MAX_PARAMETERS,
        MAX_PATH_BYTES, MAX_PAYLOAD_BYTES, MAX_REGISTERS, MAX_SOURCE_BYTES,
        MAX_SOURCES,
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
    if module.memory_pages() == 0 || module.memory_pages() > MAX_MEMORY_PAGES {
        return Err(Error::module(ErrorKind::InvalidMemory));
    }
    if module.functions().len() > MAX_FUNCTIONS
        || module.sources().len() > MAX_SOURCES
    {
        return Err(Error::module(ErrorKind::LimitExceeded));
    }
    let function_count = u32::try_from(module.functions().len())
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
    let has_work =
        work::decode_for_module(module.sections(), function_count)?.is_some();
    let valid_entry = match module.entry() {
        None => has_work,
        Some(entry) => (entry as usize) < module.functions().len(),
    };
    if module.functions().is_empty() || !valid_entry {
        return Err(Error::module(ErrorKind::InvalidEntry));
    }
    if module.sources().iter().any(|source| {
        source.path().len() > MAX_PATH_BYTES
            || source.contents().len() > MAX_SOURCE_BYTES
    }) || encoded_payload_len(module)
        .is_none_or(|length| length > MAX_PAYLOAD_BYTES)
    {
        return Err(Error::module(ErrorKind::LimitExceeded));
    }

    for (index, function) in module.functions().iter().enumerate() {
        if function.name().is_empty() {
            return Err(Error::instruction(
                ErrorKind::InvalidInstruction,
                index as u32,
                0,
            ));
        }
        if module.functions()[..index]
            .iter()
            .any(|other| other.name() == function.name())
        {
            return Err(Error::instruction(
                ErrorKind::DuplicateFunction,
                index as u32,
                0,
            ));
        }
        verify_function(module, index as u32, function)?;
    }
    verify_portable_fallbacks(module)?;
    Ok(())
}

/// Checks one function against every structural limit before looking inside it.
///
/// The limits are checked first and all at once, so that the per-instruction
/// pass below can index with counts it knows are bounded. Every bound comes
/// from `crate::limits`, never from a number written here -- the spec owns
/// them, and a second copy would let this verifier accept what a decoder
/// rejects.
fn verify_function(
    module: &Module,
    function_index: u32,
    function: &Function,
) -> Result<()> {
    if function.always_scopes().len() > MAX_ALWAYS_SCOPES
        || function.name().len() > MAX_NAME_BYTES
        || function.params().len() > MAX_PARAMETERS
        || function.registers().len() > MAX_REGISTERS
        || function.code().len() > MAX_CODE
        || function.debug_scopes().len() > MAX_DEBUG_SCOPES
        || function.debug_variables().len() > MAX_DEBUG_VARIABLES
        || function.hints().len() > MAX_HINTS
        || function.locations().len() > MAX_LOCATIONS
    {
        return Err(Error::instruction(
            ErrorKind::LimitExceeded,
            function_index,
            0,
        ));
    }
    if function.params().len() > function.registers().len()
        || function.registers()[..function.params().len()] != *function.params()
        || function.code().is_empty()
    {
        return Err(Error::instruction(
            ErrorKind::InvalidType,
            function_index,
            0,
        ));
    }
    if let Some(source) = function.source()
        && source as usize >= module.sources().len()
    {
        return Err(Error::instruction(
            ErrorKind::InvalidSource,
            function_index,
            0,
        ));
    }

    for (pc, instruction) in function.code().iter().enumerate() {
        verify_instruction(
            module,
            function_index,
            function,
            pc as u32,
            instruction,
        )?;
    }
    let Some(last) = function.code().last() else {
        return Err(Error::instruction(
            ErrorKind::InvalidInstruction,
            function_index,
            0,
        ));
    };
    if !matches!(
        last.opcode,
        Opcode::Branch
            | Opcode::PortableFallback
            | Opcode::Return
            | Opcode::Trap
    ) {
        return Err(Error::instruction(
            ErrorKind::InvalidBranch,
            function_index,
            function.code().len() as u32 - 1,
        ));
    }

    let code_len = function.code().len() as u32;
    verify_always_scopes(function, function_index)?;
    for hint in function.hints() {
        if hint.start >= hint.end
            || hint.end > code_len
            || hint.kind == HintKind::Machine && hint.value == 0
        {
            return Err(Error::instruction(
                ErrorKind::InvalidHint,
                function_index,
                hint.start,
            ));
        }
    }

    let mut previous_pc = None;
    for location in function.locations() {
        if location.pc >= code_len
            || location.source as usize >= module.sources().len()
            || location.line == 0
            || location.column == 0
            || previous_pc.is_some_and(|pc| location.pc < pc)
        {
            return Err(Error::instruction(
                ErrorKind::InvalidDebugInfo,
                function_index,
                location.pc,
            ));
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
        Error::instruction(ErrorKind::InvalidDebugInfo, function_index, pc)
    };
    for (index, scope) in function.debug_scopes().iter().enumerate() {
        match (index, scope.parent()) {
            (0, None) => {}
            (0, Some(_)) | (_, None) => return Err(error(0)),
            (_, Some(parent)) if parent as usize >= index => {
                return Err(error(0));
            }
            _ => {}
        }
    }
    for variable in function.debug_variables() {
        if variable.name().is_empty()
            || variable.name().len() > MAX_NAME_BYTES
            || variable.scope() as usize >= function.debug_scopes().len()
            || variable.register().is_some_and(|register| {
                register as usize >= function.registers().len()
            })
            || variable.projections().len() > MAX_DEBUG_PROJECTIONS
            || variable.ranges().is_empty()
            || variable.ranges().len() > MAX_DEBUG_RANGES
        {
            return Err(error(0));
        }
        let mut previous_end = None;
        for range in variable.ranges() {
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
/// section they need, and no legacy one.
///
/// The reserved legacy section kind is refused outright: it named an execution
/// authority that this format no longer grants, so accepting a module carrying
/// it would mean honouring a claim nothing checks any more.
///
/// Presence is checked in both directions -- a fallback instruction without the
/// section, and the section without any fallback -- because either mismatch
/// means the module and its executable image were built from different
/// sources.
fn verify_portable_fallbacks(module: &Module) -> Result<()> {
    if module.sections().iter().any(|section| {
        section.standardized_kind()
            == Some(SectionKind::ReservedLegacyExecutable1)
    }) {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    let has_fallback = module.functions().iter().any(|function| {
        function
            .code()
            .iter()
            .any(|instruction| instruction.opcode == Opcode::PortableFallback)
    });
    let mut sections = module.sections().iter().filter(|section| {
        section.standardized_kind() == Some(SectionKind::PolytimeExecutable)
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
    if image.entry() != module.entry()
        || image.functions().len() != module.functions().len()
    {
        return Err(Error::module(ErrorKind::InvalidSection));
    }

    for (index, (function, portable)) in
        module.functions().iter().zip(image.functions()).enumerate()
    {
        let error = |kind| Error::instruction(kind, index as u32, 0);
        if function.name() != portable.name() {
            return Err(error(ErrorKind::InvalidType));
        }

        let fallback =
            function.code().iter().enumerate().find(|(_, instruction)| {
                instruction.opcode == Opcode::PortableFallback
            });
        let signature_matches = portable_signature_matches(function, portable);
        let opaque_internal = !signature_matches
            && fallback.is_some()
            && function.params().is_empty()
            && function.registers().is_empty()
            && function.result().is_none()
            && module.entry() != Some(index as u32)
            && !has_domain_caller(module, index as u32);
        if !signature_matches && !opaque_internal {
            return Err(error(ErrorKind::InvalidType));
        }

        if let Some((pc, fallback)) = fallback
            && (function.code().len() != 1
                || pc != 0
                || u32::try_from(fallback.immediate).ok() != Some(index as u32)
                || function
                    .always_scopes()
                    .iter()
                    .any(|scope| scope.capabilities() != 0))
        {
            return Err(error(ErrorKind::InvalidCall));
        }
    }
    Ok(())
}

/// Whether any function issues a direct call to `target`.
///
/// A linear scan over the whole module rather than a precomputed call graph,
/// because verification runs once per module and building the graph would cost
/// more than the scans it saves.
fn has_domain_caller(module: &Module, target: u32) -> bool {
    module.functions().iter().any(|function| {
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
/// case of its own rather than an empty list on one side only: a domain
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

/// Whether one domain type may be passed as one portable ABI parameter.
///
/// A non-normal purpose or a nonzero struct size is refused before the type is
/// even looked at: those describe an indirect or aggregate passing convention
/// that PolyASM's register-passed types cannot express, and admitting one would
/// mean the two sides disagreed about where the value lives rather than about
/// what it is.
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

    if portable.purpose() != Purpose::Normal || portable.struct_size() != 0 {
        return false;
    }
    matches!(
        (domain, portable.ty(), portable.extension()),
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
/// That is the same rule the whole proof system rests on -- not knowing and not
/// being able are the same answer -- so a frontend that emits no proofs still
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
        Error::instruction(ErrorKind::InvalidProof, function_index, instruction)
    };
    let root = scopes[0];
    if !matches!(
        root.kind(),
        AlwaysScopeKind::Closure | AlwaysScopeKind::Function
    ) || root.block() != u32::MAX
        || root.instruction() != u32::MAX
        || root.capabilities() & !crate::ALWAYS_CAPABILITY_MASK != 0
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
            if scope.kind() != AlwaysScopeKind::Statement
                || scope.block() != block as u32
                || scope.instruction() != instruction
                || scope.capabilities() & !crate::ALWAYS_CAPABILITY_MASK != 0
            {
                return Err(error(scope.instruction()));
            }
            scope_index += 1;
        }
    }
    for scope in &scopes[scope_index..] {
        let Some(range) = scope.range() else {
            return Err(error(scope.instruction()));
        };
        if range.start >= range.end
            || range.end > function.code().len() as u32
            || scope.capabilities() & !crate::ALWAYS_CAPABILITY_MASK != 0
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
    let mut scopes =
        vec![AlwaysScope::new(kind, u32::MAX, u32::MAX, capabilities)];
    for (block, &statements) in counts.iter().enumerate() {
        let block = u32::try_from(block).ok()?;
        for instruction in 0..statements {
            scopes.push(AlwaysScope::new(
                AlwaysScopeKind::Statement,
                block,
                instruction,
                capabilities,
            ));
        }
    }
    (scopes.len() <= MAX_ALWAYS_SCOPES).then_some(scopes)
}

/// Counts the statements in each `Always` block, excluding a terminator.
///
/// The terminator is subtracted because a block's statement count is what the
/// proof is about and a branch or return is the block ending rather than a
/// statement in it. Every arithmetic step is checked and answers `None` on
/// underflow, so a malformed block boundary is a rejection rather than a
/// wrapped count that would pass a later comparison.
fn always_statement_counts(function: &Function) -> Option<Vec<u32>> {
    let starts = always_block_starts(function)?;
    let mut counts = Vec::with_capacity(starts.len());
    for (block, &start) in starts.iter().enumerate() {
        let end = starts
            .get(block + 1)
            .copied()
            .unwrap_or(function.code().len() as u32);
        let statements = end.checked_sub(start)?;
        let last = function.code().get(end.checked_sub(1)? as usize);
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
    let error = |kind| Error::instruction(kind, function_index, pc);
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
        Opcode::Select => {
            let condition = register_type(function, instruction.src0, error)?;
            require_integer(condition, error)?;
            register(function, instruction.dst, ty, error)?;
            register(function, instruction.src1, ty, error)?;
            let when_false = u16::try_from(instruction.immediate)
                .map_err(|_| error(ErrorKind::InvalidRegister))?;
            register(function, when_false, ty, error)?;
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
        Opcode::MemoryGrow => {
            return Err(error(ErrorKind::UnsupportedInstruction));
        }
        Opcode::MemorySize => {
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
            let callee = module
                .functions()
                .get(callee_index as usize)
                .ok_or_else(|| error(ErrorKind::InvalidCall))?;
            let count = instruction.src1 as usize;
            if count != callee.params().len() {
                return Err(error(ErrorKind::InvalidCall));
            }
            arguments(function, instruction.src0, callee.params(), error)?;
            match callee.result() {
                Some(result) => {
                    if ty != result {
                        return Err(error(ErrorKind::InvalidType));
                    }
                    register(function, instruction.dst, result, error)?;
                }
                None if instruction.dst != UNUSED_REGISTER => {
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
            None if instruction.src0 == UNUSED_REGISTER
                && ty == ValueType::I32 => {}
            _ => return Err(error(ErrorKind::InvalidType)),
        },
        Opcode::Syscall => {
            let number = u16::try_from(instruction.immediate)
                .map_err(|_| error(ErrorKind::InvalidInstruction))?;
            let syscall = Syscall::from_number(number)
                .ok_or_else(|| error(ErrorKind::InvalidInstruction))?;
            let count = instruction.src1 as usize;
            if count != syscall.parameters().len() || ty != syscall.result() {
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
/// the same program, and the `encoded()` pass-through path -- where a `.poly`
/// is copied through rather than re-emitted -- would no longer be an identity.
/// Rejecting here is what lets every other layer treat the bytes as canonical.
fn canonical(
    instruction: &Instruction,
    error: impl Fn(ErrorKind) -> Error,
) -> Result<()> {
    let unused = UNUSED_REGISTER;
    let valid = match instruction.opcode {
        Opcode::Nop | Opcode::Trap => {
            instruction.ty == ValueType::I32
                && instruction.dst == unused
                && instruction.src0 == unused
                && instruction.src1 == unused
                && instruction.immediate == 0
        }
        Opcode::PortableFallback => {
            instruction.ty == ValueType::I32
                && instruction.dst == unused
                && instruction.src0 == unused
                && instruction.src1 == unused
                && u32::try_from(instruction.immediate).is_ok()
        }
        Opcode::Const => {
            instruction.src0 == unused
                && instruction.src1 == unused
                && canonical_constant(instruction.ty, instruction.immediate)
        }
        Opcode::Move
        | Opcode::Neg
        | Opcode::Not
        | Opcode::ReinterpretLittle
        | Opcode::ReinterpretBig
        | Opcode::VectorSplat8
        | Opcode::VectorBitmask8 => {
            instruction.src1 == unused && instruction.immediate == 0
        }
        Opcode::VectorLoad | Opcode::VectorStore => instruction.src1 == unused,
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
        | Opcode::LoadBig => instruction.src1 == unused,
        Opcode::MemorySize => {
            instruction.src0 == unused
                && instruction.src1 == unused
                && instruction.immediate == 0
        }
        Opcode::AtomicStoreLittle
        | Opcode::AtomicStoreBig
        | Opcode::StoreLittle
        | Opcode::StoreBig => instruction.dst == unused,
        Opcode::Branch => {
            instruction.ty == ValueType::I32
                && instruction.dst == unused
                && instruction.src0 == unused
                && instruction.src1 == unused
        }
        Opcode::BranchIf => {
            instruction.ty == ValueType::I32
                && instruction.dst == unused
                && instruction.src1 == unused
        }
        Opcode::Call => instruction.src1 != 0 || instruction.src0 == unused,
        Opcode::Return => {
            instruction.dst == unused
                && instruction.src1 == unused
                && instruction.immediate == 0
        }
        Opcode::Select
        | Opcode::MemoryGrow
        | Opcode::AtomicAddLittle
        | Opcode::AtomicAddBig
        | Opcode::AtomicAndLittle
        | Opcode::AtomicAndBig
        | Opcode::AtomicExchangeLittle
        | Opcode::AtomicExchangeBig
        | Opcode::AtomicOrLittle
        | Opcode::AtomicOrBig
        | Opcode::AtomicXorLittle
        | Opcode::AtomicXorBig
        | Opcode::Syscall => true,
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
/// already their width and there is nothing to normalise.
///
/// A vector type is never canonical here, because a vector never carries an
/// immediate constant at all: it is built by a splat or read from memory, so
/// there is no spelling for this function to accept.
#[inline]
const fn canonical_constant(ty: ValueType, immediate: i64) -> bool {
    match ty {
        ValueType::F32 | ValueType::U32 => immediate == immediate as u32 as i64,
        ValueType::I32 => immediate == immediate as i32 as i64,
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

    for source in module.sources() {
        add!(SOURCE_HEADER_SIZE);
        add!(source.path().len());
        add!(source.contents().len());
    }
    for function in module.functions() {
        add!(FUNCTION_HEADER_SIZE);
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
            add!(variable.name().len());
            add!(
                variable
                    .projections()
                    .len()
                    .checked_mul(DEBUG_PROJECTION_SIZE)?
            );
            add!(variable.ranges().len().checked_mul(DEBUG_RANGE_SIZE)?);
        }
    }
    Some(length)
}

/// Checks that a run of registers starting at `first` has exactly the expected
/// types.
///
/// An empty expectation requires the unused sentinel rather than accepting any
/// register: an instruction that takes no arguments must not carry a live
/// register name, or two encodings of the same call would exist. The end index
/// is computed with a checked add so a `first` near `u16::MAX` is a rejection
/// and not a wrapped range.
fn arguments(
    function: &Function,
    first: u16,
    expected: &[ValueType],
    error: impl Copy + Fn(ErrorKind) -> Error,
) -> Result<()> {
    if expected.is_empty() {
        return if first == UNUSED_REGISTER {
            Ok(())
        } else {
            Err(error(ErrorKind::InvalidRegister))
        };
    }
    let start = first as usize;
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
/// conversion failure and the range failure both report `InvalidBranch` -- from
/// the guest's side they are the same mistake.
fn branch(
    function: &Function,
    target: i64,
    error: impl Copy + Fn(ErrorKind) -> Error,
) -> Result<()> {
    let target =
        u32::try_from(target).map_err(|_| error(ErrorKind::InvalidBranch))?;
    if target as usize >= function.code().len() {
        return Err(error(ErrorKind::InvalidBranch));
    }
    Ok(())
}

/// Checks that one register exists and has the expected type.
fn register(
    function: &Function,
    register: u16,
    expected: ValueType,
    error: impl Copy + Fn(ErrorKind) -> Error,
) -> Result<()> {
    if register_type(function, register, error)? != expected {
        return Err(error(ErrorKind::InvalidType));
    }
    Ok(())
}

/// Reads one register's declared type, or reports that no such register
/// exists.
///
/// Split from [`register`] because several checks need the type itself rather
/// than a comparison against a known one -- a conversion instruction, for
/// instance, whose two registers must differ.
fn register_type(
    function: &Function,
    register: u16,
    error: impl Copy + Fn(ErrorKind) -> Error,
) -> Result<ValueType> {
    function
        .registers()
        .get(register as usize)
        .copied()
        .ok_or_else(|| error(ErrorKind::InvalidRegister))
}

/// Refuses a floating-point or vector type where only an integer will do.
///
/// Named as a requirement rather than a predicate so the failure carries the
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

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec;

    use polyasm_format::work::{self, Table, Work};

    use crate::{
        ErrorKind, Function, Instruction, Module, Section, SectionKind,
        ValueType, verify,
    };

    /// A call with no arguments must carry the unused sentinel and be accepted
    /// with it. This is the pairing that keeps zero-argument calls
    /// single-encoded -- the check in [`arguments`] is easy to write as
    /// "anything goes when the list is empty", which would break the
    /// canonical form.
    #[test]
    fn accepts_the_canonical_zero_argument_call_sentinel() {
        let mut module = Module::new(1);
        module.push_function(Function::new(
            "constant",
            vec![],
            Some(ValueType::I32),
            vec![ValueType::I32],
            vec![
                Instruction::constant(ValueType::I32, 0, 7),
                Instruction::return_(ValueType::I32, 0),
            ],
        ));
        module.push_function(Function::new(
            "entry",
            vec![],
            Some(ValueType::I32),
            vec![ValueType::I32],
            vec![
                Instruction::call(ValueType::I32, 0, 0, 0, 0),
                Instruction::return_(ValueType::I32, 0),
            ],
        ));
        module.set_entry(Some(1));
        assert!(verify(&module).is_ok());
    }

    /// The reserved legacy section is refused. It once granted an execution
    /// authority nothing verifies any more, so a module carrying it must not
    /// load; this test is what stops the check from being dropped as
    /// unused.
    #[test]
    fn rejects_legacy_interchange_public_execution_authority() {
        let mut module = Module::new(1);
        module.push_function(Function::new(
            "entry",
            vec![],
            None,
            vec![],
            vec![Instruction::return_void()],
        ));
        module.push_section(Section::standardized(
            SectionKind::ReservedLegacyExecutable1,
            1,
            vec![],
        ));
        assert!(verify(&module).is_err());
    }

    /// Builds a module with no entry and one work lifecycle, which is the shape
    /// the test below needs and which is easy to get subtly wrong by
    /// leaving an entry at zero rather than absent.
    fn entryless_work_module() -> Module {
        let mut module = Module::new(1);
        module.push_function(Function::new(
            "work-role",
            vec![],
            None,
            vec![],
            vec![Instruction::return_void()],
        ));
        let mut table = Table::new(0, 0);
        table.push(Work::new(7, 0, 0, 0, 0, 0, vec![]));
        module.push_section(work::encode(&table).unwrap());
        module.set_entry(None);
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
        out_of_range.set_entry(Some(1));
        assert_eq!(
            verify(&out_of_range).unwrap_err().kind(),
            ErrorKind::InvalidEntry
        );

        let mut ordinary = Module::new(1);
        ordinary.push_function(Function::new(
            "entry",
            vec![],
            None,
            vec![],
            vec![Instruction::return_void()],
        ));
        ordinary.set_entry(None);
        assert_eq!(
            verify(&ordinary).unwrap_err().kind(),
            ErrorKind::InvalidEntry
        );

        let mut duplicate = module;
        duplicate.push_section(duplicate.sections()[0].clone());
        assert_eq!(
            verify(&duplicate).unwrap_err().kind(),
            ErrorKind::InvalidSection
        );
    }
}
