//! `Always`-property capability derivation and closed-graph checking.
//!
//! Every bit is one of [`polyasm_format::record::always`]'s, the vocabulary
//! the compiler's certificate checks read as well, so a capability derived here
//! and one required in the source are one number.

use alloc::{format, string::String, vec, vec::Vec};
use polyasm_format::{
    record::{
        ALWAYS_CAPABILITY_MASK as CAPABILITY_MASK,
        always::{
            ACCELERATOR, CUDA, DPA, EBPF, HARDWARE, LINUX_SAFE, LLVM_BRIDGE,
            NATIVE, P4, PTX, RUST, STATIC_CLOCK, STATIC_MEMORY,
            STATIC_MEMORY_UPPER, VERILOG, WASM, XDP,
        },
    },
    syscall::PointerWidth,
};

use super::{
    AlwaysScope, AlwaysScopeKind, ClosureEnvironment, Function, Instruction,
    Opcode, Register, ValueType,
};

/// Derives the root and statement scopes of one emitted body.
pub fn derive_always_scopes(
    code: &[Instruction],
    closure: bool,
) -> Vec<AlwaysScope> {
    derive_linked_always_scopes(code, closure, None)
}

fn basic_block_starts(code: &[Instruction]) -> Vec<u32> {
    let mut starts = vec![0_u32];
    for (pc, instruction) in code.iter().enumerate() {
        let next = pc + 1;
        if matches!(instruction.opcode, Opcode::Branch | Opcode::BranchIf)
            && let Ok(target) = u32::try_from(instruction.immediate)
        {
            starts.push(target);
        }
        if next < code.len()
            && matches!(
                instruction.opcode,
                Opcode::Branch
                    | Opcode::BranchIf
                    | Opcode::PortableFallback
                    | Opcode::Return
                    | Opcode::Trap
            )
            && let Ok(next) = u32::try_from(next)
        {
            starts.push(next);
        }
    }
    starts.sort_unstable();
    starts.dedup();
    starts
}

fn derive_linked_always_scopes(
    code: &[Instruction],
    closure: bool,
    transitive: Option<&[u32]>,
) -> Vec<AlwaysScope> {
    let starts = basic_block_starts(code);
    let length = u32::try_from(code.len()).unwrap_or(u32::MAX);

    let root = function_capabilities(code, transitive);
    let mut statements = Vec::new();
    for (block, &start) in starts.iter().enumerate() {
        let end = starts.get(block + 1).copied().unwrap_or(length);
        let terminal = code
            .get(usize::try_from(end.saturating_sub(1)).unwrap_or(usize::MAX))
            .is_some_and(|instruction| {
                matches!(
                    instruction.opcode,
                    Opcode::Branch
                        | Opcode::BranchIf
                        | Opcode::PortableFallback
                        | Opcode::Return
                        | Opcode::Trap
                )
            });
        let statement_end = if terminal { end.saturating_sub(1) } else { end };
        for pc in start..statement_end {
            let Some(instruction) = usize::try_from(pc)
                .ok()
                .and_then(|pc| code.get(pc))
                .copied()
            else {
                continue;
            };
            let capabilities =
                linked_instruction_capabilities(instruction, transitive);
            statements.push(AlwaysScope {
                block: u32::try_from(block).ok(),
                capabilities,
                instruction: Some(pc - start),
                kind: AlwaysScopeKind::Statement,
            });
        }
    }
    let mut scopes = Vec::with_capacity(statements.len() + 1);
    scopes.push(AlwaysScope {
        block: None,
        capabilities: root,
        instruction: None,
        kind: if closure {
            AlwaysScopeKind::Closure
        } else {
            AlwaysScopeKind::Function
        },
    });
    scopes.extend(statements);
    scopes
}

fn instruction_capabilities(instruction: Instruction) -> u32 {
    let memory = STATIC_MEMORY | STATIC_MEMORY_UPPER;
    let portable = WASM | RUST | NATIVE | LLVM_BRIDGE | memory | STATIC_CLOCK;
    let reinterpret = WASM | memory | STATIC_CLOCK;
    let accelerator = VERILOG | ACCELERATOR | CUDA | DPA | PTX;
    match instruction.opcode {
        // Final linkage intersects this neutral call edge with the complete
        // transitive callee certificate.
        Opcode::Call => CAPABILITY_MASK,
        Opcode::Const
        | Opcode::DataAddress
        | Opcode::Move
        | Opcode::Neg
        | Opcode::Add
        | Opcode::Mul
        | Opcode::Sub => {
            if matches!(instruction.ty, ValueType::F32 | ValueType::F64) {
                (portable | accelerator) & !VERILOG
            } else {
                portable | accelerator | EBPF | XDP | LINUX_SAFE | P4
            }
        }
        Opcode::Div | Opcode::Rem => {
            if matches!(instruction.ty, ValueType::F32 | ValueType::F64) {
                (portable | accelerator) & !VERILOG
            } else {
                portable | accelerator
            }
        }
        Opcode::ReinterpretLittle | Opcode::ReinterpretBig => reinterpret,
        Opcode::Not
        | Opcode::And
        | Opcode::Or
        | Opcode::ShiftLeft
        | Opcode::ShiftRight
        | Opcode::Xor
        | Opcode::CompareEq
        | Opcode::CompareGe
        | Opcode::CompareGt
        | Opcode::CompareLe
        | Opcode::CompareLt
        | Opcode::CompareNe => {
            portable | accelerator | EBPF | XDP | LINUX_SAFE | P4
        }
        Opcode::PortableFallback => 0,
        // A fixed guest-memory load is accepted by the trusted user-space
        // eBPF and Verilog linear-memory ABIs alone; the Linux kernel-checked
        // lane and the pointer-accelerator lanes leave it out.
        Opcode::LoadLittle => portable | EBPF | VERILOG,
        // PolyASM's vector widths are its own and are answered by the host's
        // vector unit. A lane reaching this instruction through another
        // instruction set claims zero of it, so the native lowering alone
        // does.
        Opcode::VectorSplat8
        | Opcode::VectorLoad
        | Opcode::VectorStore
        | Opcode::VectorCompareEq8
        | Opcode::VectorAnd
        | Opcode::VectorOr
        | Opcode::VectorBitmask8 => NATIVE | RUST | memory,
        Opcode::Branch | Opcode::Return | Opcode::Trap => CAPABILITY_MASK,
        // A runtime branch has a hardware lowering and many schedules.
        Opcode::BranchIf => CAPABILITY_MASK & !STATIC_CLOCK,
    }
}

/// Closes every function's capability report over the linked call graph.
///
/// `width` is the target's pointer width, which a retained closure
/// environment is spelled at.
///
/// # Errors
///
/// Answers `Err` where a closure attestation or a compiler-required statement
/// certificate disagrees with the linked body.
pub fn close_always_scopes(
    width: PointerWidth,
    functions: &mut [Function],
) -> Result<(), String> {
    // Every callee's declared parameter count, read before anything is
    // borrowed mutably. A call names its callee by index and takes its arity
    // from here, because the call itself carries zero arity.
    let arities = functions
        .iter()
        .map(|function| function.params.len())
        .collect::<Vec<_>>();
    let environment_type = match width {
        PointerWidth::Bits32 => ValueType::U32,
        PointerWidth::Bits64 => ValueType::U64,
    };
    let mut local = Vec::with_capacity(functions.len());
    for function in functions.iter_mut() {
        let closed_environment = consume_closure_environment_attestation(
            function,
            &arities,
            environment_type,
        )?;
        let mut capabilities = function_capabilities(&function.code, None)
            & function
                .always_scopes
                .first()
                .map_or(CAPABILITY_MASK, |scope| scope.capabilities);
        capabilities &=
            parameter_capability_ceiling(function, closed_environment);
        local.push(capabilities);
    }
    for (index, capabilities) in local.iter_mut().enumerate() {
        if reaches_recursive_call(functions, index, &mut Vec::new()) {
            *capabilities &= !STATIC_CLOCK;
        }
    }
    let mut transitive = local.clone();
    loop {
        let next = functions
            .iter()
            .zip(&local)
            .map(|(function, &local)| {
                function
                    .code
                    .iter()
                    .fold(local, |capabilities, instruction| {
                        if instruction.opcode != Opcode::Call {
                            return capabilities;
                        }
                        let callee = usize::try_from(instruction.immediate)
                            .ok()
                            .and_then(|index| transitive.get(index))
                            .copied()
                            .unwrap_or(0);
                        capabilities & callee
                    })
            })
            .collect::<Vec<_>>();
        if next == transitive {
            break;
        }
        transitive = next;
    }

    for (index, function) in functions.iter_mut().enumerate() {
        let mut required = function
            .always_scopes
            .iter()
            .copied()
            .filter(|scope| scope.kind == AlwaysScopeKind::StatementRange)
            .collect::<Vec<_>>();
        required.sort_unstable_by_key(|scope| (scope.block, scope.instruction));
        let mut merged = Vec::<AlwaysScope>::with_capacity(required.len());
        for scope in required {
            let start = scope.block.unwrap_or(u32::MAX);
            let end = scope.instruction.unwrap_or(u32::MAX);
            let Some(code) = usize::try_from(start)
                .ok()
                .zip(usize::try_from(end).ok())
                .and_then(|(start, end)| function.code.get(start..end))
            else {
                return Err(format!(
                    "function `{}` has an out-of-range compiler-required statement certificate {start}..{end}",
                    function.name,
                ));
            };
            if start >= end {
                return Err(format!(
                    "function `{}` has an empty or reversed compiler-required statement certificate {start}..{end}",
                    function.name,
                ));
            }
            let actual = code.iter().enumerate().fold(
                CAPABILITY_MASK,
                |capabilities, (offset, instruction)| {
                    let pc =
                        usize::try_from(start).unwrap_or(usize::MAX) + offset;
                    let mut current = linked_instruction_capabilities(
                        *instruction,
                        Some(&transitive),
                    );
                    if matches!(
                        instruction.opcode,
                        Opcode::Branch | Opcode::BranchIf
                    ) && usize::try_from(instruction.immediate)
                        .ok()
                        .is_none_or(|target| target <= pc)
                    {
                        current &= !(HARDWARE | STATIC_CLOCK);
                    }
                    capabilities & current
                },
            );
            if actual & scope.capabilities != scope.capabilities {
                return Err(format!(
                    "function `{}` changed after statement certificate: emitted range {start}..{end} has capabilities {actual:#06x}, but rustc required {:#06x}",
                    function.name, scope.capabilities,
                ));
            }
            if let Some(previous) = merged.last_mut()
                && previous.block == scope.block
                && previous.instruction == scope.instruction
            {
                previous.capabilities |= scope.capabilities;
            } else {
                merged.push(scope);
            }
        }
        let closure = function
            .always_scopes
            .first()
            .is_some_and(|scope| scope.kind == AlwaysScopeKind::Closure);
        function.always_scopes = derive_linked_always_scopes(
            &function.code,
            closure,
            Some(&transitive),
        );
        if let Some(root) = function.always_scopes.first_mut() {
            root.capabilities &= transitive.get(index).copied().unwrap_or(0);
        }
        function.always_scopes.extend(merged);
    }
    Ok(())
}

fn consume_closure_environment_attestation(
    function: &mut Function,
    arities: &[usize],
    environment_type: ValueType,
) -> Result<bool, String> {
    let environment = ::core::mem::take(&mut function.closure_environment);
    let closure = function.always_scopes.first().is_some_and(|scope| {
        scope.kind == AlwaysScopeKind::Closure
            && scope.block.is_none()
            && scope.instruction.is_none()
    });
    match environment {
        ClosureEnvironment::None => return Ok(false),
        _ if !closure => {
            return Err(format!(
                "semantic function `{}` attaches a unit-environment certificate to a non-closure root",
                function.name,
            ));
        }
        ClosureEnvironment::Elided => {
            if !function.params.is_empty() {
                return Err(format!(
                    "semantic closure `{}` attaches an elided unit-environment certificate to public parameters",
                    function.name,
                ));
            }
        }
        ClosureEnvironment::Retained => {
            if function.params.as_slice() != [environment_type]
                || function.registers.first() != Some(&environment_type)
            {
                return Err(format!(
                    "semantic closure `{}` has an invalid retained unit-environment ABI",
                    function.name,
                ));
            }
            // The retained unit environment is always the first register the
            // closure declares, and `Register::named` is the one way to name
            // it: every register this check reads comes through it.
            let Some(environment) = Register::named(0) else {
                return Err(format!(
                    "semantic closure `{}` lacks a register for its unit environment",
                    function.name,
                ));
            };
            if function.code.iter().any(|instruction| {
                instruction_reads_register(*instruction, environment, arities)
            }) {
                return Err(format!(
                    "semantic closure `{}` reads its compiler-synthetic unit environment",
                    function.name,
                ));
            }
        }
    }
    Ok(true)
}

/// Whether one instruction reads a register.
///
/// A call reads a contiguous run of registers starting at its first-argument
/// slot, and how long that run is belongs to the callee: `arities` holds every
/// linked function's declared parameter count, indexed the way a call's
/// immediate indexes the module.
fn instruction_reads_register(
    instruction: Instruction,
    register: Register,
    arities: &[usize],
) -> bool {
    match instruction.opcode {
        Opcode::Const | Opcode::DataAddress | Opcode::Branch | Opcode::Trap => {
            false
        }
        Opcode::Move
        | Opcode::Neg
        | Opcode::Not
        | Opcode::ReinterpretLittle
        | Opcode::ReinterpretBig
        | Opcode::LoadLittle
        | Opcode::BranchIf => instruction.src0 == Some(register),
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
        | Opcode::CompareNe => {
            instruction.src0 == Some(register)
                || instruction.src1 == Some(register)
        }
        Opcode::Call => {
            let Some(first) = instruction.src0 else {
                return false;
            };
            let arity = usize::try_from(instruction.immediate)
                .ok()
                .and_then(|callee| arities.get(callee).copied())
                .unwrap_or(0);
            let start = usize::from(first.number());
            let end = start.saturating_add(arity);
            (start..end).contains(&usize::from(register.number()))
        }
        Opcode::VectorSplat8 | Opcode::VectorLoad | Opcode::VectorBitmask8 => {
            instruction.src0 == Some(register)
        }
        // A vector store reads the address in `src0` and the stored value in
        // `dst`; its third slot is empty, which is the shape the format reads.
        Opcode::VectorStore => {
            instruction.src0 == Some(register)
                || instruction.dst == Some(register)
        }
        Opcode::VectorCompareEq8 | Opcode::VectorAnd | Opcode::VectorOr => {
            instruction.src0 == Some(register)
                || instruction.src1 == Some(register)
        }
        Opcode::Return => instruction.src0 == Some(register),
        // The opaque interchange body leaves a retained parameter's use
        // unknown, so retained-environment capability stays closed.
        Opcode::PortableFallback => true,
    }
}

fn parameter_capability_ceiling(
    function: &Function,
    closed_environment: bool,
) -> u32 {
    let closure = function
        .always_scopes
        .first()
        .is_some_and(|scope| scope.kind == AlwaysScopeKind::Closure);
    if (!closure && function.params.is_empty()) || closed_environment {
        CAPABILITY_MASK
    } else {
        CAPABILITY_MASK & !(EBPF | XDP | LINUX_SAFE)
    }
}

fn function_capabilities(
    code: &[Instruction],
    transitive: Option<&[u32]>,
) -> u32 {
    code.iter().enumerate().fold(
        CAPABILITY_MASK,
        |capabilities, (pc, instruction)| {
            let mut current =
                linked_instruction_capabilities(*instruction, transitive);
            if matches!(instruction.opcode, Opcode::Branch | Opcode::BranchIf)
                && usize::try_from(instruction.immediate)
                    .ok()
                    .is_none_or(|target| target <= pc)
            {
                current &= !(HARDWARE | STATIC_CLOCK);
            }
            capabilities & current
        },
    )
}

fn linked_instruction_capabilities(
    instruction: Instruction,
    transitive: Option<&[u32]>,
) -> u32 {
    let mut capabilities = instruction_capabilities(instruction);
    if instruction.opcode == Opcode::Call
        && let Some(transitive) = transitive
    {
        capabilities &= usize::try_from(instruction.immediate)
            .ok()
            .and_then(|index| transitive.get(index))
            .copied()
            .unwrap_or(0);
    }
    capabilities
}

fn reaches_recursive_call(
    functions: &[Function],
    index: usize,
    visiting: &mut Vec<usize>,
) -> bool {
    if visiting.contains(&index) {
        return true;
    }
    let Some(function) = functions.get(index) else {
        return false;
    };
    visiting.push(index);
    let recursive = function.code.iter().any(|instruction| {
        instruction.opcode == Opcode::Call
            && usize::try_from(instruction.immediate).ok().is_some_and(
                |callee| reaches_recursive_call(functions, callee, visiting),
            )
    });
    visiting.pop();
    recursive
}
