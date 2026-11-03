//! Constant instruction streams retain their encoded machine operations.

use super::*;

#[path = "../../sysroot/library/core/src/polyasm/ebpf/machine.rs"]
mod machine;

pub(super) fn is_execute(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    tcx.crate_name(def_id.krate) == sym::core
        && tcx
            .is_diagnostic_item(Symbol::intern("polyasm_ebpf_execute"), def_id)
}

fn constant_reference<'tcx>(
    body: &Body<'tcx>,
    argument: &Operand<'tcx>,
) -> Option<rustc_middle::mir::Const<'tcx>> {
    let borrowed = borrowed_locals(body);
    let mut seen = FxHashSet::default();
    let mut argument = argument;
    loop {
        match argument {
            Operand::Constant(constant) => return Some(constant.const_),
            Operand::Copy(place) | Operand::Move(place)
                if place.projection.is_empty() =>
            {
                let local = place.local;
                if local.as_usize() <= body.arg_count
                    || borrowed.contains(&local)
                    || !seen.insert(local)
                {
                    return None;
                }
                let mut found = None;
                for block in body.basic_blocks.iter() {
                    if matches!(block.terminator().kind, TerminatorKind::Call { destination, .. } if destination.local == local)
                    {
                        return None;
                    }
                    for statement in &block.statements {
                        if let StatementKind::Assign(assignment) =
                            &statement.kind
                            && assignment.0.local == local
                        {
                            if found.is_some()
                                || !assignment.0.projection.is_empty()
                            {
                                return None;
                            }
                            let Rvalue::Use(operand, _) = &assignment.1 else {
                                return None;
                            };
                            found = Some(operand);
                        }
                    }
                }
                argument = found?;
            }
            _ => return None,
        }
    }
}

fn constant_words<'tcx>(
    tcx: TyCtxt<'tcx>,
    constant: rustc_middle::mir::Const<'tcx>,
) -> Option<Vec<u64>> {
    let ty::Ref(_, array, hir::Mutability::Not) = *constant.ty().kind() else {
        return None;
    };
    let ty::Array(element, length) = *array.kind() else {
        return None;
    };
    if element != tcx.types.u64 {
        return None;
    }
    let count = usize::try_from(length.try_to_target_usize(tcx)?).ok()?;
    let ConstValue::Scalar(Scalar::Ptr(pointer, _)) = constant
        .eval(tcx, ty::TypingEnv::fully_monomorphized(), DUMMY_SP)
        .ok()?
    else {
        return None;
    };
    let (provenance, offset) = pointer.prov_and_relative_offset();
    let origin = match tcx.try_get_global_alloc(provenance.alloc_id())? {
        GlobalAlloc::Memory(memory)
            if memory.inner().mutability == hir::Mutability::Not =>
        {
            MemoryOrigin::Constant(provenance.alloc_id())
        }
        GlobalAlloc::Static(id) => MemoryOrigin::FixedStatic(id),
        _ => return None,
    };
    let start = usize::try_from(offset.bytes()).ok()?;
    let end = start.checked_add(count.checked_mul(8)?)?;
    let bytes = constant_bytes(tcx, origin)?.get(start..end)?;
    Some(
        bytes
            .chunks_exact(8)
            .map(|bytes| {
                let bytes: [u8; 8] = bytes.try_into().unwrap();
                match tcx.data_layout.endian {
                    rustc_abi::Endian::Little => u64::from_le_bytes(bytes),
                    rustc_abi::Endian::Big => u64::from_be_bytes(bytes),
                }
            })
            .collect(),
    )
}

/// Executes a closed instruction stream for either code generation backend.
pub fn interpreted<'tcx>(
    tcx: TyCtxt<'tcx>,
    body: &Body<'tcx>,
    func: &Operand<'tcx>,
    args: &[rustc_span::Spanned<Operand<'tcx>>],
    normalize: impl Fn(
        rustc_middle::mir::Const<'tcx>,
    ) -> rustc_middle::mir::Const<'tcx>,
) -> Option<u64> {
    if !tcx.sess.is_polyasm_target()
        || !func
            .const_fn_def()
            .is_some_and(|(id, _)| is_execute(tcx, id))
    {
        return None;
    }
    let [argument] = args else { return None };
    let words = constant_words(
        tcx,
        normalize(constant_reference(body, &argument.node)?),
    )?;
    machine::run(&words).result.ok()
}

fn reason(fault: machine::Fault) -> &'static str {
    use machine::Fault::*;
    match fault {
        Unsupported => {
            "this encoded eBPF operation remains open in the instruction machine"
        }
        Budget => {
            "this encoded eBPF control flow exceeds the instruction analysis budget"
        }
        Encoding => {
            "this eBPF instruction has an invalid register or reserved field"
        }
        ControlFlow => {
            "this eBPF branch leaves the instruction stream or enters an LDDW continuation"
        }
        UnwrittenRegister => {
            "this eBPF instruction reads a register before its first write"
        }
        UnwrittenMemory => {
            "this eBPF load reads stack bytes before their first write"
        }
        MemoryBounds => {
            "this eBPF access reaches outside its original stack allocation"
        }
        ScalarAddress => {
            "this eBPF memory access uses a scalar register as its address"
        }
        PointerReturn => "this eBPF EXIT returns a stack address in R0",
        FrameWrite => {
            "this eBPF instruction writes the physical frame register R10"
        }
        StackSubtraction => {
            "this eBPF SUB subtracts from a PTR_TO_STACK register"
        }
        ImmediateZero => {
            "this eBPF DIV or MOD encodes the immediate divisor zero"
        }
        Alignment => "this eBPF stack access has an unaligned encoded width",
        Shift => "this eBPF shift encodes an immediate outside its ALU width",
    }
}

fn has_unreachable_instruction(words: &[u64]) -> bool {
    let mut seen = vec![false; words.len()];
    let mut pending = vec![0];
    while let Some(pc) = pending.pop() {
        if seen[pc] {
            continue;
        }
        seen[pc] = true;
        let opcode = words[pc] as u8;
        let next = pc + if opcode == 0x18 { 2 } else { 1 };
        if opcode == 0x18 {
            seen[pc + 1] = true;
        }
        if opcode == 0x95 {
            continue;
        }
        if matches!(opcode & 7, 5 | 6) {
            pending
                .push((next as i64 + (words[pc] >> 16) as i16 as i64) as usize);
            if opcode == 5 {
                continue;
            }
        }
        pending.push(next);
    }
    seen.iter().any(|seen| !seen)
}

pub(super) fn program<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    argument: &Operand<'tcx>,
    provenance: &Locals<MemoryProvenance>,
) -> Option<Vec<u64>> {
    let ty = monomorphize(tcx, instance, argument.ty(&body.local_decls, tcx));
    let ty::Ref(_, array, hir::Mutability::Not) = *ty.kind() else {
        return None;
    };
    let ty::Array(element, length) = *array.kind() else {
        return None;
    };
    if element != tcx.types.u64 {
        return None;
    }
    let count = usize::try_from(length.try_to_target_usize(tcx)?).ok()?;
    let MemoryProvenance::Proven { access, origin } =
        operand_memory_provenance(tcx, instance, argument, provenance)
    else {
        return None;
    };
    let (low, high) = access.extent();
    if low != high {
        return None;
    }
    let start = usize::try_from(low).ok()?;
    let end = start.checked_add(count.checked_mul(8)?)?;
    let bytes = constant_bytes(tcx, origin)?.get(start..end)?;
    Some(
        bytes
            .chunks_exact(8)
            .map(|bytes| {
                let bytes: [u8; 8] = bytes.try_into().unwrap();
                match tcx.data_layout.endian {
                    rustc_abi::Endian::Little => u64::from_le_bytes(bytes),
                    rustc_abi::Endian::Big => u64::from_be_bytes(bytes),
                }
            })
            .collect(),
    )
}

pub(super) fn check<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    args: &[rustc_span::Spanned<Operand<'tcx>>],
    _provenance: &Locals<MemoryProvenance>,
    span: Span,
    report: &mut Report,
) {
    let capabilities = EBPF | XDP | LINUX_SAFE;
    defer(
        report,
        ALL & !capabilities,
        span,
        "this encoded instruction stream carries eBPF machine analysis",
    );
    let Some(words) = args.first().and_then(|argument| {
        constant_words(
            tcx,
            monomorphize(
                tcx,
                instance,
                constant_reference(body, &argument.node)?,
            ),
        )
    }) else {
        defer(
            report,
            capabilities,
            span,
            "this instruction stream requires its complete immutable encoded bytes",
        );
        return;
    };
    let outcome = machine::run(&words);
    if machine::encoding(&words).is_ok() {
        let mut pc = 0;
        while pc < words.len() {
            let opcode = words[pc] as u8;
            // uBPF admits R10 as a store base and as the destination of
            // MOV64. Every other destination stays within R0..R9.
            if words[pc] >> 8 & 15 == 10
                && !matches!(opcode & 7, 2 | 3)
                && !matches!(opcode, 0xb7 | 0xbf)
            {
                disprove(
                    report,
                    EBPF,
                    span,
                    "this encoded eBPF destination register exceeds the uBPF register class for its opcode",
                );
            }
            pc += if opcode == 0x18 { 2 } else { 1 };
        }
    }
    if machine::encoding(&words).is_ok() && has_unreachable_instruction(&words)
    {
        disprove(
            report,
            XDP | LINUX_SAFE,
            span,
            "this eBPF instruction stream contains a slot outside its entry control-flow graph",
        );
    }
    report.instructions =
        report.instructions.saturating_add(words.len() as u64);
    report.processed = report.processed.saturating_add(outcome.steps);
    defer_schedule(
        report,
        span,
        "the encoded instruction stream has machine-dependent timing",
    );
    if let Some(fault) = outcome.kernel {
        if fault == machine::Fault::Unsupported {
            defer(report, XDP | LINUX_SAFE, span, reason(fault));
        } else {
            disprove(report, XDP | LINUX_SAFE, span, reason(fault));
        }
    }
    if let Err(fault) = outcome.result {
        match fault {
            machine::Fault::Unsupported | machine::Fault::Budget => {
                defer(report, capabilities, span, reason(fault));
            }
            _ => disprove(report, capabilities, span, reason(fault)),
        }
    }
}
