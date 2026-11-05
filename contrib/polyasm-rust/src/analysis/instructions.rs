//! Constant instruction streams retain their encoded machine operations.

use super::*;

#[path = "../../sysroot/library/core/src/polyasm/ebpf/machine.rs"]
mod machine;
mod input;

pub(super) fn is_execute(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    tcx.crate_name(def_id.krate) == sym::core
        && tcx
            .is_diagnostic_item(Symbol::intern("polyasm_ebpf_execute"), def_id)
        || is_input(tcx, def_id)
}

pub(super) fn is_input(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    tcx.crate_name(def_id.krate) == sym::core
        && tcx.is_diagnostic_item(Symbol::intern("polyasm_ebpf_execute_with"), def_id)
}

pub(super) fn is_alu(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    tcx.crate_name(def_id.krate) == sym::core
        && tcx.is_diagnostic_item(Symbol::intern("polyasm_ebpf_alu"), def_id)
}

pub(super) fn alu_encoding<'tcx>(
    tcx: TyCtxt<'tcx>,
    args: ty::GenericArgsRef<'tcx>,
) -> Option<(u8, i32)> {
    let opcode = args.const_at(0).try_to_value()?;
    let immediate = args.const_at(1).try_to_value()?;
    if opcode.ty != tcx.types.u8 || immediate.ty != tcx.types.i32 {
        return None;
    }
    let environment = ty::TypingEnv::fully_monomorphized();
    Some((
        u8::try_from(opcode.try_to_bits(tcx, environment)?).ok()?,
        u32::try_from(immediate.try_to_bits(tcx, environment)?).ok()? as i32,
    ))
}

pub(super) fn supported_alu(opcode: u8, immediate: i32) -> bool {
    machine::alu_encoding(opcode, immediate).is_ok()
}

pub(super) fn alu_value(
    opcode: u8,
    immediate: i32,
    left: u64,
    right: u64,
) -> Option<u64> {
    machine::alu(opcode, immediate, left, right).ok()
}

pub(super) fn check_alu<'tcx>(
    tcx: TyCtxt<'tcx>,
    args: ty::GenericArgsRef<'tcx>,
    span: Span,
    report: &mut Report,
) {
    let capabilities = EBPF | XDP | LINUX_SAFE;
    defer(
        report,
        ALL & !capabilities,
        span,
        "this scalar ALU call retains its encoded eBPF operation",
    );
    let Some((opcode, immediate)) = alu_encoding(tcx, args) else {
        defer(
            report,
            capabilities,
            span,
            "this scalar ALU call requires a closed opcode and immediate",
        );
        return;
    };
    match machine::alu_encoding(opcode, immediate) {
        Ok(()) => {}
        Err(machine::Fault::Unsupported) => {
            defer(
                report,
                capabilities,
                span,
                reason(machine::Fault::Unsupported),
            );
            return;
        }
        Err(fault) => {
            disprove(report, capabilities, span, reason(fault));
            return;
        }
    }
    if opcode & 8 == 0 {
        let operation = opcode & 0xf0;
        if matches!(operation, 0x30 | 0x90) && immediate == 0 {
            disprove(
                report,
                XDP | LINUX_SAFE,
                span,
                reason(machine::Fault::ImmediateZero),
            );
        }
        if matches!(operation, 0x60 | 0x70 | 0xc0)
            && (immediate < 0
                || immediate >= if opcode & 7 == 7 { 64 } else { 32 })
        {
            disprove(
                report,
                XDP | LINUX_SAFE,
                span,
                reason(machine::Fault::Shift),
            );
        }
    }
    add_timing(report, TimingClass::Integer, span);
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
    let evaluated = constant
        .eval(tcx, ty::TypingEnv::fully_monomorphized(), DUMMY_SP)
        .ok()?;
    // An empty array carries no instruction bytes. Its valid reference can
    // use an aligned integer address instead of an allocation relocation.
    if count == 0 {
        return Some(Vec::new());
    }
    let ConstValue::Scalar(Scalar::Ptr(pointer, _)) = evaluated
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
            "this eBPF control flow crosses an instruction or subprogram boundary"
        }
        CallDepth => "this eBPF local call exceeds the profile's call-frame limit",
        NonTermination => {
            "this eBPF branch repeats the same unchanged machine state"
        }
        UnwrittenRegister => {
            "this eBPF instruction reads a register before its first write"
        }
        UnwrittenMemory => {
            "this eBPF load reads stack bytes before their first write"
        }
        MemoryBounds => {
            "this eBPF access reaches outside its original memory allocation"
        }
        ReadOnly => "this eBPF instruction writes into a read-only input allocation",
        FillWidth => "this eBPF register fill reads a pointer spill with a partial width",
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
        if pc >= words.len() {
            // The machine and subprogram pass report invalid fallthrough.
            // Reachability only records slots present in this stream.
            continue;
        }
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
        if machine::local_call(words[pc]) {
            pending.push((next as i64 + (words[pc] >> 32) as i32 as i64) as usize);
            pending.push(next);
            continue;
        }
        if matches!(opcode & 7, 5 | 6) {
            pending.push((next as i64 + machine::jump_displacement(words[pc])) as usize);
            if matches!(opcode, 0x05 | 0x06) {
                continue;
            }
        }
        pending.push(next);
    }
    seen.iter().any(|seen| !seen)
}

fn linux_call_depth(words: &[u64]) -> Result<(), machine::Fault> {
    if !machine::has_local_call(words) { return Ok(()); }
    // The encoding pass has closed the instruction and target boundaries.
    // Linux scans every CALL in each function before pruning dead branches.
    let mut starts = vec![0];
    let mut calls = Vec::new();
    let mut pc = 0;
    while pc < words.len() {
        if machine::local_call(words[pc]) {
            let target = (pc as i64 + 1 + (words[pc] >> 32) as i32 as i64) as usize;
            starts.push(target);
            calls.push((pc, target));
        }
        pc += if words[pc] as u8 == 0x18 { 2 } else { 1 };
    }
    starts.sort_unstable();
    starts.dedup();
    let mut edges = vec![Vec::new(); starts.len()];
    for (pc, target) in calls {
        let caller = starts.partition_point(|&start| start <= pc) - 1;
        let callee = starts.binary_search(&target).map_err(|_| machine::Fault::ControlFlow)?;
        edges[caller].push(callee);
    }
    // Each edge participates once. A completed callee retains its maximum
    // frame height; an edge to an active callee closes a recursive chain.
    let mut status = vec![0u8; starts.len()];
    let mut height = vec![1u8; starts.len()];
    let mut pending = vec![(0usize, 0usize)];
    status[0] = 1;
    while let Some(&(node, cursor)) = pending.last() {
        if cursor == edges[node].len() {
            status[node] = 2;
            pending.pop();
            if let Some(&(caller, _)) = pending.last() {
                height[caller] = height[caller].max(height[node] + 1);
                if height[caller] > 8 { return Err(machine::Fault::CallDepth); }
            }
            continue;
        }
        pending.last_mut().unwrap().1 += 1;
        let callee = edges[node][cursor];
        match status[callee] {
            1 => return Err(machine::Fault::CallDepth),
            2 => {
                height[node] = height[node].max(height[callee] + 1);
                if height[node] > 8 { return Err(machine::Fault::CallDepth); }
            }
            _ => {
                if pending.len() == 8 { return Err(machine::Fault::CallDepth); }
                status[callee] = 1;
                pending.push((callee, 0));
            }
        }
    }
    Ok(())
}

// This walk consumes the immutable forward instruction prefix once. It
// establishes register reads independently of the execution allowance;
// branches, calls and other unsupported transfers keep their own analysis.
fn unwritten_linear_read(words: &[u64], input: bool) -> Option<(usize, usize)> {
    let mut written = 1_u16 << 10 | u16::from(input);
    let mut pc = 0;
    while let Some(&word) = words.get(pc) {
        let opcode = word as u8;
        let dst = (word >> 8 & 15) as usize;
        let src = (word >> 12 & 15) as usize;
        let offset = (word >> 16) as i16;
        let immediate = (word >> 32) as i32;
        if dst > 10 || src > 10 { return None; }
        let mut reads = 0;
        let mut next = pc + 1;
        match opcode {
            0x95 if word == 0x95 => {
                return (written & 1 == 0).then_some((pc, 0));
            }
            0x18 if src == 0 && offset == 0 => {
                let &second = words.get(next)?;
                if second as u32 != 0 { return None; }
                next += 1;
            }
            _ if matches!(opcode & 7, 4 | 7) => {
                machine::alu_encoding(opcode, immediate).ok()?;
                let operation = opcode & 0xf0;
                let register = opcode & 8 != 0;
                let signed_division = matches!(operation, 0x30 | 0x90) && offset == 1;
                let signed_move = operation == 0xb0 && register
                    && (matches!(offset, 8 | 16) || opcode & 7 == 7 && offset == 32);
                if (!register && src != 0)
                    || offset != 0 && !signed_division && !signed_move
                { return None; }
                if operation != 0xb0 { reads |= 1 << dst; }
                if register { reads |= 1 << src; }
            }
            _ => return None,
        }
        let missing = reads & !written;
        if missing != 0 { return Some((pc, missing.trailing_zeros() as usize)); }
        written |= 1 << dst;
        pc = next;
    }
    None
}

fn encoded_profile_fields(words: &[u64], input: bool, span: Span, report: &mut Report) {
    let mut pc = 0;
    while pc < words.len() {
        let word = words[pc];
        let opcode = word as u8;
        let dst = word >> 8 & 15;
        let src = word >> 12 & 15;
        if src > 10 || dst > 9 && !(dst == 10 && matches!(opcode & 7, 2 | 3)) {
            disprove(report, EBPF, span,
                "this encoded eBPF register exceeds the uBPF register class for its opcode");
        }
        if opcode == 0x85 && word >> 12 & 15 > 1 {
            disprove(report, EBPF, span,
                "this encoded CALL source field exceeds the uBPF helper and local-call forms");
        }
        // A closed ALU32 register MOV field is independent of the runtime
        // walk's resource bound. Ordinary MOV and MOVSX use immediate zero.
        if opcode == 0xbc && word >> 32 != 0 {
            disprove(report, EBPF | XDP | LINUX_SAFE, span,
                "this ALU32 register MOV uses the reserved immediate field");
        }
        if opcode & 7 == 0 && matches!(opcode & 0xe0, 0x20 | 0x40)
            && (dst != 0 || (word >> 16) as i16 != 0 || opcode & 0x18 == 0x18
                || opcode & 0xe0 == 0x20 && src != 0)
        {
            disprove(report, XDP | LINUX_SAFE, span,
                "this ABS or IND load uses a field or width reserved by Linux");
        }
        if opcode == 0x18 {
            if (word >> 16) as i16 != 0 {
                disprove(report, XDP | LINUX_SAFE, span,
                    "this LDDW first slot uses the offset field reserved by Linux");
            }
            let source = word >> 12 & 15;
            // Map descriptors and descriptor-array indices use the first
            // immediate alone; their continuation carries zero high bits.
            if matches!(source, 1 | 5)
                && words.get(pc + 1).is_some_and(|second| second >> 32 != 0)
            {
                disprove(report, XDP | LINUX_SAFE, span,
                    "this LDDW map descriptor uses the high immediate reserved by Linux");
            }
            let memory_input = input && source == 2 && (word >> 32) as i32 == 0;
            if source != 0 && !memory_input {
                disprove(report, EBPF, span,
                    "this LDDW source field exceeds the scalar form admitted by uBPF");
            }
        }
        // BPF_END encodes the conversion width directly. This is distinct
        // from a Rust wide permutation that the frontends split into halves.
        if matches!(opcode & 7, 4 | 7) && opcode & 0xf0 == 0xd0
            && !matches!((word >> 32) as i32, 16 | 32 | 64)
        {
            disprove(report, EBPF | XDP | LINUX_SAFE, span,
                "this encoded eBPF endian immediate is outside 16, 32 and 64 bits");
        }
        pc += if opcode == 0x18 { 2 } else { 1 };
    }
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
    if count == 0 {
        return Some(Vec::new());
    }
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
    encoded_profile_fields(&words, false, span, report);
    if unwritten_linear_read(&words, false).is_some() {
        disprove(report, capabilities, span, reason(machine::Fault::UnwrittenRegister));
    }
    let outcome = machine::run(&words);
    if machine::encoding(&words).is_ok() {
        if let Err(fault) = linux_call_depth(&words) {
            disprove(report, XDP | LINUX_SAFE, span, reason(fault));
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
        if matches!(fault, machine::Fault::Unsupported | machine::Fault::Budget) {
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

pub(super) fn check_input<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &Body<'tcx>,
    generic_args: ty::GenericArgsRef<'tcx>,
    args: &[rustc_span::Spanned<Operand<'tcx>>],
    provenance: &Locals<MemoryProvenance>,
    ranges: &bounds::Ranges<'_, 'tcx>,
    location: Location,
    span: Span,
    report: &mut Report,
) {
    let capabilities = EBPF | XDP | LINUX_SAFE;
    defer(report, ALL & !capabilities, span,
        "this encoded instruction stream carries eBPF machine analysis");
    let closed = || {
        let [program, scalar, memory] = args else { return None; };
        let flags = generic_args.const_at(0).try_to_value()?
            .try_to_bits(tcx, ty::TypingEnv::fully_monomorphized())?;
        if flags & !8 != 0 { return None; }
        let words = constant_words(tcx, monomorphize(tcx, instance,
            constant_reference(body, &program.node)?))?;
        let ty = monomorphize(tcx, instance, memory.node.ty(&body.local_decls, tcx));
        let ty::Ref(_, array, hir::Mutability::Not) = *ty.kind() else { return None; };
        let ty::Array(element, length) = *array.kind() else { return None; };
        if element != tcx.types.u8 { return None; }
        let length = length.try_to_target_usize(tcx)?;
        // The machine receives the exact extent, including zero. A later
        // encoded load still checks its scalar or allocation address and
        // its full width against that extent.
        let alignment = if length != 0 {
            let access = operand_memory_provenance(tcx, instance, &memory.node, provenance).access()?;
            let (low, high) = access.extent();
            if access.address_only || access.null.is_some_and(|null| !null.elided)
                || low < 0 || high + i128::from(length) > i128::from(access.allocation.bytes)
            { return None; }
            effective_alignment(access)
        } else { 1 };
        let scalar = ranges.operand(location, &scalar.node).and_then(|value| value.scalar());
        let scalar = scalar.map_or(register::Register::UNKNOWN,
            |value| register::Register::urange(value.umin(), value.umax()));
        Some((words, scalar, length, alignment))
    };
    let Some((words, scalar, length, alignment)) = closed() else {
        defer(report, capabilities, span,
            "this instruction input requires closed flags, encoded bytes and its original readable allocation");
        return;
    };
    encoded_profile_fields(&words, true, span, report);
    if unwritten_linear_read(&words, true).is_some() {
        disprove(report, capabilities, span, reason(machine::Fault::UnwrittenRegister));
    }
    if machine::encoding_for(&words, true).is_ok() {
        if let Err(fault) = linux_call_depth(&words) {
            disprove(report, XDP | LINUX_SAFE, span, reason(fault));
        }
    }
    report.instructions = report.instructions.saturating_add(words.len() as u64);
    defer_schedule(report, span, "the encoded instruction stream has machine-dependent timing");
    for (linux, property) in [(false, EBPF), (true, XDP | LINUX_SAFE)] {
        match input::analyze(&words, scalar, length, alignment, linux) {
            Ok(_) => {}
            Err(input::Failure::Machine(machine::Fault::Unsupported | machine::Fault::Budget)) => {
                defer(report, property, span,
                    "this encoded input program retains an open instruction, range or control-flow result");
            }
            Err(input::Failure::Machine(fault)) => disprove(report, property, span, reason(fault)),
            Err(input::Failure::PointerOffset) => disprove(report, property, span,
                "this encoded pointer arithmetic exceeds Linux's separate fixed or variable offset bounds"),
        }
    }
    if machine::encoding_for(&words, true).is_ok() && has_unreachable_instruction(&words) {
        disprove(report, XDP | LINUX_SAFE, span,
            "this eBPF instruction stream contains a slot outside its entry control-flow graph");
    }
}
